// Package packaging_test checks what the deb and rpm packages
// (packaging/linux, .goreleaser.yaml) and the compose quick start
// (examples/docker-compose.yaml) ship: files no Go code reads, so nothing
// else would notice when they stop matching the server.
package packaging_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/config"
)

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func decode(t *testing.T, doc string, into any) {
	t.Helper()
	if err := yaml.Unmarshal([]byte(doc), into); err != nil {
		t.Fatal(err)
	}
}

// settings returns the lines of a file that are neither blank nor comments.
func settings(doc string) []string {
	var out []string
	for line := range strings.Lines(doc) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

func TestPackagedConfig(t *testing.T) {
	cfg, err := config.Load(filepath.Join("..", "..", "packaging", "linux", "stowhouse.yaml"))
	if err != nil {
		t.Fatalf("the packaged configuration does not load: %v", err)
	}
	if cfg.Server.Listen != "127.0.0.1:8080" {
		t.Errorf("listen = %q, want loopback", cfg.Server.Listen)
	}
	if cfg.Auth.AnonymousRead || len(cfg.Auth.Tokens) != 0 || cfg.Auth.TokensFile != "/etc/stowhouse/tokens.yaml" {
		t.Errorf("auth = %+v, want closed with the packaged tokens file", cfg.Auth)
	}
	if fs := cfg.Storage.Blob.FS; fs == nil || !strings.HasPrefix(fs.Path, "/var/lib/stowhouse/") {
		t.Errorf("blob store = %+v, want beneath the unit's StateDirectory", cfg.Storage.Blob)
	}
	if got := settings(read(t, "packaging/linux/tokens.yaml")); !slices.Equal(got, []string{"tokens: []"}) {
		t.Errorf("tokens.yaml holds %q, want no token", got)
	}
	if got := settings(read(t, "packaging/linux/stowhouse.env")); len(got) != 0 {
		t.Errorf("stowhouse.env sets %q, want nothing", got)
	}
}

func TestUnit(t *testing.T) {
	unit := settings(read(t, "packaging/linux/stowhouse.service"))
	for _, want := range []string{
		"User=stowhouse",
		"ExecStart=/usr/bin/stowhouse serve -config /etc/stowhouse/stowhouse.yaml",
		"EnvironmentFile=/etc/stowhouse/stowhouse.env",
		"StateDirectory=stowhouse",
		"NoNewPrivileges=yes",
		"ProtectSystem=strict",
		"CapabilityBoundingSet=",
		// The scanner sandbox (ADR 0051): refused with EPERM, these make
		// scan.sandbox: auto run scanners unconfined.
		"SystemCallFilter=landlock_create_ruleset landlock_add_rule landlock_restrict_self",
	} {
		if !slices.Contains(unit, want) {
			t.Errorf("the unit lacks %q", want)
		}
	}
	for _, line := range unit {
		// Breaks compiled WASM policy plugins (ADR 0033).
		if strings.HasPrefix(line, "MemoryDenyWriteExecute=") {
			t.Errorf("the unit sets %q", line)
		}
	}
}

func TestPackageContents(t *testing.T) {
	var rel struct {
		NFPMs []struct {
			Contents []struct {
				Src, Dst, Type string
				FileInfo       struct {
					Mode         os.FileMode
					Owner, Group string
				} `yaml:"file_info"`
			}
			Scripts map[string]string
		} `yaml:"nfpms"`
		SBOMs []struct{ Artifacts string } `yaml:"sboms"`
	}
	decode(t, read(t, ".goreleaser.yaml"), &rel)
	if len(rel.NFPMs) != 1 {
		t.Fatalf("%d nfpms entries, want 1", len(rel.NFPMs))
	}
	conf := map[string]string{} // configuration file: mode and group
	for _, c := range rel.NFPMs[0].Contents {
		if strings.HasPrefix(c.Dst, "/var") {
			t.Errorf("%s is packaged, so removing the package would delete it", c.Dst)
		}
		if strings.HasPrefix(c.Dst, "/etc/stowhouse/") {
			if c.Type != "config|noreplace" {
				t.Errorf("%s has type %q: an upgrade would overwrite an edited copy", c.Dst, c.Type)
			}
			conf[c.Dst] = c.FileInfo.Mode.String() + " " + c.FileInfo.Group
		}
	}
	for path, want := range map[string]string{ //nolint:gosec // File modes, not credentials.
		"/etc/stowhouse/stowhouse.yaml": "-rw-r----- stowhouse",
		"/etc/stowhouse/tokens.yaml":    "-rw-r----- stowhouse",
		"/etc/stowhouse/stowhouse.env":  "-rw------- root",
	} {
		if conf[path] != want {
			t.Errorf("%s is %q, want %q", path, conf[path], want)
		}
	}
	if len(rel.NFPMs[0].Scripts) != 4 {
		t.Errorf("scripts = %v, want all four", rel.NFPMs[0].Scripts)
	}
	if !slices.ContainsFunc(rel.SBOMs, func(s struct{ Artifacts string }) bool { return s.Artifacts == "package" }) {
		t.Error("no SBOM covers the packages")
	}
}

// TestMaintainerScripts runs the package scripts with the arguments dpkg and
// rpm give them, against stubs of the commands they call.
func TestMaintainerScripts(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the packages are for linux")
	}
	const (
		reload  = "systemctl daemon-reload"
		active  = "systemctl is-active --quiet stowhouse.service"
		check   = "runuser -u stowhouse -- /usr/bin/stowhouse check-config -config /etc/stowhouse/stowhouse.yaml"
		restart = "systemctl restart stowhouse.service"
		stop    = "systemctl stop stowhouse.service"
		disable = "systemctl disable stowhouse.service"
	)
	for _, tc := range []struct {
		name, script string
		args         []string
		inactive     bool // the service is not running
		invalid      bool // check-config refuses the configuration
		noSystemd    bool // systemd is not the init (a chroot, a container)
		want         []string
	}{
		{name: "deb first install", script: "postinstall", args: []string{"configure", ""}, want: []string{reload}},
		{name: "rpm first install", script: "postinstall", args: []string{"1"}, want: []string{reload}},
		{name: "deb upgrade", script: "postinstall", args: []string{"configure", "0.10.0"}, want: []string{reload, active, check, restart}},
		{name: "rpm upgrade", script: "postinstall", args: []string{"2"}, want: []string{reload, active, check, restart}},
		{name: "upgrade, service stopped", script: "postinstall", args: []string{"configure", "0.10.0"}, inactive: true, want: []string{reload, active}},
		{name: "upgrade, configuration refused", script: "postinstall", args: []string{"2"}, invalid: true, want: []string{reload, active, check}},
		{name: "upgrade, no systemd", script: "postinstall", args: []string{"2"}, noSystemd: true},
		{name: "deb failed upgrade", script: "postinstall", args: []string{"abort-upgrade", "0.10.0"}},
		{name: "deb remove", script: "preremove", args: []string{"remove"}, want: []string{stop, disable}},
		{name: "rpm erase", script: "preremove", args: []string{"0"}, want: []string{stop, disable}},
		{name: "deb upgrade keeps running", script: "preremove", args: []string{"upgrade", "0.11.0"}},
		{name: "rpm upgrade keeps running", script: "preremove", args: []string{"1"}},
		{name: "deb purge", script: "postremove", args: []string{"purge"}, want: []string{reload}},
		{name: "rpm erased", script: "postremove", args: []string{"0"}, want: []string{reload}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			calls := filepath.Join(dir, "calls")
			stub := func(name, body string) {
				doc := "#!/bin/sh\necho \"" + name + " $*\" >>'" + calls + "'\n" + body
				if err := os.WriteFile(filepath.Join(dir, name), []byte(doc), 0o700); err != nil { //nolint:gosec // A stub to execute.
					t.Fatal(err)
				}
			}
			stub("systemctl", map[bool]string{true: "[ \"$1\" != is-active ]\n"}[tc.inactive])
			stub("runuser", map[bool]string{true: "exit 1\n"}[tc.invalid])
			init := filepath.Join(dir, "init")
			if !tc.noSystemd {
				if err := os.Mkdir(init, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			script := strings.ReplaceAll(read(t, "packaging/linux/"+tc.script+".sh"), "/run/systemd/system", init)
			cmd := exec.CommandContext(t.Context(), "/bin/sh", append([]string{"-c", script, tc.script}, tc.args...)...) //nolint:gosec // The repository's own script.
			cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			b, err := os.ReadFile(calls) //nolint:gosec // In the test's directory.
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if got := strings.Join(settings(string(b)), "\n"); got != strings.Join(tc.want, "\n") {
				t.Errorf("called:\n%s\nwant:\n%s", got, strings.Join(tc.want, "\n"))
			}
		})
	}
}

func TestComposeFile(t *testing.T) {
	doc := read(t, "examples/docker-compose.yaml")
	// Every variable must be required, so that none has a committed default.
	variable := regexp.MustCompile(`\$\{([A-Z0-9_]+)([^}]*)\}`)
	seen := map[string]bool{}
	for _, m := range variable.FindAllStringSubmatch(doc, -1) {
		seen[m[1]] = true
		if !strings.HasPrefix(m[2], ":?") {
			t.Errorf("%s is not a required variable", m[0])
		}
	}
	for _, name := range []string{"POSTGRES_PASSWORD", "STOWHOUSE_TOKEN_SHA256"} {
		if !seen[name] {
			t.Errorf("the file does not read %s", name)
		}
	}

	var file struct {
		Services map[string]struct {
			Image string
			Ports []string
		}
		Configs map[string]struct{ Content string }
	}
	decode(t, variable.ReplaceAllString(doc, strings.Repeat("0", 64)), &file)
	pinned := regexp.MustCompile(`^[^@]+:[0-9][^@]*@sha256:[0-9a-f]{64}$`)
	for name, s := range file.Services {
		if !pinned.MatchString(s.Image) {
			t.Errorf("service %s: image %q is not pinned by tag and digest", name, s.Image)
		}
		for _, p := range s.Ports {
			if name != "stowhouse" || !strings.HasPrefix(p, "127.0.0.1:") {
				t.Errorf("service %s publishes %q, want stowhouse on loopback only", name, p)
			}
		}
	}
	cfg, err := config.Parse(strings.NewReader(file.Configs["stowhouse"].Content))
	if err != nil {
		t.Fatalf("the compose configuration does not load: %v", err)
	}
	if cfg.Auth.AnonymousRead || len(cfg.Auth.Tokens) != 1 {
		t.Errorf("auth = %+v, want one token and no anonymous read", cfg.Auth)
	}
}
