package sandboxsetup_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/clientconfig"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/profile"
	"github.com/stowhouse/stowhouse/internal/sandboxsetup"
)

const (
	tokenA = "stw_first"  //nolint:gosec // Test token.
	tokenB = "stw_second" //nolint:gosec // Test token.
)

// everyFormat is a profile with a proxy repository of every format.
func everyFormat(baseURL string) profile.ClientConfig {
	p := config.Profile{Name: "agents", Repositories: map[string]string{}}
	for _, f := range []string{config.FormatNPM, config.FormatPyPI, config.FormatGo, config.FormatCargo, config.FormatMaven, config.FormatHelm, config.FormatNuGet,
		config.FormatApt, config.FormatRPM, config.FormatAPK, config.FormatConda, config.FormatRubyGems, config.FormatTerraform, config.FormatComposer,
		config.FormatConan, config.FormatGeneric, config.FormatOCI} {
		p.Repositories[f] = "the-" + f
	}
	return profile.Build(baseURL, p, func(name string) (config.Repository, bool) {
		return config.Repository{Name: name, Format: strings.TrimPrefix(name, "the-"), Type: config.TypeProxy}, true
	})
}

func setup(t *testing.T, home string, o sandboxsetup.Options) (*sandboxsetup.Plan, error) {
	t.Helper()
	root, err := os.OpenRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	p, err := sandboxsetup.New(root, o)
	if err != nil {
		t.Fatal(err)
	}
	return p, p.Apply()
}

func actions(p *sandboxsetup.Plan) map[string]sandboxsetup.Action {
	out := map[string]sandboxsetup.Action{}
	for _, s := range p.Steps {
		out[s.Path] = s.Action
	}
	return out
}

func read(t *testing.T, home, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(home, name)) //nolint:gosec // Test temp dir.
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestSetup writes every client's file, writes them again, and then with
// another token.
func TestSetup(t *testing.T) {
	home := t.TempDir()
	cfg := everyFormat("https://stow.example.com")
	if len(cfg.Files) != len(clientconfig.Paths) {
		t.Errorf("%d files, and %d paths are known", len(cfg.Files), len(clientconfig.Paths))
	}
	p, err := setup(t, home, sandboxsetup.Options{Config: cfg, Token: tokenA})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range p.Steps {
		if s.Action != sandboxsetup.Create {
			t.Errorf("%s: %s", s.Path, s.Action)
		}
		if text := read(t, home, s.Path); strings.Contains(text, "<") && strings.Contains(text, "YOUR") {
			t.Errorf("%s has a placeholder\n%s", s.Path, text)
		}
		info, err := os.Stat(filepath.Join(home, s.Path))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", s.Path, info.Mode(), err)
		}
	}
	if got, want := read(t, home, ".npmrc"), "registry=https://stow.example.com/repository/the-npm/\n//stow.example.com/repository/the-npm/:_authToken="+tokenA+"\n"; got != want {
		t.Errorf(".npmrc\n%s", got)
	}
	// pip and go share it, and an equal line is there once.
	if got, want := read(t, home, ".netrc"), "machine stow.example.com login token password "+tokenA+"\n"; got != want {
		t.Errorf(".netrc\n%s", got)
	}
	if got := read(t, home, ".docker/config.json"); !strings.Contains(got, `"dG9rZW46c3R3X2ZpcnN0"`) {
		t.Errorf("config.json\n%s", got)
	}
	if got, want := read(t, home, sandboxsetup.EnvFile), "export STOWHOUSE_URL='https://stow.example.com'\nexport STOWHOUSE_TOKEN="+tokenA+"\n"; got != want {
		t.Errorf("env\n%s", got)
	}

	p, err = setup(t, home, sandboxsetup.Options{Config: cfg, Token: tokenA})
	if err != nil {
		t.Fatal(err)
	}
	for path, a := range actions(p) {
		if a != sandboxsetup.Unchanged {
			t.Errorf("again: %s: %s", path, a)
		}
	}
	// A file that others may read is written again.
	if err := os.Chmod(filepath.Join(home, ".npmrc"), 0o644); err != nil { //nolint:gosec // The mode is the test.
		t.Fatal(err)
	}
	if p, err = setup(t, home, sandboxsetup.Options{Config: cfg, Token: tokenB}); err != nil {
		t.Fatal(err)
	}
	if a := actions(p); a[".npmrc"] != sandboxsetup.Replace || a[".config/uv/uv.toml"] != sandboxsetup.Unchanged {
		t.Errorf("another token: %v", a)
	}
	if strings.Contains(read(t, home, ".npmrc"), tokenA) || !strings.Contains(read(t, home, ".npmrc"), tokenB) {
		t.Error(".npmrc has the old token")
	}
	if info, _ := os.Stat(filepath.Join(home, ".npmrc")); info.Mode().Perm() != 0o600 {
		t.Errorf(".npmrc: %v", info.Mode())
	}
	if left, _ := filepath.Glob(filepath.Join(home, ".stowhouse-*")); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}

// TestSetupKeepsWhatIsThere: a file of the user's stops everything, also one
// this command wrote and the user changed, and is moved aside only when asked.
func TestSetupKeepsWhatIsThere(t *testing.T) {
	home := t.TempDir()
	cfg := everyFormat("https://stow.example.com")
	const mine = "registry=https://npm.corp.example/\n"
	npmrc := filepath.Join(home, ".npmrc")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(npmrc, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(mine)
	p, err := setup(t, home, sandboxsetup.Options{Config: cfg, Token: tokenA})
	if err == nil || len(p.Conflicts()) != 1 || p.Conflicts()[0].Path != ".npmrc" {
		t.Fatalf("%v, %v", err, p.Conflicts())
	}
	if entries, _ := os.ReadDir(home); len(entries) != 1 || read(t, home, ".npmrc") != mine {
		t.Errorf("something was written: %v", entries)
	}
	if _, err := setup(t, home, sandboxsetup.Options{Config: cfg, Token: tokenA, MoveAside: true}); err != nil {
		t.Fatal(err)
	}
	if read(t, home, ".npmrc"+sandboxsetup.BackupSuffix) != mine || !strings.Contains(read(t, home, ".npmrc"), tokenA) {
		t.Error("not moved aside")
	}
	// Changed since: the user's again. The first one moved aside stays.
	write(mine + "# changed\n")
	for _, aside := range []bool{false, true} {
		if _, err := setup(t, home, sandboxsetup.Options{Config: cfg, Token: tokenB, MoveAside: aside}); err == nil {
			t.Errorf("move aside %t: a changed file was replaced", aside)
		}
	}
	if read(t, home, ".npmrc"+sandboxsetup.BackupSuffix) != mine || read(t, home, ".npmrc") != mine+"# changed\n" {
		t.Error("a file of the user's is lost")
	}
}

// TestSetupLinks: a link is not followed out of the home directory, and is
// never taken for a file of this command's.
func TestSetupLinks(t *testing.T) {
	cfg := everyFormat("https://stow.example.com")
	outside := t.TempDir()
	target := filepath.Join(outside, "npmrc")
	if err := os.WriteFile(target, []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	if err := os.Symlink(target, filepath.Join(home, ".npmrc")); err != nil {
		t.Fatal(err)
	}
	if p, err := setup(t, home, sandboxsetup.Options{Config: cfg, Token: tokenA}); err == nil || len(p.Conflicts()) != 1 {
		t.Errorf("a link was taken: %v", err)
	}
	if err := os.Remove(filepath.Join(home, ".npmrc")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, ".cargo")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := sandboxsetup.New(root, sandboxsetup.Options{Config: cfg, Token: tokenA}); err == nil {
		t.Error("a directory linked out of the home directory was followed")
	}
	if got, _ := os.ReadFile(target); string(got) != "mine\n" { //nolint:gosec // Test temp dir.
		t.Errorf("the file outside: %s", got)
	}
}

// TestSetupRefuses what a server or a token must not do.
func TestSetupRefuses(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	with := func(files ...clientconfig.File) profile.ClientConfig {
		return profile.ClientConfig{URL: "https://x", Files: files}
	}
	for name, o := range map[string]sandboxsetup.Options{
		"a shell's file":   {Token: tokenA, Config: with(clientconfig.File{Path: ".bashrc", Text: "x"})},
		"a path outside":   {Token: tokenA, Config: with(clientconfig.File{Path: "../.npmrc", Text: "x"})},
		"another spelling": {Token: tokenA, Config: with(clientconfig.File{Path: "./.npmrc", Text: "x"})},
		"a file twice":     {Token: tokenA, Config: with(clientconfig.File{Path: ".npmrc", Text: "x"}, clientconfig.File{Path: ".npmrc", Text: "y"})},
		"no token":         {Config: with()},
		"a token to quote": {Token: `a"b`, Config: with()},
		"a line break":     {Token: "a\nb", Config: with()},
	} {
		_, err := sandboxsetup.New(root, o)
		if err == nil {
			t.Errorf("%s was accepted", name)
		} else if o.Token != "" && o.Token != tokenA && strings.Contains(err.Error(), o.Token) {
			t.Errorf("%s: the error holds the token", name)
		}
	}
}

// TestSetupEnvOnly writes no client's file and says which variables lead
// clients elsewhere, without their values.
func TestSetupEnvOnly(t *testing.T) {
	home := t.TempDir()
	cfg := everyFormat("https://stow.example.com/it's")
	p, err := setup(t, home, sandboxsetup.Options{Config: cfg, Token: tokenA, EnvOnly: true})
	if err != nil || len(p.Steps) != 1 {
		t.Fatalf("%v, %v", p.Steps, err)
	}
	if got := read(t, home, sandboxsetup.EnvFile); !strings.HasPrefix(got, `export STOWHOUSE_URL='https://stow.example.com/it'\''s'`+"\n") {
		t.Errorf("env\n%s", got)
	}
	env := func(name string) (string, bool) { return "a-secret", name == "GOPROXY" }
	if w := p.Warnings(env); len(w) != 0 {
		t.Errorf("warnings %v", w)
	}
	if p, err = setup(t, home, sandboxsetup.Options{Config: cfg, Token: tokenA}); err != nil {
		t.Fatal(err)
	}
	if w := p.Warnings(env); len(w) != 1 || !strings.Contains(w[0], "GOPROXY") || strings.Contains(w[0], "a-secret") {
		t.Errorf("warnings %v", w)
	}
}
