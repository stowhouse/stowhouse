// Package integrations_test checks the CI integrations without a server; the
// real clients run against one in test/e2e/ci_integrations_test.go.
package integrations_test

import (
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"go.yaml.in/yaml/v3"
)

// update rewrites the copies of setup.sh:
// go test ./integrations -run TestSetupCopies -update
var update = flag.Bool("update", false, "rewrite the copies of setup.sh")

const (
	script  = "setup-stowhouse/setup.sh"
	jenkins = "jenkins/resources/stowhouse/setup.sh"
	gitlab  = "gitlab/templates/setup-stowhouse.yml"
)

// TestSetupCopies: the GitLab component and the Jenkins library carry
// setup.sh as it is.
func TestSetupCopies(t *testing.T) {
	src := read(t, script)
	const begin, end = "      # BEGIN setup.sh\n", "      # END setup.sh\n"
	component := read(t, gitlab)
	head, rest, ok := strings.Cut(component, begin)
	_, tail, ok2 := strings.Cut(rest, end)
	if !ok || !ok2 {
		t.Fatalf("%s has no setup.sh block", gitlab)
	}
	var b strings.Builder
	for line := range strings.Lines(src) {
		if line != "\n" {
			b.WriteString("      ")
		}
		b.WriteString(line)
	}
	for path, want := range map[string]string{jenkins: src, gitlab: head + begin + b.String() + end + tail} {
		if *update {
			if err := os.WriteFile(path, []byte(want), 0o644); err != nil { //nolint:gosec // A source file.
				t.Fatal(err)
			}
		} else if read(t, path) != want {
			t.Errorf("%s does not hold %s as it is now: run go test ./integrations -run TestSetupCopies -update", path, script)
		}
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // A source file.
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const (
	idToken   = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln" //nolint:gosec // Not a credential.
	exchanged = "stwx_eyJ2IjoxfQ.bWFj"                      //nolint:gosec // Not a credential.
)

// setup runs setup.sh with env over a working set, and returns its output
// and the directory it was told to create.
func setup(t *testing.T, env ...string) (out, dir string, err error) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "new", "config")
	cmd := exec.CommandContext(t.Context(), "sh", "-x", script)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "STOWHOUSE_DIR=" + dir, "STOWHOUSE_ID_TOKEN=" + idToken}, env...)
	b, err := cmd.CombinedOutput()
	for _, secret := range []string{idToken, exchanged} {
		if strings.Contains(string(b), secret) {
			t.Errorf("a token was printed:\n%s", b)
		}
	}
	return string(b), dir, err
}

// fakeMvn returns a PATH whose mvn runs body.
func fakeMvn(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "mvn"), []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil { //nolint:gosec // A script to run.
		t.Fatal(err)
	}
	return "PATH=" + dir + string(filepath.ListSeparator) + os.Getenv("PATH")
}

// TestSetupMavenVersion: a Maven that ignores MAVEN_ARGS is refused, as it
// would fetch from Maven Central.
func TestSetupMavenVersion(t *testing.T) {
	for version, want := range map[string]string{
		"2.2.1": "mvn is 2.2", "3.0.5": "mvn is 3.0", "3.8.7": "mvn is 3.8",
		"3.9.0": "", "3.10.0": "", "4.0.0-rc-4": "", "10.0.0": "",
	} {
		t.Run(version, func(t *testing.T) {
			path := fakeMvn(t, "echo 'Apache Maven "+version+" (0123abcd)'; echo 'Java version: 1.8.0'")
			out, dir, err := setup(t, path, "STOWHOUSE_URL=https://h", "STOWHOUSE_EXCHANGE=false", "STOWHOUSE_MAVEN=mvn")
			if (err != nil) != (want != "") || !strings.Contains(out, want) {
				t.Errorf("err %v, want %q\n%s", err, want, out)
			}
			if _, err := os.Stat(dir); (err != nil) != (want != "") {
				t.Errorf("the directory: %v", err)
			}
			if out, _, err := setup(t, path, "STOWHOUSE_URL=https://h", "STOWHOUSE_EXCHANGE=false"); err != nil {
				t.Errorf("without maven: %v\n%s", err, out)
			}
		})
	}
	out, _, err := setup(t, fakeMvn(t, "exit 1"), "STOWHOUSE_URL=https://h", "STOWHOUSE_EXCHANGE=false", "STOWHOUSE_MAVEN=mvn")
	if err != nil || !strings.Contains(out, "did not tell its version") {
		t.Errorf("a broken mvn: err %v, want a warning\n%s", err, out)
	}
}

// TestSetupRefusals: a bad setting is refused before the token is sent
// anywhere, each answer of the exchange endpoint says what to do, and
// nothing is left behind.
func TestSetupRefusals(t *testing.T) {
	var mu sync.Mutex // guards the three below, which the server reads
	status, body, calls := 0, "", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if r.Method != http.MethodPost || r.URL.Path != "/auth/workload-token" || r.Header.Get("Authorization") != "Bearer "+idToken {
			t.Errorf("request %s %s", r.Method, r.URL)
		}
		if status == http.StatusFound {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	good := "STOWHOUSE_URL=" + srv.URL
	for name, tc := range map[string]struct {
		env    []string
		status int
		body   string
		want   string
	}{
		"no URL":             {want: "https://"},
		"plain http":         {env: []string{"STOWHOUSE_URL=http://stowhouse.example.com"}, want: "must be https"},
		"loopback lookalike": {env: []string{"STOWHOUSE_URL=http://127.0.0.1.example.com"}, want: "must be https"},
		"user information":   {env: []string{"STOWHOUSE_URL=http://127.0.0.1:80@example.com"}, want: "not allowed"},
		"shell in URL":       {env: []string{"STOWHOUSE_URL=https://h/$(touch pwned)"}, want: "not allowed"},
		"line break in URL":  {env: []string{"STOWHOUSE_URL=https://h\nPATH=/tmp"}, want: "not allowed"},
		"bad port":           {env: []string{"STOWHOUSE_URL=https://h:80:90"}, want: "bad port"},
		"no host":            {env: []string{"STOWHOUSE_URL=https:///x"}, want: "no host"},
		"repository path":    {env: []string{good, "STOWHOUSE_NPM=ok ../admin"}, want: "npm: not a repository name"},
		"repository glob":    {env: []string{good, "STOWHOUSE_CARGO=*"}, want: "cargo: not a repository name"},
		"two indexes":        {env: []string{good, "STOWHOUSE_PYPI=a b"}, want: "pypi: takes one"},
		"oci":                {env: []string{good, "STOWHOUSE_OCI=yes"}, want: "true or false"},
		"exchange":           {env: []string{good, "STOWHOUSE_EXCHANGE=yes"}, want: "true or false"},
		"no token":           {env: []string{good, "STOWHOUSE_ID_TOKEN="}, want: "no OIDC token"},
		"token line break":   {env: []string{good, "STOWHOUSE_ID_TOKEN=a\nX: y"}, want: "not a JWT"},
		"401":                {env: []string{good}, status: 401, want: "max_token_lifetime"},
		"403":                {env: []string{good}, status: 403, want: "claims"},
		"404":                {env: []string{good}, status: 404, want: "key_file"},
		"redirect":           {env: []string{good}, status: 302, want: "answered 302"},
		"no JSON":            {env: []string{good}, status: 200, body: "<html>", want: "no token"},
		"another token":      {env: []string{good}, status: 200, body: `{"token":"$(id)"}`, want: "no token"},
	} {
		t.Run(name, func(t *testing.T) {
			mu.Lock()
			status, body, calls = tc.status, tc.body, 0
			mu.Unlock()
			out, dir, err := setup(t, tc.env...)
			if err == nil || !strings.Contains(out, tc.want) {
				t.Errorf("err %v, want a failure naming %q\n%s", err, tc.want, out)
			}
			mu.Lock()
			got := calls
			mu.Unlock()
			if (tc.status != 0) != (got == 1) {
				t.Errorf("%d requests", got)
			}
			if _, err := os.Stat(dir); err == nil {
				t.Error("the directory was left behind")
			}
		})
	}
}

// TestSetupFiles: what is written, that only its owner can read it, and
// that a directory which exists is not written to.
func TestSetupFiles(t *testing.T) {
	out, dir, err := setup(t, fakeMvn(t, "echo 'Apache Maven 3.9.0'"), "STOWHOUSE_URL=https://Stow.example.com:443/base/", "STOWHOUSE_EXCHANGE=false",
		"STOWHOUSE_NPM=all int", "STOWHOUSE_PYPI=py", "STOWHOUSE_GO=go-int go-proxy", "STOWHOUSE_CARGO=my-crates.io",
		"STOWHOUSE_MAVEN=mvn", "STOWHOUSE_OCI=true", "MAVEN_ARGS=-B")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	base := "https://Stow.example.com:443/base/repository/"
	for name, want := range map[string]string{
		"token":     idToken + "\n",
		"token-env": "STOWHOUSE_TOKEN\nCARGO_REGISTRIES_MY_CRATES_IO_TOKEN\n",
		"npmrc": "registry=" + base + "all/\n//stow.example.com/base/repository/all/:_authToken=${STOWHOUSE_TOKEN}\n" +
			"//stow.example.com/base/repository/int/:_authToken=${STOWHOUSE_TOKEN}\n",
		"netrc": "machine stow.example.com login token password " + idToken + "\n" +
			"machine Stow.example.com:443 login token password " + idToken + "\n",
		"env": "STOWHOUSE_URL=https://Stow.example.com:443/base\n" +
			"NPM_CONFIG_USERCONFIG=" + dir + "/npmrc\nNETRC=" + dir + "/netrc\n" +
			"PIP_INDEX_URL=" + base + "py/simple/\nUV_DEFAULT_INDEX=" + base + "py/simple/\n" +
			"GOPROXY=" + base + "go-int," + base + "go-proxy\n" +
			"CARGO_REGISTRIES_MY_CRATES_IO_INDEX=sparse+" + base + "my-crates.io/\n" +
			"CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS=cargo:token\n" +
			"MAVEN_ARGS=--settings " + dir + "/settings.xml -B\nDOCKER_CONFIG=" + dir + "/docker\n",
	} {
		if got := read(t, filepath.Join(dir, name)); got != want {
			t.Errorf("%s:\n%s\nwant\n%s", name, got, want)
		}
	}
	if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err == nil && info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s has mode %s", path, info.Mode())
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if out, _, err := setup(t, "STOWHOUSE_URL=https://h", "STOWHOUSE_EXCHANGE=false", "STOWHOUSE_DIR="+dir); err == nil || read(t, filepath.Join(dir, "token")) == "" {
		t.Errorf("an existing directory was taken or removed\n%s", out)
	}
}

// load runs body in a shell after sourcing load.sh with env, and returns
// what it printed.
func load(t *testing.T, body string, env ...string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "sh", "-c", ". setup-stowhouse/load.sh || { echo load failed; exit 3; }\n"+body) //nolint:gosec // The tests' own script.
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "TMPDIR=" + t.TempDir()}, env...)
	b, err := cmd.CombinedOutput()
	return string(b), err
}

// TestLoad: load.sh, for the platforms without an integration of their
// own, runs setup.sh and leaves the shell that sourced it with the
// variables setup.sh names, the token among them, without printing it and
// without the platform's token variable.
func TestLoad(t *testing.T) {
	// A stowhouse token in place of an OIDC one, as on Azure Pipelines.
	static := "stw" + "_" + strings.Repeat("a1", 16)
	for name, token := range map[string]string{"an OIDC token": idToken, "a stored token": static} {
		out, err := load(t, `test "$STOWHOUSE_TOKEN" = "$WANT" && echo token-ok
echo "url=$STOWHOUSE_URL id=${STOWHOUSE_ID_TOKEN:-unset} npm=$NPM_CONFIG_USERCONFIG"
test -f "$NPM_CONFIG_USERCONFIG" && test "$(dirname "$NPM_CONFIG_USERCONFIG")" = "$STOWHOUSE_DIR" && echo files-ok
ls -ld "$STOWHOUSE_DIR" | cut -c1-10`,
			"STOWHOUSE_SETUP="+script, "STOWHOUSE_URL=https://stowhouse.example.com", "STOWHOUSE_ID_TOKEN="+token, "WANT="+token, "STOWHOUSE_NPM=npm-all npm-internal")
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		for _, want := range []string{"token-ok\n", "url=https://stowhouse.example.com id=unset npm=", "files-ok\n", "drwx------\n"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: the output lacks %q:\n%s", name, want, out)
			}
		}
		if strings.Contains(out, token) {
			t.Errorf("%s: the token was printed:\n%s", name, out)
		}
	}
	// With command tracing on in the step, the token still is not printed.
	out, err := load(t, "set -x\n. setup-stowhouse/load.sh\nset +x", "STOWHOUSE_SETUP="+script, "STOWHOUSE_URL=https://stowhouse.example.com", "STOWHOUSE_ID_TOKEN="+idToken)
	if err != nil || strings.Contains(out, idToken) {
		t.Errorf("with tracing on: %v\n%s", err, out)
	}
	// Failures: nothing is exported, and the reason is setup.sh's.
	for name, tc := range map[string]struct {
		env  []string
		want string
	}{
		"no setup.sh":   {[]string{"STOWHOUSE_URL=https://stowhouse.example.com", "STOWHOUSE_ID_TOKEN=" + idToken}, "set STOWHOUSE_SETUP"},
		"a missing one": {[]string{"STOWHOUSE_SETUP=nope/setup.sh", "STOWHOUSE_URL=https://stowhouse.example.com", "STOWHOUSE_ID_TOKEN=" + idToken}, "set STOWHOUSE_SETUP"},
		"no token":      {[]string{"STOWHOUSE_SETUP=" + script, "STOWHOUSE_URL=https://stowhouse.example.com"}, "there is no OIDC token"},
		"an http URL":   {[]string{"STOWHOUSE_SETUP=" + script, "STOWHOUSE_URL=http://stowhouse.example.com", "STOWHOUSE_ID_TOKEN=" + idToken}, "must be https"},
		"a bad token":   {[]string{"STOWHOUSE_SETUP=" + script, "STOWHOUSE_URL=https://stowhouse.example.com", "STOWHOUSE_ID_TOKEN=a b"}, "not a JWT"},
	} {
		out, err := load(t, `echo "token=${STOWHOUSE_TOKEN:-unset}"`, tc.env...)
		if err == nil || !strings.Contains(out, tc.want) || !strings.Contains(out, "load failed") || strings.Contains(out, "token=") {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
}

// TestPlatformExamples: the example pipelines of the platforms without an
// integration of their own are YAML, source load.sh as docs/ci.md says,
// take the token from the variable the platform documents, and docs/ci.md
// links each. They are not run: that needs the platform.
func TestPlatformExamples(t *testing.T) {
	doc := read(t, filepath.Join("..", "docs", "ci.md"))
	for path, token := range map[string]string{
		"circleci/config.yml":                 "$CIRCLE_OIDC_TOKEN_V2",
		"buildkite/pipeline.yml":              "buildkite-agent oidc request-token --audience https://stowhouse.example.com",
		"bitbucket/bitbucket-pipelines.yml":   "$BITBUCKET_STEP_OIDC_TOKEN",
		"azure-pipelines/azure-pipelines.yml": "STOWHOUSE_ID_TOKEN: $(stowhouseToken)",
	} {
		text := read(t, path)
		var tree map[string]any
		if err := yaml.Unmarshal([]byte(text), &tree); err != nil || len(tree) == 0 {
			t.Errorf("%s is not a YAML mapping: %v", path, err)
		}
		for _, want := range []string{token, "STOWHOUSE_SETUP=ci/stowhouse/setup.sh", ". ci/stowhouse/load.sh", "STOWHOUSE_URL=https://stowhouse.example.com"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s lacks %q", path, want)
			}
		}
		if strings.Contains(text, "set -x") || strings.Contains(text, "echo $STOWHOUSE") {
			t.Errorf("%s may print the token", path)
		}
		if !strings.Contains(doc, "(../integrations/"+path+")") {
			t.Errorf("docs/ci.md does not link %s", path)
		}
	}
}
