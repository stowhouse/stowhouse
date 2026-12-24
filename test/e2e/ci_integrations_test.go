//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// ciConfig is a node with token exchange on and one federation rule for
// each CI platform's issuer (%[2]q to %[4]q). %[1]q is the node's own URL,
// %[5]q the exchange key file and %[6]q the fake crates registry. "admin"
// (%[7]s) only reads client-config, for the admin API of which the UI is on
// (%[8]q is its provider). The doubled verbs are boot's.
const ciConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm-int, format: npm, type: hosted}
  - {name: npm-all, format: npm, type: group, group: {members: [npm-int]}}
  - {name: py, format: pypi, type: hosted}
  - {name: mvn, format: maven, type: hosted}
  - {name: images, format: oci, type: hosted}
  - {name: go-int, format: go, type: hosted}
  - name: crates.all
    format: cargo
    type: proxy
    upstream: {url: %[6]q, timeout: 120s, artifact_hosts: []}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  token_exchange: {key_file: %[5]q}
  tokens:
    - {name: admin, sha256: %[7]s, repositories: ["*"], scopes: [viewer]}
  federation:
    - name: github
      issuer: %[2]q
      audience: %[1]q
      claims: {repository: acme/app, ref: refs/heads/main}
      repositories: [npm-int, npm-all, py, mvn, images, go-int, crates.all]
      scopes: [read, write]
    - name: gitlab
      issuer: %[3]q
      audience: stow
      claims: {project_id: "42", ref_path: refs/heads/main, ref_protected: "true"}
      repositories: [npm-int, npm-all]
      scopes: [read, write]
    - name: jenkins
      issuer: %[4]q
      audience: stow
      claims: {sub: "https://jenkins.example.com/job/app/job/main/"}
      repositories: [npm-int, npm-all]
      scopes: [read, write]
ui:
  enabled: true
  oidc:
    issuer: %[8]q
    client_id: stowhouse
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
`

const integrationsDir = "../../integrations"

// ciEnv is the environment a runner starts a step with: only what the
// test names, never the developer's.
func ciEnv(home string, extra ...string) []string {
	return append(append([]string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + home, "NO_COLOR=1",
		"UV_CACHE_DIR=" + filepath.Join(home, "uv-cache"), "UV_NO_CONFIG=1", "UV_PYTHON_DOWNLOADS=never",
		"npm_config_cache=" + filepath.Join(home, "npm-cache"), "npm_config_update_notifier=false",
		"npm_config_fetch_retries=0", "npm_config_audit=false",
	}, testutil.LoaderEnv()...), extra...)
}

// ciRun runs script with sh in dir.
func ciRun(t *testing.T, dir string, env []string, script string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "sh", "-e", "-c", script) //nolint:gosec // The repository's own scripts.
	cmd.Dir, cmd.Env = dir, env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// ciJWT matches an exchanged token or a JWT.
var ciJWT = regexp.MustCompile(`stwx_[\w.-]+|eyJ[\w-]+\.[\w-]+\.[\w-]+`)

// readYAML decodes every document of an integration's file into docs.
func readYAML(t *testing.T, path string, docs ...any) {
	t.Helper()
	f, err := os.Open(filepath.Join(integrationsDir, path))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	for _, d := range docs {
		if err := dec.Decode(d); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
}

// TestCIIntegrations runs what each CI platform would run of the GitHub
// action, the GitLab component and the Jenkins library, taken from their own
// files, against a node that trusts a fake issuer for each, then the real
// clients with nothing but the environment they leave behind. The tokens
// have the claims and lifetimes the platforms give theirs.
func TestCIIntegrations(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	testutil.LookClient(t, "curl")
	gh := testutil.NewOIDCProvider(t, "unused", false)
	gl := testutil.NewOIDCProvider(t, "unused", false)
	jk := testutil.NewOIDCProvider(t, "unused", false)
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	crates := fakeupstream.NewCargo(t)
	crates.Add(t, "e2e-dep", "0.1.0", nil, time.Now().Add(-30*24*time.Hour))
	key := filepath.Join(t.TempDir(), "exchange.key")
	if err := os.WriteFile(key, []byte(strings.Repeat("k3y", 16)), 0o600); err != nil {
		t.Fatal(err)
	}
	adminToken, adminDigest := newToken(t)
	n := bootAt(t, func(base string) string {
		return fmt.Sprintf(ciConfig, base, gh.URL, gl.URL, jk.URL, key, crates.URL, adminDigest, idp.URL)
	}, 60*time.Second)

	// publish publishes and installs @acme/<name> with env alone.
	publish := func(t *testing.T, env []string, name, principal string) {
		t.Helper()
		pkg := npmHostedPackage(t, "@acme/"+name, "1.0.0")
		if out, err := ciRun(t, pkg, env, `"$NPM" publish --registry "$STOWHOUSE_URL/repository/npm-int/"`); err != nil {
			t.Fatalf("npm publish: %v\n%s", err, out)
		}
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "consumer", "version": "1.0.0", "private": true})
		if out, err := ciRun(t, dir, env, `"$NPM" install @acme/`+name); err != nil {
			t.Fatalf("npm install: %v\n%s", err, out)
		}
		if got := npmVersion(t, dir, "@acme/"+name); got != "1.0.0" {
			t.Errorf("installed %s", got)
		}
		for _, l := range n.audit(t) {
			if l.Action == "hosted_publish" && l.Coords == "npm:@acme/"+name+"@1.0.0" && l.Principal == principal {
				return
			}
		}
		t.Errorf("no publish audited for %s", principal)
	}

	t.Run("github action", func(t *testing.T) {
		var action struct {
			Inputs map[string]struct{ Default string }
			Runs   struct {
				Steps []struct {
					Run string
					Env map[string]string
				}
			}
		}
		readYAML(t, "setup-stowhouse/action.yml", &action)
		// The Actions runtime's ID token endpoint.
		ref := "refs/heads/main"
		runtime := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer runtime-secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"count": 1,
				"value": gh.MintWorkloadToken(r.URL.Query().Get("audience"), testutil.GitHubClaims("acme/app", ref))})
		}))
		defer runtime.Close()
		actionPath, err := filepath.Abs(filepath.Join(integrationsDir, "setup-stowhouse"))
		if err != nil {
			t.Fatal(err)
		}
		// step runs the action with inputs and returns its log, the
		// environment of the next step and the directory it wrote.
		step := func(t *testing.T, inputs map[string]string, extra ...string) (log string, next []string, err error) {
			t.Helper()
			home, temp := t.TempDir(), t.TempDir()
			envFile := filepath.Join(temp, "env")
			if err := os.WriteFile(envFile, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			env := ciEnv(home, "NPM="+npm, "GITHUB_ACTION_PATH="+actionPath, "GITHUB_ENV="+envFile, "RUNNER_TEMP="+temp, "RUNNER_OS=Linux",
				"ACTIONS_ID_TOKEN_REQUEST_URL="+runtime.URL+"/token?api-version=2.0", "ACTIONS_ID_TOKEN_REQUEST_TOKEN=runtime-secret")
			next = env
			if len(action.Runs.Steps) != 1 {
				t.Fatalf("%d steps", len(action.Runs.Steps))
			}
			if s := action.Runs.Steps[0].Run; strings.Contains(s, "${{") {
				t.Errorf("an expression in the script text: %s", s)
			}
			for name, v := range action.Runs.Steps[0].Env {
				in := strings.TrimSuffix(strings.TrimPrefix(v, "${{ inputs."), " }}")
				val, ok := inputs[in]
				if d, declared := action.Inputs[in]; !declared {
					t.Fatalf("%s: no input for %q", name, v)
				} else if !ok {
					val = d.Default
				}
				env = append(env, name+"="+val)
			}
			log, err = ciRun(t, home, append(env, extra...), action.Runs.Steps[0].Run)
			// Tokens are printed as masks only, which the runner reads and
			// does not show.
			for line := range strings.Lines(log) {
				if ciJWT.MatchString(line) && !strings.HasPrefix(line, "::add-mask::") {
					t.Errorf("a token was printed: %s", line)
				}
			}
			for line := range strings.Lines(readFile(t, envFile)) {
				next = append(next, strings.TrimSuffix(line, "\n"))
			}
			return log, next, err
		}

		log, env, err := step(t, map[string]string{"url": n.url, "npm": "npm-all npm-int", "pypi": "py", "go": "go-int", "cargo": "crates.all", "oci": "true"})
		if err != nil {
			t.Fatalf("the action: %v\n%s", err, log)
		}
		vars := map[string]string{}
		for _, kv := range env {
			k, v, _ := strings.Cut(kv, "=")
			vars[k] = v
		}
		if tok := vars["STOWHOUSE_TOKEN"]; !strings.HasPrefix(tok, "stwx_") || !strings.Contains(log, "::add-mask::"+tok+"\n") {
			t.Errorf("STOWHOUSE_TOKEN is not an exchanged token, or is not masked")
		}
		publish(t, env, "github", "oidc:github:repo:acme/app:ref:refs/heads/main")

		// The files say what the server's own client configuration says.
		t.Run("client-config", func(t *testing.T) {
			tok := vars["STOWHOUSE_TOKEN"]
			for _, tc := range []struct{ repo, id, got string }{
				{"npm-all", "npmrc", readFile(t, vars["NPM_CONFIG_USERCONFIG"])},
				{"py", "netrc", readFile(t, vars["NETRC"])},
				{"go-int", "netrc", readFile(t, vars["NETRC"])},
				{"py", "uv", "export UV_DEFAULT_INDEX=" + vars["UV_DEFAULT_INDEX"] + "\n"},
				{"py", "pip-conf", "[global]\nindex-url = " + vars["PIP_INDEX_URL"] + "\n"},
				{"go-int", "goproxy", "export GOPROXY=" + vars["GOPROXY"] + "\nexport GONOSUMDB='example.com/your/modules'\n"},
				{"crates.all", "cargo-config", `index = "` + vars["CARGO_REGISTRIES_CRATES_ALL_INDEX"] + `"`},
			} {
				want := fetchSnippets(t, n, adminToken, tc.repo).text(tc.id, tok)
				if !strings.Contains(tc.got, want) && !strings.Contains(want, tc.got) {
					t.Errorf("%s of %s:\n%s\nwant\n%s", tc.id, tc.repo, ciJWT.ReplaceAllString(tc.got, "T"), ciJWT.ReplaceAllString(want, "T"))
				}
			}
		})
		t.Run("uv", func(t *testing.T) {
			uv, python := testutil.LookClient(t, "uv"), testutil.LookClient(t, "python3")
			env := append(env, "UV="+uv, "PY="+python)
			lib := writeProject(t, "stw-ci-lib", "0.1.0")
			if out, err := ciRun(t, lib, env, `"$UV" build --no-cache
UV_PUBLISH_PASSWORD=$STOWHOUSE_TOKEN "$UV" publish --publish-url "$STOWHOUSE_URL/repository/py/legacy/" --username __token__ 'dist/*'
"$UV" pip install --no-cache --python "$PY" --target "$PWD/uv" stw-ci-lib==0.1.0
"$PY" -m venv venv
venv/bin/pip install --no-input --no-cache-dir --disable-pip-version-check --retries 0 --target "$PWD/pip" stw-ci-lib==0.1.0`); err != nil {
				t.Fatalf("uv and pip: %v\n%s", err, out)
			}
			if !exists(filepath.Join(lib, "uv", "stw_ci_lib")) || !exists(filepath.Join(lib, "pip", "stw_ci_lib")) {
				t.Error("nothing installed")
			}
		})
		t.Run("cargo", func(t *testing.T) {
			cargo, rustc := rustTool(t, "cargo"), rustTool(t, "rustc")
			dir := cargoProject(t, `e2e-dep = { version = "=0.1.0", registry = "crates-all" }`)
			if out, err := ciRun(t, dir, append(env, "CARGO="+cargo, "RUSTC="+rustc, "CARGO_NET_RETRY=0"),
				`"$CARGO" generate-lockfile && "$CARGO" fetch`); err != nil {
				t.Fatalf("cargo: %v\n%s", err, out)
			}
			if !lockHas(t, dir, "e2e-dep", "0.1.0") {
				t.Error("e2e-dep is not locked")
			}
		})
		t.Run("crane", func(t *testing.T) {
			crane := testutil.LookClient(t, "crane")
			image := strings.TrimPrefix(n.url, "http://") + "/images/app:1"
			if out, err := ciRun(t, t.TempDir(), append(env, "CRANE="+crane, "LAYER="+layerTar(t), "IMAGE="+image),
				`"$CRANE" append --insecure -f "$LAYER" -t "$IMAGE" && "$CRANE" digest --insecure "$IMAGE"`); err != nil {
				t.Fatalf("crane: %v\n%s", err, out)
			}
		})
		t.Run("maven", func(t *testing.T) {
			mvn := mavenTools(t)
			java := "JAVA_HOME=" + os.Getenv("JAVA_HOME")
			inputs := map[string]string{"url": n.url, "maven": "mvn"}
			log, env, err := step(t, inputs, java)
			if b, readErr := os.ReadFile(mvn); readErr != nil { //nolint:gosec // mvn found on PATH.
				t.Fatal(readErr)
			} else if !strings.Contains(string(b), "MAVEN_ARGS") {
				// This mvn is older than 3.9, so the action must refuse it. The
				// settings are then tested through a wrapper that adds
				// MAVEN_ARGS to the command line, as the mvn of 3.9 does.
				if err == nil || !strings.Contains(log, "needs Maven 3.9") {
					t.Fatalf("mvn without MAVEN_ARGS: err %v, want a refusal\n%s", err, log)
				}
				t.Log("mvn is older than 3.9 and was refused; going on with a wrapper")
				bin := t.TempDir()
				wrapper := "#!/bin/sh\n[ \"$1\" != --version ] || { echo 'Apache Maven 3.9.0'; exit; }\nexec '" + mvn + "' $MAVEN_ARGS \"$@\"\n"
				mvn = filepath.Join(bin, "mvn")
				if err := os.WriteFile(mvn, []byte(wrapper), 0o700); err != nil { //nolint:gosec // A script to run.
					t.Fatal(err)
				}
				log, env, err = step(t, inputs, java, "PATH="+bin+string(filepath.ListSeparator)+os.Getenv("PATH"))
			}
			if err != nil {
				t.Fatalf("the action: %v\n%s", err, log)
			}
			env = append(env, "MVN="+mvn, java)
			_, args, _ := strings.Cut(strings.Join(env, "\n"), "\nMAVEN_ARGS=--settings ")
			file, _, _ := strings.Cut(args, "\n")
			settings := readFile(t, file)
			if want := fetchSnippets(t, n, adminToken, "mvn").text("maven-settings", ""); strings.Join(strings.Fields(settings), "") != strings.Join(strings.Fields(want), "") {
				t.Errorf("settings.xml:\n%s\nwant\n%s", settings, want)
			}
			dir := t.TempDir()
			for name, body := range map[string]string{
				"parent.xml": `<project><modelVersion>4.0.0</modelVersion><groupId>com.acme</groupId><artifactId>parent</artifactId><version>1</version><packaging>pom</packaging></project>`,
				"pom.xml": `<project><modelVersion>4.0.0</modelVersion><parent><groupId>com.acme</groupId><artifactId>parent</artifactId><version>1</version><relativePath/></parent>` +
					`<artifactId>child</artifactId><packaging>pom</packaging></project>`,
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// validate binds no plugin for a pom, so Maven only fetches the
			// parent, which it finds through the mirror alone.
			if out, err := ciRun(t, dir, env, `printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- -T parent.xml "$STOWHOUSE_URL/repository/mvn/com/acme/parent/1/parent-1.pom"
"$MVN" -B -Dmaven.repo.local="$PWD/m2" validate`); err != nil {
				t.Fatalf("mvn: %v\n%s", err, out)
			}
			// A second run of the action puts its settings before the first's.
			if out, err := ciRun(t, dir, env, `MAVEN_ARGS="$MAVEN_ARGS --settings /nonexistent" "$MVN" -B -Dmaven.repo.local="$PWD/m2b" validate`); err != nil {
				t.Fatalf("mvn with two settings: %v\n%s", err, out)
			}
		})
		t.Run("refusals", func(t *testing.T) {
			for name, tc := range map[string]struct {
				inputs map[string]string
				extra  string
				want   string
			}{
				"another audience":  {map[string]string{"url": n.url, "audience": "other"}, "", "401"},
				"odd audience":      {map[string]string{"url": n.url, "audience": "a&b"}, "", "audience"},
				"line break in url": {map[string]string{"url": n.url + "\nX=y"}, "", "::error::"},
				"no permission":     {map[string]string{"url": n.url}, "ACTIONS_ID_TOKEN_REQUEST_URL=", "id-token: write"},
				"windows":           {map[string]string{"url": n.url}, "RUNNER_OS=Windows", "Windows"},
			} {
				before := len(ciEnv(""))
				log, next, err := step(t, tc.inputs, tc.extra)
				if err == nil || !strings.Contains(log, tc.want) {
					t.Errorf("%s: err %v, want a failure naming %q\n%s", name, err, tc.want, log)
				}
				for _, kv := range next[before:] {
					if strings.HasPrefix(kv, "STOWHOUSE_") || strings.HasPrefix(kv, "X=") {
						t.Errorf("%s: a failed step set %s", name, kv)
					}
				}
			}
			ref = "refs/heads/feature"
			if log, _, err := step(t, map[string]string{"url": n.url}); err == nil || !strings.Contains(log, "403") {
				t.Errorf("a feature branch: err %v, want 403\n%s", err, log)
			}
		})
	})

	t.Run("gitlab component", func(t *testing.T) {
		var head struct {
			Spec struct {
				Inputs map[string]struct {
					Default any
					Regex   string
				}
			}
		}
		var jobs map[string]struct {
			IDTokens     map[string]struct{ Aud string } `yaml:"id_tokens"`
			Variables    map[string]string
			BeforeScript []string `yaml:"before_script"`
			AfterScript  []string `yaml:"after_script"`
		}
		readYAML(t, "gitlab/templates/setup-stowhouse.yml", &head, &jobs)
		job := jobs[".setup-stowhouse"]
		inputs := map[string]string{"url": n.url, "audience": "stow", "npm": "npm-all npm-int"}
		fill := regexp.MustCompile(`\$\[\[ inputs\.(\w+) \]\]`)
		value := func(s string) string {
			return fill.ReplaceAllStringFunc(s, func(m string) string {
				in := fill.FindStringSubmatch(m)[1]
				spec, ok := head.Spec.Inputs[in]
				if !ok {
					t.Fatalf("no input %q", in)
				}
				v, given := inputs[in]
				if !given {
					v = fmt.Sprint(spec.Default)
				}
				if spec.Regex != "" && !regexp.MustCompile(spec.Regex).MatchString(v) {
					t.Fatalf("%s: %q does not match %s", in, v, spec.Regex)
				}
				return v
			})
		}
		if strings.Contains(strings.Join(job.BeforeScript, "")+strings.Join(job.AfterScript, ""), "$[[") {
			t.Error("an input in the script text")
		}
		// GitLab's ID token lives as long as the job may run.
		run := func(t *testing.T, timeout time.Duration, claims map[string]any, script string) (string, string, error) {
			t.Helper()
			now := time.Now()
			token := gl.MintWorkloadToken(value(job.IDTokens["STOWHOUSE_ID_TOKEN"].Aud), withClaims(map[string]any{
				"sub": "project_path:acme/app:ref_type:branch:ref:main", "project_id": "42", "project_path": "acme/app", "namespace_id": "7",
				"ref": "main", "ref_type": "branch", "ref_path": "refs/heads/main", "ref_protected": "true",
				"iat": now.Unix(), "nbf": now.Unix() - 5, "exp": now.Add(timeout).Unix(), "ci_config_ref_uri": nil,
			}, claims))
			root := t.TempDir()
			dir := filepath.Join(root, "app")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			env := ciEnv(root, "NPM="+npm, "CI_PROJECT_DIR="+dir, "CI_JOB_ID=99", "STOWHOUSE_ID_TOKEN="+token)
			for k, v := range job.Variables {
				env = append(env, k+"="+value(v))
			}
			// Tracing as with CI_DEBUG_TRACE; before_script and script share
			// a shell and after_script has its own.
			out, err := ciRun(t, dir, env, "set -x\n"+strings.Join(job.BeforeScript, "\n")+"\n"+script)
			if ciJWT.MatchString(out) {
				t.Errorf("a token was printed:\n%s", out)
			}
			if after, err := ciRun(t, dir, env, strings.Join(job.AfterScript, "\n")); err != nil {
				t.Errorf("after_script: %v\n%s", err, after)
			}
			if left, err := filepath.Glob(filepath.Join(dir+".tmp", "*")); err != nil || len(left) > 0 {
				t.Errorf("left behind: %v %v", left, err)
			}
			return out, dir, err
		}
		script := `
case $STOWHOUSE_TOKEN in stwx_*) ;; *) echo "not exchanged"; exit 1 ;; esac
[ -z "${STOWHOUSE_ID_TOKEN:-}" ]
cp "$PKG"/* .
"$NPM" publish --registry "$STOWHOUSE_URL/repository/npm-int/"
mkdir -p use && cd use && "$NPM" init -y >/dev/null && "$NPM" install @acme/gitlab`
		script = strings.ReplaceAll(script, `"$PKG"`, npmHostedPackage(t, "@acme/gitlab", "1.0.0"))
		out, dir, err := run(t, time.Hour, nil, script)
		if err != nil {
			t.Fatalf("the job: %v\n%s", err, out)
		}
		if got := npmVersion(t, filepath.Join(dir, "use"), "@acme/gitlab"); got != "1.0.0" {
			t.Errorf("installed %s", got)
		}
		if out, _, err := run(t, 2*time.Hour, nil, "echo ran"); err == nil || !strings.Contains(out, "max_token_lifetime") || strings.Contains(out, "\nran") {
			t.Errorf("a two hour job: err %v, want a refusal naming max_token_lifetime\n%s", err, out)
		}
		if out, _, err := run(t, time.Hour, map[string]any{"ref_protected": "false"}, "echo ran"); err == nil || !strings.Contains(out, "403") {
			t.Errorf("an unprotected branch: err %v, want 403\n%s", err, out)
		}
	})

	t.Run("jenkins library", func(t *testing.T) {
		// What the OpenID Connect Provider plugin issues: aud a list, a
		// number among the claims, no jti or nbf, an hour's lifetime.
		now := time.Now()
		token := jk.MintWorkloadToken("stow", map[string]any{
			"aud": []string{"stow"}, "sub": "https://jenkins.example.com/job/app/job/main/", "build_number": 7,
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "nbf": nil, "jti": nil,
		})
		home := t.TempDir()
		dir := filepath.Join(home, "config")
		env := ciEnv(home, "NPM="+npm, "STOWHOUSE_ID_TOKEN="+token, "STOWHOUSE_DIR="+dir, "STOWHOUSE_URL="+n.url,
			"STOWHOUSE_EXCHANGE=false", "STOWHOUSE_NPM=npm-all npm-int")
		script, err := filepath.Abs(filepath.Join(integrationsDir, "jenkins/resources/stowhouse/setup.sh"))
		if err != nil {
			t.Fatal(err)
		}
		if out, err := ciRun(t, home, append(env, "SETUP="+script), `sh "$SETUP"`); err != nil || strings.Contains(out, token) {
			t.Fatalf("setup.sh: %v\n%s", err, out)
		}
		env = append(env, "STOWHOUSE_TOKEN="+token)
		env = append(env, strings.Split(strings.TrimSpace(readFile(t, filepath.Join(dir, "env"))), "\n")...)
		publish(t, env, "jenkins", "oidc:jenkins:https://jenkins.example.com/job/app/job/main/")
	})
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // A file the test made.
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
