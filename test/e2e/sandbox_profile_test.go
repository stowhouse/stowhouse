//go:build e2e && linux

package e2e

import (
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// sandboxConfig is a node with a profile of a repository of each format that
// a client here is run for. The verbs are the upstreams' URLs, the checksum
// database of go and the sha256 of the token; the doubled ones are boot's. The go command
// sends credentials over https only, so its repository is open to all.
const sandboxConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm, format: npm, type: proxy, upstream: {url: %[1]q}}
  - {name: pypi, format: pypi, type: proxy, upstream: {url: %[2]q}}
  - name: go
    format: go
    type: proxy
    anonymous_read: true
    upstream: {url: %[3]q}
    go: {sumdb: {name: %[4]s, url: %[5]q, public_key: %[6]q}}
  - {name: cargo, format: cargo, type: proxy, upstream: {url: %[7]q}}
  - {name: maven, format: maven, type: proxy, upstream: {url: %[8]q}}
  - {name: helm, format: helm, type: proxy, upstream: {url: %[9]q}}
  - {name: oci, format: oci, type: proxy, upstream: {url: %[10]q}}
  - {name: gems, format: rubygems, type: proxy, upstream: {url: %[11]q}}
  - {name: php, format: composer, type: proxy, upstream: {url: %[12]q}}
  - {name: files, format: generic, type: proxy, upstream: {url: %[13]q}}
profiles:
  - name: agents
    repositories: {npm: npm, pypi: pypi, go: go, cargo: cargo, maven: maven, helm: helm, oci: oci, rubygems: gems, composer: php, generic: files}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[14]s, repositories: ["*"], scopes: [read]}
`

// TestSandboxProfile configures a home directory with `stowhouse sandbox
// setup` and runs real clients with it where nothing but the node can be
// reached. A client that looks up any other name or tries any other address
// fails the test. The "leak" subtests are what files in a home directory do
// not keep in; each says where the client goes, so that the documentation
// (docs/operations.md) stays true.
func TestSandboxProfile(t *testing.T) {
	t.Parallel()
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	npm := fakeupstream.NewNPM(t)
	npm.Add(t, "sbx-dep", "1.0.0", nil, old)
	npm.Add(t, "sbx-app", "1.0.0", map[string]string{"sbx-dep": "^1.0.0"}, old)
	pypi := fakeupstream.NewPyPI(t)
	pypi.Add(t, "sbx-dep", "1.0.0", nil, old)
	pypi.Add(t, "sbx-app", "1.0.0", []string{"sbx-dep>=1.0"}, old)
	goUp := fakeupstream.NewGo(t)
	goUp.Add(t, "example.com/sbx/dep", "v1.0.0", map[string]string{"dep.go": "package dep\n\nconst Name = \"dep\"\n"}, old)
	crates := fakeupstream.NewCargo(t)
	crates.Add(t, "sbx-dep", "1.0.0", nil, old)
	maven := fakeupstream.NewMaven(t)
	maven.Add(t, fakeupstream.MavenArtifact{Group: "e2e.maven", Artifact: "parent", Version: "1.0", Packaging: "pom", Published: old})
	maven.Add(t, fakeupstream.MavenArtifact{Group: "e2e.maven", Artifact: "ext", Version: "1.0", Published: old})
	addPlexusUtils(t, maven, old)
	helm := fakeupstream.NewHelm(t)
	helm.Add(t, fakeupstream.HelmEntry{Name: "sbx-chart", Version: "1.0.0"})
	oci := fakeupstream.NewOCI(t)
	oci.RequireAuth(false)
	oci.AddImage(t, "acme/sbx", "1.0", "linux/amd64")
	gems := fakeupstream.NewRubyGems(t)
	gems.Add(t, fakeupstream.Gem{Name: "sbx", Version: "1.0"})
	php := fakeupstream.NewComposer(t)
	php.Add(t, "acme/sbx", "1.0.0", nil)
	files := fakeupstream.NewFiles(t)
	files.Set("tool.txt", "a tool\n")

	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(sandboxConfig, npm.URL, pypi.URL, goUp.URL, goUp.SumDBName, goUp.SumDBURL, goUp.SumDBKey, crates.URL, maven.URL,
		helm.URL, oci.URL, gems.URL, php.URL, files.URL, digest), 2*time.Minute)
	node, err := url.Parse(n.url)
	if err != nil {
		t.Fatal(err)
	}

	home := t.TempDir()
	setup := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), buildStowhouse(t), append([]string{"sandbox", "setup", "-url", n.url, "-profile", "agents"}, args...)...) //nolint:gosec // Test binary.
		cmd.Env = []string{"HOME=" + home, "STOWHOUSE_TOKEN=" + token}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("sandbox setup %v: %v\n%s", args, err, out)
		}
		if strings.Contains(string(out), token) {
			t.Errorf("sandbox setup prints the token\n%s", out)
		}
		return string(out)
	}
	setup("-dry-run")
	if entries, err := os.ReadDir(home); err != nil || len(entries) > 0 {
		t.Fatalf("a dry run wrote %v (%v)", entries, err)
	}
	t.Logf("sandbox setup:\n%s", setup())
	if out := setup(); strings.Contains(out, "\ncreate: ") || strings.Contains(out, "\nreplace: ") {
		t.Errorf("a second run is not without effect:\n%s", out)
	}

	box := newSandbox(t, node.Host)
	// The environment has nothing of stowhouse's in it: the files do it all.
	env := append([]string{"HOME=" + home, "TMPDIR=" + t.TempDir(), "LANG=C.UTF-8", "NO_COLOR=1"}, testutil.LoaderEnv()...)
	run := func(t *testing.T, dir, script string, bins []string, more ...string) (string, netnsRecord, error) {
		t.Helper()
		path := os.Getenv("PATH")
		for _, b := range slices.Backward(bins) {
			path = filepath.Dir(b) + string(os.PathListSeparator) + path
		}
		return box.run(t, dir, append(append(slices.Clone(env), "PATH="+path), more...), script)
	}
	// contained runs script, which has to work and to reach nothing else.
	contained := func(t *testing.T, dir, script string, bins []string, more ...string) string {
		t.Helper()
		out, rec, err := run(t, dir, script, bins, more...)
		if err != nil {
			t.Errorf("%v\n%s", err, out)
		}
		if len(rec.Names)+len(rec.Connections) > 0 {
			t.Errorf("tried to reach %s\n%s", rec, out)
		}
		return out
	}
	served := func(t *testing.T, coords ...string) {
		t.Helper()
		for _, c := range coords {
			if !n.served(t, c) {
				t.Errorf("%s is not audited as served to the token", c)
			}
		}
	}

	t.Run("npm", func(t *testing.T) {
		bin := testutil.LookClient(t, "npm")
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "x", "version": "1.0.0", "dependencies": map[string]string{"sbx-app": "1.0.0"}})
		contained(t, dir, "npm install", []string{bin})
		if v := npmVersion(t, dir, "sbx-dep"); v != "1.0.0" {
			t.Errorf("sbx-dep %q is installed", v)
		}
		served(t, "npm:sbx-app@1.0.0", "npm:sbx-dep@1.0.0")
	})
	t.Run("pip", func(t *testing.T) {
		python := testutil.LookClient(t, "python3")
		contained(t, t.TempDir(), "python3 -m pip download --no-cache-dir --dest out sbx-app && test -n \"$(ls out | grep sbx_dep)\"", []string{python})
		served(t, "pypi:sbx-app@1.0.0", "pypi:sbx-dep@1.0.0")
	})
	t.Run("uv", func(t *testing.T) {
		bin := testutil.LookClient(t, "uv")
		contained(t, t.TempDir(), "uv venv -q v && uv pip install --python v/bin/python sbx-app && uv pip show --python v/bin/python sbx-dep", []string{bin})
	})
	t.Run("go", func(t *testing.T) {
		bin := testutil.LookClient(t, "go")
		dir := t.TempDir()
		writeFiles(t, dir, map[string]string{"go.mod": "module x\n\ngo 1.21\n", "main.go": "package main\n\nimport \"example.com/sbx/dep\"\n\nfunc main() { println(dep.Name) }\n"})
		// GOSUMDB only because the fake database has a name of its own.
		contained(t, dir, "go get example.com/sbx/dep@v1.0.0 && go build -o x . && ./x", []string{bin}, "GOSUMDB="+goUp.SumDBKey, "GOFLAGS=-modcacherw")
		if b, err := os.ReadFile(filepath.Join(dir, "go.sum")); err != nil || !strings.Contains(string(b), "example.com/sbx/dep v1.0.0 h1:") { //nolint:gosec // Test temp dir.
			t.Errorf("go.sum: %v\n%s", err, b)
		}
	})
	t.Run("cargo", func(t *testing.T) {
		bins := []string{rustTool(t, "cargo"), rustTool(t, "rustc")}
		dir := sandboxCrate(t, "sbx-dep = \"1\"\n")
		contained(t, dir, "cargo fetch", bins)
		served(t, "cargo:sbx-dep@1.0.0")
	})
	// Java takes the home directory from the user database, not from HOME.
	javaHome := "-Duser.home=" + home
	t.Run("maven", func(t *testing.T) {
		contained(t, mavenProject(t, "1.0", "ext:1.0"), "mvn -B validate", []string{mavenTools(t)}, "MAVEN_OPTS="+javaHome)
		served(t, "maven:e2e.maven:ext@1.0")
	})
	t.Run("gradle", func(t *testing.T) {
		gradle := gradleTools(t)
		dir := t.TempDir()
		writeFiles(t, dir, map[string]string{
			"settings.gradle": "rootProject.name = 'x'\n",
			"build.gradle": "plugins { id 'java-library' }\nrepositories { mavenCentral() }\ndependencies { implementation 'e2e.maven:ext:1.0' }\n" +
				"tasks.register('fetch', Copy) { from configurations.runtimeClasspath; into 'fetched' }\n",
		})
		contained(t, dir, "gradle --no-daemon --console=plain fetch && test -f fetched/ext-1.0.jar", []string{gradle}, "JAVA_OPTS="+javaHome)
	})
	t.Run("helm", func(t *testing.T) {
		bin := testutil.LookClient(t, "helm")
		contained(t, t.TempDir(), "helm repo update && helm pull helm/sbx-chart --version 1.0.0 && test -f sbx-chart-1.0.0.tgz", []string{bin})
		served(t, "helm:sbx-chart@1.0.0")
	})
	t.Run("crane", func(t *testing.T) {
		bin := testutil.LookClient(t, "crane")
		contained(t, t.TempDir(), "crane pull --insecure "+node.Host+"/oci/acme/sbx:1.0 image.tar && test -s image.tar", []string{bin})
	})
	t.Run("bundler", func(t *testing.T) {
		bin := optionalClient(t, "bundle")
		dir := t.TempDir()
		writeFiles(t, dir, map[string]string{"Gemfile": "source \"https://rubygems.org\"\ngem \"sbx\"\n"})
		contained(t, dir, "bundle install", []string{bin}, "BUNDLE_PATH="+filepath.Join(dir, "vendor"))
		served(t, "rubygems:sbx@1.0")
	})
	t.Run("gem", func(t *testing.T) {
		bin := optionalClient(t, "gem")
		contained(t, t.TempDir(), "gem install --no-document --install-dir g sbx", []string{bin})
	})
	t.Run("composer", func(t *testing.T) {
		bin := optionalClient(t, "composer")
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "composer.json"), map[string]any{"require": map[string]string{"acme/sbx": "1.0.0"}})
		contained(t, dir, "composer install --no-interaction", []string{bin}, "COMPOSER_ALLOW_SUPERUSER=1")
		served(t, "composer:acme/sbx@1.0.0")
	})
	t.Run("curl", func(t *testing.T) {
		bin := testutil.LookClient(t, "curl")
		contained(t, t.TempDir(), `. "$HOME/.config/stowhouse/env"; printf 'header = "Authorization: Bearer %s"' "$STOWHOUSE_TOKEN" |
curl -fsS -K - "$STOWHOUSE_URL/repository/files/tool.txt" | grep 'a tool'`, []string{bin})
	})

	// leaks runs script, which has to try to reach each of names: were one not
	// tried, the watch over the clients above would prove nothing, or the
	// documentation would be out of date.
	leaks := func(t *testing.T, dir, script string, bins []string, names []string, more ...string) {
		t.Helper()
		out, rec, err := run(t, dir, script, bins, more...)
		t.Logf("%v; tried to reach %s\n%s", err, rec, out)
		for _, name := range names {
			if !rec.reached(name) {
				t.Errorf("%s was not tried", name)
			}
		}
	}
	t.Run("leak/control", func(t *testing.T) {
		bin := testutil.LookClient(t, "curl")
		want := []string{"by-name.example", "192.0.2.7"}
		if exists("/proc/net/if_inet6") {
			want = append(want, "[2001:db8::7]")
		}
		leaks(t, t.TempDir(), "curl -sS -m 5 https://by-name.example/ || true; curl -sS -m 5 http://192.0.2.7:81/ || true; curl -sS -g -m 5 'http://[2001:db8::7]:82/' || true",
			[]string{bin}, want)
	})
	t.Run("leak/npm git dependency", func(t *testing.T) {
		bins := []string{testutil.LookClient(t, "npm"), testutil.LookClient(t, "git")}
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "x", "version": "1.0.0", "dependencies": map[string]string{"dep": "git+https://git.example/acme/dep.git"}})
		leaks(t, dir, "npm install --fetch-retries=0", bins, []string{"git.example"})
	})
	t.Run("leak/npm install script", func(t *testing.T) {
		bin := testutil.LookClient(t, "npm")
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "x", "version": "1.0.0",
			"scripts": map[string]string{"postinstall": `node -e "fetch('https://binaries.example/x').catch(() => process.exit(1))"`}})
		leaks(t, dir, "npm install", []string{bin}, []string{"binaries.example"})
	})
	t.Run("leak/cargo git dependency", func(t *testing.T) {
		bins := []string{rustTool(t, "cargo"), rustTool(t, "rustc")}
		leaks(t, sandboxCrate(t, "dep = { git = \"https://git.example/acme/dep.git\" }\n"), "cargo fetch", bins, []string{"git.example"}, "CARGO_NET_RETRY=0")
	})
	t.Run("leak/go private", func(t *testing.T) {
		bins := []string{testutil.LookClient(t, "go"), testutil.LookClient(t, "git")}
		dir := t.TempDir()
		writeFiles(t, dir, map[string]string{"go.mod": "module x\n\ngo 1.21\n"})
		leaks(t, dir, "go get git.example/acme/dep@v1.0.0", bins, []string{"git.example"}, "GOPRIVATE=git.example", "GOFLAGS=-modcacherw")
	})
	t.Run("leak/uv python", func(t *testing.T) {
		bin := testutil.LookClient(t, "uv")
		const install = "uv python install --no-bin 3.13"
		leaks(t, t.TempDir(), install, []string{bin}, []string{"github.com"}, "UV_HTTP_RETRIES=0", "UV_PYTHON_INSTALL_DIR="+t.TempDir())
		// The recipe: the download is asked for here. There is none, but no
		// other host is tried.
		out, rec, err := run(t, t.TempDir(), install, []string{bin}, "UV_HTTP_RETRIES=0", "UV_PYTHON_INSTALL_DIR="+t.TempDir(),
			"UV_PYTHON_INSTALL_MIRROR="+node.Scheme+"://token:"+token+"@"+node.Host+"/repository/files/python")
		if err == nil || len(rec.Names)+len(rec.Connections) > 0 {
			t.Errorf("with a mirror: %v, tried to reach %s\n%s", err, rec, out)
		}
		if l := n.accessLine(t, func(p string) bool { return strings.HasPrefix(p, "/repository/files/python/") }); l == nil || l["status"] != float64(404) {
			t.Errorf("the mirror was not asked with the token: %v\n%s", l, out)
		}
	})
	t.Run("leak/rustup", func(t *testing.T) {
		bin := optionalClient(t, "rustup")
		const install = "rustup toolchain install 1.80.0 --profile minimal --no-self-update"
		leaks(t, t.TempDir(), install, []string{bin}, []string{"static.rust-lang.org"}, "RUSTUP_HOME="+t.TempDir(), "RUSTUP_MAX_RETRIES=0")
		out, rec, err := run(t, t.TempDir(), install, []string{bin}, "RUSTUP_HOME="+t.TempDir(), "RUSTUP_MAX_RETRIES=0",
			"RUSTUP_DIST_SERVER="+node.Scheme+"://token:"+token+"@"+node.Host+"/repository/files/rust")
		if err == nil || len(rec.Names)+len(rec.Connections) > 0 {
			t.Errorf("with a dist server: %v, tried to reach %s\n%s", err, rec, out)
		}
		if l := n.accessLine(t, func(p string) bool { return strings.HasPrefix(p, "/repository/files/rust/") }); l == nil || l["status"] != float64(404) {
			t.Errorf("the dist server was not asked with the token: %v\n%s", l, out)
		}
	})
	t.Run("leak/gradle wrapper", func(t *testing.T) {
		gradle := gradleTools(t)
		dir := t.TempDir()
		writeFiles(t, dir, map[string]string{"settings.gradle": "rootProject.name = 'x'\n"})
		contained(t, dir, "gradle --no-daemon --console=plain wrapper --gradle-version 8.0 --no-validate-url", []string{gradle}, "JAVA_OPTS="+javaHome)
		leaks(t, dir, "./gradlew --version", []string{gradle}, []string{"services.gradle.org"}, "JAVA_OPTS="+javaHome)
		properties := filepath.Join(dir, "gradle", "wrapper", "gradle-wrapper.properties")
		b, err := os.ReadFile(properties) //nolint:gosec // Test temp dir.
		if err != nil {
			t.Fatal(err)
		}
		const public = `https\://services.gradle.org/distributions/`
		if !strings.Contains(string(b), public) {
			t.Fatalf("the wrapper's properties:\n%s", b)
		}
		mirrored := strings.Replace(string(b), public, strings.ReplaceAll(n.url, ":", `\:`)+"/repository/files/gradle/", 1)
		writeFiles(t, dir, map[string]string{"gradle/wrapper/gradle-wrapper.properties": mirrored,
			"gradle.properties": "systemProp.gradle.wrapperUser=token\nsystemProp.gradle.wrapperPassword=" + token + "\n"})
		out, rec, err := run(t, dir, "./gradlew --version", []string{gradle}, "JAVA_OPTS="+javaHome)
		if err == nil || len(rec.Names)+len(rec.Connections) > 0 {
			t.Errorf("with a mirror: %v, tried to reach %s\n%s", err, rec, out)
		}
		if l := n.accessLine(t, func(p string) bool { return strings.HasPrefix(p, "/repository/files/gradle/") }); l == nil || l["status"] != float64(404) {
			t.Errorf("the mirror was not asked with the token: %v\n%s", l, out)
		}
	})
	t.Run("leak/image of another registry", func(t *testing.T) {
		bin := testutil.LookClient(t, "crane")
		leaks(t, t.TempDir(), "timeout 10 crane digest alpine", []string{bin}, []string{"index.docker.io"})
	})
}

// sandboxCrate writes a crate with the dependencies deps.
func sandboxCrate(t *testing.T, deps string) string {
	t.Helper()
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"Cargo.toml":  "[package]\nname = \"x\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n" + deps,
		"src/main.rs": "fn main() {}\n",
	})
	return dir
}

// optionalClient finds a client that the CI runner need not have, so that
// STOWHOUSE_REQUIRE_CLIENTS does not ask for it.
func optionalClient(t *testing.T, name string) string {
	t.Helper()
	bin, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s is not on PATH", name)
	}
	return bin
}
