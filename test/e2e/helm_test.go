//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// helmConfig is a node with a chart proxy, a hosted chart repository and a
// group of both. %[1]s is the upstream's URL, %[2]s and %[3]s the sha256 of
// a token that may write and of one that may only read. The doubled verbs
// are boot's.
const helmConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: charts-up
    format: helm
    type: proxy
    upstream: {url: %[1]q}
    policy: [no-old-web]
  - {name: charts-int, format: helm, type: hosted}
  - name: charts
    format: helm
    type: group
    group: {members: [charts-up, charts-int], writable_member: charts-int}
policy:
  rules:
    - name: no-old-web
      type: package-list
      package_list: {deny: [{ecosystem: helm, packages: [web], versions: ["<1.1.0"], reason: too old}]}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %[3]s, repositories: ["*"], scopes: [read]}
`

// helmCLI runs helm with a home of its own.
type helmCLI struct {
	t   *testing.T
	bin string
	dir string
	env []string
}

func newHelmCLI(t *testing.T) *helmCLI {
	t.Helper()
	home := t.TempDir()
	return &helmCLI{t: t, bin: testutil.LookClient(t, "helm"), dir: t.TempDir(), env: append([]string{
		"HOME=" + home, "PATH=" + os.Getenv("PATH"),
		"HELM_CACHE_HOME=" + filepath.Join(home, "cache"),
		"HELM_CONFIG_HOME=" + filepath.Join(home, "config"),
		"HELM_DATA_HOME=" + filepath.Join(home, "data"),
	}, testutil.LoaderEnv()...)}
}

func (c *helmCLI) run(stdin string, args ...string) (string, error) {
	c.t.Helper()
	cmd := exec.CommandContext(c.t.Context(), c.bin, args...) //nolint:gosec // Test runs the client under test.
	cmd.Dir, cmd.Env, cmd.Stdin = c.dir, c.env, strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (c *helmCLI) must(args ...string) string {
	c.t.Helper()
	out, err := c.run("", args...)
	if err != nil {
		c.t.Fatalf("helm %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// setting is the value helm env gives name.
func (c *helmCLI) setting(name string) string {
	c.t.Helper()
	return strings.Trim(strings.TrimSpace(c.must("env", name)), `"`)
}

// httpGetAs fetches url with token and fails the test unless it is served.
func httpGetAs(t *testing.T, url, token string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET %s = %d", url, resp.StatusCode)
	}
}

// add adds repository name of the node as the client setup page says.
func (c *helmCLI) add(n *node, name, token string) {
	c.t.Helper()
	if out, err := c.run(token+"\n", "repo", "add", name, n.url+"/repository/"+name, "--username", "token", "--password-stdin"); err != nil {
		c.t.Fatalf("helm repo add %s: %v\n%s", name, err, out)
	}
}

// chart writes a chart with one template and packages it, signed when
// keyring is not "", and returns the archive's path.
func (c *helmCLI) chart(name, version, keyring string) string {
	c.t.Helper()
	src := filepath.Join(c.t.TempDir(), name)
	if err := os.MkdirAll(filepath.Join(src, "templates"), 0o750); err != nil {
		c.t.Fatal(err)
	}
	for file, body := range map[string]string{
		"Chart.yaml": "apiVersion: v2\nname: " + name + "\nversion: " + version + "\ndescription: An internal chart\n",
		"templates/configmap.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\n" +
			"data:\n  chart: {{ .Chart.Name }}-{{ .Chart.Version }}-internal\n",
	} {
		if err := os.WriteFile(filepath.Join(src, file), []byte(body), 0o600); err != nil {
			c.t.Fatal(err)
		}
	}
	args := []string{"package", src, "-d", c.dir}
	if keyring != "" {
		args = append(args, "--sign", "--key", "stowhouse test", "--keyring", keyring)
	}
	c.must(args...)
	return filepath.Join(c.dir, name+"-"+version+".tgz")
}

// TestHelm runs the real helm against a chart proxy, a hosted repository
// and a group of both: repo add, search and pull through the proxy with a
// version policy refuses left out; a signed chart uploaded with its
// provenance file and pulled with --verify; helm template and a chart
// dependency from the group, where a hosted chart's name is never the
// upstream's.
func TestHelm(t *testing.T) {
	t.Parallel()
	helm := newHelmCLI(t)
	up := fakeupstream.NewHelm(t)
	up.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "1.0.0"})
	want := up.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "1.1.0"})
	up.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "v1.2.0+build.7"})
	up.Add(t, fakeupstream.HelmEntry{Name: "bad", Version: "1.0.0", Digest: strings.Repeat("ab", 32)})
	up.Add(t, fakeupstream.HelmEntry{Name: "app", Version: "99.0.0"}) // the confusion
	pushTok, pushSum := newToken(t)
	readTok, readSum := newToken(t)
	n := boot(t, fmt.Sprintf(helmConfig, up.URL, pushSum, readSum), 60*time.Second)

	// The proxy.
	helm.add(n, "charts-up", readTok)
	out := helm.must("search", "repo", "charts-up/", "--versions")
	for _, v := range []string{"1.1.0", "v1.2.0+build.7", "The web chart"} {
		if !strings.Contains(out, v) {
			t.Errorf("helm search repo does not list %q:\n%s", v, out)
		}
	}
	if regexp.MustCompile(`charts-up/web\s+1\.0\.0\s`).MatchString(out) {
		t.Errorf("helm search repo lists the refused web 1.0.0:\n%s", out)
	}
	helm.must("pull", "charts-up/web", "--version", "1.1.0")
	if got, err := os.ReadFile(filepath.Join(helm.dir, "web-1.1.0.tgz")); err != nil || !bytes.Equal(got, want) {
		t.Errorf("helm pull: %v, or other bytes than the upstream's", err)
	}
	if out := helm.must("template", "rel", "charts-up/web"); !strings.Contains(out, "chart: web-v1.2.0+build.7") {
		t.Errorf("helm template of the newest version:\n%s", out)
	}
	if out, err := helm.run("", "pull", "charts-up/web", "--version", "1.0.0"); err == nil {
		t.Errorf("helm pulled the refused version:\n%s", out)
	}
	if out, err := helm.run("", "pull", "charts-up/bad"); err == nil || !strings.Contains(out, "502") {
		t.Errorf("helm pull of a chart that is not what the index says: %v\n%s", err, out)
	}
	if out, err := helm.run("stw_wrong\n", "repo", "add", "x", n.url+"/repository/charts-up", "--username", "token", "--password-stdin"); err == nil {
		t.Errorf("helm repo add with a wrong token:\n%s", out)
	}

	// The hosted repository, written through the group.
	key := testutil.NewPGPKey(t)
	block, err := armor.Decode(bytes.NewReader(key.SecretKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	secret, err := io.ReadAll(block.Body)
	if err != nil {
		t.Fatal(err)
	}
	secring, pubring := filepath.Join(helm.dir, "secring.gpg"), filepath.Join(helm.dir, "pubring.gpg")
	for path, b := range map[string][]byte{secring: secret, pubring: key.PublicKey(t)} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put := func(url, token, file string, wantStatus int) {
		t.Helper()
		b, err := os.ReadFile(file) //nolint:gosec // The test's own file.
		if err != nil {
			t.Fatal(err)
		}
		if status, body := aptPut(t, url+filepath.Base(file), token, b); status != wantStatus {
			t.Fatalf("PUT %s = %d %s, want %d", filepath.Base(file), status, body, wantStatus)
		}
	}
	app := helm.chart("app", "1.0.0", secring)
	put(n.url+"/repository/charts-int/", readTok, app, http.StatusForbidden)
	put(n.url+"/repository/charts/", pushTok, app, http.StatusCreated)
	put(n.url+"/repository/charts/", pushTok, app+".prov", http.StatusCreated)
	put(n.url+"/repository/charts-int/", pushTok, app, http.StatusConflict)

	helm.add(n, "charts-int", readTok)
	if err := os.Mkdir(filepath.Join(helm.dir, "verified"), 0o750); err != nil {
		t.Fatal(err)
	}
	if out := helm.must("pull", "charts-int/app", "--verify", "--keyring", pubring, "-d", "verified"); !strings.Contains(out, "stowhouse test") {
		t.Errorf("helm pull --verify:\n%s", out)
	}

	// The group: both, and app only from the hosted member.
	helm.add(n, "charts", readTok)
	out = helm.must("search", "repo", "charts/", "--versions")
	if !strings.Contains(out, "charts/web") || !strings.Contains(out, "charts/app") || strings.Contains(out, "99.0.0") {
		t.Errorf("helm search repo of the group:\n%s", out)
	}
	if out := helm.must("template", "rel", "charts/app"); !strings.Contains(out, "chart: app-1.0.0-internal") {
		t.Errorf("helm template from the group:\n%s", out)
	}
	parent := filepath.Join(helm.dir, "parent")
	if err := os.Mkdir(parent, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, "Chart.yaml"), []byte("apiVersion: v2\nname: parent\nversion: 0.1.0\ndependencies:\n"+
		"  - {name: app, version: \">=1.0.0\", repository: \"@charts\"}\n  - {name: web, version: \"~1.1.0\", repository: \"@charts\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	helm.must("dependency", "update", parent)
	if out := helm.must("template", "rel", parent); !strings.Contains(out, "app-1.0.0-internal") || !strings.Contains(out, "chart: web-1.1.0") {
		t.Errorf("helm template with dependencies from the group:\n%s", out)
	}

	// helm cm-push finds the ChartMuseum API by the index's contextPath.
	if cmPush, err := exec.LookPath("helm-cm-push"); err != nil {
		t.Log("helm-cm-push is not on PATH: its form is tested in internal/format/helm only")
	} else {
		push := &helmCLI{t: t, bin: cmPush, dir: helm.dir, env: append(slices.Clone(helm.env),
			"HELM_REPO_USERNAME=token", "HELM_REPO_PASSWORD="+pushTok,
			"HELM_REPOSITORY_CONFIG="+helm.setting("HELM_REPOSITORY_CONFIG"), "HELM_REPOSITORY_CACHE="+helm.setting("HELM_REPOSITORY_CACHE"))}
		push.must(helm.chart("pushed", "0.1.0", ""), "charts")
		httpGetAs(t, n.url+"/repository/charts-int/charts/pushed/pushed-0.1.0.tgz", readTok)
	}

	var served, refused, tampered, published int
	for _, l := range n.audit(t) {
		switch {
		case l.Action == "serve" && l.Coords == "helm:web@1.1.0" && l.Principal == "reader":
			served++
		case l.Decision == "deny" && l.Coords == "helm:web@1.0.0" && l.Rule == "no-old-web":
			refused++
		case l.Decision == "deny" && l.Coords == "helm:bad@1.0.0" && l.Rule == "helm:digest":
			tampered++
		case l.Action == "hosted_publish" && l.Coords == "helm:app@1.0.0" && l.Principal == "publisher":
			published++
		}
	}
	if served == 0 || refused == 0 || tampered == 0 || published == 0 {
		t.Errorf("audit: %d serves, %d refusals, %d digest refusals, %d publishes; want each", served, refused, tampered, published)
	}
}
