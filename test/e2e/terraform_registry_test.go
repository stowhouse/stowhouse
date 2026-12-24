//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const terraformKeyEnv = "STOWHOUSE_E2E_TERRAFORM_SIGNING_KEY"

// terraformRegistryConfig is a node reached over https, as clients require of a
// registry, that nobody may read without a token: a proxy of a registry of
// providers, a hosted repository and a group of both, which the host's own
// name leads to. %[1]q is its base_url, %[2]s the tls block's keys, %[3]q the
// upstream's URL, %[4]q the key file of the download links, %[5]s and %[6]s
// the sha256 of a token that may write and of one that may only read.
const terraformRegistryConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: %[1]q, %[2]s, terraform_repository: tf}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: tf-up
    format: terraform
    type: proxy
    upstream: {url: %[3]q}
    terraform: {hostname: registry.example.com}
    policy: [no-new-web]
  - {name: tf-int, format: terraform, type: hosted, terraform: {signing_key_env: ` + terraformKeyEnv + `}}
  - name: tf
    format: terraform
    type: group
    group: {members: [tf-up, tf-int], writable_member: tf-int, exclusive: ["corp/**"]}
policy:
  rules:
    - name: no-new-web
      type: package-list
      package_list: {deny: [{ecosystem: terraform, packages: [acme/web], versions: [">=2.0.0"], reason: not yet}]}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  download_links: {key_file: %[4]q}
  tokens:
    - {name: publisher, sha256: %[5]s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %[6]s, repositories: ["*"], scopes: [read]}
`

// TestTerraformRegistry checks a proxy of a provider registry, a hosted repository
// and a group of both over HTTPS, and then, for each of terraform and tofu
// that is on PATH, runs init with it: through the network mirror, and with
// source addresses of the node's own host.
func TestTerraformRegistry(t *testing.T) {
	t.Parallel()
	goos, arch := runtime.GOOS, runtime.GOARCH
	plat := goos + "_" + arch
	up := fakeupstream.NewTerraform(t)
	up.Add(t, "acme/web", "1.9.0", plat)
	web := up.Add(t, "acme/web", "1.10.0", plat, "plan9_386")[plat]
	up.Add(t, "acme/web", "2.0.0", plat) // refused
	up.Add(t, "corp/db", "99.0.0", plat) // the confusion
	up.Add(t, "acme/bad", "1.0.0", plat)
	up.SetFile("/files/acme/bad/1.0.0/"+fakeupstream.TerraformFile("acme/bad", "1.0.0", plat), []byte("not what was signed"))

	setenv(t, terraformKeyEnv, string(testutil.NewPGPKey(t).SecretKey(t)))
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ca := testutil.NewCA(t)
	crt, key := ca.Issue(t, time.Now().Add(12*time.Hour))
	tls := fmt.Sprintf("tls: {cert_file: %q, key_file: %q}", write("tls.crt", crt), write("tls.key", key))
	links := write("links.key", []byte(randHex(32)))
	pushTok, pushSum := newToken(t)
	readTok, readSum := newToken(t)
	n := bootWith(t, func(baseURL string) string {
		return fmt.Sprintf(terraformRegistryConfig, baseURL, tls, up.URL, links, pushSum, readSum)
	}, 60*time.Second, true, caClient(t, ca, false, ""))

	send := func(method, path, token string, body []byte, want int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, n.url+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := n.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s %s = %d %.300s (%v), want %d", method, path, resp.StatusCode, b, err, want)
		}
		return b
	}

	// The protocols, which need no client.
	dbPath := func(version string) string {
		return "/v1/providers/corp/db/" + version + "/" + fakeupstream.TerraformFile("corp/db", version, plat)
	}
	db := fakeupstream.TerraformZip(t, "db", "1.0.0", "hosted")
	send(http.MethodPut, "/repository/tf"+dbPath("1.0.0"), readTok, db, http.StatusForbidden)
	send(http.MethodPut, "/repository/tf"+dbPath("1.0.0"), pushTok, db, http.StatusCreated)
	send(http.MethodPut, "/repository/tf-int"+dbPath("1.0.0"), pushTok, db, http.StatusConflict)
	send(http.MethodPut, "/repository/tf-int/v1/modules/corp/net/aws/1.0.0/module.tar.gz", pushTok, fakeupstream.TerraformModule(t, ".tar.gz", "one"), http.StatusCreated)
	send(http.MethodPut, "/repository/tf-int/v1/modules/corp/net/aws/1.1.0/module.zip", pushTok, fakeupstream.TerraformModule(t, ".zip", "two"), http.StatusCreated)

	if b := send(http.MethodGet, "/.well-known/terraform.json", "", nil, http.StatusUnauthorized); bytes.Contains(b, []byte("tf")) {
		t.Errorf("an anonymous client learns of the repository: %s", b)
	}
	if b := send(http.MethodGet, "/.well-known/terraform.json", readTok, nil, http.StatusOK); !bytes.Contains(b, []byte(n.url+"/repository/tf/v1/providers/")) {
		t.Errorf("discovery: %s", b)
	}
	const mirror = "/repository/tf/registry.example.com/acme/web/"
	if b := send(http.MethodGet, mirror+"index.json", readTok, nil, http.StatusOK); strings.TrimSpace(string(b)) != `{"versions":{"1.10.0":{},"1.9.0":{}}}` {
		t.Errorf("the mirror lists %s", b)
	}
	var v struct {
		Archives map[string]struct{ URL string }
	}
	if b := send(http.MethodGet, mirror+"1.10.0.json", readTok, nil, http.StatusOK); json.Unmarshal(b, &v) != nil || v.Archives[plat].URL == "" {
		t.Fatalf("the mirror has no archive: %s", b)
	}
	at, err := (&url.URL{Path: mirror + "1.10.0.json"}).Parse(v.Archives[plat].URL)
	if err != nil {
		t.Fatal(err)
	}
	if b := send(http.MethodGet, at.String(), "", nil, http.StatusOK); !bytes.Equal(b, web) {
		t.Error("the link leads to other bytes than the upstream's")
	}
	send(http.MethodGet, at.Path, "", nil, http.StatusUnauthorized)
	send(http.MethodGet, mirror+"2.0.0.json", readTok, nil, http.StatusForbidden)
	send(http.MethodGet, "/repository/tf/registry.example.com/corp/db/index.json", readTok, nil, http.StatusOK) // the hosted one's
	send(http.MethodGet, "/repository/tf"+dbPath("99.0.0"), readTok, nil, http.StatusNotFound)
	send(http.MethodGet, "/repository/tf-up/v1/providers/acme/bad/1.0.0/"+fakeupstream.TerraformFile("acme/bad", "1.0.0", plat), readTok, nil, http.StatusBadGateway)

	found := false
	for _, name := range []string{"terraform", "tofu"} {
		bin, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		found = true
		t.Run(name, func(t *testing.T) { terraformInit(t, n, ca, bin, plat, readTok) })
	}
	switch {
	case found:
	case os.Getenv("STOWHOUSE_REQUIRE_TERRAFORM_REGISTRY") == "1":
		t.Error("neither terraform nor tofu is on PATH")
	default:
		t.Log("neither terraform nor tofu is on PATH: only the protocol was tested (STOWHOUSE_REQUIRE_TERRAFORM_REGISTRY=1 makes this a failure)")
	}

	var served, refused, tampered, published int
	for _, l := range n.audit(t) {
		switch {
		case l.Action == "serve" && l.Coords == "terraform:acme/web@1.10.0" && l.Principal == "reader":
			served++
		case l.Decision == "deny" && l.Coords == "terraform:acme/web@2.0.0" && l.Rule == "no-new-web":
			refused++
		case l.Decision == "deny" && l.Coords == "terraform:acme/bad@1.0.0" && l.Rule == "terraform:digest":
			tampered++
		case l.Action == "hosted_publish" && l.Coords == "terraform:corp/db@1.0.0" && l.Principal == "publisher":
			published++
		}
	}
	if served == 0 || refused == 0 || tampered == 0 || published == 0 {
		t.Errorf("audit: %d serves, %d refusals, %d digest refusals, %d publishes; want each", served, refused, tampered, published)
	}
	if logs := n.logs.String(); strings.Contains(logs, "stowhouse_link=") || strings.Contains(logs, readTok) {
		t.Error("the log has a link's permission or a token")
	}
}

// terraformInit is TestTerraformRegistry's part with a real client, bin.
func terraformInit(t *testing.T, n *node, ca *testutil.CA, bin, plat, token string) {
	if runtime.GOOS != "linux" {
		t.Skip("the client takes the test's certificate authority from SSL_CERT_FILE on Linux only")
	}
	host := strings.TrimPrefix(n.url, "https://")
	cafile := ca.File(t)
	const mirrored = "provider_installation {\n  network_mirror {\n    url = %q\n  }\n}\n"
	mirror := fmt.Sprintf(mirrored, n.url+"/repository/tf/")
	run := func(settings, token, main string, more ...[]string) (dir, out string, err error) {
		t.Helper()
		dir = t.TempDir()
		rc := filepath.Join(dir, "cli.tfrc")
		settings += fmt.Sprintf("credentials %q {\n  token = %q\n}\n", host, token)
		for name, s := range map[string]string{rc: settings, filepath.Join(dir, "main.tf"): main} {
			if err := os.WriteFile(name, []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, args := range append(more, []string{"init", "-no-color", "-input=false"}) {
			cmd := exec.CommandContext(t.Context(), bin, args...) //nolint:gosec // Test runs the client under test.
			cmd.Dir = dir
			cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH"), "SSL_CERT_FILE=" + cafile, "TF_CLI_CONFIG_FILE=" + rc, "CHECKPOINT_DISABLE=1"}
			var b []byte
			b, err = cmd.CombinedOutput()
			if out += string(b); err != nil {
				return dir, out, err
			}
		}
		return dir, out, nil
	}
	provider := func(name, source, version string) string {
		return fmt.Sprintf("terraform {\n  required_providers {\n    %s = {\n      source  = %q\n      version = %q\n    }\n  }\n}\n", name, source, version)
	}
	installed := func(dir, source, version string) {
		t.Helper()
		typ := source[strings.LastIndexByte(source, '/')+1:]
		if _, err := os.Stat(filepath.Join(dir, ".terraform", "providers", source, version, plat, "terraform-provider-"+typ+"_v"+version)); err != nil {
			t.Errorf("%s %s is not installed: %v", source, version, err)
		}
	}
	must := func(settings, main string, more ...[]string) (dir, out string) {
		t.Helper()
		dir, out, err := run(settings, token, main, more...)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return dir, out
	}

	// The network mirror: the newest version that policy allows.
	dir, _ := must(mirror, provider("web", "registry.example.com/acme/web", ">= 1.0.0"))
	installed(dir, "registry.example.com/acme/web", "1.10.0")
	// The checksums of another platform, for the lock file.
	dir, _ = must(mirror, provider("web", "registry.example.com/acme/web", "1.10.0"),
		[]string{"providers", "lock", "-net-mirror=" + n.url + "/repository/tf/", "-platform=" + plat, "-platform=plan9_386"})
	if b, err := os.ReadFile(filepath.Join(dir, ".terraform.lock.hcl")); err != nil || strings.Count(string(b), `"zh:`)+strings.Count(string(b), `"h1:`) < 2 { //nolint:gosec // The test's own directory.
		t.Errorf("lock file: %v\n%s", err, b)
	}

	// Source addresses of this host, found by its discovery document: a
	// provider of the registry behind it, one stored here and a module.
	dir, out := must("", provider("web", host+"/acme/web", "~> 1.0"))
	installed(dir, host+"/acme/web", "1.10.0")
	if !strings.Contains(out, "signed") {
		t.Errorf("the provider's signature was not checked:\n%s", out)
	}
	dir, _ = must("", provider("db", host+"/corp/db", ">= 1.0.0"))
	installed(dir, host+"/corp/db", "1.0.0")
	module := fmt.Sprintf("module \"net\" {\n  source  = %q\n  version = %%q\n}\noutput \"value\" {\n  value = module.net.value\n}\n", host+"/corp/net/aws")
	for version, value := range map[string]string{"1.0.0": "one", "~> 1.1": "two"} {
		dir, _ = must("", fmt.Sprintf(module, version))
		if b, err := os.ReadFile(filepath.Join(dir, ".terraform", "modules", "net", "main.tf")); err != nil || !strings.Contains(string(b), value) { //nolint:gosec // The test's own directory.
			t.Errorf("module %s: %v\n%s", version, err, b)
		}
	}
	// The same without a document of the host, as the setup page shows.
	services := fmt.Sprintf("host %q {\n  services = {\n    \"modules.v1\"   = %q\n    \"providers.v1\" = %q\n  }\n}\n",
		host, n.url+"/repository/tf-int/v1/modules/", n.url+"/repository/tf-int/v1/providers/")
	must(services, provider("db", host+"/corp/db", "1.0.0")+fmt.Sprintf(module, "1.0.0"))

	for what, c := range map[string]struct{ settings, token, main string }{
		"a refused version":                   {mirror, token, provider("web", "registry.example.com/acme/web", "2.0.0")},
		"a refused version, by the registry":  {"", token, provider("web", host+"/acme/web", "2.0.0")},
		"a zip that is not the signed one":    {mirror, token, provider("bad", "registry.example.com/acme/bad", "1.0.0")},
		"the registry's version of ours":      {mirror, token, provider("db", "registry.example.com/corp/db", "99.0.0")},
		"a provider with a wrong token":       {mirror, "stw_wrong", provider("web", "registry.example.com/acme/web", "1.10.0")},
		"a module of the host, without token": {"", "stw_wrong", fmt.Sprintf(module, "1.0.0")},
	} {
		if _, out, err := run(c.settings, c.token, c.main); err == nil {
			t.Errorf("%s was installed:\n%s", what, out)
		}
	}
}
