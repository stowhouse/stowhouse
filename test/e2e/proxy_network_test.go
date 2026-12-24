//go:build e2e

package e2e

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// proxyNetworkConfig is an npm and an OCI proxy whose upstreams are behind
// an authenticated HTTP proxy, have certificates of a private CA and want a
// client certificate (ADR 0076). %[1]s are the settings both share, %[2]s
// is the token's SHA-256; the doubled verbs are boot's.
const proxyNetworkConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: npm
    format: npm
    type: proxy
    upstream: {url: "https://npm.e2e.test", metadata_ttl: 1s, max_stale: 1s, negative_ttl: 1s, %[1]s}
  - name: images
    format: oci
    type: proxy
    upstream:
      {url: "https://registry.e2e.test", artifact_hosts: [cdn.e2e.test], token_realm_hosts: [auth.e2e.test], metadata_ttl: 1s, max_stale: 1s, %[1]s}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ci, sha256: %[2]s, repositories: ["*"], scopes: [read]}
`

// behindTLS serves the fake registry at from under other names: each URL
// of from in a header or a JSON body becomes the one rename gives its path.
func behindTLS(t *testing.T, from string, rename map[string]string) http.Handler {
	t.Helper()
	u, err := url.Parse(from)
	if err != nil {
		t.Fatal(err)
	}
	fix := func(s string) string {
		for path, to := range rename {
			s = strings.ReplaceAll(s, from+path, to+path)
		}
		return s
	}
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(u); r.Out.Header.Del("Accept-Encoding") },
		ModifyResponse: func(resp *http.Response) error {
			for _, h := range []string{"Location", "Www-Authenticate"} {
				if v := resp.Header.Get(h); v != "" {
					if strings.HasPrefix(v, "/") {
						v = from + v
					}
					resp.Header.Set(h, fix(v))
				}
			}
			if !strings.Contains(resp.Header.Get("Content-Type"), "json") || strings.Contains(resp.Header.Get("Content-Type"), "oci") {
				return nil
			}
			b, err := io.ReadAll(resp.Body)
			if err != nil {
				return err
			}
			b = []byte(fix(string(b)))
			resp.Body = io.NopCloser(bytes.NewReader(b))
			resp.ContentLength = int64(len(b))
			resp.Header.Set("Content-Length", strconv.Itoa(len(b)))
			return nil
		},
	}
}

// clientCertificate writes a self-signed client certificate and its key.
func clientCertificate(t *testing.T, cn string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "client.pem"), filepath.Join(dir, "client.key")
	for f, b := range map[string]*pem.Block{certFile: {Type: "CERTIFICATE", Bytes: der}, keyFile: {Type: "PRIVATE KEY", Bytes: k}} {
		if err := os.WriteFile(f, pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certFile, keyFile
}

// TestProxyNetwork installs a package with npm, and pulls an image's
// manifest and layer with curl, through proxies that reach their upstreams
// with upstream.proxy_url, ca_file and client_cert_file, then takes both
// offline and installs and pulls again with the internet gone. It is not
// parallel: it sets the environment's proxy, to one that does not exist.
func TestProxyNetwork(t *testing.T) {
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skipf("%s unset: the node is restarted on its database, as a process with its own HTTPS_PROXY", dsnEnv)
	}
	npm, curl := testutil.LookClient(t, "npm"), testutil.LookClient(t, "curl")
	const user, pass, cn = "robot", "pr0xy-s3cret", "stowhouse-e2e"
	old := time.Now().Add(-1000 * time.Hour)
	packages := fakeupstream.NewNPM(t)
	packages.Add(t, "left-lib", "1.2.0", nil, old)
	packages.Add(t, "other-lib", "1.0.0", nil, old)
	registry := fakeupstream.NewOCI(t)
	img := registry.AddImage(t, "team/app", "v1", "linux/amd64")

	var mu sync.Mutex
	shown, asked := map[string]map[string]bool{}, 0 // host -> client certificate names
	host := func(name string, needCert bool, h http.Handler) (string, http.Handler) {
		return name, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got := ""
			if len(r.TLS.PeerCertificates) > 0 {
				got = r.TLS.PeerCertificates[0].Subject.CommonName
			}
			mu.Lock()
			asked++
			if shown[name] == nil {
				shown[name] = map[string]bool{}
			}
			shown[name][got] = true
			mu.Unlock()
			if needCert && got != cn {
				http.Error(w, "client certificate required", http.StatusForbidden)
				return
			}
			h.ServeHTTP(w, r)
		})
	}
	hosts := map[string]http.Handler{}
	add := func(name string, h http.Handler) { hosts[name] = h }
	ociHosts := map[string]string{"/token": "https://auth.e2e.test", "/cdn/": "https://cdn.e2e.test"} //nolint:gosec // Host names.
	add(host("npm.e2e.test", true, behindTLS(t, packages.URL, map[string]string{"/": "https://npm.e2e.test"})))
	add(host("registry.e2e.test", true, behindTLS(t, registry.URL, ociHosts)))
	add(host("auth.e2e.test", false, behindTLS(t, registry.URL, nil)))
	add(host("cdn.e2e.test", false, behindTLS(t, registry.URL, nil)))
	proxy, ca := tlsInternetWith(t, hosts, "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
	cert, key := clientCertificate(t, cn)
	for k, v := range map[string]string{"HTTPS_PROXY": "http://127.0.0.1:1", "https_proxy": "http://127.0.0.1:1", "NO_PROXY": "", "no_proxy": "",
		"E2E_PROXY_USER": user, "E2E_PROXY_PASS": pass} {
		t.Setenv(k, v)
	}
	token, digest := newToken(t)
	settings := fmt.Sprintf(`proxy_url: %q, proxy_username_env: E2E_PROXY_USER, proxy_password_env: E2E_PROXY_PASS, ca_file: %q, client_cert_file: %q, client_key_file: %q`,
		proxy, ca, cert, key)
	n := boot(t, fmt.Sprintf(proxyNetworkConfig, settings, digest), 60*time.Second)

	install := func(pkg string) (string, error) {
		t.Helper()
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "app", "version": "1.0.0"})
		out, err := npmRun(t, npm, dir, n.url+"/repository/npm", token, "install", pkg)
		if err == nil && npmVersion(t, dir, strings.Split(pkg, "@")[0]) == "" {
			t.Fatalf("npm install %s installed nothing:\n%s", pkg, out)
		}
		return out, err
	}
	auth := filepath.Join(t.TempDir(), "auth")
	if err := os.WriteFile(auth, []byte("Authorization: Bearer "+token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pull := func(path string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), curl, "-sS", "--noproxy", "*", "-H", "@"+auth, "-w", "\n%{http_code}", n.url+"/v2/images/team/app/"+path).CombinedOutput() //nolint:gosec // Test client.
		if err != nil {
			t.Fatalf("curl %s: %v\n%s", path, err, out)
		}
		return strings.ToValidUTF8(string(out[bytes.LastIndexByte(out, '\n')+1:]), "") + " " + strings.ToValidUTF8(string(out), "")
	}
	image := []string{"manifests/v1", "manifests/" + img.Manifests[0], "blobs/" + img.Blobs[0], "blobs/" + img.Blobs[1]}

	if out, err := install("left-lib@^1.0.0"); err != nil {
		t.Fatalf("npm install: %v\n%s\n%s", err, out, n.logs.String())
	}
	for _, p := range image {
		if got := pull(p); !strings.HasPrefix(got, "200 ") {
			t.Fatalf("GET %s = %.300s\n%s", p, got, n.logs.String())
		}
	}
	mu.Lock()
	for name, want := range map[string]string{"npm.e2e.test": cn, "registry.e2e.test": cn, "auth.e2e.test": "", "cdn.e2e.test": ""} {
		if len(shown[name]) != 1 || !shown[name][want] {
			t.Errorf("%s was shown client certificates %v, want only %q", name, shown[name], want)
		}
	}
	before := asked
	mu.Unlock()
	if strings.Contains(n.logs.String(), pass) {
		t.Error("the proxy password is in the log")
	}

	// Offline, past metadata_ttl and max_stale.
	n.stop(t)
	b, err := os.ReadFile(n.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.ReplaceAll(b, []byte("metadata_ttl: 1s"), []byte("offline: true, metadata_ttl: 1s"))
	if err := os.WriteFile(n.cfgPath, b, 0o600); err != nil { //nolint:gosec // The node's file in t.TempDir.
		t.Fatal(err)
	}
	time.Sleep(2500 * time.Millisecond)
	n = bootBinary(t, n.cfgPath, dsn, strings.TrimPrefix(n.url, "http://"))
	waitReady(t, n, 60*time.Second)
	if out, err := install("left-lib@^1.0.0"); err != nil {
		t.Errorf("offline: npm install of a cached package: %v\n%s\n%s", err, out, n.logs.String())
	}
	if out, err := install("other-lib"); err == nil || !strings.Contains(out, "503") {
		t.Errorf("offline: npm install of a package that is not cached: %v\n%s", err, out)
	}
	for _, p := range image {
		if got := pull(p); !strings.HasPrefix(got, "200 ") {
			t.Errorf("offline: GET %s = %.300s", p, got)
		}
	}
	if got := pull("manifests/v2"); !strings.HasPrefix(got, "503 ") || !strings.Contains(got, "offline") {
		t.Errorf("offline: a tag that is not cached = %.300s, want a 503 saying so", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if asked != before {
		t.Errorf("offline: %d requests reached the upstreams", asked-before)
	}
}
