//go:build e2e

package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// genericProxyConfig is a node with a proxy of the files of
// https://files.e2e.test, whose downloads may redirect to
// assets.e2e.test, and a group of it and a hosted repository. %[1]s is the
// SHA-256 that pins two files, %[2]s the token's; the doubled verbs are
// boot's.
const genericProxyConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: raw
    format: generic
    type: proxy
    upstream:
      url: https://files.e2e.test/dist
      artifact_hosts: [assets.e2e.test]
      metadata_ttl: 2s
      negative_ttl: 1h
      breaker: {failure_threshold: 1000, open_for: 1s}
    generic:
      immutable: ["v*/**"]
      checksums: {pinned/good.bin: %[1]s, pinned/bad.bin: %[1]s}
  - {name: files, format: generic, type: hosted}
  - {name: all, format: generic, type: group, group: {members: [files, raw], writable_member: files, exclusive: ["internal/**"]}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ci, sha256: %[2]s, repositories: ["*"], scopes: [read, write, delete]}
`

// tlsInternet serves each host of hosts over https with a certificate of
// its own CA, reached through an HTTP CONNECT proxy: artifact_hosts allows
// only https on the default port, which a test cannot listen on. It
// returns the proxy's URL and the CA's PEM file.
func tlsInternet(t *testing.T, hosts map[string]http.Handler) (proxyURL, caFile string) {
	t.Helper()
	return tlsInternetWith(t, hosts, "")
}

// tlsInternetWith is tlsInternet whose proxy, unless proxyAuth is "", asks
// for that Proxy-Authorization. The hosts ask for a client certificate and
// serve a client without one too: r.TLS.PeerCertificates tells.
func tlsInternetWith(t *testing.T, hosts map[string]http.Handler, proxyAuth string) (proxyURL, caFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	for h := range hosts {
		tmpl.DNSNames = append(tmpl.DNSNames, h)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	quiet := log.New(io.Discard, "", 0)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hosts[r.Host].ServeHTTP(w, r) }))
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequestClientCert}
	origin.Config.ErrorLog = quiet
	origin.StartTLS()
	t.Cleanup(origin.Close)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if proxyAuth != "" && r.Header.Get("Proxy-Authorization") != proxyAuth {
			w.Header().Set("Proxy-Authenticate", `Basic realm="proxy"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		host, port, err := net.SplitHostPort(r.Host)
		if r.Method != http.MethodConnect || err != nil || port != "443" || hosts[host] == nil {
			http.Error(w, "no such host", http.StatusBadGateway)
			return
		}
		up, err := (&net.Dialer{}).DialContext(r.Context(), "tcp", origin.Listener.Addr().String())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer up.Close()
		// Hijacked before the client is told to go on, and read through the
		// server's buffer: the server may already have read the start of
		// what the client sends next, its TLS hello.
		down, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer down.Close()
		if _, err := io.WriteString(down, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
			return
		}
		go func() { _, _ = io.Copy(up, buffered); _ = up.Close() }()
		_, _ = io.Copy(down, up)
	}))
	t.Cleanup(proxy.Close)
	return proxy.URL, caFile
}

// TestGenericProxy fetches files through a generic proxy, and a group of
// it and a hosted repository, with curl. It is not parallel: the node
// takes its proxy and CA from the environment.
func TestGenericProxy(t *testing.T) {
	if os.Getenv(dsnEnv) == "" {
		t.Skipf("%s unset: the node must be a process of its own, to take HTTPS_PROXY and SSL_CERT_FILE", dsnEnv)
	}
	t.Parallel()
	curl := testutil.LookClient(t, "curl")
	origin, assets, elsewhere := fakeupstream.NewFiles(t), fakeupstream.NewFiles(t), fakeupstream.NewFiles(t)
	proxy, ca := tlsInternet(t, map[string]http.Handler{
		"files.e2e.test": origin, "assets.e2e.test": assets, "elsewhere.e2e.test": elsewhere,
	})
	origin.Set("dist/tools/a.txt", "0123456789")
	origin.Set("dist/v1/fixed.txt", "fixed")
	origin.Set("dist/pinned/good.bin", "good")
	origin.Set("dist/pinned/bad.bin", "evil")
	origin.Set("dist/acme/app.txt", "public bait")
	origin.Set("dist/internal/x.txt", "public bait")
	assets.Set("obj/1", "release asset")
	elsewhere.Set("x", "elsewhere")
	origin.Redirect("dist/rel/asset.tgz", "https://assets.e2e.test/obj/1?sig=s3cr3t")
	origin.Redirect("dist/rel/refused.tgz", "https://elsewhere.e2e.test/x")

	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(genericProxyConfig, blob.Sum([]byte("good")).Hex(), digest), 60*time.Second,
		"HTTPS_PROXY="+proxy, "https_proxy="+proxy, "NO_PROXY=", "no_proxy=", "SSL_CERT_FILE="+ca)

	// do runs curl and returns the status, the body and the headers. The
	// token goes through a file, not the command line.
	auth := filepath.Join(t.TempDir(), "auth")
	if err := os.WriteFile(auth, []byte("Authorization: Bearer "+token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	do := func(path string, args ...string) (status, body, header string) {
		t.Helper()
		dir := t.TempDir()
		args = append([]string{"-sS", "--noproxy", "*", "--path-as-is", "-H", "@" + auth, "-o", filepath.Join(dir, "body"), "-D", filepath.Join(dir, "header"),
			"-w", "%{http_code}"}, append(args, n.url+"/repository/"+path)...)
		out, err := exec.CommandContext(t.Context(), curl, args...).CombinedOutput() //nolint:gosec // Test client.
		if err != nil {
			t.Fatalf("curl %s: %v\n%s", path, err, out)
		}
		b, _ := os.ReadFile(filepath.Join(dir, "body")) //nolint:gosec // Test path; absent for an empty body.
		h, _ := os.ReadFile(filepath.Join(dir, "header"))
		return string(out), string(b), string(h)
	}
	want := func(path, status, body string, args ...string) string {
		t.Helper()
		got, b, h := do(path, args...)
		if got != status || body != "" && b != body {
			t.Fatalf("GET %s %q = %s %.300q, want %s %q\n%s", path, args, got, b, status, body, n.logs.String())
		}
		return h
	}
	asked := func(path string) int {
		c := 0
		for _, r := range slices.Concat(origin.Requests(), assets.Requests(), elsewhere.Requests()) {
			if r == path {
				c++
			}
		}
		return c
	}

	// Miss, then hit.
	h := want("raw/tools/a.txt", "200", "0123456789")
	if !strings.Contains(strings.ToLower(h), "x-checksum-sha256: "+blob.Sum([]byte("0123456789")).Hex()) {
		t.Errorf("headers lack the checksum:\n%s", h)
	}
	want("raw/v1/fixed.txt", "200", "fixed")
	want("raw/v1/fixed.txt", "200", "fixed")
	if c := asked("/dist/v1/fixed.txt"); c != 1 {
		t.Errorf("a cached file was asked of upstream %d times", c)
	}
	// A range.
	if h := want("raw/tools/a.txt", "206", "234", "-r", "2-4"); !strings.Contains(strings.ToLower(h), "content-range: bytes 2-4/10") {
		t.Errorf("range headers:\n%s", h)
	}
	want("raw/tools/a.txt", "416", "", "-r", "50-")
	// Not found, remembered.
	want("raw/none.txt", "404", "")
	want("raw/none.txt", "404", "")
	if c := asked("/dist/none.txt"); c != 1 {
		t.Errorf("a missing file was asked of upstream %d times within negative_ttl", c)
	}
	// Redirects: to an artifact host, and to any other.
	want("raw/rel/asset.tgz", "200", "release asset")
	if _, b, _ := do("raw/rel/refused.tgz"); strings.Contains(b, "elsewhere") {
		t.Errorf("the refused redirect's answer names the host: %s", b)
	}
	want("raw/rel/refused.tgz", "502", "")
	if len(elsewhere.Requests()) != 0 {
		t.Error("a redirect to a host that is not in artifact_hosts was followed")
	}
	if strings.Contains(n.logs.String(), "s3cr3t") {
		t.Error("a signed redirect URL is in the log")
	}
	// Pinned files.
	want("raw/pinned/good.bin", "200", "good")
	if _, b, _ := do("raw/pinned/bad.bin"); strings.Contains(b, "evil") {
		t.Error("content that does not match its pin was served")
	}
	want("raw/pinned/bad.bin", "502", "")
	n.requireRefusal(t, "generic:pinned/bad.bin", config.RuleGenericChecksum, "checksum")
	// Traversal and query strings.
	for _, p := range []string{"raw/../secret", "raw/tools/%2e%2e/%2e%2e/secret", "raw/tools%2Fa.txt", "raw/tools/a.txt?x=1"} {
		if s, b, _ := do(p); s == "200" {
			t.Errorf("GET %s = 200 %q", p, b)
		}
	}

	// The group: hosted first, and a path published once stays internal.
	src := filepath.Join(t.TempDir(), "app.txt")
	if err := os.WriteFile(src, []byte("internal"), 0o600); err != nil {
		t.Fatal(err)
	}
	want("all/acme/app.txt", "201", "", "-T", src)
	want("all/acme/app.txt", "200", "internal")
	want("all/tools/a.txt", "200", "0123456789")
	want("all/internal/x.txt", "404", "")
	want("all/acme/app.txt", "204", "", "-X", "DELETE")
	want("all/acme/app.txt", "404", "")
	if asked("/dist/acme/app.txt")+asked("/dist/internal/x.txt") != 0 {
		t.Error("an internal path was asked of upstream")
	}

	// Upstream replaces a file, then goes down.
	origin.Set("dist/tools/a.txt", "replaced")
	time.Sleep(2500 * time.Millisecond) // metadata_ttl
	want("raw/tools/a.txt", "200", "replaced")
	origin.SetDown(true)
	time.Sleep(2500 * time.Millisecond)
	want("raw/tools/a.txt", "200", "replaced")
	want("all/v1/fixed.txt", "200", "fixed")
	want("raw/tools/new.txt", "503", "")
}
