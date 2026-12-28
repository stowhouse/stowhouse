//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// tlsConfig is a node reached over https: %[1]q is its base_url, %[2]q and
// %[3]s the identity provider and its client, %[4]s the sha256 of a token that
// may do everything, %[5]s more keys of the server block.
const tlsConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: %[1]q, %[5]s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm, format: npm, type: hosted}
  - {name: images, format: oci, type: hosted}
  - {name: files, format: generic, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  repository_roles: {enabled: true}
  tokens:
    - {name: ci, sha256: %[4]s, repositories: ["*"], scopes: [read, write]}
ui:
  enabled: true
  oidc:
    issuer: %[2]q
    client_id: %[3]s
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
    viewer_groups: [stowhouse-viewers]
`

// caClient trusts ca, speaks HTTP/2 if h2 is set and HTTP/1.1 otherwise, and
// connects from the address from, or any when it is empty.
func caClient(t *testing.T, ca *testutil.CA, h2 bool, from string) *http.Client {
	t.Helper()
	p := new(http.Protocols)
	p.SetHTTP1(!h2)
	p.SetHTTP2(h2)
	d := &net.Dialer{Timeout: 10 * time.Second}
	if from != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(from)}
	}
	tr := &http.Transport{Protocols: p, DialContext: d.DialContext, DisableCompression: true,
		TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

// TestNativeTLS has npm, crane, a browser's requests and large files go
// through the server's own TLS listener, with a certificate of a private CA
// that is replaced while the node runs (ADR 0093).
func TestNativeTLS(t *testing.T) {
	t.Parallel()
	ca := testutil.NewCA(t)
	dir := t.TempDir()
	issue := func(version int) {
		t.Helper()
		crt, key := ca.Issue(t, time.Now().Add(12*time.Hour))
		testutil.SecretVolume(t, dir, version, map[string][]byte{"tls.crt": crt, "tls.key": key})
	}
	issue(1)
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	token, digest := newToken(t)
	keys := fmt.Sprintf("tls: {cert_file: %q, key_file: %q}", filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	n := bootWith(t, func(baseURL string) string {
		return fmt.Sprintf(tlsConfig, baseURL, idp.URL, idp.ClientID, digest, keys)
	}, 60*time.Second, true, caClient(t, ca, true, ""))

	overHTTPS(t, n, ca, idp, token)
	if code, _, err := getWith(t.Context(), n.client, n.url+"/metrics"); err != nil || code != http.StatusOK {
		t.Errorf("/metrics = %d, %v", code, err)
	}
	if code, body, err := get(t.Context(), strings.Replace(n.url, "https://", "http://", 1)+"/healthz"); err != nil || code != http.StatusBadRequest || !strings.Contains(body, "HTTPS server") {
		t.Errorf("plain http = %d %q, %v", code, body, err)
	}

	serial := func() string {
		d := tls.Dialer{Config: &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12}}
		conn, err := d.DialContext(t.Context(), "tcp", strings.TrimPrefix(n.url, "https://"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.(*tls.Conn).ConnectionState().PeerCertificates[0].SerialNumber.String()
	}
	first := serial()
	issue(2)
	eventually(t, "a new connection gets the renewed certificate", n, func() bool { return serial() != first })
	craneRoundTrip(t, n, ca, token, "acme/renewed:1.0")
}

// overHTTPS checks what an https address of a node must do for clients: npm
// with a scoped name, crane with a layer of some size, a large file with
// ranges and conditions, and the web UI's sign-in and upload.
func overHTTPS(t *testing.T, n *node, ca *testutil.CA, idp *testutil.OIDCProvider, token string) {
	t.Helper()
	t.Run("npm", func(t *testing.T) {
		npm := testutil.LookClient(t, "npm")
		registry, env := n.url+"/repository/npm", []string{"npm_config_cafile=" + ca.File(t)}
		const name = "@e2e/hello"
		if out, err := npmRunEnv(t, npm, npmHostedPackage(t, name, "1.0.0"), registry, token, env, "publish"); err != nil {
			t.Fatalf("npm publish: %v\n%s", err, out)
		}
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "app", "version": "1.0.0", "dependencies": map[string]string{name: "1.0.0"}})
		if out, err := npmRunEnv(t, npm, dir, registry, token, env, "install"); err != nil || npmVersion(t, dir, name) != "1.0.0" {
			t.Fatalf("npm install: %v\n%s", err, out)
		}
	})
	t.Run("crane", func(t *testing.T) { craneRoundTrip(t, n, ca, token, "acme/app:1.0") })
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("file, h2=%t", h2), func(t *testing.T) { fileRoundTrip(t, n, caClient(t, ca, h2, ""), token, fmt.Sprintf("h2-%t", h2)) })
	}
	t.Run("web UI", func(t *testing.T) {
		admin := signInUI(t, idp, n, "alice", "stowhouse-admins")
		u, err := url.Parse(n.url)
		if err != nil {
			t.Fatal(err)
		}
		// Browsers take a name with this prefix only from a Secure cookie.
		if c := admin.client.Jar.Cookies(u); len(c) != 1 || !strings.HasPrefix(c[0].Name, "__Host-") {
			t.Errorf("session cookies: %v", c)
		}
		body := bytes.Repeat([]byte("ui upload\n"), 1<<18)
		// An admin has no right to publish of their own.
		if r := admin.do(t, http.MethodPost, "/api/v1/role-bindings", "application/json",
			`{"repository": "files", "role": "publisher", "claim_value": "team"}`, map[string]string{"X-CSRF-Token": admin.csrf}); r.code != http.StatusCreated {
			t.Fatalf("role binding = %d\n%s", r.code, r.body)
		}
		p := signInUI(t, idp, n, "pat", "team").upload(t, "files", []string{"folder", "ui", "filename", ""}, uploadFile{"big.txt", body})
		if p.code != http.StatusOK || !strings.Contains(p.body, "Uploaded.") {
			t.Errorf("upload = %d %s\n%s", p.code, p.path, p.body)
		}
	})
}

func craneRoundTrip(t *testing.T, n *node, ca *testutil.CA, token, image string) {
	t.Helper()
	crane := testutil.LookClient(t, "crane")
	c := newOCIClients(t, n, token)
	c.env = append(c.env, "SSL_CERT_FILE="+ca.File(t))
	content := make([]byte, 24<<20)
	_, _ = rand.Read(content)
	writeLayer(t, filepath.Join(c.dir, "layer.tar"), "random", string(content))
	c.must(crane, "append", "--oci-empty-base", "-f", "layer.tar", "-t", c.ref(image))
	c.must(crane, "export", c.ref(image), "fs.tar")
	if tarFile(t, filepath.Join(c.dir, "fs.tar"), "random") != string(content) {
		t.Error("the image pulled is not the image pushed")
	}

	// A pull that was interrupted goes on with a Range.
	var m struct {
		Layers []struct{ Digest string }
	}
	if err := json.Unmarshal([]byte(c.must(crane, "manifest", c.ref(image))), &m); err != nil || len(m.Layers) != 1 {
		t.Fatalf("manifest: %+v, %v", m, err)
	}
	repo, _, _ := strings.Cut(strings.TrimPrefix(c.ref(image), strings.TrimPrefix(n.url, "https://")), ":")
	target := n.url + "/v2" + repo + "/blobs/" + m.Layers[0].Digest
	whole := send(t, n.client, http.MethodGet, target, token, nil)
	if whole.code != http.StatusOK || len(whole.body) < len(content) {
		t.Fatalf("blob = %d, %d bytes", whole.code, len(whole.body))
	}
	if r := send(t, n.client, http.MethodGet, target, token, nil, "Range", "bytes=1000000-1999999", "If-Range", whole.header.Get("ETag")); r.code != http.StatusPartialContent || !bytes.Equal(r.body, whole.body[1000000:2000000]) {
		t.Errorf("Range = %d, %d bytes", r.code, len(r.body))
	}
}

// fileRoundTrip uploads a file under a path with escaped characters and reads
// it back, whole and on condition.
func fileRoundTrip(t *testing.T, n *node, client *http.Client, token, dir string) {
	t.Helper()
	content := make([]byte, 64<<20)
	_, _ = rand.Read(content)
	target := n.url + "/repository/files/" + dir + "/!burnt!sushi/v1.0.0%2Bincompatible.zip"
	// Without a length, as a client that streams sends it.
	if r := send(t, client, http.MethodPut, target, token, struct{ io.Reader }{bytes.NewReader(content)}); r.code != http.StatusCreated {
		t.Fatalf("PUT = %d %s", r.code, r.body)
	}
	r := send(t, client, http.MethodGet, target, token, nil, "Accept-Encoding", "gzip")
	etag := r.header.Get("ETag")
	if r.code != http.StatusOK || !bytes.Equal(r.body, content) || r.length != int64(len(content)) || r.header.Get("Content-Encoding") != "" {
		t.Errorf("GET = %d, %d bytes, headers %v", r.code, len(r.body), r.header)
	}
	if !strings.HasPrefix(etag, `"`) {
		t.Fatalf("ETag = %q, want a strong one", etag)
	}
	if r := send(t, client, http.MethodGet, target, token, nil, "If-None-Match", etag); r.code != http.StatusNotModified {
		t.Errorf("If-None-Match = %d", r.code)
	}
	if r := send(t, client, http.MethodHead, target, token, nil); r.code != http.StatusOK || r.length != int64(len(content)) {
		t.Errorf("HEAD = %d, length %d", r.code, r.length)
	}
}

// answer is a response read in full.
type answer struct {
	code   int
	header http.Header
	length int64
	body   []byte
}

// send sends a request with token and the headers hdr (name, value, ...).
func send(t *testing.T, client *http.Client, method, target, token string, body io.Reader, hdr ...string) answer {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	for pair := range slices.Chunk(hdr, 2) {
		req.Header.Set(pair[0], pair[1])
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return answer{resp.StatusCode, resp.Header, resp.ContentLength, b}
}

// proxyExample starts nginx or Caddy with examples/reverse-proxy in front of
// the server at backend, listening on the ports of the https and http
// addresses. The files are the examples but for names, paths and ports. extra,
// if there is one, is a file for the https server of nginx.conf to include.
func proxyExample(t *testing.T, bin, backend, httpsAddr, httpAddr string, ca *testutil.CA, extra ...string) (logs *testutil.SyncBuffer) {
	t.Helper()
	dir := t.TempDir()
	crt, key := ca.Issue(t, time.Now().Add(12*time.Hour))
	write := func(name, content string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	port := func(addr string) string { return addr[strings.LastIndexByte(addr, ':')+1:] }
	example := func(name string, replace ...string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(fakeupstream.RepoRoot(t), "examples", "reverse-proxy", name)) //nolint:gosec // A file of the repository.
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		for i := 0; i < len(replace); i += 2 {
			if !strings.Contains(s, replace[i]) {
				t.Fatalf("%s has no %q", name, replace[i])
			}
			s = strings.ReplaceAll(s, replace[i], replace[i+1])
		}
		return s
	}
	crtFile, keyFile := write("tls.crt", string(crt)), write("tls.key", string(key))
	var args []string
	switch filepath.Base(bin) {
	case "nginx":
		conf := example("nginx.conf", "/etc/ssl/stowhouse/tls.crt", crtFile, "/etc/ssl/stowhouse/tls.key", keyFile,
			"https://stowhouse.example.com", "https://localhost:"+port(httpsAddr), "stowhouse.example.com", "localhost",
			"    listen [::]:443 ssl http2;\n", "", "    listen [::]:80;\n", "", // A machine may be without IPv6.
			"listen 443 ", "listen 127.0.0.1:443 ", "listen 80;", "listen 127.0.0.1:80;",
			":443 ", ":"+port(httpsAddr)+" ", ":80;", ":"+port(httpAddr)+";", "server 127.0.0.1:8080", "server "+backend)
		for _, file := range extra {
			const before = "    location ~ ^/(repository"
			if strings.Count(conf, before) != 1 {
				t.Fatalf("nginx.conf has not one %q", before)
			}
			conf = strings.Replace(conf, before, "    include "+file+";\n"+before, 1)
		}
		main := "daemon off;\nworker_processes 1;\npid " + filepath.Join(dir, "pid") + ";\nerror_log stderr warn;\nevents {}\nhttp {\naccess_log off;\n"
		if os.Geteuid() == 0 { // The default group is not on every system.
			main = "user root root;\n" + main
		}
		for _, p := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
			main += p + "_temp_path " + filepath.Join(dir, p) + ";\n"
		}
		args = []string{"-p", dir, "-e", "stderr", "-c", write("main.conf", main+"include "+write("stowhouse.conf", conf)+";\n}\n")}
	case "caddy":
		conf := "{\n\tadmin off\n\thttps_port " + port(httpsAddr) + "\n\thttp_port " + port(httpAddr) + "\n}\n" +
			example("Caddyfile", "/etc/ssl/stowhouse/tls.crt", crtFile, "/etc/ssl/stowhouse/tls.key", keyFile, "stowhouse.example.com{uri}", "localhost:"+port(httpsAddr)+"{uri}",
				"stowhouse.example.com", "localhost", "reverse_proxy 127.0.0.1:8080", "reverse_proxy "+backend)
		args = []string{"run", "--adapter", "caddyfile", "--config", write("Caddyfile", conf)}
	}
	logs = &testutil.SyncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // The proxy found on PATH.
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 10 * time.Second
	cmd.Env = []string{"HOME=" + dir, "XDG_DATA_HOME=" + dir, "XDG_CONFIG_HOME=" + dir, "PATH=" + os.Getenv("PATH")}
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", httpsAddr)
		if err == nil {
			_ = conn.Close()
			return logs
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s does not listen: %v\n%s", bin, err, logs)
		}
	}
}

// TestReverseProxyExamples runs examples/reverse-proxy with the nginx and
// Caddy on PATH, and skips one that is not there. In front of a node, npm,
// crane, the web UI and large files go through each as through the server's
// own TLS; in front of a server that looks at what arrives, paths, headers
// and bodies are as stowhouse needs them.
func TestReverseProxyExamples(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"nginx", "caddy"} {
		t.Run(name, func(t *testing.T) {
			bin, err := exec.LookPath(name)
			if err != nil {
				t.Skipf("%s is not on PATH", name)
			}
			ca := testutil.NewCA(t)
			t.Run("node", func(t *testing.T) { proxiedNode(t, bin, ca) })
			t.Run("requests", func(t *testing.T) { proxiedRequests(t, bin, ca) })
		})
	}
}

func proxiedNode(t *testing.T, bin string, ca *testutil.CA) {
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	token, digest := newToken(t)
	httpsAddr, httpAddr := freeAddr(t), freeAddr(t)
	public := strings.Replace("https://"+httpsAddr, "127.0.0.1", "localhost", 1)
	n := boot(t, fmt.Sprintf(tlsConfig, public, idp.URL, idp.ClientID, digest, `trusted_proxies: ["127.0.0.1/32"]`), 60*time.Second)
	logs := proxyExample(t, bin, strings.TrimPrefix(n.url, "http://"), httpsAddr, httpAddr, ca)
	client := caClient(t, ca, true, "")
	overHTTPS(t, &node{url: public, client: client, logs: n.logs}, ca, idp, token)

	for _, path := range []string{"/metrics", "/healthz", "/readyz", "/version", "/repository/../metrics", "/repository/%2e%2e/metrics"} {
		if code, body, err := getWith(t.Context(), client, public+path); err != nil || code != http.StatusNotFound {
			t.Errorf("%s = %d %.100s, %v", path, code, body, err)
		}
	}
	// TLS 1.2 with a cipher suite that authenticates what it encrypts, and one that does not.
	for suite, want := range map[uint16]bool{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: true, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA: false} {
		d := tls.Dialer{Config: &tls.Config{RootCAs: ca.Pool(), ServerName: "localhost", MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{suite}}} //nolint:gosec // What the test is about.
		conn, err := d.DialContext(t.Context(), "tcp", httpsAddr)
		if err == nil {
			_ = conn.Close()
		}
		if (err == nil) != want {
			t.Errorf("TLS 1.2 with %s: %v", tls.CipherSuiteName(suite), err)
		}
	}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	plain := strings.Replace("http://"+httpAddr, "127.0.0.1", "localhost", 1)
	for path, want := range map[string]int{"/": 301, "/ui/": 301, "/repository/npm/x": 403, "/v2/": 403} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, plain+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want || want == 301 && resp.Header.Get("Location") != public+path {
			t.Errorf("http %s = %s to %q, want %d", path, resp.Status, resp.Header.Get("Location"), want)
		}
	}
	if s := logs.String(); strings.Contains(s, "buffered to a temporary file") {
		t.Errorf("nginx wrote a body to its disk:\n%s", s)
	}
}

// proxiedRequests looks at the requests that come out of the proxy.
func proxiedRequests(t *testing.T, bin string, ca *testutil.CA) {
	type seen struct {
		uri, host, encoding string
		forwarded           http.Header
	}
	got := make(chan seen, 1)
	half := make(chan string, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- seen{r.RequestURI, r.Host, r.Header.Get("Accept-Encoding"), r.Header}
		if r.Method == http.MethodPut {
			b := make([]byte, 4)
			_, _ = io.ReadFull(r.Body, b)
			half <- string(b)
			_, _ = io.Copy(w, r.Body)
		}
	}))
	defer backend.Close()
	httpsAddr := freeAddr(t)
	host := strings.Replace(httpsAddr, "127.0.0.1", "localhost", 1)
	proxyExample(t, bin, backend.Listener.Addr().String(), httpsAddr, freeAddr(t), ca)
	from := "" // an address that is not the proxy's own; only Linux has all of 127/8.
	if runtime.GOOS == "linux" {
		from = "127.0.0.2"
	}
	for _, h2 := range []bool{false, true} {
		client := caClient(t, ca, h2, from)
		for _, uri := range []string{
			"/repository/npm/@scope%2fname", "/repository/npm/@scope%2Fname?write=true", "/repository/go/github.com/!burnt!sushi/toml/@v/v1.0.0+incompatible.zip",
			"/v2/", "/v2/images/a/b/blobs/uploads/x?digest=sha256%3Aabc", "/api/v1/hosted/r/sboms/@a%2Fb/1.0", "/repository/files/a//b%20c",
		} {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+host, nil)
			if err != nil {
				t.Fatal(err)
			}
			path, query, _ := strings.Cut(uri, "?")
			unescaped, err := url.PathUnescape(path)
			if err != nil {
				t.Fatal(err)
			}
			req.URL.Path, req.URL.RawPath, req.URL.RawQuery = unescaped, path, query
			req.Header.Set("X-Forwarded-For", "203.0.113.9")
			req.Header.Set("X-Forwarded-Proto", "http")
			req.Header.Set("X-Forwarded-Host", "evil.example")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s = %s", uri, resp.Status)
			}
			s := <-got
			if s.uri != uri || s.host != host || s.encoding != "" {
				t.Errorf("%s arrives as %s for %s with Accept-Encoding %q", uri, s.uri, s.host, s.encoding)
			}
			if p, h := s.forwarded["X-Forwarded-Proto"], s.forwarded["X-Forwarded-Host"]; len(p) != 1 || p[0] != "https" || len(h) != 1 || h[0] != host {
				t.Errorf("X-Forwarded-Proto %q, X-Forwarded-Host %q", p, h)
			}
			if f := strings.Join(s.forwarded["X-Forwarded-For"], ", "); from != "" && f != from && !strings.HasSuffix(f, ", "+from) {
				t.Errorf("X-Forwarded-For = %q, want %s last", f, from)
			}
		}
		// The first bytes of a body arrive while the rest is not sent yet.
		pr, pw := io.Pipe()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, "https://"+host+"/repository/files/x", pr)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan string, 1)
		go func() {
			resp, err := client.Do(req)
			if err != nil {
				done <- err.Error()
				return
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			done <- string(b)
		}()
		_, _ = io.WriteString(pw, "half")
		select {
		case s := <-half:
			<-got
			_, _ = io.WriteString(pw, "rest")
			_ = pw.Close()
			if rest := <-done; s != "half" || rest != "rest" {
				t.Errorf("h2=%t: the body arrived as %q and %q", h2, s, rest)
			}
		case <-time.After(10 * time.Second):
			_ = pw.CloseWithError(io.ErrUnexpectedEOF)
			t.Errorf("h2=%t: the proxy holds the body back", h2)
		}
	}
}
