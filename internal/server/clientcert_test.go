package server

import (
	"crypto/tls"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/clientcert"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// certWorld is a server with server.tls.client_auth and rules for the
// certificates of clients: builds publish below dist/ in "files", developers
// read npm.
type certWorld struct {
	*running
	serverCA *testutil.CA
	clients  *testutil.ClientCA
	caFile   string
}

func newCertWorld(t *testing.T, mode string) *certWorld {
	t.Helper()
	w := &certWorld{serverCA: testutil.NewCA(t), clients: testutil.NewClientCA(t, "clients")}
	dir := t.TempDir()
	testutil.SecretVolume(t, dir, 1, secretFiles(w.serverCA.Issue(t, time.Now().Add(time.Hour), "stowhouse.example")))
	w.caFile = filepath.Join(t.TempDir(), "clients.pem")
	w.trust(t, w.clients)
	cfg := newWorld(t).configWith(t, "public", writerAuth())
	cfg.Auth.AnonymousRead = false
	cfg.Repositories = append(cfg.Repositories, filesRepo("files"))
	cfg.Server.TLS = tlsIn(dir)
	cfg.Server.TLS.ClientAuth = config.ClientAuth{Mode: mode, CAFile: w.caFile}
	cfg.Auth.ClientCertificates = []config.CertificateRule{
		{Name: "build", Match: config.CertificateMatch{URI: []string{"spiffe://example.org/ns/build/sa/*"}},
			Repositories: []string{"files"}, Scopes: []string{"read", "write"}, Paths: []string{"dist/**"}},
		{Name: "dev", Match: config.CertificateMatch{DNS: []string{"*.dev.example.com"}}, Repositories: []string{"npm"}, Scopes: []string{"read"}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	w.running = startTLS(t, fakeOptions(cfg, newFakeStore()), w.serverCA)
	// Until the OSV feed has synced, /readyz is 503 and npm is refused.
	w.waitReady(t)
	return w
}

// trust replaces the content of ca_file by the certificates of cas.
func (w *certWorld) trust(t *testing.T, cas ...*testutil.ClientCA) {
	t.Helper()
	var b []byte
	for _, ca := range cas {
		b = append(b, ca.PEM()...)
	}
	tmp := w.caFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, w.caFile); err != nil {
		t.Fatal(err)
	}
}

// as sends a request over a new connection whose client presents c, if not
// nil. The error is that of the connection.
func (w *certWorld) as(t *testing.T, c *tls.Certificate, method, path, body string, hdr ...string) (int, string, error) {
	t.Helper()
	cfg := &tls.Config{RootCAs: w.serverCA.Pool(), MinVersion: tls.VersionTLS12}
	if c != nil {
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return c, nil }
	}
	tr := &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(t.Context(), method, w.url+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b), nil
}

// status is as for a request that must get an answer.
func (w *certWorld) status(t *testing.T, c *tls.Certificate, method, path, body string, hdr ...string) (int, string) {
	t.Helper()
	code, got, err := w.as(t, c, method, path, body, hdr...)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return code, got
}

// TestClientCertificates is a registry read and a publish over the real
// listener, authenticated by a client certificate alone (ADR 0142).
func TestClientCertificates(t *testing.T) {
	w := newCertWorld(t, config.ClientAuthRequest)
	build := w.clients.Issue(t, testutil.ClientCert{CommonName: "ci", URIs: []string{"spiffe://example.org/ns/build/sa/ci"}})
	dev := w.clients.Issue(t, testutil.ClientCert{CommonName: "laptop", DNS: []string{"ada.dev.example.com"}})
	stranger := w.clients.Issue(t, testutil.ClientCert{CommonName: "printer", DNS: []string{"printer.example.com"}})
	other := testutil.NewClientCA(t, "clients").Issue(t, testutil.ClientCert{CommonName: "ci", URIs: []string{"spiffe://example.org/ns/build/sa/ci"}})
	const file, pkg = "/repository/files/dist/app.tar.gz", "/repository/npm/app-lib"
	// The health check needs no certificate with mode request.
	if code, _ := w.status(t, nil, http.MethodGet, "/readyz", ""); code != http.StatusOK {
		t.Fatalf("/readyz without a certificate = %d", code)
	}

	// Without a certificate nothing is readable or writable.
	if code, _ := w.status(t, nil, http.MethodGet, pkg, ""); code != http.StatusUnauthorized {
		t.Errorf("read without a certificate = %d, want 401", code)
	}
	if code, _ := w.status(t, nil, http.MethodPut, file, "app"); code != http.StatusUnauthorized {
		t.Errorf("publish without a certificate = %d, want 401", code)
	}
	// One of another authority gets no connection.
	if code, _, err := w.as(t, &other, http.MethodGet, pkg, ""); err == nil {
		t.Errorf("a certificate of another authority got %d", code)
	}

	// The build publishes below dist/ and reads it back.
	if code, body := w.status(t, &build, http.MethodPut, file, "app"); code != http.StatusCreated {
		t.Fatalf("publish = %d %s", code, body)
	}
	if code, body := w.status(t, &build, http.MethodGet, file, ""); code != http.StatusOK || body != "app" {
		t.Errorf("read of the file = %d %q", code, body)
	}
	if code, _ := w.status(t, &build, http.MethodPut, "/repository/files/other/app.tar.gz", "app"); code != http.StatusForbidden {
		t.Errorf("publish outside the rule's paths = %d, want 403", code)
	}
	if code, _ := w.status(t, &build, http.MethodGet, pkg, ""); code != http.StatusForbidden {
		t.Errorf("read of a repository the rule does not name = %d, want 403", code)
	}

	// The developer reads npm and writes nothing.
	if code, body := w.status(t, &dev, http.MethodGet, pkg, ""); code != http.StatusOK || !strings.Contains(body, `"app-lib"`) {
		t.Errorf("read of npm = %d %s", code, body)
	}
	if code, _ := w.status(t, &dev, http.MethodPut, "/repository/files/dist/x.tar.gz", "x"); code != http.StatusForbidden {
		t.Errorf("publish with a reader's certificate = %d, want 403", code)
	}
	// A certificate no rule is for is somebody who may do nothing.
	if code, _ := w.status(t, &stranger, http.MethodGet, pkg, ""); code != http.StatusForbidden {
		t.Errorf("read with a certificate no rule matches = %d, want 403", code)
	}
	// A token decides where there is one.
	if code, _ := w.status(t, &dev, http.MethodPut, "/repository/files/dist/y.tar.gz", "y", bearer(tokenWriter)...); code != http.StatusCreated {
		t.Errorf("publish with the writer's token over a reader's connection = %d, want 201", code)
	}
	if code, _ := w.status(t, &build, http.MethodGet, file, "", bearer("stw_wrong")...); code != http.StatusUnauthorized {
		t.Errorf("a wrong token over the build's connection = %d, want 401", code)
	}

	const principal = `"principal":"cert:build:spiffe://example.org/ns/build/sa/ci"`
	audit := w.audit.String()
	for _, want := range []string{
		`"action":"hosted_publish"`, principal,
		`"action":"client_certificate"`, `"cert_sha256":"` + clientcert.Fingerprint(build.Leaf) + `"`, `"cert_subject":"CN=ci"`,
		`"cert_serial":"` + build.Leaf.SerialNumber.Text(16) + `"`, `"result":"unmatched"`,
		`"principal":"cert::` + clientcert.Fingerprint(stranger.Leaf) + `"`,
	} {
		if !strings.Contains(audit, want) {
			t.Errorf("the audit log lacks %s:\n%s", want, audit)
		}
	}
	if n := strings.Count(audit, `"action":"client_certificate"`); n != 3 {
		t.Errorf("%d client_certificate events, want one for each of 3 certificates", n)
	}
	_, metrics := w.status(t, nil, http.MethodGet, "/metrics", "", bearer(tokenWriter)...)
	for _, want := range []string{
		`stowhouse_auth_client_certificates_total{result="accepted"} 6`,
		`stowhouse_auth_client_certificates_total{result="unmatched"} 1`,
		`stowhouse_tls_client_ca_reloads_total{outcome="ok"} 0`,
		`stowhouse_tls_client_ca_reloads_total{outcome="error"} 0`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("/metrics lacks %s", want)
		}
	}
}

// TestClientCertificateAuthoritiesReload: ca_file is read again while the
// server runs. A new authority's certificates are accepted without a
// restart, and those of one taken out get no new connection.
func TestClientCertificateAuthoritiesReload(t *testing.T) {
	w := newCertWorld(t, config.ClientAuthRequest)
	renewed := testutil.NewClientCA(t, "clients 2")
	before := w.clients.Issue(t, testutil.ClientCert{CommonName: "laptop", DNS: []string{"ada.dev.example.com"}})
	after := renewed.Issue(t, testutil.ClientCert{CommonName: "laptop", DNS: []string{"ada.dev.example.com"}})
	const pkg = "/repository/npm/app-lib"
	if code, _ := w.status(t, &before, http.MethodGet, pkg, ""); code != http.StatusOK {
		t.Fatalf("read = %d", code)
	}
	if code, _, err := w.as(t, &after, http.MethodGet, pkg, ""); err == nil {
		t.Fatalf("a certificate of an authority not in the file yet got %d", code)
	}

	// A file that cannot be used changes nothing.
	if err := os.WriteFile(w.caFile, []byte("-----BEGIN CERTIFICATE-----\nMIIB"), 0o600); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the unusable file is reported", func() bool {
		return strings.Contains(w.logs.String(), "client certificate authorities or revocation lists cannot be used")
	})
	if code, _ := w.status(t, &before, http.MethodGet, pkg, ""); code != http.StatusOK {
		t.Errorf("read while the file is unusable = %d", code)
	}

	w.trust(t, renewed)
	eventually(t, "the new authority's certificate is accepted", func() bool {
		code, _, err := w.as(t, &after, http.MethodGet, pkg, "")
		return err == nil && code == http.StatusOK
	})
	if code, _, err := w.as(t, &before, http.MethodGet, pkg, ""); err == nil {
		t.Errorf("a certificate of the authority taken out got %d", code)
	}
	_, metrics := w.status(t, nil, http.MethodGet, "/metrics", "", bearer(tokenWriter)...)
	if !strings.Contains(metrics, `stowhouse_tls_client_ca_reloads_total{outcome="ok"} 1`) || strings.Contains(metrics, `stowhouse_tls_client_ca_reloads_total{outcome="error"} 0`) {
		t.Errorf("/metrics does not count the reloads:\n%s", grepLines(metrics, "client_ca"))
	}
}

func grepLines(s, has string) string {
	var out []string
	for l := range strings.SplitSeq(s, "\n") {
		if strings.Contains(l, has) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// TestClientCertificateRequired: with mode require a connection without a
// certificate gets nothing, the health check included.
func TestClientCertificateRequired(t *testing.T) {
	w := &certWorld{serverCA: testutil.NewCA(t), clients: testutil.NewClientCA(t, "clients")}
	dir := t.TempDir()
	testutil.SecretVolume(t, dir, 1, secretFiles(w.serverCA.Issue(t, time.Now().Add(time.Hour), "stowhouse.example")))
	w.caFile = filepath.Join(t.TempDir(), "clients.pem")
	w.trust(t, w.clients)
	cfg := newWorld(t).config(t, "public")
	cfg.Server.TLS = tlsIn(dir)
	cfg.Server.TLS.ClientAuth = config.ClientAuth{Mode: config.ClientAuthRequire, CAFile: w.caFile}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	probe := w.clients.Issue(t, testutil.ClientCert{CommonName: "probe"})
	r := &running{audit: &testutil.SyncBuffer{}, logs: &testutil.SyncBuffer{}, done: make(chan error, 1)}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: w.serverCA.Pool(), MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{probe}}}
	t.Cleanup(tr.CloseIdleConnections)
	r.client = &http.Client{Transport: tr}
	o := fakeOptions(cfg, newFakeStore())
	o.AuditOutput, o.Logger = r.audit, newJSONLogger(r.logs)
	srv, err := New(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	r.serve(t, srv)
	r.url = strings.Replace(r.url, "http://", "https://", 1)
	w.running = r
	r.waitReady(t)

	if code, _, err := w.as(t, nil, http.MethodGet, "/readyz", ""); err == nil {
		t.Errorf("/readyz without a certificate = %d, want no connection", code)
	}
	// Without rules the certificate is nobody, and anonymous read is on.
	if code, body := w.status(t, &probe, http.MethodGet, "/repository/npm/app-lib", ""); code != http.StatusOK {
		t.Errorf("read = %d %s", code, body)
	}
	if strings.Contains(w.audit.String(), "client_certificate") {
		t.Error("a certificate without rules was audited")
	}
}

func TestClientCertificateStartup(t *testing.T) {
	ca := testutil.NewCA(t)
	dir := t.TempDir()
	testutil.SecretVolume(t, dir, 1, secretFiles(ca.Issue(t, time.Now().Add(time.Hour), "stowhouse.example")))
	cfg := newWorld(t).config(t, "public")
	cfg.Server.TLS = tlsIn(dir)
	cfg.Server.TLS.ClientAuth = config.ClientAuth{Mode: config.ClientAuthRequest, CAFile: filepath.Join(dir, "missing.pem")}
	if _, err := New(t.Context(), fakeOptions(cfg, newFakeStore())); err == nil || !strings.Contains(err.Error(), "server.tls.client_auth: ca_file") {
		t.Fatalf("New = %v, want the missing ca_file named", err)
	}
}
