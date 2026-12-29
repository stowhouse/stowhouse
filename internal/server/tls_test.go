package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// secretFiles are the files of a kubernetes.io/tls Secret.
func secretFiles(certPEM, keyPEM []byte) map[string][]byte {
	return map[string][]byte{"tls.crt": certPEM, "tls.key": keyPEM}
}

func tlsIn(dir string) *config.TLS {
	return &config.TLS{CertFile: filepath.Join(dir, "tls.crt"), KeyFile: filepath.Join(dir, "tls.key")}
}

// tlsClient trusts ca and speaks HTTP/2 when h2 is set, HTTP/1.1 otherwise.
func tlsClient(t *testing.T, ca *testutil.CA, h2 bool) *http.Client {
	t.Helper()
	p := new(http.Protocols)
	p.SetHTTP1(!h2)
	p.SetHTTP2(h2)
	tr := &http.Transport{Protocols: p, TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

// startTLS starts a server with server.tls, whose files it reads every 10 ms.
func startTLS(t *testing.T, o Options, ca *testutil.CA) *running {
	t.Helper()
	r := &running{audit: &testutil.SyncBuffer{}, logs: &testutil.SyncBuffer{}, done: make(chan error, 1), client: tlsClient(t, ca, true)}
	o.AuditOutput, o.Logger = r.audit, newJSONLogger(r.logs)
	srv, err := New(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	srv.certReload = 10 * time.Millisecond
	r.serve(t, srv)
	r.url = strings.Replace(r.url, "http://", "https://", 1)
	return r
}

func dial(t *testing.T, r *running, c *tls.Config) (*tls.Conn, error) {
	t.Helper()
	d := tls.Dialer{Config: c, NetDialer: &net.Dialer{Timeout: 10 * time.Second}}
	conn, err := d.DialContext(t.Context(), "tcp", strings.TrimPrefix(r.url, "https://"))
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn.(*tls.Conn), nil
}

// serial is the serial number of the certificate a new connection gets.
func serial(t *testing.T, r *running, ca *testutil.CA) string {
	t.Helper()
	conn, err := dial(t, r, &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	return conn.ConnectionState().PeerCertificates[0].SerialNumber.String()
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("not within 20 s: %s", what)
		}
	}
}

// TestTLSListener checks what the listener of server.tls answers (ADR 0093):
// HTTP/1.1 and HTTP/2 over TLS 1.2 and later, with https links and no header
// a client sent believed about the scheme, and plain HTTP not at all.
func TestTLSListener(t *testing.T) {
	ca := testutil.NewCA(t)
	expiry := time.Now().Add(12 * time.Hour).Truncate(time.Second)
	dir := t.TempDir()
	testutil.SecretVolume(t, dir, 1, secretFiles(ca.Issue(t, expiry, "stowhouse.example")))
	cfg := newWorld(t).config(t, "public")
	cfg.Server.TLS = tlsIn(dir)
	r := startTLS(t, fakeOptions(cfg, newFakeStore()), ca)
	r.waitReady(t)

	for _, h2 := range []bool{false, true} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, r.url+"/repository/npm/app-lib", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Forwarded-Proto", "http")
		resp, err := tlsClient(t, ca, h2).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		want := map[bool]int{false: 1, true: 2}[h2]
		if err != nil || resp.StatusCode != http.StatusOK || resp.ProtoMajor != want {
			t.Errorf("HTTP/%d: %s over %s, %v", want, resp.Status, resp.Proto, err)
		}
		if !strings.Contains(string(body), r.url+"/repository/npm/app-lib/-/") {
			t.Errorf("HTTP/%d: no https link in %.300s", want, body)
		}
	}

	// Plain HTTP: an answer that says what is wrong, and no redirect.
	code, body := (&running{url: strings.Replace(r.url, "https://", "http://", 1)}).get(t, "/healthz")
	if code != http.StatusBadRequest || !strings.Contains(body, "HTTP request to an HTTPS server") {
		t.Errorf("plain HTTP = %d %q", code, body)
	}
	if _, err := dial(t, r, &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}); err == nil { //nolint:gosec // What must be refused.
		t.Error("TLS 1.1 was accepted")
	}
	if _, err := dial(t, r, &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}); err != nil { //nolint:gosec // G402: an old client.
		t.Errorf("TLS 1.2: %v", err)
	}
	// A TCP check of a load balancer leaves no line; a failed handshake does.
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(r.url, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if _, err := dial(t, r, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "localhost"}); err == nil {
		t.Error("a client without the CA connected")
	}
	eventually(t, "the refused certificate is logged", func() bool { return strings.Contains(r.logs.String(), "remote error: tls: ") })
	if logs := r.logs.String(); strings.Contains(logs, ": EOF") || !strings.Contains(logs, `"tls":true`) {
		t.Errorf("logs:\n%s", logs)
	}

	_, metrics := r.get(t, "/metrics")
	for _, want := range []string{
		fmt.Sprintf("stowhouse_tls_certificate_expiry_timestamp_seconds %v\n", float64(expiry.Unix())),
		`stowhouse_tls_certificate_reloads_total{outcome="ok"} 0`, `stowhouse_tls_certificate_reloads_total{outcome="error"} 0`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics have no %q", want)
		}
	}
}

// TestTLSReload replaces the certificate as the kubelet does while a
// download runs: the download goes on, and new connections get the new
// certificate. Files that cannot be used leave the last good pair in use.
func TestTLSReload(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%t", h2), func(t *testing.T) { testTLSReload(t, h2) })
	}
}

func testTLSReload(t *testing.T, h2 bool) {
	ca := testutil.NewCA(t)
	expiry := time.Now().Add(12 * time.Hour)
	dir := t.TempDir()
	testutil.SecretVolume(t, dir, 1, secretFiles(ca.Issue(t, expiry)))
	cfg := newWorld(t).config(t, "public")
	cfg.Server.TLS = tlsIn(dir)
	gated := &gatedBlobs{}
	o := fakeOptions(cfg, newFakeStore())
	o.OpenBlobs = gated.open
	r := startTLS(t, o, ca)
	r.client = tlsClient(t, ca, h2)
	r.waitReady(t)
	first := serial(t, r, ca)
	slow, want := slowDownload(t, r, gated)

	testutil.SecretVolume(t, dir, 2, secretFiles(ca.Issue(t, expiry)))
	eventually(t, "a new connection gets the new certificate", func() bool { return serial(t, r, ca) != first })
	second := serial(t, r, ca)
	close(gated.release)
	if res := <-slow; res.err != nil || res.body != want {
		t.Errorf("the download across the reload: %d bytes, %v", len(res.body), res.err)
	}

	// The next certificate without its key, then no key, then rubbish.
	newCert, newKey := ca.Issue(t, expiry)
	_, oldKey := ca.Issue(t, expiry)
	const secret = "not-a-key-but-secret" //nolint:gosec // G101: not one.
	for i, files := range []map[string][]byte{
		secretFiles(newCert, oldKey), {"tls.crt": newCert}, secretFiles(newCert, []byte(secret)),
	} {
		logged := strings.Count(r.logs.String(), "keeping the previous one")
		testutil.SecretVolume(t, dir, 3+i, files)
		eventually(t, "the problem is logged", func() bool { return strings.Count(r.logs.String(), "keeping the previous one") > logged })
		time.Sleep(50 * time.Millisecond) // some more readings
		if n := strings.Count(r.logs.String(), "keeping the previous one"); n != logged+1 {
			t.Errorf("files %d: logged %d times", i, n-logged)
		}
		if got := serial(t, r, ca); got != second {
			t.Errorf("files %d: the certificate is %s, want %s", i, got, second)
		}
	}
	if _, metrics := r.get(t, "/metrics"); strings.Contains(metrics, `stowhouse_tls_certificate_reloads_total{outcome="error"} 0`) ||
		!strings.Contains(metrics, `stowhouse_tls_certificate_reloads_total{outcome="ok"} 1`) {
		t.Error("the metrics do not count one reload and its failures")
	}
	testutil.SecretVolume(t, dir, 6, secretFiles(newCert, newKey))
	eventually(t, "the repaired pair is used", func() bool { return serial(t, r, ca) != second })
	if strings.Contains(r.logs.String(), secret) {
		t.Error("the log holds what the key file did")
	}
}

// TestTLSReloadKeepsValid: a pair that clients would refuse does not take the
// place of one that they accept, and does once they no longer do.
func TestTLSReloadKeepsValid(t *testing.T) {
	ca, start := testutil.NewCA(t), time.Now()
	for name, tc := range map[string]struct {
		from, until time.Duration // of the second pair; the first ends in an hour
		problem     string
		taken       time.Duration
	}{
		"expired":       {-48 * time.Hour, -time.Minute, "has expired", 61 * time.Minute},
		"not valid yet": {30 * time.Minute, 24 * time.Hour, "not valid yet", 31 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			dir, logs, m := t.TempDir(), &testutil.SyncBuffer{}, metrics.New(metrics.NewRegistry())
			testutil.SecretVolume(t, dir, 1, secretFiles(ca.Issue(t, start.Add(time.Hour))))
			c, err := newCertificate(t.Context(), tlsIn(dir), newJSONLogger(logs))
			if err != nil {
				t.Fatal(err)
			}
			c.observe(m)
			now := start
			c.now = func() time.Time { return now }
			first := c.cur.Load()
			testutil.SecretVolume(t, dir, 2, secretFiles(ca.IssueFrom(t, start.Add(tc.from), start.Add(tc.until))))
			for range 2 {
				c.reload(t.Context())
			}
			if c.cur.Load() != first {
				t.Fatalf("the pair is in use:\n%s", logs)
			}
			if n := strings.Count(logs.String(), tc.problem); n != 1 || !strings.Contains(logs.String(), "keeping the previous one") {
				t.Errorf("the problem is logged %d times:\n%s", n, logs)
			}
			now = start.Add(tc.taken)
			c.reload(t.Context())
			if c.cur.Load() == first {
				t.Errorf("the previous pair is still in use:\n%s", logs)
			}
		})
	}
}

type download struct {
	body string
	err  error
}

// slowDownload fetches a tarball that the blob store holds back until
// gated.release is closed, and returns once it does, with what is due.
func slowDownload(t *testing.T, r *running, gated *gatedBlobs) (<-chan download, string) {
	t.Helper()
	const tarball = "/repository/npm/is-number/-/is-number-7.0.0.tgz"
	code, want := r.get(t, tarball)
	if code != http.StatusOK {
		t.Fatalf("GET %s = %d", tarball, code)
	}
	gated.gate(blob.Sum([]byte(want)))
	out := make(chan download, 1)
	go func() {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, r.url+tarball, nil)
		if err != nil {
			out <- download{err: err}
			return
		}
		resp, err := r.client.Do(req)
		if err != nil {
			out <- download{err: err}
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		out <- download{string(b), err}
	}()
	select {
	case <-gated.started:
	case <-time.After(10 * time.Second):
		t.Fatal("the slow download never reached the blob store")
	}
	return out, want
}

// open is Options.OpenBlobs for a store g gates.
func (g *gatedBlobs) open(ctx context.Context, c config.Blob) (blob.Store, error) {
	bs, err := blob.New(ctx, c)
	g.Store = bs
	return g, err
}

// TestTLSShutdown stops a server while a download runs over TLS: requests
// are answered through the drain, and the download ends in full after the
// listener has closed.
func TestTLSShutdown(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%t", h2), func(t *testing.T) {
			// Both protocols at once: each waits out HTTP/2's second
			// below, on a server, upstreams and certificates of its own.
			t.Parallel()
			const drain = 300 * time.Millisecond
			ca := testutil.NewCA(t)
			dir := t.TempDir()
			testutil.SecretVolume(t, dir, 1, secretFiles(ca.Issue(t, time.Now().Add(time.Hour))))
			cfg := newWorld(t).config(t, "public")
			cfg.Server.TLS, cfg.Server.ShutdownDrainDelay = tlsIn(dir), config.Duration(drain)
			gated := &gatedBlobs{}
			o := fakeOptions(cfg, newFakeStore())
			o.OpenBlobs = gated.open
			r := startTLS(t, o, ca)
			r.client = tlsClient(t, ca, h2)
			r.waitReady(t)
			slow, want := slowDownload(t, r, gated)

			r.cancel()
			eventually(t, "readiness answers 503", func() bool {
				code, body := r.get(t, "/readyz")
				return code == http.StatusServiceUnavailable && strings.Contains(body, "shutting down")
			})
			if code, _ := r.get(t, "/healthz"); code != http.StatusOK {
				t.Errorf("/healthz during the drain = %d", code)
			}
			eventually(t, "the listener is closed", func() bool {
				conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(r.url, "https://"))
				if err == nil {
					_ = conn.Close()
				}
				return errors.Is(err, syscall.ECONNREFUSED)
			})
			// Longer than HTTP/2's own second after its GOAWAY.
			time.Sleep(1500 * time.Millisecond)
			close(gated.release)
			if res := <-slow; res.err != nil || res.body != want {
				t.Errorf("the download across the shutdown: %d of %d bytes, %v", len(res.body), len(want), res.err)
			}
			if err := r.stop(t); err != nil {
				t.Errorf("Serve returned %v", err)
			}
		})
	}
}

// TestTLSStartup checks that a pair that cannot be used stops the start,
// with an error naming the setting and the file and not its content, and
// that one a client would refuse is a warning.
func TestTLSStartup(t *testing.T) {
	ca := testutil.NewCA(t)
	certPEM, keyPEM := ca.Issue(t, time.Now().Add(time.Hour))
	expired, expiredKey := ca.Issue(t, time.Now().Add(-time.Hour))
	_, other := ca.Issue(t, time.Now().Add(time.Hour))
	const secret = "s3cret-in-the-key-file"
	for name, tc := range map[string]struct {
		cert, key []byte
		want      string // of the error; empty: it starts
		logged    string
	}{
		"good":           {cert: certPEM, key: keyPEM, logged: "certificate loaded"},
		"expired":        {cert: expired, key: expiredKey, logged: "has expired; clients refuse it"},
		"other key":      {cert: certPEM, key: other, want: "does not match"},
		"no key":         {cert: certPEM, want: "key_file: "},
		"no certificate": {key: keyPEM, want: "cert_file: "},
		"cut short":      {cert: certPEM[:len(certPEM)-40], key: keyPEM, want: "is cut short"},
		"rubbish":        {cert: certPEM, key: []byte(secret), want: "tls.key: "},
		"too large":      {cert: certPEM, key: make([]byte, maxTLSFile+1), want: "larger than"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, logs := t.TempDir(), &testutil.SyncBuffer{}
			for f, b := range secretFiles(tc.cert, tc.key) {
				if b == nil {
					continue
				}
				if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := newWorld(t).config(t, "public")
			cfg.Server.TLS = tlsIn(dir)
			o := fakeOptions(cfg, newFakeStore())
			o.Logger = newJSONLogger(logs)
			srv, err := New(t.Context(), o)
			if err == nil {
				_ = srv.Close(t.Context())
			}
			_, described := DescribeTLS(*cfg.Server.TLS)
			for what, err := range map[string]error{"New": err, "DescribeTLS": described} {
				if (err == nil) != (tc.want == "") || err != nil && (!strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), secret)) {
					t.Errorf("%s: %v, want %q", what, err, tc.want)
				}
			}
			if err != nil && !strings.Contains(err.Error(), "server.tls: ") {
				t.Errorf("the error does not name the setting: %v", err)
			}
			if !strings.Contains(logs.String(), tc.logged) {
				t.Errorf("no %q in the log:\n%s", tc.logged, logs)
			}
		})
	}
}

// TestTLSFiles checks the key's permissions are looked at through a link,
// a pipe does not block, and one file may hold both.
func TestTLSFiles(t *testing.T) {
	certPEM, keyPEM := testutil.NewCA(t).Issue(t, time.Now().Add(time.Hour), "stowhouse.example")
	dir := t.TempDir()
	both := filepath.Join(dir, "both.pem")
	if err := os.WriteFile(both, append(append([]byte{}, keyPEM...), certPEM...), 0o600); err != nil {
		t.Fatal(err)
	}
	c := config.TLS{CertFile: both, KeyFile: filepath.Join(dir, "link")}
	if err := os.Symlink("both.pem", c.KeyFile); err != nil {
		t.Fatal(err)
	}
	const shared = "every user of this machine may read the key"
	for mode, want := range map[os.FileMode]bool{0o600: false, 0o440: false, 0o644: true} {
		if err := os.Chmod(both, mode); err != nil { //nolint:gosec // What the test is about.
			t.Fatal(err)
		}
		s, err := DescribeTLS(c)
		if err != nil || strings.Contains(s, shared) != want || !strings.Contains(s, "localhost, stowhouse.example, 127.0.0.1, valid until ") {
			t.Errorf("mode %o: %q, %v", mode, s, err)
		}
		logs := &testutil.SyncBuffer{}
		if _, err := newCertificate(t.Context(), &c, newJSONLogger(logs)); err != nil || strings.Contains(logs.String(), shared) != want {
			t.Errorf("mode %o: %v, log %s", mode, err, logs)
		}
	}
	pipe := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DescribeTLS(config.TLS{CertFile: both, KeyFile: pipe}); err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Errorf("a pipe: %v", err)
	}
	p, err := loadKeyPair(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprintf("%v %+v %#v", p, p, p); strings.Contains(s, "PrivateKey") || strings.Contains(s, "0x") {
		t.Errorf("a pair prints %s", s)
	}
}

// TestTLSRequestLimit checks one HTTP/2 connection has at most http2Streams
// requests in progress.
func TestTLSRequestLimit(t *testing.T) {
	ca := testutil.NewCA(t)
	dir := t.TempDir()
	testutil.SecretVolume(t, dir, 1, secretFiles(ca.Issue(t, time.Now().Add(time.Hour))))
	c, err := newCertificate(t.Context(), tlsIn(dir), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	running := map[string]int{}
	total, most := 0, 0
	release := make(chan struct{})
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		total++
		running[r.RemoteAddr]++
		most = max(most, running[r.RemoteAddr])
		mu.Unlock()
		<-release
	})}
	c.configure(srv, nil)
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	defer srv.Close()
	client := tlsClient(t, ca, true)
	var wg sync.WaitGroup
	const requests = http2Streams + 50
	for range requests {
		wg.Go(func() {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+ln.Addr().String(), nil)
			if err != nil {
				t.Error(err)
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			_ = resp.Body.Close()
		})
	}
	eventually(t, "every request is in progress, on more than one connection", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return total == requests
	})
	close(release)
	wg.Wait()
	if most > http2Streams {
		t.Errorf("%d requests at once on a connection, want at most %d", most, http2Streams)
	}
}
