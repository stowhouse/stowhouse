package upstream

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/netguard"
)

// testCA issues certificates for a test.
type testCA struct {
	t    *testing.T
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	ca := &testCA{t: t}
	ca.cert, ca.key = ca.issue("test CA", true)
	return ca
}

func (ca *testCA) issue(name string, isCA bool, hosts ...string) (*x509.Certificate, *ecdsa.PrivateKey) {
	ca.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		ca.t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		ca.t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: hosts,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	parent, signer := ca.cert, ca.key
	if isCA {
		tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.KeyUsage, tmpl.ExtKeyUsage = true, true, x509.KeyUsageCertSign, nil
		parent, signer = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		ca.t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		ca.t.Fatal(err)
	}
	return cert, key
}

func (ca *testCA) tlsCert(name string, hosts ...string) tls.Certificate {
	cert, key := ca.issue(name, false, hosts...)
	return tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key}
}

func certPEM(certs ...*x509.Certificate) []byte {
	var b []byte
	for _, c := range certs {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return b
}

// writeClient writes a client certificate and key named cn to the paths.
func (ca *testCA) writeClient(cn, certFile, keyFile string) {
	ca.t.Helper()
	cert, key := ca.issue(cn, false)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		ca.t.Fatal(err)
	}
	writeFile(ca.t, certFile, certPEM(cert))
	writeFile(ca.t, keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil { //nolint:gosec // Test path.
		t.Fatal(err)
	}
}

// tlsNet is a small internet behind an HTTP proxy: https hosts with
// certificates of one CA, all on port 443 as urlguard wants them, that
// record the client certificate each request came with, and a proxy that is
// the only way to them, since their names do not resolve.
type tlsNet struct {
	t     *testing.T
	ca    *testCA
	proxy *httptest.Server
	addrs map[string]string // host:443 -> address

	mu         sync.Mutex
	seen       []string // "host path cn proto"
	connects   []string // what the proxy was asked for
	proxyAuth  []string // Proxy-Authorization of each
	proxyCerts int      // client certificates the proxy was shown
	leaked     []string // hosts that got a Proxy-Authorization
	user, pass string   // the proxy's credentials; "": none
}

func newTLSNet(t *testing.T, tlsProxy bool, hosts map[string]http.HandlerFunc) *tlsNet {
	t.Helper()
	n := &tlsNet{t: t, ca: newTestCA(t), addrs: map[string]string{}}
	for host, h := range hosts {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cn := "-"
			if len(r.TLS.PeerCertificates) > 0 {
				cn = r.TLS.PeerCertificates[0].Subject.CommonName
			}
			n.mu.Lock()
			n.seen = append(n.seen, strings.Join([]string{host, r.URL.Path, cn, r.Proto}, " "))
			if r.Header.Get("Proxy-Authorization") != "" {
				n.leaked = append(n.leaked, host)
			}
			n.mu.Unlock()
			h(w, r)
		}))
		s.EnableHTTP2 = true
		// Every host asks for a certificate, so one offered to the wrong
		// host is seen.
		s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{n.ca.tlsCert(host, host)}, ClientAuth: tls.RequestClientCert}
		s.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
		s.StartTLS()
		t.Cleanup(s.Close)
		n.addrs[host+":443"] = s.Listener.Addr().String()
	}
	n.proxy = httptest.NewUnstartedServer(http.HandlerFunc(n.serveProxy))
	n.proxy.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	if tlsProxy {
		c := n.ca.tlsCert("proxy", "localhost")
		n.proxy.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{c}, ClientAuth: tls.RequestClientCert}
		n.proxy.StartTLS()
	} else {
		n.proxy.Start()
	}
	t.Cleanup(n.proxy.Close)
	return n
}

func (n *tlsNet) serveProxy(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	n.connects = append(n.connects, r.Method+" "+r.Host)
	n.proxyAuth = append(n.proxyAuth, r.Header.Get("Proxy-Authorization"))
	if r.TLS != nil {
		n.proxyCerts += len(r.TLS.PeerCertificates)
	}
	want := ""
	if n.user != "" {
		want = "Basic " + base64.StdEncoding.EncodeToString([]byte(n.user+":"+n.pass))
	}
	n.mu.Unlock()
	if want != "" && r.Header.Get("Proxy-Authorization") != want {
		w.Header().Set("Proxy-Authenticate", `Basic realm="p"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	if r.Method != http.MethodConnect {
		_, _ = io.WriteString(w, "plain "+r.URL.String()) //nolint:gosec // Test fixture server.
		return
	}
	addr, ok := n.addrs[r.Host]
	if !ok {
		http.Error(w, "no such host", http.StatusBadGateway)
		return
	}
	up, err := (&net.Dialer{}).DialContext(r.Context(), "tcp", addr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer up.Close()
	w.WriteHeader(http.StatusOK)
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	go func() { _, _ = io.Copy(up, buf); _ = up.(*net.TCPConn).CloseWrite() }()
	_, _ = io.Copy(conn, up)
}

// url is the proxy's URL, with the name its certificate has.
func (n *tlsNet) url() string {
	u, err := url.Parse(n.proxy.URL)
	if err != nil {
		n.t.Fatal(err)
	}
	if u.Scheme == "https" {
		u.Host = "localhost:" + u.Port()
	}
	return u.String()
}

func (n *tlsNet) requests() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.seen)
}

func (n *tlsNet) caFile() string {
	p := filepath.Join(n.t.TempDir(), "ca.pem")
	writeFile(n.t, p, certPEM(n.ca.cert))
	return p
}

// noProxy is a base transport that ignores the environment's proxy.
func noProxy() *http.Transport {
	t := Transport()
	t.Proxy = nil
	return t
}

type netClient struct {
	*Client
	clock *clock
	logs  *bytes.Buffer
	meta  *fakeMeta
}

// newNetClient is a Client on base with the network settings mutate makes.
func newNetClient(t *testing.T, base http.RoundTripper, env map[string]string, mutate func(*config.Upstream)) (*netClient, error) {
	t.Helper()
	f := newFixture(t, nil)
	cfg := testConfig()
	mutate(&cfg)
	nc := &netClient{clock: f.clock, logs: &bytes.Buffer{}, meta: f.meta}
	// The certificates are of today; the fixture's clock is not.
	nc.clock.Advance(time.Since(t0))
	c, err := New(Options{Repo: "npm", Config: cfg, Blobs: f.blobs, Meta: f.meta, HTTPClient: &http.Client{Transport: base},
		Now: f.clock.Now, Getenv: func(k string) string { return env[k] }, Logger: slog.New(slog.NewTextHandler(nc.logs, nil))})
	nc.Client = c
	return nc, err
}

func (c *netClient) get(t *testing.T, key, ref string) (string, error) {
	t.Helper()
	d, err := c.Document(t.Context(), DocumentRequest{Key: key, URL: ref})
	if err != nil {
		return "", err
	}
	return readAll(t, d.Body), nil
}

func (c *netClient) mustGet(t *testing.T, key, ref, want string) {
	t.Helper()
	if got, err := c.get(t, key, ref); err != nil || got != want {
		t.Fatalf("GET %s = %q, %v; want %q", ref, got, err, want)
	}
}

// TestNetworkScopes sends a repository's requests through an authenticated
// proxy to every kind of host it contacts, and checks what each was shown:
// the CA bundle covers all, the proxy credentials reach the proxy only and
// the client certificate the upstream's own origin only.
func TestNetworkScopes(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme+" proxy", func(t *testing.T) {
			n := newTLSNet(t, scheme == "https", map[string]http.HandlerFunc{
				"up.example": func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.URL.Path == "/moved":
						http.Redirect(w, r, "https://cdn.example/moved", http.StatusFound)
					case r.URL.Path == "/token" || r.Header.Get("Authorization") == "Bearer tok":
						_, _ = io.WriteString(w, "up")
					case r.URL.Path == "/private":
						w.Header().Set("WWW-Authenticate", `Bearer realm="https://auth.example/token",service="s",scope="repository:x:pull"`)
						w.WriteHeader(http.StatusUnauthorized)
					default:
						_, _ = io.WriteString(w, "up")
					}
				},
				"cdn.example":  serve("cdn"),
				"auth.example": serve(`{"token":"tok"}`),
			})
			n.user, n.pass = "robot", "s3cret-pw"
			dir := t.TempDir()
			cert, key := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
			n.ca.writeClient("client-1", cert, key)
			c, err := newNetClient(t, noProxy(), map[string]string{"PU": n.user, "PP": n.pass}, func(u *config.Upstream) {
				u.URL, u.ArtifactHosts, u.TokenRealmHosts = "https://up.example", []string{"cdn.example"}, []string{"auth.example"}
				u.ProxyURL, u.ProxyUsernameEnv, u.ProxyPasswordEnv = n.url(), "PU", "PP"
				u.CAFile, u.ClientCertFile, u.ClientKeyFile = n.caFile(), cert, key
			})
			if err != nil {
				t.Fatal(err)
			}
			c.mustGet(t, "a", "/plain", "up")
			for _, ref := range []string{"/moved", "https://cdn.example/file"} {
				req := artReq(t)
				req.URL, req.Key.Filename = ref, ref[strings.LastIndex(ref, "/")+1:]
				a, err := c.Artifact(t.Context(), req)
				if err != nil || readAll(t, a.Body) != "cdn" {
					t.Fatalf("%s: %v", ref, err)
				}
			}
			c.mustGet(t, "d", "/private", "up")

			want := []string{
				"up.example /plain client-1 HTTP/2.0", "up.example /moved client-1 HTTP/2.0", "cdn.example /moved - HTTP/2.0",
				"cdn.example /file - HTTP/2.0", "up.example /private client-1 HTTP/2.0", "auth.example /token - HTTP/2.0",
				"up.example /private client-1 HTTP/2.0",
			}
			if got := n.requests(); !slices.Equal(got, want) {
				t.Errorf("requests =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			n.mu.Lock()
			defer n.mu.Unlock()
			if len(n.leaked) > 0 {
				t.Errorf("proxy credentials reached %v", n.leaked)
			}
			if n.proxyCerts > 0 {
				t.Error("the client certificate was presented to the proxy")
			}
			// One connection per host: each transport pools its own.
			slices.Sort(n.connects)
			if want := []string{"CONNECT auth.example:443", "CONNECT cdn.example:443", "CONNECT up.example:443"}; !slices.Equal(n.connects, want) {
				t.Errorf("proxy was asked for %v, want %v", n.connects, want)
			}
		})
	}
}

// TestNetworkProxyDoesNotWidenHosts: what urlguard refuses is refused
// before the proxy hears of it.
func TestNetworkProxyDoesNotWidenHosts(t *testing.T) {
	n := newTLSNet(t, false, map[string]http.HandlerFunc{
		"up.example": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://169.254.169.254/latest", http.StatusFound)
		},
	})
	c, err := newNetClient(t, noProxy(), nil, func(u *config.Upstream) {
		u.URL, u.ProxyURL, u.CAFile = "https://up.example", n.url(), n.caFile()
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"/redirect", "https://other.example/x", "https://169.254.169.254/latest"} {
		if _, err := c.get(t, ref, ref); !errors.Is(err, ErrURLRefused) {
			t.Errorf("%s: err = %v, want ErrURLRefused", ref, err)
		}
	}
	if want := []string{"CONNECT up.example:443"}; !slices.Equal(n.connects, want) {
		t.Errorf("proxy was asked for %v, want %v", n.connects, want)
	}
}

// TestNetworkGuardedBase: a guarded transport, a runtime repository's,
// exempts only the proxy it was built with, so a proxy_url that got past
// the configuration's refusal cannot reach an internal address.
func TestNetworkGuardedBase(t *testing.T) {
	n := newTLSNet(t, false, nil)
	c, err := newNetClient(t, netguard.Transport(noProxy()), nil, func(u *config.Upstream) {
		u.URL, u.ProxyURL = "https://up.example", n.url()
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.get(t, "x", "/x"); !errors.Is(err, ErrUnavailable) || len(n.connects) > 0 {
		t.Errorf("err = %v, proxy asked for %v; want the dial refused", err, n.connects)
	}
	// The environment's proxy stays exempt, with a CA bundle too.
	env := noProxy()
	p, err := url.Parse(n.url())
	if err != nil {
		t.Fatal(err)
	}
	env.Proxy = http.ProxyURL(p)
	c, err = newNetClient(t, netguard.Transport(env), nil, func(u *config.Upstream) { u.URL, u.CAFile = "https://up.example", n.caFile() })
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.get(t, "x", "/x")
	if len(n.connects) != 1 {
		t.Errorf("the environment's proxy was asked for %v, want one CONNECT", n.connects)
	}
}

// TestNetworkProxyPrecedence: proxy_url wins over the proxy the base
// transport (the environment) chooses, and over its choice of none.
func TestNetworkProxyPrecedence(t *testing.T) {
	n := newTLSNet(t, false, nil)
	other := newTLSNet(t, false, nil)
	for name, choose := range map[string]func(*http.Request) (*url.URL, error){
		"HTTPS_PROXY": func(*http.Request) (*url.URL, error) { return url.Parse(other.url()) },
		"NO_PROXY":    func(*http.Request) (*url.URL, error) { return nil, nil },
	} {
		base := noProxy()
		base.Proxy = choose
		c, err := newNetClient(t, base, nil, func(u *config.Upstream) { u.URL, u.ProxyURL = "http://plain.example", n.url() })
		if err != nil {
			t.Fatal(err)
		}
		c.mustGet(t, name, "/x", "plain http://plain.example/x")
	}
	if len(other.connects) > 0 {
		t.Errorf("the environment's proxy was asked for %v", other.connects)
	}
}

// TestNetworkProxyRefusesCredentials: a proxy that refuses the credentials
// makes the upstream unavailable, and no error or log line shows them.
func TestNetworkProxyRefusesCredentials(t *testing.T) {
	n := newTLSNet(t, false, map[string]http.HandlerFunc{"up.example": serve("up")})
	n.user, n.pass = "robot", "right"
	const wrong = "wr0ng-pw"
	for _, up := range []string{"https://up.example", "http://plain.example"} {
		c, err := newNetClient(t, noProxy(), map[string]string{"PU": "robot", "PP": wrong}, func(u *config.Upstream) {
			u.URL, u.ProxyURL, u.ProxyUsernameEnv, u.ProxyPasswordEnv, u.CAFile = up, n.url(), "PU", "PP", n.caFile()
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.get(t, "x", "/x")
		if err == nil || errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: err = %v", up, err)
		}
		for _, s := range []string{wrong, base64.StdEncoding.EncodeToString([]byte("robot:" + wrong))} {
			if strings.Contains(err.Error()+c.logs.String(), s) {
				t.Errorf("%s: the password shows in %v\n%s", up, err, c.logs)
			}
		}
		if len(c.meta.docs) > 0 {
			t.Errorf("%s: the refusal was cached: %+v", up, c.meta.docs)
		}
	}
}

// TestNetworkCAFile: without the bundle the upstream is not trusted, with
// it it is, beside the roots that were trusted before.
func TestNetworkCAFile(t *testing.T) {
	n := newTLSNet(t, false, map[string]http.HandlerFunc{"up.example": serve("up")})
	otherCA := newTestCA(t)
	otherFile := filepath.Join(t.TempDir(), "other.pem")
	writeFile(t, otherFile, certPEM(otherCA.cert))
	c, err := newNetClient(t, noProxy(), nil, func(u *config.Upstream) {
		u.URL, u.ProxyURL, u.CAFile = "https://up.example", n.url(), otherFile
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.get(t, "x", "/x"); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("another CA's bundle: err = %v", err)
	}
	base := noProxy()
	base.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: x509.NewCertPool()}
	base.TLSClientConfig.RootCAs.AddCert(n.ca.cert)
	c, err = newNetClient(t, base, nil, func(u *config.Upstream) {
		u.URL, u.ProxyURL, u.CAFile = "https://up.example", n.url(), otherFile
	})
	if err != nil {
		t.Fatal(err)
	}
	c.mustGet(t, "x", "/x", "up")
}

// TestNetworkRotation: renewed files are used without a restart, and files
// that cannot be used leave the last good ones in force, with one warning.
func TestNetworkRotation(t *testing.T) {
	n := newTLSNet(t, false, map[string]http.HandlerFunc{"up.example": serve("up")})
	dir := t.TempDir()
	ca, cert, key := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	writeFile(t, ca, certPEM(n.ca.cert))
	n.ca.writeClient("client-1", cert, key)
	c, err := newNetClient(t, noProxy(), nil, func(u *config.Upstream) {
		u.URL, u.ProxyURL, u.CAFile, u.ClientCertFile, u.ClientKeyFile = "https://up.example", n.url(), ca, cert, key
	})
	if err != nil {
		t.Fatal(err)
	}
	i := 0
	expect := func(what, cn string) {
		t.Helper()
		i++
		c.mustGet(t, fmt.Sprint(i), "/"+fmt.Sprint(i), "up")
		if seen := n.requests(); !strings.Contains(seen[len(seen)-1], " "+cn+" ") {
			t.Errorf("%s: request was %q, want certificate %s", what, seen[len(seen)-1], cn)
		}
	}
	expect("start", "client-1")

	oldCert, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	n.ca.writeClient("client-2", cert, key)
	expect("within the reload interval", "client-1")
	newCert, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, cert, oldCert) // half of the pair is replaced
	for range 3 {
		c.clock.Advance(networkReload)
		expect("a certificate without its key", "client-1")
	}
	if got := strings.Count(c.logs.String(), "level=WARN"); got != 1 {
		t.Errorf("%d warnings, want 1:\n%s", got, c.logs)
	}
	writeFile(t, cert, newCert)
	c.clock.Advance(networkReload)
	expect("renewed", "client-2")

	if err := os.Remove(ca); err != nil {
		t.Fatal(err)
	}
	c.clock.Advance(networkReload)
	expect("a missing bundle", "client-2")
	if strings.Contains(c.logs.String(), "PRIVATE KEY") {
		t.Errorf("a key is logged:\n%s", c.logs)
	}
}

func TestNetworkConfigErrors(t *testing.T) {
	ca := newTestCA(t)
	dir := t.TempDir()
	path := func(n string) string { return filepath.Join(dir, n) }
	writeFile(t, path("ca.pem"), certPEM(ca.cert))
	writeFile(t, path("junk.pem"), []byte("junk"))
	writeFile(t, path("big.pem"), make([]byte, maxNetworkFile+1))
	ca.writeClient("a", path("a.pem"), path("a.key"))
	ca.writeClient("b", path("b.pem"), path("b.key"))
	env := map[string]string{"PU": "u", "PP": "p", "COLON": "a:b"}
	for name, tc := range map[string]struct {
		mutate func(*config.Upstream)
		want   string
		files  bool // CheckNetworkFiles fails too
	}{
		"missing CA": {func(u *config.Upstream) { u.CAFile = path("none.pem") }, "ca_file", true},
		"junk CA":    {func(u *config.Upstream) { u.CAFile = path("junk.pem") }, "no PEM certificate", true},
		"large CA":   {func(u *config.Upstream) { u.CAFile = path("big.pem") }, "larger than", true},
		"mismatched pair": {func(u *config.Upstream) { u.ClientCertFile, u.ClientKeyFile = path("a.pem"), path("b.key") },
			"does not match", true},
		"unset password": {func(u *config.Upstream) {
			u.ProxyURL, u.ProxyUsernameEnv, u.ProxyPasswordEnv = "http://p.example:3128", "PU", "NONE"
		},
			"NONE, which should hold the proxy password, is unset", false},
		"username with a colon": {func(u *config.Upstream) {
			u.ProxyURL, u.ProxyUsernameEnv, u.ProxyPasswordEnv = "http://p.example:3128", "COLON", "PP"
		},
			"COLON", false},
		"socks proxy": {func(u *config.Upstream) { u.ProxyURL = "socks5://p.example:1080" }, "http or https", false},
	} {
		t.Run(name, func(t *testing.T) {
			var cfg config.Upstream
			for _, offline := range []bool{false, true} {
				_, err := newNetClient(t, noProxy(), env, func(u *config.Upstream) {
					u.URL, u.Offline = "https://up.example", offline
					tc.mutate(u)
					cfg = *u
				})
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("offline %t: err = %v, want %q", offline, err, tc.want)
				}
			}
			if err := CheckNetworkFiles(cfg); (err != nil) != tc.files {
				t.Errorf("CheckNetworkFiles = %v", err)
			}
		})
	}
	if _, err := newNetClient(t, &hostMux{}, nil, func(u *config.Upstream) { u.URL, u.CAFile = "https://up.example", path("ca.pem") }); err == nil {
		t.Error("a transport that cannot take the settings was accepted")
	}
}

// TestKeepFromProxyHostName: a proxy name net/http would spell differently
// is refused rather than spoken to without TLS.
func TestKeepFromProxyHostName(t *testing.T) {
	tr := noProxy()
	tr.Proxy = func(*http.Request) (*url.URL, error) { return url.Parse("https://próxy.example") }
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	keepFromProxy(tr)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://up.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if u, err := tr.Proxy(req); err == nil {
		t.Errorf("Proxy = %v, want an error", u)
	}
}
