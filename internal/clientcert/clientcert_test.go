package clientcert_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/clientcert"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// clock is a time that tests move.
type clock struct{ at atomic.Int64 }

func newClock() *clock {
	c := &clock{}
	c.at.Store(time.Now().UnixNano())
	return c
}
func (c *clock) now() time.Time          { return time.Unix(0, c.at.Load()) }
func (c *clock) advance(d time.Duration) { c.at.Add(int64(d)) }

type fixture struct {
	t        *testing.T
	dir      string
	cfg      config.ClientAuth
	clock    *clock
	a        *clientcert.Authority
	outcomes []string
}

func (f *fixture) ObserveClientCAReload(outcome string) { f.outcomes = append(f.outcomes, outcome) }

// newFixture starts an Authority that trusts cas, with the lists crls if not
// nil.
func newFixture(t *testing.T, mode string, crls []byte, cas ...*testutil.ClientCA) *fixture {
	t.Helper()
	f := &fixture{t: t, dir: t.TempDir(), clock: newClock()}
	f.cfg = config.ClientAuth{Mode: mode, CAFile: filepath.Join(f.dir, "ca.pem")}
	f.writeCAs(cas...)
	if crls != nil {
		f.cfg.CRLFile = filepath.Join(f.dir, "crl.pem")
		f.write(f.cfg.CRLFile, crls)
	}
	a, err := clientcert.New(clientcert.Options{Config: f.cfg, Now: f.clock.now})
	if err != nil {
		t.Fatal(err)
	}
	a.Observe(f)
	f.a = a
	return f
}

func (f *fixture) write(path string, data []byte) {
	f.t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) writeCAs(cas ...*testutil.ClientCA) {
	var b []byte
	for _, ca := range cas {
		b = append(b, ca.PEM()...)
	}
	f.write(f.cfg.CAFile, b)
}

// presented parses what a client with c sends.
func presented(t *testing.T, c tls.Certificate) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	for _, der := range c.Certificate {
		x, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, x)
	}
	return out
}

func (f *fixture) verify(c tls.Certificate) (*clientcert.Certificate, error) {
	f.t.Helper()
	return f.a.VerifyChain(presented(f.t, c))
}

// refused fails the test unless c is refused with a reason that has want.
func (f *fixture) refused(c tls.Certificate, want string) {
	f.t.Helper()
	_, err := f.verify(c)
	if !errors.Is(err, clientcert.ErrRefused) || !strings.Contains(err.Error(), want) {
		f.t.Fatalf("Verify = %v, want a refusal with %q", err, want)
	}
}

func (f *fixture) accepted(c tls.Certificate) *clientcert.Certificate {
	f.t.Helper()
	got, err := f.verify(c)
	if err != nil {
		f.t.Fatalf("Verify = %v, want the certificate accepted", err)
	}
	return got
}

func TestVerifyAccepts(t *testing.T) {
	root := testutil.NewClientCA(t, "root")
	sub := root.Intermediate(t, "issuing")
	f := newFixture(t, config.ClientAuthRequest, nil, root)

	direct := f.accepted(root.Issue(t, testutil.ClientCert{CommonName: "ci"}))
	if direct.SHA256 != clientcert.Fingerprint(direct.Leaf) || len(direct.SHA256) != 64 {
		t.Errorf("SHA256 = %q", direct.SHA256)
	}
	if d := direct.Describe(); !strings.Contains(d, `subject="CN=ci"`) || !strings.Contains(d, "serial=") || !strings.Contains(d, "sha256="+direct.SHA256) {
		t.Errorf("Describe = %q", d)
	}
	via := f.accepted(sub.Issue(t, testutil.ClientCert{CommonName: "pod"}))
	if len(via.Chains) != 1 || len(via.Chains[0]) != 3 {
		t.Errorf("chains = %d certificates, want leaf, intermediate, root", len(via.Chains[0]))
	}
	// A certificate without the extended key usage extension is for every
	// use, as RFC 5280 has it.
	f.accepted(root.Issue(t, testutil.ClientCert{CommonName: "any", ExtKeyUsage: []x509.ExtKeyUsage{}}))

	if _, err := f.a.VerifyChain(nil); !errors.Is(err, clientcert.ErrNoCertificate) {
		t.Errorf("no certificate: %v", err)
	}
	if _, err := f.a.Verify(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)); !errors.Is(err, clientcert.ErrNoCertificate) {
		t.Errorf("a request without TLS: %v", err)
	}
}

func TestVerifyRefuses(t *testing.T) {
	root := testutil.NewClientCA(t, "root")
	other := testutil.NewClientCA(t, "root") // The same name, another key.
	sub := root.Intermediate(t, "issuing")
	f := newFixture(t, config.ClientAuthRequest, nil, root)
	now := f.clock.now()

	f.refused(other.Issue(t, testutil.ClientCert{CommonName: "ci"}), "certificate signed by unknown authority")
	f.refused(root.Issue(t, testutil.ClientCert{CommonName: "ci", NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(-time.Hour)}), "expired")
	f.refused(root.Issue(t, testutil.ClientCert{CommonName: "ci", NotBefore: now.Add(time.Hour), NotAfter: now.Add(2 * time.Hour)}), "not yet valid")
	f.refused(root.Issue(t, testutil.ClientCert{CommonName: "web", ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}), "incompatible key usage")
	f.refused(root.Issue(t, testutil.ClientCert{CommonName: "rogue ca", CA: true}), "certificate authority's own")

	// An intermediate the client does not present is not known.
	c := sub.Issue(t, testutil.ClientCert{CommonName: "pod"})
	c.Certificate = c.Certificate[:1]
	f.refused(c, "unknown authority")

	// A certificate a leaf signed, which is no authority.
	leaf := root.Issue(t, testutil.ClientCert{CommonName: "ci"})
	forged := forge(t, leaf, "admin")
	f.refused(forged, "")
}

// forge returns a certificate for cn that the holder of parent, a client
// certificate, signed with its key, followed by parent.
func forge(t *testing.T, parent tls.Certificate, cn string) tls.Certificate {
	t.Helper()
	ca := testutil.NewClientCA(t, "x")
	c := ca.Issue(t, testutil.ClientCert{CommonName: cn})
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent.Leaf, c.Leaf.PublicKey, parent.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, parent.Certificate[0]}, PrivateKey: c.PrivateKey}
}

// A certificate that was verified stops counting when it expires, though
// the answer was kept.
func TestVerifyAgainWhenExpired(t *testing.T) {
	root := testutil.NewClientCA(t, "root")
	f := newFixture(t, config.ClientAuthRequest, nil, root)
	now := f.clock.now()
	short := root.Issue(t, testutil.ClientCert{CommonName: "ci", NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute)})
	long := root.Issue(t, testutil.ClientCert{CommonName: "ci", NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute)})
	first := f.accepted(short)
	if again := f.accepted(short); again != first {
		t.Error("the second check verified again within the time the answer is kept")
	}
	f.accepted(long)
	f.clock.advance(2 * time.Minute)
	f.refused(short, "expired")
	f.accepted(long)
	f.clock.advance(clientcert.CacheTTL)
	f.accepted(long)
	f.clock.advance(time.Hour)
	f.refused(long, "expired")
}

func TestRevocationLists(t *testing.T) {
	root := testutil.NewClientCA(t, "root")
	sub := root.Intermediate(t, "issuing")
	impostor := testutil.NewClientCA(t, "root")
	good := root.Issue(t, testutil.ClientCert{CommonName: "good"})
	bad := root.Issue(t, testutil.ClientCert{CommonName: "bad"})
	pod := sub.Issue(t, testutil.ClientCert{CommonName: "pod"})
	now := time.Now()
	current := func(ca *testutil.ClientCA, serials ...*big.Int) []byte {
		return ca.CRL(t, now.Add(-time.Hour), now.Add(time.Hour), serials...)
	}

	t.Run("revoked", func(t *testing.T) {
		f := newFixture(t, config.ClientAuthRequest, current(root, bad.Leaf.SerialNumber), root)
		f.accepted(good)
		f.refused(bad, "is revoked")
	})
	t.Run("every authority of the chain needs a list", func(t *testing.T) {
		f := newFixture(t, config.ClientAuthRequest, current(root), root)
		f.refused(pod, `no revocation list signed by "CN=issuing,O=Example"`)
		f.write(f.cfg.CRLFile, append(current(root), current(sub)...))
		if changed, err := f.a.Reload(context.Background()); err != nil || !changed {
			t.Fatalf("Reload = %t, %v", changed, err)
		}
		f.accepted(pod)
	})
	t.Run("a revoked intermediate takes its certificates with it", func(t *testing.T) {
		f := newFixture(t, config.ClientAuthRequest, append(current(root, sub.Cert.SerialNumber), current(sub)...), root)
		f.refused(pod, "is revoked")
		f.accepted(good)
	})
	t.Run("a list of another authority with the same name says nothing", func(t *testing.T) {
		f := newFixture(t, config.ClientAuthRequest, current(impostor), root)
		f.refused(good, "no revocation list signed by")
		// Nor does it revoke.
		f.write(f.cfg.CRLFile, append(current(impostor, good.Leaf.SerialNumber), current(root)...))
		if _, err := f.a.Reload(context.Background()); err != nil {
			t.Fatal(err)
		}
		f.accepted(good)
	})
	t.Run("past its next update", func(t *testing.T) {
		f := newFixture(t, config.ClientAuthRequest, root.CRL(t, now.Add(-time.Hour), now.Add(time.Minute)), root)
		f.accepted(good)
		// The answer is not kept past the list's next update.
		f.clock.advance(2 * time.Minute)
		f.refused(good, "past its next update")
	})
	t.Run("not valid yet", func(t *testing.T) {
		f := newFixture(t, config.ClientAuthRequest, root.CRL(t, now.Add(time.Hour), now.Add(2*time.Hour)), root)
		f.refused(good, "past its next update, or not valid yet")
	})
	t.Run("on any current list", func(t *testing.T) {
		f := newFixture(t, config.ClientAuthRequest, append(current(root), current(root, bad.Leaf.SerialNumber)...), root)
		f.refused(bad, "is revoked")
	})
}

// A list that speaks for a part of the certificates only must not be read as
// one that clears the others.
func TestPartialRevocationListRefused(t *testing.T) {
	root := testutil.NewClientCA(t, "root")
	now := time.Now()
	for name, ext := range map[string]pkix.Extension{
		"issuing distribution point": {Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: []byte{0x30, 0x00}},
		"delta":                      {Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: []byte{0x02, 0x01, 0x01}},
		"unknown critical":           {Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{0x05, 0x00}},
	} {
		t.Run(name, func(t *testing.T) {
			tmpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour), ExtraExtensions: []pkix.Extension{ext}}
			der, err := x509.CreateRevocationList(rand.Reader, tmpl, root.Cert, root.Signer())
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			cfg := config.ClientAuth{Mode: config.ClientAuthRequest, CAFile: filepath.Join(dir, "ca.pem"), CRLFile: filepath.Join(dir, "crl.pem")}
			if err := os.WriteFile(cfg.CAFile, root.PEM(), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfg.CRLFile, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := clientcert.New(clientcert.Options{Config: cfg}); err == nil || !strings.Contains(err.Error(), "crl_file") {
				t.Fatalf("New = %v, want the list refused", err)
			}
		})
	}
}

func TestNewRefusesUnusableFiles(t *testing.T) {
	root := testutil.NewClientCA(t, "root")
	leaf := root.Issue(t, testutil.ClientCert{CommonName: "ci"})
	whole := root.PEM()
	for name, tc := range map[string]struct {
		ca   []byte
		want string
	}{
		"empty":            {nil, "holds no certificate"},
		"not PEM":          {[]byte("hello"), "holds no PEM block"},
		"cut short":        {whole[:len(whole)-40], "cut short"},
		"a key":            {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}), `only "CERTIFICATE" blocks`},
		"not an authority": {pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]}), "not a certificate authority's"},
		"broken":           {pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}), "certificate 1"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := config.ClientAuth{Mode: config.ClientAuthRequire, CAFile: filepath.Join(t.TempDir(), "ca.pem")}
			if err := os.WriteFile(cfg.CAFile, tc.ca, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := clientcert.New(clientcert.Options{Config: cfg}); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New = %v, want %q", err, tc.want)
			}
		})
	}
	if _, err := clientcert.New(clientcert.Options{Config: config.ClientAuth{Mode: config.ClientAuthRequire, CAFile: filepath.Join(t.TempDir(), "none")}}); err == nil {
		t.Error("a missing ca_file was accepted")
	}
	if _, err := clientcert.New(clientcert.Options{Config: config.ClientAuth{Mode: config.ClientAuthOff}}); err == nil {
		t.Error("mode off made an Authority")
	}
}

// The files are read again: an authority taken out stops counting at once,
// for a certificate verified before too, and files that cannot be used
// change nothing.
func TestReload(t *testing.T) {
	old, renewed := testutil.NewClientCA(t, "old"), testutil.NewClientCA(t, "new")
	f := newFixture(t, config.ClientAuthRequest, nil, old)
	a, b := old.Issue(t, testutil.ClientCert{CommonName: "a"}), renewed.Issue(t, testutil.ClientCert{CommonName: "b"})
	ctx := context.Background()
	f.accepted(a)
	f.refused(b, "unknown authority")
	if changed, err := f.a.Reload(ctx); changed || err != nil {
		t.Fatalf("Reload of unchanged files = %t, %v", changed, err)
	}

	f.writeCAs(old, renewed)
	if changed, err := f.a.Reload(ctx); !changed || err != nil {
		t.Fatalf("Reload = %t, %v", changed, err)
	}
	f.accepted(a)
	f.accepted(b)

	f.write(f.cfg.CAFile, []byte("-----BEGIN CERTIFICATE-----\nMIIB"))
	if changed, err := f.a.Reload(ctx); changed || err == nil {
		t.Fatalf("Reload of a file cut short = %t, %v", changed, err)
	}
	f.accepted(a)
	f.accepted(b)

	f.writeCAs(renewed)
	if changed, err := f.a.Reload(ctx); !changed || err != nil {
		t.Fatalf("Reload = %t, %v", changed, err)
	}
	f.refused(a, "unknown authority")
	f.accepted(b)
	if want := []string{"ok", "error", "ok"}; strings.Join(f.outcomes, ",") != strings.Join(want, ",") {
		t.Errorf("observed %v, want %v", f.outcomes, want)
	}
}

// serve starts an HTTPS server that asks for client certificates as f's
// Authority has it, and answers with the verified certificate's common name,
// "none" without one, or "refused: ..." for one that does not verify now.
func (f *fixture) serve() (*httptest.Server, *testutil.CA) {
	f.t.Helper()
	serverCA := testutil.NewCA(f.t)
	certPEM, keyPEM := serverCA.Issue(f.t, time.Now().Add(time.Hour))
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		f.t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := f.a.Verify(r)
		switch {
		case errors.Is(err, clientcert.ErrNoCertificate):
			_, _ = w.Write([]byte("none"))
		case err != nil:
			_, _ = w.Write([]byte("refused: " + err.Error())) //nolint:gosec // Plain text for the test.
		default:
			_, _ = w.Write([]byte(c.Leaf.Subject.CommonName)) //nolint:gosec // Plain text for the test.
		}
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	f.a.Configure(srv.TLS)
	srv.StartTLS()
	f.t.Cleanup(srv.Close)
	return srv, serverCA
}

// get asks url over a new connection, presenting c if it is not nil.
//
//nolint:unparam // session is for one test.
func get(t *testing.T, url string, roots *x509.CertPool, c *tls.Certificate, session tls.ClientSessionCache) (string, error) {
	t.Helper()
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, ClientSessionCache: session}
	if c != nil {
		// Whatever authorities the server names: a client that has one
		// certificate sends it.
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return c, nil }
	}
	tr := &http.Transport{TLSClientConfig: cfg}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 1024)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return b.String(), nil
}

func TestHandshakeRequestAndRequire(t *testing.T) {
	root, other := testutil.NewClientCA(t, "root"), testutil.NewClientCA(t, "other")
	good := root.Issue(t, testutil.ClientCert{CommonName: "ci"})
	wrong := other.Issue(t, testutil.ClientCert{CommonName: "ci"})
	web := root.Issue(t, testutil.ClientCert{CommonName: "web", ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})

	t.Run("request", func(t *testing.T) {
		srv, ca := newFixture(t, config.ClientAuthRequest, nil, root).serve()
		if got, err := get(t, srv.URL, ca.Pool(), nil, nil); err != nil || got != "none" {
			t.Errorf("without a certificate: %q, %v", got, err)
		}
		if got, err := get(t, srv.URL, ca.Pool(), &good, nil); err != nil || got != "ci" {
			t.Errorf("with a certificate: %q, %v", got, err)
		}
		// One that is presented must verify.
		if got, err := get(t, srv.URL, ca.Pool(), &wrong, nil); err == nil {
			t.Errorf("a certificate of another authority got %q", got)
		}
		if got, err := get(t, srv.URL, ca.Pool(), &web, nil); err == nil {
			t.Errorf("a server certificate got %q", got)
		}
	})
	t.Run("require", func(t *testing.T) {
		srv, ca := newFixture(t, config.ClientAuthRequire, nil, root).serve()
		if got, err := get(t, srv.URL, ca.Pool(), nil, nil); err == nil {
			t.Errorf("without a certificate: %q", got)
		}
		if got, err := get(t, srv.URL, ca.Pool(), &good, nil); err != nil || got != "ci" {
			t.Errorf("with a certificate: %q, %v", got, err)
		}
		if got, err := get(t, srv.URL, ca.Pool(), &wrong, nil); err == nil {
			t.Errorf("a certificate of another authority got %q", got)
		}
	})
}

// A new handshake takes the authorities as the files have them now, and a
// session resumed from before does not bring a certificate back that they no
// longer accept.
func TestHandshakeAfterReload(t *testing.T) {
	old, renewed := testutil.NewClientCA(t, "old"), testutil.NewClientCA(t, "new")
	f := newFixture(t, config.ClientAuthRequest, nil, old)
	srv, ca := f.serve()
	a, b := old.Issue(t, testutil.ClientCert{CommonName: "a"}), renewed.Issue(t, testutil.ClientCert{CommonName: "b"})
	sessions := tls.NewLRUClientSessionCache(4)

	if got, err := get(t, srv.URL, ca.Pool(), &a, sessions); err != nil || got != "a" {
		t.Fatalf("before: %q, %v", got, err)
	}
	if got, err := get(t, srv.URL, ca.Pool(), &b, nil); err == nil {
		t.Fatalf("a certificate of an authority not yet in the file got %q", got)
	}
	f.writeCAs(renewed)
	if changed, err := f.a.Reload(context.Background()); !changed || err != nil {
		t.Fatalf("Reload = %t, %v", changed, err)
	}
	if got, err := get(t, srv.URL, ca.Pool(), &b, nil); err != nil || got != "b" {
		t.Errorf("after: %q, %v", got, err)
	}
	// With the session of before: either the handshake fails, or the
	// request is refused when it is verified.
	if got, err := get(t, srv.URL, ca.Pool(), &a, sessions); err == nil && !strings.HasPrefix(got, "refused: ") {
		t.Errorf("the certificate of the authority taken out got %q", got)
	}
}

func TestMatcher(t *testing.T) {
	root := testutil.NewClientCA(t, "root")
	sub := root.Intermediate(t, "issuing")
	other := testutil.NewClientCA(t, "other")
	f := newFixture(t, config.ClientAuthRequest, nil, root, other)
	pod := f.accepted(sub.Issue(t, testutil.ClientCert{CommonName: "pod-1", DNS: []string{"a.internal", "pod.build.example.com"},
		URIs: []string{"spiffe://example.org/ns/dev/sa/x", "spiffe://example.org/ns/build/sa/ci"}, Emails: []string{"ci@example.com"}}))
	stranger := f.accepted(other.Issue(t, testutil.ClientCert{CommonName: "pod-1", URIs: []string{"spiffe://example.org/ns/build/sa/ci"}}))

	for name, tc := range map[string]struct {
		m    config.CertificateMatch
		cert *clientcert.Certificate
		want bool
	}{
		"empty matches all":        {config.CertificateMatch{}, pod, true},
		"uri":                      {config.CertificateMatch{URI: []string{"spiffe://example.org/ns/build/sa/*"}}, pod, true},
		"uri one segment":          {config.CertificateMatch{URI: []string{"spiffe://example.org/ns/*"}}, pod, false},
		"uri other domain":         {config.CertificateMatch{URI: []string{"spiffe://example.com/**"}}, pod, false},
		"dns":                      {config.CertificateMatch{DNS: []string{"*.build.example.com"}}, pod, true},
		"dns suffix only":          {config.CertificateMatch{DNS: []string{"build.example.com"}}, pod, false},
		"email":                    {config.CertificateMatch{Email: []string{"*@example.com"}}, pod, true},
		"common name":              {config.CertificateMatch{CommonName: []string{"pod-*"}}, pod, true},
		"common name other":        {config.CertificateMatch{CommonName: []string{"job-*"}}, pod, false},
		"all must hold":            {config.CertificateMatch{CommonName: []string{"pod-*"}, Email: []string{"*@example.org"}}, pod, false},
		"no name of the kind":      {config.CertificateMatch{Email: []string{"**"}}, stranger, false},
		"issuer key, intermediate": {config.CertificateMatch{IssuerSPKISHA256: []string{sub.SPKISHA256()}}, pod, true},
		"issuer key, root":         {config.CertificateMatch{IssuerSPKISHA256: []string{root.SPKISHA256()}}, pod, true},
		"issuer key, other":        {config.CertificateMatch{IssuerSPKISHA256: []string{root.SPKISHA256()}, URI: []string{"**"}}, stranger, false},
		"issuer key, not hex":      {config.CertificateMatch{IssuerSPKISHA256: []string{"zz"}}, pod, false},
		"issuer subject":           {config.CertificateMatch{IssuerSubject: []string{"CN=issuing,O=Example"}}, pod, true},
		"issuer subject, root":     {config.CertificateMatch{IssuerSubject: []string{"CN=root,O=Example"}}, pod, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := clientcert.NewMatcher(tc.m).Match(tc.cert); got != tc.want {
				t.Errorf("Match = %t, want %t", got, tc.want)
			}
		})
	}
	// The leaf's own key is no issuer.
	own := sub.Issue(t, testutil.ClientCert{CommonName: "self"})
	self := f.accepted(own)
	sum := testutil.SPKISHA256(self.Leaf)
	if clientcert.NewMatcher(config.CertificateMatch{IssuerSPKISHA256: []string{sum}}).Match(self) {
		t.Error("a certificate's own key counted as its issuer's")
	}

	m := clientcert.NewMatcher(config.CertificateMatch{URI: []string{"spiffe://example.org/ns/build/**"}})
	if got := m.Name(pod, config.CertNameURI); got != "spiffe://example.org/ns/build/sa/ci" {
		t.Errorf("Name(uri) = %q, want the alternative name that matches", got)
	}
	if got := m.Name(pod, config.CertNameCommonName); got != "pod-1" {
		t.Errorf("Name(common_name) = %q", got)
	}
}
