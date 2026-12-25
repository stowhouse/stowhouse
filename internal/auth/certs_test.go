package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/clientcert"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// certEnv is an Authenticator with rules for client certificates of ca.
type certEnv struct {
	t     *testing.T
	a     *Authenticator
	ca    *testutil.ClientCA
	obs   *certObserver
	logs  *syncLog
	clock *fakeClock

	mu   sync.Mutex
	uses []CertificateUse
}

type certObserver struct {
	*recordingObserver
	mu      sync.Mutex
	results map[string]int
}

func (o *certObserver) ObserveClientCertificate(result string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.results[result]++
}

func (o *certObserver) count(result string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.results[result]
}

var testCertRules = []config.CertificateRule{
	{Name: "admins", Match: config.CertificateMatch{URI: []string{"spiffe://example.org/ns/ops/sa/admin"}},
		Repositories: []string{"*"}, Scopes: []string{"admin"}},
	{Name: "build", Match: config.CertificateMatch{URI: []string{"spiffe://example.org/ns/build/sa/*"}},
		Repositories: []string{"npm"}, Scopes: []string{"read", "write"}, Paths: []string{"@acme/*"}},
	{Name: "office", Match: config.CertificateMatch{CommonName: []string{"reader-*"}, DNS: []string{"*.office.example.com"}},
		Principal: config.CertNameCommonName, Repositories: []string{"pypi"}, Scopes: []string{"read"}, AllowedCIDRs: []string{"10.0.0.0/8"}},
}

func newCertEnv(t *testing.T, anonymous bool, rules []config.CertificateRule) *certEnv {
	t.Helper()
	e := &certEnv{t: t, ca: testutil.NewClientCA(t, "clients"), logs: &syncLog{}, clock: newClock(),
		obs: &certObserver{recordingObserver: newObserver(), results: map[string]int{}}}
	e.clock.t = time.Now()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, e.ca.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	authority, err := clientcert.New(clientcert.Options{Config: config.ClientAuth{Mode: config.ClientAuthRequest, CAFile: caFile}, Now: e.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(t, anonymous, "")
	cfg.Auth.ClientCertificates = rules
	e.a, err = New(Options{Config: cfg, Observer: e.obs, Now: e.clock.Now, Logger: slog.New(slog.NewTextHandler(e.logs, nil)),
		ClientCertificates: authority, OnCertificate: func(_ context.Context, use CertificateUse) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.uses = append(e.uses, use)
		}})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *certEnv) used() []CertificateUse {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]CertificateUse(nil), e.uses...)
}

// request is a request on a connection whose client presented c, from
// remote ("" for a loopback address), with token if not "".
func certRequest(t *testing.T, method string, c *tls.Certificate, remote, token string) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, "/x", nil)
	r.TLS = &tls.ConnectionState{}
	if c != nil {
		for _, der := range c.Certificate {
			x, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			r.TLS.PeerCertificates = append(r.TLS.PeerCertificates, x)
		}
	}
	if remote != "" {
		r.RemoteAddr = remote
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

// read asks the guard of repo and returns the status and the principal the
// handler saw.
func (e *certEnv) read(repo string, r *http.Request) (status int, principal string) {
	e.t.Helper()
	h := e.a.Middleware(repo, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal = Principal(r.Context())
		_, _ = io.WriteString(w, "ok")
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Code, principal
}

func spiffe(t *testing.T, ca *testutil.ClientCA, id string) tls.Certificate {
	t.Helper()
	return ca.Issue(t, testutil.ClientCert{CommonName: "workload", URIs: []string{id}})
}

func TestCertificateAuthenticates(t *testing.T) {
	e := newCertEnv(t, false, testCertRules)
	build := spiffe(t, e.ca, "spiffe://example.org/ns/build/sa/ci")
	const principal = "cert:build:spiffe://example.org/ns/build/sa/ci"

	if status, got := e.read("npm", certRequest(t, http.MethodGet, &build, "", "")); status != http.StatusOK || got != principal {
		t.Fatalf("read npm = %d as %q, want 200 as %q", status, got, principal)
	}
	// The rule names one repository.
	if status, _ := e.read("pypi", certRequest(t, http.MethodGet, &build, "", "")); status != http.StatusForbidden {
		t.Errorf("read pypi = %d, want 403", status)
	}
	// And its paths and scopes are a token's.
	id, err := e.a.Authenticate(certRequest(t, http.MethodGet, &build, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		repo   string
		action Action
		path   string
		ok     bool
	}{
		{"npm", ActionRead, "@acme/app", true}, {"npm", ActionWrite, "@acme/app", true},
		{"npm", ActionWrite, "@other/app", false}, {"npm", ActionRead, "left-pad", false},
		{"npm", ActionDelete, "@acme/app", false}, {"pypi", ActionWrite, "@acme/app", false},
	} {
		if err := e.a.Authorize(id, tc.repo, tc.action, tc.path); (err == nil) != tc.ok {
			t.Errorf("%s %s %s = %v, want allowed %t", tc.action, tc.repo, tc.path, err, tc.ok)
		}
	}
	if got := e.obs.count(CertificateAccepted); got != 3 {
		t.Errorf("accepted counted %d times, want 3", got)
	}

	// The audit hook names the certificate, once.
	uses := e.used()
	if len(uses) != 1 {
		t.Fatalf("OnCertificate was called %d times, want once for a certificate in five minutes", len(uses))
	}
	u := uses[0]
	if u.Principal != principal || u.Rule != "build" || u.Result != CertificateAccepted || u.Repo != "npm" {
		t.Errorf("use = %+v", u)
	}
	for _, want := range []string{`subject="CN=workload"`, "serial=" + strings.ToLower(build.Leaf.SerialNumber.Text(16)), "sha256=" + clientcert.Fingerprint(build.Leaf)} {
		if !strings.Contains(u.Certificate, want) {
			t.Errorf("certificate %q lacks %q", u.Certificate, want)
		}
	}
	e.clock.Advance(certNoteInterval + time.Second)
	e.read("npm", certRequest(t, http.MethodGet, &build, "", ""))
	if n := len(e.used()); n != 2 {
		t.Errorf("OnCertificate was called %d times after the interval, want 2", n)
	}
}

func TestCertificateAdminAPI(t *testing.T) {
	e := newCertEnv(t, false, testCertRules)
	admin := spiffe(t, e.ca, "spiffe://example.org/ns/ops/sa/admin")
	id, err := e.a.Identify(certRequest(t, http.MethodGet, &admin, "", ""))
	if err != nil || !id.Admin || id.Name != "cert:admins:spiffe://example.org/ns/ops/sa/admin" || id.Robot {
		t.Fatalf("Identify = %+v, %v", id, err)
	}
	build := spiffe(t, e.ca, "spiffe://example.org/ns/build/sa/ci")
	if id, err := e.a.Identify(certRequest(t, http.MethodGet, &build, "", "")); err != nil || id.Admin || id.Viewer || !id.Write {
		t.Errorf("Identify of a build certificate = %+v, %v", id, err)
	}
	if _, err := e.a.Identify(certRequest(t, http.MethodGet, nil, "", "")); !errors.Is(err, ErrNoCredentials) {
		t.Errorf("Identify without a certificate = %v", err)
	}
	// A certificate makes no agent runs.
	who, err := e.a.Authenticate(certRequest(t, http.MethodGet, &admin, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.RunParent(who); !errors.Is(err, ErrNotRunParent) || !strings.Contains(err.Error(), "client certificate") {
		t.Errorf("RunParent = %v", err)
	}
}

// A verified certificate that no rule matches is somebody, and holds nothing.
func TestCertificateWithoutRule(t *testing.T) {
	stranger := func(e *certEnv) tls.Certificate { return spiffe(t, e.ca, "spiffe://example.org/ns/other/sa/x") }
	t.Run("closed", func(t *testing.T) {
		e := newCertEnv(t, false, testCertRules)
		c := stranger(e)
		status, _ := e.read("npm", certRequest(t, http.MethodGet, &c, "", ""))
		if status != http.StatusForbidden {
			t.Fatalf("read = %d, want 403", status)
		}
		if _, err := e.a.Identify(certRequest(t, http.MethodGet, &c, "", "")); err != nil {
			t.Errorf("Identify = %v, want an identity that holds nothing", err)
		}
		u := e.used()
		if len(u) != 1 || u[0].Result != CertificateUnmatched || u[0].Principal != "cert::"+clientcert.Fingerprint(c.Leaf) || u[0].Rule != "" {
			t.Errorf("uses = %+v", u)
		}
		if e.obs.count(CertificateUnmatched) != 2 {
			t.Errorf("unmatched counted %d times", e.obs.count(CertificateUnmatched))
		}
		// It charged no failure budget.
		for range DefaultFailureBurst + 2 {
			if status, _ := e.read("npm", certRequest(t, http.MethodGet, &c, "", "")); status != http.StatusForbidden {
				t.Fatalf("read = %d, want 403 every time", status)
			}
		}
	})
	t.Run("anonymous read", func(t *testing.T) {
		e := newCertEnv(t, true, testCertRules)
		c := stranger(e)
		status, principal := e.read("npm", certRequest(t, http.MethodGet, &c, "", ""))
		if status != http.StatusOK || principal != "cert::"+clientcert.Fingerprint(c.Leaf) {
			t.Errorf("read = %d as %q, want 200 under the certificate's fingerprint", status, principal)
		}
	})
	t.Run("a name no log line can show", func(t *testing.T) {
		e := newCertEnv(t, false, []config.CertificateRule{{Name: "any", Match: config.CertificateMatch{CommonName: []string{"**"},
			IssuerSPKISHA256: []string{"00"}}, Repositories: []string{"*"}, Scopes: []string{"read"}}})
		e.a.certs.rules[0].match = clientcert.NewMatcher(config.CertificateMatch{CommonName: []string{"**"}})
		c := e.ca.Issue(t, testutil.ClientCert{CommonName: "admin\u202e"})
		if status, _ := e.read("npm", certRequest(t, http.MethodGet, &c, "", "")); status != http.StatusForbidden {
			t.Errorf("read = %d, want 403", status)
		}
	})
}

// A request with a token is the token's: a certificate neither replaces a
// wrong one nor adds to a right one.
func TestCertificateAndToken(t *testing.T) {
	e := newCertEnv(t, false, testCertRules)
	admin := spiffe(t, e.ca, "spiffe://example.org/ns/ops/sa/admin")
	if status, _ := e.read("npm", certRequest(t, http.MethodGet, &admin, "", "stw_wrong")); status != http.StatusUnauthorized {
		t.Errorf("a wrong token with an admin's certificate = %d, want 401", status)
	}
	if status, principal := e.read("pypi", certRequest(t, http.MethodGet, &admin, "", tokNPM)); status != http.StatusForbidden || principal != "" {
		t.Errorf("a token for npm with an admin's certificate read pypi: %d as %q", status, principal)
	}
	if status, principal := e.read("npm", certRequest(t, http.MethodGet, &admin, "", tokNPM)); status != http.StatusOK || principal != "npm-only" {
		t.Errorf("read = %d as %q, want the token's principal", status, principal)
	}
	if n := len(e.used()); n != 0 {
		t.Errorf("the certificate was noted %d times beside a token", n)
	}
}

func TestCertificateNoCredentials(t *testing.T) {
	e := newCertEnv(t, false, testCertRules)
	if status, _ := e.read("npm", certRequest(t, http.MethodGet, nil, "", "")); status != http.StatusUnauthorized {
		t.Errorf("no certificate = %d, want 401", status)
	}
	if got := e.obs.failures["npm/"+ReasonMissing]; got != 1 {
		t.Errorf("missing counted %d times", got)
	}
	// Without rules a certificate is nothing here.
	none := newCertEnv(t, false, nil)
	c := spiffe(t, none.ca, "spiffe://example.org/ns/ops/sa/admin")
	if status, _ := none.read("npm", certRequest(t, http.MethodGet, &c, "", "")); status != http.StatusUnauthorized {
		t.Errorf("a certificate without rules = %d, want 401", status)
	}
	if none.obs.failures["npm/"+ReasonMissing] != 1 || len(none.used()) != 0 {
		t.Error("a certificate without rules was looked at")
	}
}

func TestCertificateAllowedCIDRs(t *testing.T) {
	e := newCertEnv(t, false, testCertRules)
	c := e.ca.Issue(t, testutil.ClientCert{CommonName: "reader-7", DNS: []string{"pc7.office.example.com"}})
	if status, principal := e.read("pypi", certRequest(t, http.MethodGet, &c, inside, "")); status != http.StatusOK || principal != "cert:office:reader-7" {
		t.Fatalf("from inside = %d as %q", status, principal)
	}
	// From elsewhere it is answered as an unknown credential is.
	if status, _ := e.read("pypi", certRequest(t, http.MethodGet, &c, outside, "")); status != http.StatusUnauthorized {
		t.Fatalf("from outside = %d, want 401", status)
	}
	if e.obs.failures["pypi/"+ReasonAddress] != 1 || e.obs.count(CertificateAddress) != 1 {
		t.Errorf("failures = %v, results = %v", e.obs.failures, e.obs.results)
	}
	// Both names must match.
	half := e.ca.Issue(t, testutil.ClientCert{CommonName: "reader-7", DNS: []string{"pc7.example.com"}})
	if status, _ := e.read("pypi", certRequest(t, http.MethodGet, &half, inside, "")); status != http.StatusForbidden {
		t.Errorf("a certificate with one of two names = %d, want 403", status)
	}
}

// What the handshake accepted is checked again at each request.
func TestCertificateRefusedLater(t *testing.T) {
	e := newCertEnv(t, false, testCertRules)
	now := e.clock.Now()
	c := e.ca.Issue(t, testutil.ClientCert{CommonName: "w", URIs: []string{"spiffe://example.org/ns/ops/sa/admin"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(2 * time.Minute)})
	if status, _ := e.read("npm", certRequest(t, http.MethodGet, &c, "", "")); status != http.StatusOK {
		t.Fatalf("read = %d", status)
	}
	e.clock.Advance(3 * time.Minute)
	if status, _ := e.read("npm", certRequest(t, http.MethodGet, &c, "", "")); status != http.StatusUnauthorized {
		t.Fatalf("read with the certificate expired = %d, want 401", status)
	}
	if e.obs.failures["npm/"+ReasonInvalid] != 1 || e.obs.count(CertificateRefused) != 1 {
		t.Errorf("failures = %v, results = %v", e.obs.failures, e.obs.results)
	}
	last := e.used()[len(e.used())-1]
	if last.Result != CertificateRefused || !strings.Contains(last.Reason, "expired") || last.Principal != "cert::"+clientcert.Fingerprint(c.Leaf) {
		t.Errorf("use = %+v", last)
	}
	// One of another authority, had a handshake let it through.
	other := testutil.NewClientCA(t, "clients")
	forged := spiffe(t, other, "spiffe://example.org/ns/ops/sa/admin")
	if status, _ := e.read("npm", certRequest(t, http.MethodGet, &forged, "", "")); status != http.StatusUnauthorized {
		t.Errorf("a certificate of another authority = %d, want 401", status)
	}
	// Such refusals charge the failure budget, as wrong tokens do.
	for range DefaultFailureBurst {
		e.read("npm", certRequest(t, http.MethodGet, &forged, "", ""))
	}
	if status, _ := e.read("npm", certRequest(t, http.MethodGet, &forged, "", "")); status != http.StatusTooManyRequests {
		t.Errorf("after many refusals = %d, want 429", status)
	}
}

func TestCertificateRulesNeedAuthority(t *testing.T) {
	cfg := testConfig(t, false, "")
	cfg.Auth.ClientCertificates = testCertRules
	if _, err := New(Options{Config: cfg}); err == nil {
		t.Error("rules without an Authority were accepted")
	}
}

// Writes go through the same identity.
func TestCertificateWritableGuard(t *testing.T) {
	e := newCertEnv(t, false, testCertRules)
	build := spiffe(t, e.ca, "spiffe://example.org/ns/build/sa/ci")
	reader := e.ca.Issue(t, testutil.ClientCert{CommonName: "reader-7", DNS: []string{"pc7.office.example.com"}})
	put := func(repo string, c *tls.Certificate) int {
		rec := httptest.NewRecorder()
		e.a.WritableMiddleware(repo, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := e.a.AuthorizeRequest(r, repo, ActionWrite, "@acme/app"); err != nil {
				e.a.Deny(w, r, repo, err)
			}
		})).ServeHTTP(rec, certRequest(t, http.MethodPut, c, inside, ""))
		return rec.Code
	}
	if got := put("npm", &build); got != http.StatusOK {
		t.Errorf("publish with the build certificate = %d", got)
	}
	if got := put("pypi", &reader); got != http.StatusForbidden {
		t.Errorf("publish with a read-only certificate = %d, want 403", got)
	}
	if got := put("npm", nil); got != http.StatusUnauthorized {
		t.Errorf("publish without a certificate = %d, want 401", got)
	}
}
