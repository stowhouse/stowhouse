//go:build e2e

package e2e

import (
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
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

const (
	proxySignInEnv    = "STOWHOUSE_E2E_PROXY_SECRET"
	proxySignInSecret = "6f1c0a9be27d43588a0e5bd1f2c37496" //nolint:gosec // The test's own.
)

// proxySignInConfig is a node that a reverse proxy on 127.0.0.1 signs people
// in to: %[1]q is its base_url and %[2]s the sha256 of a token.
const proxySignInConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: %[1]q, trusted_proxies: ["127.0.0.1/32"]}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: files, format: generic, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ci, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
ui:
  enabled: true
  proxy_sign_in:
    display_name: Acme login
    allowed_peers: ["127.0.0.1/32"]
    secret_env: ` + proxySignInEnv + `
    name_header: X-Remote-Name
    admin_groups: [stowhouse-admins]
    viewer_groups: [stowhouse-viewers]
    sign_out_url: /oauth2/sign_out
`

// newBrowser is a browser without a session. rt sends its requests.
func newBrowser(t *testing.T, base string, rt http.RoundTripper) *browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &browser{client: &http.Client{Jar: jar, Transport: rt, Timeout: 30 * time.Second}, base: base}
}

// enterByProxy opens the proxy's sign-in page and sends its form, with hdr on
// both.
func enterByProxy(t *testing.T, b *browser, hdr map[string]string) page {
	t.Helper()
	p := b.do(t, http.MethodGet, "/ui/auth/proxy", "", "", hdr)
	m := csrfField.FindStringSubmatch(p.body)
	if p.code != http.StatusOK || m == nil {
		return p
	}
	h := map[string]string{"Origin": b.base}
	for k, v := range hdr {
		h[k] = v
	}
	return b.do(t, http.MethodPost, "/ui/auth/proxy", "application/x-www-form-urlencoded", url.Values{"csrf": {m[1]}}.Encode(), h)
}

// wantProxyAudit waits for a user event with this principal and reason.
func wantProxyAudit(t *testing.T, n *node, action, reason string) {
	t.Helper()
	eventually(t, action+" audited with "+reason, n, func() bool {
		for _, l := range n.audit(t) {
			if l.Action == action && strings.Contains(l.Reason, reason) {
				return true
			}
		}
		return false
	})
}

func neverLogged(t *testing.T, n *node, secrets ...string) {
	t.Helper()
	b, err := os.ReadFile(n.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range secrets {
		if strings.Contains(string(b), s) || strings.Contains(n.logs.String(), s) {
			t.Errorf("%q is in a log", s)
		}
	}
}

// TestProxySignIn is a node that believes the headers of a reverse proxy, and
// everybody else who sends them.
func TestProxySignIn(t *testing.T) {
	t.Setenv(proxySignInEnv, proxySignInSecret)
	token, digest := newToken(t)
	n := bootAt(t, func(base string) string { return fmt.Sprintf(proxySignInConfig, base, digest) }, 60*time.Second)
	as := func(user, secret string) map[string]string {
		h := map[string]string{"X-Remote-User": user, "X-Remote-Groups": "staff,stowhouse-admins"}
		if secret != "" {
			h["X-Stowhouse-Proxy-Secret"] = secret
		}
		return h
	}
	from := func(ip string) http.RoundTripper {
		d := &net.Dialer{Timeout: 10 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
		tr := &http.Transport{DialContext: d.DialContext}
		t.Cleanup(tr.CloseIdleConnections)
		return tr
	}
	listed := from("127.0.0.1")

	refused := func(what string, rt http.RoundTripper, hdr map[string]string, reason string) {
		t.Helper()
		b := newBrowser(t, n.url, rt)
		if p := enterByProxy(t, b, hdr); p.code != http.StatusForbidden || strings.Contains(p.body, reason) {
			t.Errorf("%s = %d %s\n%s", what, p.code, p.path, p.body)
		}
		if p := b.do(t, http.MethodGet, "/api/v1/repositories", "", "", hdr); p.code != http.StatusUnauthorized {
			t.Errorf("%s: the API = %d", what, p.code)
		}
		wantProxyAudit(t, n, "user_sign_in_refuse", reason)
	}
	refused("a listed address without the secret", listed, as("mallory", ""), "no proxy secret")
	refused("a wrong secret", listed, as("mallory", "x"+proxySignInSecret), "wrong proxy secret")
	odd := as("ada", proxySignInSecret)
	odd["X_Remote_User"] = "mallory"
	refused("a second name with underscores", listed, odd, "in another spelling")
	if runtime.GOOS == "linux" { // Elsewhere 127.0.0.2 is not there to connect from.
		unlisted := from("127.0.0.2")
		spoof := as("mallory", proxySignInSecret)
		spoof["X-Forwarded-For"] = "127.0.0.1"
		refused("the secret from an unlisted address", unlisted, spoof, "not from one of allowed_peers")
		refused("made-up headers sent straight to the server", unlisted, as("mallory", ""), "not from one of allowed_peers")
	}

	ada := newBrowser(t, n.url, listed)
	if p := enterByProxy(t, ada, as("ada", proxySignInSecret)); p.code != http.StatusOK || p.path != "/ui/" {
		t.Fatalf("sign-in = %d %s\n%s", p.code, p.path, p.body)
	}
	wantProxyAudit(t, n, "user_sign_in", "reverse proxy sign-in, role admin")
	if p := ada.do(t, http.MethodGet, "/ui/users", "", "", nil); p.code != http.StatusOK || !strings.Contains(p.body, ">Proxy</span>") {
		t.Errorf("users page = %d\n%s", p.code, p.body)
	}
	// The proxy says that somebody else is at this browser now.
	if p := ada.do(t, http.MethodGet, "/api/v1/repositories", "", "", as("bob", proxySignInSecret)); p.code != http.StatusUnauthorized {
		t.Errorf("ada's session for bob = %d", p.code)
	}
	wantProxyAudit(t, n, "user_sign_out", "names somebody else now")

	// Package clients have nothing to do with it.
	file := n.url + "/repository/files/a/b.txt"
	if r := send(t, http.DefaultClient, http.MethodPut, file, token, strings.NewReader("hello")); r.code != http.StatusCreated {
		t.Errorf("PUT with a token = %d", r.code)
	}
	if r := send(t, http.DefaultClient, http.MethodGet, file, "not-a-token", nil, "X-Remote-User", "ada", "X-Remote-Groups", "stowhouse-admins",
		"X-Stowhouse-Proxy-Secret", proxySignInSecret); r.code != http.StatusUnauthorized {
		t.Errorf("GET with the headers for a token = %d", r.code)
	}
	neverLogged(t, n, proxySignInSecret, "mallory")
}

// TestProxySignInNginx has people sign in through nginx, set up as
// examples/reverse-proxy says, with a stand-in for oauth2-proxy.
func TestProxySignInNginx(t *testing.T) {
	bin, err := exec.LookPath("nginx")
	if err != nil {
		t.Skip("nginx is not on PATH")
	}
	t.Setenv(proxySignInEnv, proxySignInSecret)
	token, digest := newToken(t)
	httpsAddr := freeAddr(t)
	public := strings.Replace("https://"+httpsAddr, "127.0.0.1", "localhost", 1)
	n := boot(t, fmt.Sprintf(proxySignInConfig, public, digest), 60*time.Second)

	// Whoever has the cookie "who" is that person, in the groups of "groups".
	login := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, err := r.Cookie("who")
		switch {
		case r.URL.Path != "/oauth2/auth":
			_, _ = fmt.Fprintf(w, "the login page of %s", r.URL.Path) //nolint:gosec // The test's own.
		case err != nil:
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.Header().Set("X-Auth-Request-User", who.Value)
			w.Header().Set("X-Auth-Request-Preferred-Username", who.Value+" by name")
			if g, err := r.Cookie("groups"); err == nil {
				w.Header().Set("X-Auth-Request-Groups", strings.ReplaceAll(g.Value, "|", ","))
			}
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	defer login.Close()
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil { //nolint:gosec // Test temp path.
			t.Fatal(err)
		}
		return p
	}
	b, err := os.ReadFile(filepath.Join(fakeupstream.RepoRoot(t), "examples", "reverse-proxy", "nginx-sign-in.conf"))
	if err != nil {
		t.Fatal(err)
	}
	secretFile := write("secret.conf", "proxy_set_header X-Stowhouse-Proxy-Secret \""+proxySignInSecret+"\";\n")
	conf := strings.NewReplacer("/etc/nginx/stowhouse-proxy-secret.conf", secretFile, "http://127.0.0.1:4180", login.URL).Replace(string(b))
	ca := testutil.NewCA(t)
	proxyExample(t, bin, strings.TrimPrefix(n.url, "http://"), httpsAddr, freeAddr(t), ca, write("sign-in.conf", conf))

	u, err := url.Parse(public)
	if err != nil {
		t.Fatal(err)
	}
	be := func(b *browser, who, groups string) {
		b.client.Jar.SetCookies(u, []*http.Cookie{{Name: "who", Value: who, Path: "/"}, {Name: "groups", Value: groups, Path: "/"}}) //nolint:gosec // The test's own.
	}
	open := func() *browser { return newBrowser(t, public, caClient(t, ca, true, "").Transport) }
	// A client's own headers, which nginx has to take away.
	forged := map[string]string{"X-Remote-User": "mallory", "X-Remote-Groups": "stowhouse-admins", "X_Remote_User": "mallory",
		"X-Stowhouse-Proxy-Secret": proxySignInSecret}

	nobody := open()
	if p := nobody.do(t, http.MethodGet, "/ui/", "", "", forged); p.code != http.StatusForbidden || !strings.Contains(p.body, "the login page of /oauth2/sign_in") {
		t.Errorf("without a sign-in at the proxy = %d %s\n%s", p.code, p.path, p.body)
	}
	if p := nobody.do(t, http.MethodGet, "/api/v1/repositories", "", "", forged); p.code != http.StatusUnauthorized {
		t.Errorf("the API with made-up headers = %d", p.code)
	}

	ada := open()
	be(ada, "ada", "staff|stowhouse-admins")
	if p := enterByProxy(t, ada, forged); p.code != http.StatusOK || p.path != "/ui/" || !strings.Contains(p.body, "ada by name") {
		t.Fatalf("sign-in = %d %s\n%s", p.code, p.path, p.body)
	}
	if p := ada.do(t, http.MethodGet, "/ui/users", "", "", nil); p.code != http.StatusOK {
		t.Errorf("ada is no admin: %d", p.code)
	}
	vic := open()
	be(vic, "vic", "stowhouse-viewers")
	if p := enterByProxy(t, vic, forged); p.code != http.StatusOK || p.path != "/ui/" {
		t.Fatalf("a viewer's sign-in = %d %s", p.code, p.path)
	}
	if p := vic.do(t, http.MethodGet, "/ui/users", "", "", nil); p.code != http.StatusForbidden {
		t.Errorf("a viewer with made-up groups on the users page = %d", p.code)
	}
	lee := open()
	be(lee, "lee", "")
	if p := enterByProxy(t, lee, forged); p.code != http.StatusForbidden {
		t.Errorf("somebody without a group = %d", p.code)
	}

	// Another person at the same browser.
	be(ada, "bob", "stowhouse-viewers")
	if p := ada.do(t, http.MethodGet, "/ui/", "", "", nil); p.path != "/ui/auth/proxy" {
		t.Errorf("bob with ada's session is at %s", p.path)
	}

	// Signing out ends the session, and the page leads to the proxy's.
	home := vic.do(t, http.MethodGet, "/ui/", "", "", nil)
	m := csrfField.FindStringSubmatch(home.body)
	if m == nil {
		t.Fatalf("no CSRF token at %s", home.path)
	}
	p := vic.do(t, http.MethodPost, "/ui/auth/logout", "application/x-www-form-urlencoded", url.Values{"csrf": {m[1]}}.Encode(), map[string]string{"Origin": public})
	if p.code != http.StatusOK || !strings.Contains(p.body, `href="/oauth2/sign_out"`) {
		t.Errorf("signed out = %d %s\n%s", p.code, p.path, p.body)
	}
	if p := vic.do(t, http.MethodGet, "/ui/", "", "", nil); p.path != "/ui/auth/proxy" {
		t.Errorf("after signing out the UI is at %s", p.path)
	}

	// Package clients pass by nginx's login, and by the headers.
	client := caClient(t, ca, true, "")
	if r := send(t, client, http.MethodPut, public+"/repository/files/a.txt", token, strings.NewReader("hello")); r.code != http.StatusCreated {
		t.Errorf("PUT with a token = %d", r.code)
	}
	for _, l := range n.audit(t) {
		if strings.Contains(l.Principal, "mallory") {
			t.Errorf("mallory is in the audit log: %+v", l)
		}
	}
	neverLogged(t, n, proxySignInSecret)
}
