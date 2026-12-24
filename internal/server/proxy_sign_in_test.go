package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const proxySecretEnv = "STOWHOUSE_SERVER_TEST_PROXY_SECRET" //nolint:gosec // A variable's name.

// TestProxySignInWiring: a node with ui.proxy_sign_in alone does not start
// without a good secret, saying which variable has it, signs in whom the proxy
// names, and has neither the secret nor the headers in a log.
func TestProxySignInWiring(t *testing.T) {
	const secret = "6f1c0a9be27d43588a0e5bd1f2c37496" //nolint:gosec // The test's own.
	w, store, ln := newWorld(t), testutil.NewStore(), listen(t)
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\nui:\n  enabled: false\n  proxy_sign_in:\n    allowed_peers: [127.0.0.1/32]\n"+
		"    secret_env: "+proxySecretEnv+"\n    admin_groups: [admins]\n")
	cfg.UI.Enabled, cfg.Server.BaseURL = true, "http://"+ln.Addr().String()
	openMeta := func(context.Context, config.Metadata) (meta.Store, error) { return store, nil }
	for _, bad := range []string{"", "too-short"} {
		t.Setenv(proxySecretEnv, bad)
		o := Options{Config: cfg, OpenMeta: openMeta, Logger: newJSONLogger(&testutil.SyncBuffer{}), AuditOutput: &testutil.SyncBuffer{}}
		if _, err := New(t.Context(), o); err == nil || !strings.Contains(err.Error(), proxySecretEnv) || bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("New with the secret %q: %v", bad, err)
		}
	}
	t.Setenv(proxySecretEnv, secret)
	r := startOn(t, ln, Options{Config: cfg, OpenMeta: openMeta})
	hdr := func(secret string) map[string]string {
		return map[string]string{"X-Stowhouse-Proxy-Secret": secret, "X-Remote-User": "ada-header", "X-Remote-Groups": "admins,secret-group",
			"Content-Type": "application/x-www-form-urlencoded", "Origin": r.url}
	}
	if got := send(t, http.MethodGet, r.url+session.ProxyLoginPath, "", hdr("wrong-"+secret)); got.code != http.StatusForbidden {
		t.Errorf("with a wrong secret = %d", got.code)
	}
	f := send(t, http.MethodGet, r.url+session.ProxyLoginPath, "", hdr(secret))
	if f.code != http.StatusOK || len(f.cookies) != 1 {
		t.Fatalf("form = %d with %d cookies", f.code, len(f.cookies))
	}
	got := send(t, http.MethodPost, r.url+session.ProxyLoginPath, url.Values{session.CSRFField: {f.cookies[0].Value}}.Encode(), hdr(secret), f.cookies...)
	if got.code != http.StatusSeeOther || respCookie(got, session.InsecureCookieName) == nil {
		t.Fatalf("sign-in = %d\n%s", got.code, r.logs.String())
	}
	if !strings.Contains(r.logs.String(), accessLogMessage) {
		t.Error("no access log to look at")
	}
	for _, s := range []string{secret, "secret-group"} {
		if strings.Contains(r.logs.String(), s) || strings.Contains(r.audit.String(), s) {
			t.Errorf("%q is in a log", s)
		}
	}
}
