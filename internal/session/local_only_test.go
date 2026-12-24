package session

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/users"
)

// localOnlyConfig is a UI with local users and no ui.oidc block.
func localOnlyConfig(t *testing.T, ui string) *config.Config {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
server: {base_url: "` + localBase + `"}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: npm, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"}}
auth: {anonymous_read: true}
ui:
  enabled: true
` + ui))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestLocalOnlySignIn(t *testing.T) {
	cfg := localOnlyConfig(t, "  local_users: {enabled: true}\n")
	store := testutil.NewStore()
	m, err := New(Options{Config: cfg, Store: store, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	hs, err := users.NewHasher(cheapParams, 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	m.local.hasher = hs
	enc, err := hs.Hash(t.Context(), goodPass)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateLocalUser(t.Context(), meta.User{Kind: meta.UserLocal, Username: "alice", PasswordHash: enc,
		Role: "admin", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	m.Mount(func(p string, h http.Handler) { mux.Handle(p, h) })
	serve := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// The OIDC entry point leads to the local form, keeping the return path.
	rec := serve(httptest.NewRequestWithContext(t.Context(), http.MethodGet, LoginPath+"?return=%2Fui%2Frepositories", nil))
	want := LocalLoginPath + "?" + url.Values{fieldReturn: {"/ui/repositories"}}.Encode()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
		t.Fatalf("login = %d to %q, want 303 to %q", rec.Code, rec.Header().Get("Location"), want)
	}
	// There is no OIDC callback to reach.
	if rec := serve(httptest.NewRequestWithContext(t.Context(), http.MethodGet, CallbackPath+"?code=x&state=y", nil)); rec.Code != http.StatusNotFound {
		t.Errorf("callback with no oidc = %d, want 404", rec.Code)
	}
	// The form offers no single sign-on link.
	rec = serve(httptest.NewRequestWithContext(t.Context(), http.MethodGet, LocalLoginPath, nil))
	pre := cookie(t, rec, preLoginCookie)
	if rec.Code != http.StatusOK || pre == nil {
		t.Fatalf("form = %d, cookie %v", rec.Code, pre)
	}
	if strings.Contains(rec.Body.String(), "single sign-on") {
		t.Error("the form links to single sign-on although ui.oidc is not set")
	}
	// A local sign-in works with no relying party.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, LocalLoginPath,
		strings.NewReader(url.Values{CSRFField: {pre.Value}, fieldUsername: {"alice"}, fieldPassword: {goodPass}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", localBase)
	req.AddCookie(pre)
	rec = serve(req)
	if sc := cookie(t, rec, CookieName); rec.Code != http.StatusSeeOther || sc == nil {
		t.Fatalf("local sign-in = %d, cookie %v: %s", rec.Code, sc, rec.Body)
	}
}

func TestLocalOnlyNeedsLocalUsers(t *testing.T) {
	// No ui.oidc and local users off: nothing to sign in with.
	cfg := localOnlyConfig(t, "  local_users: {enabled: true}\n")
	cfg.UI.LocalUsers.Enabled = false
	if _, err := New(Options{Config: cfg, Store: testutil.NewStore()}); err == nil {
		t.Error("New accepted a UI with neither ui.oidc nor ui.local_users")
	}
}
