package ui_test

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// secretField finds the one-time token on the create answer.
var secretField = regexp.MustCompile(`<textarea id="secret" class="secret"[^>]*>(stw_[^<]+)</textarea>`)

// tokenForm is a valid new-token form for name: an admin-scope token, so
// that the test can prove the secret works by calling the admin API.
func tokenForm(csrf, name string) url.Values {
	return url.Values{"csrf": {csrf}, "name": {name}, "repositories": {"*"}, "scopes": {"read", "admin"}, "expires": {"30d"}}
}

// createToken creates a robot token through the form and returns the
// secret shown once.
func (e *env) createToken(t *testing.T, c *http.Cookie, form url.Values) string {
	t.Helper()
	r := e.post(t, "/ui/robots/new", form, c)
	// expect checks the security headers exactly, Cache-Control: no-store
	// among them, so the page with the secret is never cached.
	expect(t, "create token", r, http.StatusCreated, "Copy the token now.", "This is the only time it is shown.")
	if got := r.header.Values("Cache-Control"); len(got) != 1 || got[0] != "no-store" {
		t.Errorf("create answer Cache-Control %q, want exactly no-store", got)
	}
	m := secretField.FindStringSubmatch(r.body)
	if m == nil {
		t.Fatalf("create answer shows no secret:\n%s", r.body)
	}
	return html.UnescapeString(m[1])
}

// bearerMe calls /api/v1/me with a token and returns the status.
func (e *env) bearerMe(t *testing.T, token string) int {
	t.Helper()
	return e.send(t, http.MethodGet, "/api/v1/me", nil, map[string]string{"Authorization": "Bearer " + token}).code
}

// tokenEvents returns the robot token audit events as
// "action/principal/name", once the rows queued so far are written.
func (e *env) tokenEvents(t *testing.T, secrets ...string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := e.srv.Audit().Flush(ctx); err != nil {
		t.Fatal(err)
	}
	events, err := e.store.ListAudit(t.Context(), meta.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, ev := range events {
		if ev.Coordinates.Ecosystem != meta.AuditEcosystemToken {
			continue
		}
		out = append(out, ev.Action+"/"+ev.Principal+"/"+ev.Coordinates.Name)
		for _, s := range secrets {
			if strings.Contains(ev.Reason, s) || strings.Contains(ev.Reason, auth.Hash(s)) {
				t.Errorf("audit event has the secret or its digest: %q", ev.Reason)
			}
		}
	}
	return out
}

// TestTokenPagesRender checks the token list, token page, new-token form
// and revoke confirmation for an admin and a viewer: the same content,
// write controls and forms for the admin only, and the Tokens navigation
// entry current.
func TestTokenPagesRender(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")

	expect(t, "empty list", e.get(t, "/ui/tokens", viewer), http.StatusOK, "No robot tokens yet. An admin can create one for each CI system")
	expect(t, "empty list for an admin", e.get(t, "/ui/tokens", admin), http.StatusOK, `No robot tokens yet. <a href="/ui/robots/new">Create one</a>`)

	e.createToken(t, admin, url.Values{"csrf": {csrf}, "name": {"ci-publish"}, "repositories": {"npm, files\nother"},
		"scopes": {"read", "write"}, "paths": {"@acme/*\nreleases/**"}})
	now := time.Now()
	for _, tok := range []meta.RobotToken{
		{Name: "old-ci", SHA256: auth.Hash("stw_old"), Repositories: []string{"npm"}, Scopes: []string{"read"}, Paths: []string{},
			ExpiresAt: now.Add(-time.Hour), CreatedAt: now.Add(-48 * time.Hour), CreatedBy: "bob"},
		{Name: "gone", SHA256: auth.Hash("stw_gone"), Repositories: []string{"npm"}, Scopes: []string{"read"}, Paths: []string{},
			CreatedAt: now.Add(-48 * time.Hour), CreatedBy: "bob"},
	} {
		if _, err := e.store.CreateRobotToken(t.Context(), tok); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.store.TouchRobotToken(t.Context(), "old-ci", now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.RevokeRobotToken(t.Context(), "gone", now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}

	pages := []struct {
		path, title string
		// controls are shown to an admin only.
		controls []string
		// forms is the number of POST forms anyone allowed the page sees
		// beside sign-out; adminForms the in-place confirmations an admin
		// sees on top.
		forms, adminForms int
		adminOnly         bool
		contains          []string
	}{
		{"/ui/tokens", "Tokens", []string{`href="/ui/robots/new"`}, 0, 0, false, []string{
			`href="/ui/tokens/ci-publish"`, "<code>npm</code>, <code>files</code>, <code>other</code>", "read, write",
			"<code>@acme/*</code>, <code>releases/**</code>", ">active<", ">expired<", ">revoked<", "every path", "by alice", "2h 0m ago", "within 1h",
		}},
		{"/ui/tokens/ci-publish", "ci-publish", []string{`href="/ui/tokens/ci-publish/revoke"`, `popovertarget="confirm-revoke"`}, 0, 1, false, []string{
			">active<", "<dd>never</dd>", "by alice", "<code>releases/**</code>", "cannot change", `href="/ui/audit"`,
		}},
		{"/ui/tokens/old-ci", "old-ci", []string{`href="/ui/tokens/old-ci/revoke"`}, 0, 1, false, []string{">expired<", "by bob", "2h 0m ago"}},
		{"/ui/tokens/gone", "gone", nil, 0, 0, false, []string{">revoked<", "<dt>Revoked</dt>"}},
		{"/ui/robots/new", "New token", nil, 1, 0, true, []string{
			`name="scopes" value="read" checked`, `name="scopes" value="admin">`, `name="scopes" value="viewer">`,
			"viewer: read the admin API only", `value="90d"`, `name="csrf" value=`, "shown once",
		}},
		{"/ui/tokens/ci-publish/revoke", "Revoke ci-publish", nil, 1, 0, true, []string{
			`action="/ui/tokens/ci-publish/revoke"`, "cannot be undone", "within 1h",
		}},
		{"/ui/tokens/gone/revoke", "Revoke gone", nil, 0, 0, true, []string{"nothing more to do"}},
	}
	for _, who := range []struct {
		name  string
		c     *http.Cookie
		admin bool
	}{{"admin", admin, true}, {"viewer", viewer, false}} {
		for _, p := range pages {
			what := who.name + " " + p.path
			r := e.get(t, p.path, who.c)
			if p.adminOnly && !who.admin {
				expect(t, what, r, http.StatusForbidden, "Forbidden", "viewer")
				continue
			}
			expect(t, what, r, http.StatusOK, append([]string{"<title>" + p.title + " · stowhouse</title>"}, p.contains...)...)
			nav := between(r.body, `<nav class="mainnav" aria-label="Main">`, "</nav>")
			if cur := ariaCurrent.FindAllStringSubmatch(nav, -1); len(cur) != 1 || cur[0][1] != "/ui/tokens" {
				t.Errorf("%s: current navigation entries %q, want /ui/tokens", what, cur)
			}
			content := mainContent(t, r.body)
			for _, c := range p.controls {
				if strings.Contains(content, c) != who.admin {
					t.Errorf("%s: control %s shown = %v", what, c, !who.admin)
				}
			}
			want := p.forms
			if who.admin {
				want += p.adminForms
			}
			if got := strings.Count(content, `method="post"`); got != want {
				t.Errorf("%s: %d forms, want %d", what, got, want)
			}
			for _, absent := range []string{"stw_", "sha256", auth.Hash("stw_old")} {
				if strings.Contains(content, absent) {
					t.Errorf("%s: page shows %q", what, absent)
				}
			}
		}
	}
	for _, p := range []string{"/ui/tokens/missing", "/ui/tokens/missing/revoke"} {
		expect(t, "missing "+p, e.get(t, p, admin), http.StatusNotFound, "There is no such token.")
	}
	expect(t, "missing for a viewer", e.get(t, "/ui/tokens/missing", viewer), http.StatusNotFound, "There is no such token.")
}

// TestTokenSecretShownOnce creates a token and checks the secret is on
// the create answer and nowhere after: not on the token's pages, not on a
// resubmitted form, not in the store or the audit log, while it works.
func TestTokenSecretShownOnce(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")
	form := tokenForm(csrf, "deployer")
	secret := e.createToken(t, admin, form)
	if !strings.HasPrefix(secret, "stw_") || len(secret) < 40 {
		t.Fatalf("secret %q is not a stw_ token", secret)
	}
	if code := e.bearerMe(t, secret); code != http.StatusOK {
		t.Fatalf("the new token on /api/v1/me = %d, want 200", code)
	}

	digest := auth.Hash(secret)
	for _, p := range []string{"/ui/tokens", "/ui/tokens/deployer", "/ui/tokens/deployer/revoke", "/ui/audit"} {
		for _, c := range []*http.Cookie{admin, viewer} {
			r := e.get(t, p, c)
			if strings.Contains(r.body, secret) || strings.Contains(r.body, digest) {
				t.Errorf("%s shows the secret or its digest after the create", p)
			}
		}
	}
	// A reload of the create answer resubmits the form: refused, since a
	// name is never reused, with no secret and no second token.
	r := e.post(t, "/ui/robots/new", form, admin)
	expect(t, "resubmitted create", r, http.StatusConflict, `id="name-error"`, "not reused")
	if strings.Contains(r.body, `class="secret"`) || strings.Contains(r.body, "stw_") {
		t.Errorf("the resubmitted form shows a secret:\n%s", r.body)
	}

	toks, err := e.srv.Admin().ListTokens(t.Context())
	if err != nil || len(toks) != 1 || toks[0].SHA256 != digest || toks[0].CreatedBy != "alice" {
		t.Fatalf("stored tokens %+v, %v; want one with the secret's digest, created by alice", toks, err)
	}
	if !toks[0].ExpiresAt.After(time.Now().Add(29*24*time.Hour)) || toks[0].ExpiresAt.After(time.Now().Add(31*24*time.Hour)) {
		t.Errorf("expires %v, want 30 days from now", toks[0].ExpiresAt)
	}
	if got := e.tokenEvents(t, secret); strings.Join(got, " ") != "token_create/alice/deployer" {
		t.Errorf("audited %v", got)
	}
}

// TestTokenRevoke revokes a token through the confirmation page: it stops
// working at once, stays listed as revoked, and the revoke is audited
// once, however often it is posted.
func TestTokenRevoke(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	secret := e.createToken(t, admin, tokenForm(csrf, "deployer"))

	// A crafted link cannot make a live token look revoked.
	r := e.get(t, "/ui/tokens/deployer?done=revoked", admin)
	expect(t, "done=revoked on an active token", r, http.StatusOK, ">active<", `href="/ui/tokens/deployer/revoke"`)
	if strings.Contains(r.body, "Token revoked.") || strings.Contains(r.body, `class="notice"`) {
		t.Errorf("an active token's page shows the revoked notice:\n%s", r.body)
	}

	// The token page confirms in place, posting what the confirmation
	// page posts.
	confirm := between(r.body, `<div id="confirm-revoke" popover`, "</div>")
	for _, want := range []string{`action="/ui/tokens/deployer/revoke"`, `name="csrf" value="` + csrf + `"`, "within 1h", `href="/ui/tokens/deployer/revoke">confirmation page`} {
		if !strings.Contains(confirm, want) {
			t.Errorf("in-place revoke confirmation lacks %q\n%s", want, confirm)
		}
	}

	r = e.post(t, "/ui/tokens/deployer/revoke", url.Values{"csrf": {csrf}}, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/tokens/deployer?done=revoked" {
		t.Fatalf("revoke = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	wantHeaders(t, "revoke redirect", r)
	if code := e.bearerMe(t, secret); code != http.StatusUnauthorized {
		t.Errorf("the revoked token on /api/v1/me = %d, want 401", code)
	}
	r = e.get(t, "/ui/tokens/deployer?done=revoked", admin)
	expect(t, "after revoke", r, http.StatusOK, "Token revoked.", "within 1h", ">revoked<", "<dt>Revoked</dt>")
	if strings.Contains(mainContent(t, r.body), `/revoke"`) {
		t.Errorf("a revoked token's page offers a revoke:\n%s", r.body)
	}
	expect(t, "list after revoke", e.get(t, "/ui/tokens", admin), http.StatusOK, `href="/ui/tokens/deployer"`, ">revoked<")

	// Posting again (a second tab) changes nothing and is not audited.
	if r := e.post(t, "/ui/tokens/deployer/revoke", url.Values{"csrf": {csrf}}, admin); r.code != http.StatusSeeOther {
		t.Errorf("second revoke = %d\n%s", r.code, r.body)
	}
	if got := e.tokenEvents(t, secret); strings.Join(got, " ") != "token_create/alice/deployer token_revoke/alice/deployer" {
		t.Errorf("audited %v", got)
	}
	expect(t, "revoke of a missing token", e.post(t, "/ui/tokens/missing/revoke", url.Values{"csrf": {csrf}}, admin),
		http.StatusNotFound, "There is no such token.")
}

// TestTokenViewerCannotWrite posts both token forms as a viewer, with a
// valid CSRF token and origin: each is 403 and nothing changes.
func TestTokenViewerCannotWrite(t *testing.T) {
	e := newEnv(t, true)
	admin, adminCSRF := e.signIn(t, "alice", "admins")
	viewer, viewerCSRF := e.signIn(t, "victor", "viewers")
	secret := e.createToken(t, admin, tokenForm(adminCSRF, "deployer"))

	expect(t, "viewer create", e.post(t, "/ui/robots/new", tokenForm(viewerCSRF, "viewer-token"), viewer), http.StatusForbidden, "Forbidden", "viewer")
	expect(t, "viewer revoke", e.post(t, "/ui/tokens/deployer/revoke", url.Values{"csrf": {viewerCSRF}}, viewer), http.StatusForbidden, "Forbidden", "viewer")
	toks, err := e.srv.Admin().ListTokens(t.Context())
	if err != nil || len(toks) != 1 || !toks[0].RevokedAt.IsZero() {
		t.Fatalf("a viewer's post changed the tokens: %+v %v", toks, err)
	}
	if code := e.bearerMe(t, secret); code != http.StatusOK {
		t.Errorf("token after the viewer's revoke = %d, want 200", code)
	}
}

// TestTokenCSRF refuses token creates and revokes without the session's
// CSRF token or from another origin, before anything changes.
func TestTokenCSRF(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	_, otherCSRF := e.signIn(t, "bob", "admins")
	e.createToken(t, admin, tokenForm(csrf, "deployer"))
	for _, tc := range []struct {
		name  string
		token string
		hdr   map[string]string
	}{
		{"empty token", "", nil},
		{"wrong token", csrf + "x", nil},
		{"another session's token", otherCSRF, nil},
		{"cross-site origin", csrf, map[string]string{"Origin": "https://evil.example"}},
		{"no origin or referer", csrf, map[string]string{"Origin": ""}},
	} {
		expect(t, "create, "+tc.name, e.send(t, http.MethodPost, "/ui/robots/new", tokenForm(tc.token, "forged"), tc.hdr, admin),
			http.StatusForbidden, "Request refused")
		expect(t, "revoke, "+tc.name, e.send(t, http.MethodPost, "/ui/tokens/deployer/revoke", url.Values{"csrf": {tc.token}}, tc.hdr, admin),
			http.StatusForbidden, "Request refused")
	}
	toks, err := e.srv.Admin().ListTokens(t.Context())
	if err != nil || len(toks) != 1 || !toks[0].RevokedAt.IsZero() {
		t.Fatalf("a refused request changed the tokens: %+v %v", toks, err)
	}
}

// TestTokenFormErrors checks a refused create shows each problem next to
// its field, keeps what was typed, and creates nothing.
func TestTokenFormErrors(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	e.createToken(t, admin, tokenForm(csrf, "taken"))
	if r := e.post(t, "/ui/tokens/taken/revoke", url.Values{"csrf": {csrf}}, admin); r.code != http.StatusSeeOther {
		t.Fatalf("revoke = %d", r.code)
	}
	form := func(kv ...string) url.Values {
		f := url.Values{"csrf": {csrf}, "name": {"ci"}, "repositories": {"npm"}, "scopes": {"read"}}
		for i := 0; i < len(kv); i += 2 {
			if kv[i+1] == "" {
				f.Del(kv[i])
				continue
			}
			f.Set(kv[i], kv[i+1])
		}
		return f
	}
	for _, tc := range []struct {
		name     string
		form     url.Values
		code     int
		contains []string
	}{
		{"bad name", form("name", "Bad Name"), http.StatusBadRequest, []string{`id="name-error"`, `value="Bad Name"`}},
		{"configuration token's name", form("name", "automation"), http.StatusBadRequest, []string{`id="name-error"`, "configuration"}},
		{"anonymous", form("name", auth.Anonymous), http.StatusBadRequest, []string{`id="name-error"`, "without credentials"}},
		{"revoked token's name", form("name", "taken"), http.StatusConflict, []string{`id="name-error"`, "not reused"}},
		{"no repositories", form("repositories", ""), http.StatusBadRequest, []string{`id="repositories-error"`}},
		{"hostile repository", form("repositories", hostile), http.StatusBadRequest, []string{`id="repositories-error"`}},
		{"no scopes", form("scopes", ""), http.StatusBadRequest, []string{`id="scopes-error"`, `name="scopes" value="read">`}},
		{"admin on one repository", form("scopes", "admin"), http.StatusBadRequest, []string{`id="scopes-error"`, `name="scopes" value="admin" checked`}},
		{"unknown scope", form("scopes", "root"), http.StatusBadRequest, []string{`id="scopes-error"`}},
		{"bad path", form("paths", "@acme/**x"), http.StatusBadRequest, []string{`id="paths-error"`, `aria-invalid="true">@acme/**x</textarea>`}},
		{"range with host bits", form("allowed_cidrs", "10.1.2.3/8"), http.StatusBadRequest, []string{`id="allowed_cidrs-error"`, "did you mean 10.0.0.0/8?", `aria-invalid="true">10.1.2.3/8</textarea>`}},
		{"unparseable expiry", form("expires", "soon"), http.StatusBadRequest, []string{`id="expires-error"`, `value="soon"`}},
		{"zero expiry", form("expires", "0s"), http.StatusBadRequest, []string{`id="expires-error"`, "positive"}},
		{"past expiry", form("expires", "2020-01-01"), http.StatusBadRequest, []string{`id="expires-error"`, "future"}},
		{"two problems", form("name", "Bad Name", "scopes", ""), http.StatusBadRequest, []string{`id="name-error"`, `id="scopes-error"`, "Correct the fields"}},
	} {
		r := e.post(t, "/ui/robots/new", tc.form, admin)
		expect(t, tc.name, r, tc.code, append([]string{"Not created."}, tc.contains...)...)
		if strings.Contains(r.body, `class="secret"`) {
			t.Errorf("%s: a refused create shows a secret", tc.name)
		}
	}
	if toks, _ := e.srv.Admin().ListTokens(t.Context()); len(toks) != 1 {
		t.Fatalf("a refused create stored a token: %+v", toks)
	}
}

// TestTokenFormValues creates tokens with each expiry syntax and the list
// fields' separators, and checks what is stored.
func TestTokenFormValues(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	at := time.Date(2099, 1, 31, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, repos, paths, expires string
		wantRepos, wantPaths        []string
		wantExpires                 time.Time
	}{
		{"by-date", "npm,files", "", "2099-01-31", []string{"npm", "files"}, []string{}, at},
		{"by-time", " npm \r\n files\t", "@acme/*\r\nreleases/** extra/*", "2099-01-31T00:00:00Z", []string{"npm", "files"}, []string{"@acme/*", "releases/**", "extra/*"}, at},
		{"never", "*", "", "", []string{"*"}, []string{}, time.Time{}},
	} {
		e.createToken(t, admin, url.Values{"csrf": {csrf}, "name": {tc.name}, "repositories": {tc.repos}, "paths": {tc.paths},
			"scopes": {"read", "write", "delete"}, "expires": {tc.expires}})
		got, err := e.srv.Admin().GetToken(t.Context(), tc.name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(got.Repositories, " ") != strings.Join(tc.wantRepos, " ") || strings.Join(got.Paths, " ") != strings.Join(tc.wantPaths, " ") ||
			strings.Join(got.Scopes, " ") != "read write delete" || !got.ExpiresAt.Equal(tc.wantExpires) {
			t.Errorf("%s: stored %+v", tc.name, got)
		}
	}
	expect(t, "list", e.get(t, "/ui/tokens", admin), http.StatusOK, "2099-01-31 00:00:00 UTC", "<code>extra/*</code>")
}

// TestTokenAllowedCIDRs: the form's ranges are stored, and the pages of the
// token show them.
func TestTokenAllowedCIDRs(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	e.createToken(t, admin, url.Values{"csrf": {csrf}, "name": {"bound"}, "repositories": {"npm"}, "scopes": {"read"},
		"allowed_cidrs": {"10.0.0.0/8, 192.0.2.7/32\r\n2001:db8::/32\n"}})
	e.createToken(t, admin, url.Values{"csrf": {csrf}, "name": {"free"}, "repositories": {"npm"}, "scopes": {"read"}, "allowed_cidrs": {" \r\n"}})
	for name, want := range map[string]string{"bound": "10.0.0.0/8 192.0.2.7/32 2001:db8::/32", "free": ""} {
		if got, err := e.srv.Admin().GetToken(t.Context(), name); err != nil || strings.Join(got.AllowedCIDRs, " ") != want {
			t.Errorf("%s: stored %q, %v", name, got.AllowedCIDRs, err)
		}
	}
	expect(t, "bound", e.get(t, "/ui/tokens/bound", admin), http.StatusOK, "<dt>Accepted from</dt><dd><code>10.0.0.0/8</code>, <code>192.0.2.7/32</code>, <code>2001:db8::/32</code></dd>")
	expect(t, "free", e.get(t, "/ui/tokens/free", admin), http.StatusOK, `<dt>Accepted from</dt><dd><span class="muted">every address</span></dd>`)
	if r := e.get(t, "/ui/tokens", admin); strings.Count(r.body, "some addresses only") != 1 {
		t.Error("the list does not mark the one token with ranges")
	}
}
