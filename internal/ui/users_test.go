package ui_test

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// testHash is a password hash no page may show.
const testHash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA" //nolint:gosec // A test fixture, not a credential.

// addLocal stores a local user.
func (e *env) addLocal(t *testing.T, u meta.User) meta.User {
	t.Helper()
	u.Kind, u.PasswordHash, u.CreatedAt = meta.UserLocal, testHash, time.Now().Add(-72*time.Hour)
	got, err := e.store.CreateLocalUser(t.Context(), u)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// addSSO stores an SSO user who signed in 3 hours ago.
func (e *env) addSSO(t *testing.T, u meta.User) meta.User {
	t.Helper()
	u.Issuer = "https://idp.example"
	got, err := e.store.UpsertSSOUser(t.Context(), u, time.Now().Add(-3*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// addToken stores an active robot token owned by owner (0: a service
// token) and returns its secret.
func (e *env) addToken(t *testing.T, name string, owner int64) string {
	t.Helper()
	secret := "stw_" + name
	if _, err := e.store.CreateRobotToken(t.Context(), meta.RobotToken{Name: name, SHA256: auth.Hash(secret), Repositories: []string{"*"},
		Scopes: []string{"admin"}, Paths: []string{}, CreatedAt: time.Now().Add(-time.Hour), CreatedBy: "someone", OwnerUserID: owner}); err != nil {
		t.Fatal(err)
	}
	return secret
}

// ssoID returns the ID of the user that signIn made for subject.
func (e *env) ssoID(t *testing.T, subject string) int64 {
	t.Helper()
	u, err := e.store.GetSSOUser(t.Context(), e.idp.URL, subject)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

// userEvents returns the user_* and token_revoke audit events as
// "action/principal/name", once the rows queued so far are written.
func (e *env) userEvents(t *testing.T) string {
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
		if strings.HasPrefix(ev.Action, "user_") && ev.Action != meta.ActionUserEnable || ev.Action == meta.ActionTokenRevoke {
			out = append(out, ev.Action+"/"+ev.Principal+"/"+ev.Coordinates.Name)
		}
	}
	return strings.Join(out, " ")
}

// signedIn is userEvents of these people signing in through single sign-on,
// the first ones of a store.
func signedIn(who ...string) string {
	var out string
	for i, name := range who {
		out += meta.ActionUserSignIn + "/" + name + "/" + id(int64(i+1)) + " "
	}
	return out
}

func disablePath(n int64) string { return "/ui/users/" + id(n) + "/disable" }

// tableRow returns the table row of main content that links to href.
func tableRow(t *testing.T, body, href string) string {
	t.Helper()
	for _, tr := range strings.Split(mainContent(t, body), "<tr>") {
		if strings.Contains(tr, `<th scope="row"`) && strings.Contains(between(tr, "<th", "</th>"), `href="`+href+`"`) {
			return tr
		}
	}
	t.Fatalf("no row links to %s:\n%s", href, body)
	return ""
}

func wantIn(t *testing.T, what, s string, contains ...string) {
	t.Helper()
	for _, c := range contains {
		if !strings.Contains(s, c) {
			t.Errorf("%s lacks %q\n%s", what, c, s)
		}
	}
}

func wantNotIn(t *testing.T, what, s string, absent ...string) {
	t.Helper()
	for _, a := range absent {
		if strings.Contains(s, a) {
			t.Errorf("%s has %q\n%s", what, a, s)
		}
	}
}

// TestUserPages checks the user list, a user's page and the disable
// confirmation: every field, both kinds side by side by email, no hash or
// lockout state, the navigation entry current, and all of it for admins
// only.
func TestUserPages(t *testing.T) {
	e := newEnv(t, true)
	root := e.addLocal(t, meta.User{Username: "root", Role: "admin", Email: "Ada@example.com", MustChangePassword: true})
	other := e.addSSO(t, meta.User{Subject: "sub-other", Role: "viewer"})
	ada := e.addSSO(t, meta.User{Subject: "sub-ada", Role: "admin", DisplayName: "Ada Lovelace", Email: "ada@example.com"})
	gone := e.addLocal(t, meta.User{Username: "gone", Role: "viewer"})
	if _, err := e.store.DisableUser(t.Context(), gone.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	for range 7 {
		if _, err := e.store.RecordSignInFailure(t.Context(), root.ID, time.Now(), func(int) time.Duration { return time.Hour }); err != nil {
			t.Fatal(err)
		}
	}
	e.addToken(t, "ada-ci", ada.ID)
	e.addToken(t, "ada-old", ada.ID)
	e.addToken(t, "svc", 0)
	if _, err := e.store.RevokeRobotToken(t.Context(), "ada-old", time.Now()); err != nil {
		t.Fatal(err)
	}
	admin, _ := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")
	alice := e.ssoID(t, "alice")

	list := e.get(t, "/ui/users", admin)
	expect(t, "list", list, http.StatusOK, "<title>Users · stowhouse</title>")
	wantIn(t, "root's row", tableRow(t, list.body, "/ui/users/"+id(root.ID)), ">root<", ">local<", "Ada@example.com", "<td>admin</td>", ">enabled<", ">never<", ">none<")
	wantIn(t, "ada's row", tableRow(t, list.body, "/ui/users/"+id(ada.ID)), ">sub-ada<", ">SSO<", "Ada Lovelace", "ada@example.com", "<td>admin</td>", "3h 0m ago", "1&nbsp;active", "of&nbsp;2")
	wantIn(t, "gone's row", tableRow(t, list.body, "/ui/users/"+id(gone.ID)), ">gone<", ">disabled<")
	wantIn(t, "alice's own row", tableRow(t, list.body, "/ui/users/"+id(alice)), "(you)")
	at := func(n int64) int { return strings.Index(list.body, `href="/ui/users/`+id(n)+`"`) }
	if at(root.ID) >= at(ada.ID) || at(ada.ID) >= at(other.ID) {
		t.Errorf("the users with one email are not side by side:\n%s", list.body)
	}

	adaPage := e.get(t, "/ui/users/"+id(ada.ID), admin)
	expect(t, "ada's page", adaPage, http.StatusOK, "<title>Ada Lovelace · stowhouse</title>", "<code>sub-ada</code>", "https://idp.example",
		"ada@example.com", ">enabled<", `href="/ui/tokens/ada-ci"`, `href="/ui/tokens/ada-old"`, ">revoked<", `popovertarget="confirm-disable"`)
	wantNotIn(t, "ada's page", mainContent(t, adaPage.body), "/ui/tokens/svc")
	expect(t, "root's page", e.get(t, "/ui/users/"+id(root.ID), admin), http.StatusOK, "<dt>Username</dt><dd>root", "must be changed", "never", "None. A token belongs")
	gonePage := e.get(t, "/ui/users/"+id(gone.ID), admin)
	expect(t, "gone's page", gonePage, http.StatusOK, ">disabled<")
	wantNotIn(t, "a disabled user's page", mainContent(t, gonePage.body), `/disable"`, disablePath(gone.ID))

	confirm := e.get(t, disablePath(ada.ID), admin)
	expect(t, "confirmation", confirm, http.StatusOK, "<title>Disable Ada Lovelace · stowhouse</title>", "sub-ada")
	for what, form := range map[string]string{
		"confirmation page": mainContent(t, confirm.body),
		"popover":           between(adaPage.body, `<div id="confirm-disable" popover`, "</form>"),
	} {
		wantIn(t, what, form, `action="`+disablePath(ada.ID)+`"`, `name="csrf" value="`, `<input type="hidden" name="revoke_tokens" value="false">`,
			`type="checkbox" id="revoke-tokens" name="revoke_tokens" value="true" checked`, `<label for="revoke-tokens">`, "1 active", "within 1h")
		wantNotIn(t, what, form, "your own user")
	}
	expect(t, "own confirmation", e.get(t, disablePath(alice), admin), http.StatusOK, "This is your own user.")
	expect(t, "confirmation for a disabled user", e.get(t, disablePath(gone.ID), admin), http.StatusOK, "nothing more to do")

	paths := []string{"/ui/users", "/ui/users/" + id(ada.ID), disablePath(ada.ID), "/ui/users/" + id(root.ID), disablePath(root.ID)}
	for _, p := range paths {
		r := e.get(t, p, admin)
		nav := between(r.body, `<nav class="mainnav" aria-label="Main">`, "</nav>")
		if cur := ariaCurrent.FindAllStringSubmatch(nav, -1); len(cur) != 1 || cur[0][1] != "/ui/users" {
			t.Errorf("%s: current navigation entries %q, want /ui/users", p, cur)
		}
		checkNavGroups(t, p, nav, "/ui/users")
		wantNotIn(t, p, r.body, "argon2", "aGFzaA", "ocked", "ailed")
	}
	for _, p := range append(paths, "/ui/users/999", "/ui/users/x") {
		r := e.get(t, p, viewer)
		expect(t, "viewer "+p, r, http.StatusForbidden, "Forbidden", "viewer")
		wantNotIn(t, "viewer "+p, r.body, "Ada Lovelace", "ada@example.com", `href="/ui/users"`)
	}
	for _, p := range []string{"/ui/users/999", "/ui/users/x", "/ui/users/0", "/ui/users/999/disable"} {
		expect(t, "missing "+p, e.get(t, p, admin), http.StatusNotFound, "There is no such user.")
	}
	for _, q := range []string{"x", "-1"} {
		expect(t, "bad cursor "+q, e.get(t, "/ui/users?after="+q, admin), http.StatusBadRequest, "after")
	}
}

// TestUserListPages follows the list's cursor over more users than a page
// holds.
func TestUserListPages(t *testing.T) {
	e := newEnv(t, true)
	for i := range 60 {
		e.addLocal(t, meta.User{Username: fmt.Sprintf("u%02d", i), Role: "viewer"})
	}
	admin, _ := e.signIn(t, "alice", "admins")
	r := e.get(t, "/ui/users", admin)
	expect(t, "page 1", r, http.StatusOK, ">u49<", `<a href="/ui/users?after=50" rel="next">`)
	wantNotIn(t, "page 1", mainContent(t, r.body), ">u50<", "First page")
	r = e.get(t, "/ui/users?after=50", admin)
	expect(t, "page 2", r, http.StatusOK, ">u50<", ">u59<", "(you)", `<a href="/ui/users">First page</a>`)
	wantNotIn(t, "page 2", mainContent(t, r.body), ">u49<", `rel="next"`)
	expect(t, "past the end", e.get(t, "/ui/users?after=1000", admin), http.StatusOK, "No users on this page.")
}

// TestTokenOwnerShown checks the owner on the token list and pages: an
// admin gets a link with the user's name, a viewer no more than the number
// the API gives them, and a token without an owner is a service token.
func TestTokenOwnerShown(t *testing.T) {
	e := newEnv(t, true)
	root := e.addLocal(t, meta.User{Username: "root", Role: "admin", DisplayName: "Break glass"})
	ada := e.addSSO(t, meta.User{Subject: "sub-ada", Role: "admin", DisplayName: "Ada Lovelace", Email: "ada@example.com"})
	nameless := e.addSSO(t, meta.User{Subject: "sub-nameless", Role: "viewer"})
	e.addToken(t, "root-ci", root.ID)
	e.addToken(t, "ada-ci", ada.ID)
	e.addToken(t, "kept", nameless.ID)
	if _, err := e.store.DisableUser(t.Context(), nameless.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	e.addToken(t, "svc", 0)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")

	for _, tc := range []struct {
		token        string
		owner        int64
		admin        []string
		viewer       string
		hiddenViewer []string
	}{
		{"root-ci", root.ID, []string{">root<", "local"}, "user " + id(root.ID), []string{"Break glass"}},
		{"ada-ci", ada.ID, []string{">Ada Lovelace<", "SSO"}, "user " + id(ada.ID), []string{"Ada Lovelace", "sub-ada", "ada@example.com"}},
		{"kept", nameless.ID, []string{">sub-nameless<", "SSO", ">disabled<"}, "user " + id(nameless.ID), []string{"sub-nameless", ">disabled<"}},
		{"svc", 0, []string{"service token"}, "service token", nil},
	} {
		href := "/ui/tokens/" + tc.token
		cell := func(c *http.Cookie) map[string]string {
			return map[string]string{
				tc.token + " in the list": tableRow(t, e.get(t, "/ui/tokens", c).body, href),
				tc.token + "'s page":      between(e.get(t, href, c).body, "<dt>Owner</dt>", "</dd>"),
			}
		}
		for what, s := range cell(admin) {
			wantIn(t, "admin, "+what, s, tc.admin...)
			if link := `href="/ui/users/` + id(tc.owner) + `"`; strings.Contains(s, link) != (tc.owner != 0) {
				t.Errorf("admin, %s: link to the owner = %v\n%s", what, tc.owner == 0, s)
			}
		}
		for what, s := range cell(viewer) {
			wantIn(t, "viewer, "+what, s, tc.viewer)
			wantNotIn(t, "viewer, "+what, s, append(tc.hiddenViewer, "/ui/users/")...)
		}
	}

	// A token created through the form belongs to the signed-in user.
	e.createToken(t, admin, tokenForm(csrf, "alice-ci"))
	wantIn(t, "alice's token", tableRow(t, e.get(t, "/ui/tokens", admin).body, "/ui/tokens/alice-ci"), `href="/ui/users/`+id(e.ssoID(t, "alice"))+`"`)
}

// userReads counts the store's user reads and can fail them. It leaves out
// the session check's read of the caller's own user on every request: reads
// of user 1, whom no test signs in as, and of pages.
type userReads struct {
	*testutil.Store
	pages, first atomic.Int64
	fail         atomic.Bool
}

func (s *userReads) GetUser(ctx context.Context, n int64) (meta.User, error) {
	if n == 1 {
		s.first.Add(1)
		if s.fail.Load() {
			return meta.User{}, errors.New(faultText)
		}
	}
	return s.Store.GetUser(ctx, n)
}

func (s *userReads) ListUsers(ctx context.Context, after int64, limit int) ([]meta.User, error) {
	s.pages.Add(1)
	if s.fail.Load() {
		return nil, errors.New(faultText)
	}
	return s.Store.ListUsers(ctx, after, limit)
}

func (s *userReads) ListCurrentUsers(ctx context.Context, after int64, limit int) ([]meta.User, error) {
	s.pages.Add(1)
	if s.fail.Load() {
		return nil, errors.New(faultText)
	}
	return s.Store.ListCurrentUsers(ctx, after, limit)
}

// TestTokenOwnerReads checks that the token list reads its owners by the
// page, not one by one, also past a page's worth of users, reads none for a
// viewer, and that a failed read is a generic 500.
func TestTokenOwnerReads(t *testing.T) {
	var reads *userReads
	e := newEnvWith(t, true, func(s *testutil.Store) meta.Store {
		reads = &userReads{Store: s}
		return reads
	})
	var last meta.User
	for i := range 1100 {
		last = e.addLocal(t, meta.User{Username: "u" + strconv.Itoa(i), Role: "viewer"})
		if i < 40 {
			e.addToken(t, "t"+strconv.Itoa(i), last.ID)
		}
	}
	e.addToken(t, "t-last", last.ID)
	admin, _ := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")

	expect(t, "list", e.get(t, "/ui/tokens", admin), http.StatusOK, ">u0<", ">u39<", ">u1099<")
	if pages, first := reads.pages.Load(), reads.first.Load(); pages != 2 || first != 0 {
		t.Errorf("the list of 41 owned tokens read %d pages of users and user 1 %d times, want 2 and 0", pages, first)
	}
	expect(t, "list, viewer", e.get(t, "/ui/tokens", viewer), http.StatusOK, "user "+id(last.ID))
	expect(t, "token page, viewer", e.get(t, "/ui/tokens/t0", viewer), http.StatusOK, "user 1")
	if pages, first := reads.pages.Load(), reads.first.Load(); pages != 2 || first != 0 {
		t.Errorf("a viewer's pages read users: %d pages, user 1 %d times", pages-2, first)
	}

	reads.fail.Store(true)
	for _, p := range []string{"/ui/tokens", "/ui/tokens/t0", "/ui/users", "/ui/users/1", "/ui/users/1/disable"} {
		expectInternal(t, p, e.get(t, p, admin))
	}
}

// TestUserDisable disables users through the form: with their tokens by
// default, keeping them when the box is unchecked, and revoking kept ones
// later. Sessions end, service tokens stay, and each write is audited as
// the API audits it.
func TestUserDisable(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	bobSession, _ := e.signIn(t, "bob", "admins")
	carolSession, _ := e.signIn(t, "carol", "admins")
	bob, carol := e.ssoID(t, "bob"), e.ssoID(t, "carol")
	bobToken, carolToken, service := e.addToken(t, "bob-ci", bob), e.addToken(t, "carol-ci", carol), e.addToken(t, "svc", 0)

	// A crafted link cannot make an enabled user look disabled.
	wantNotIn(t, "done=disabled on an enabled user", e.get(t, "/ui/users/"+id(bob)+"?done=disabled", admin).body, "User disabled.", `class="notice"`)

	// What a browser sends with the box checked.
	r := e.post(t, disablePath(bob), url.Values{"csrf": {csrf}, "revoke_tokens": {"false", "true"}}, admin)
	if want := "/ui/users/" + id(bob) + "?done=disabled"; r.code != http.StatusSeeOther || r.header.Get("Location") != want {
		t.Fatalf("disable = %d to %q, want %q\n%s", r.code, r.header.Get("Location"), want, r.body)
	}
	wantHeaders(t, "disable redirect", r)
	expect(t, "bob after", e.get(t, r.header.Get("Location"), admin), http.StatusOK, "User disabled.", "This replica refuses their tokens now", ">disabled<", ">revoked<")
	if code := e.bearerMe(t, bobToken); code != http.StatusUnauthorized {
		t.Errorf("bob's token after = %d, want 401", code)
	}
	if r := e.get(t, "/ui/", bobSession); r.code != http.StatusSeeOther {
		t.Errorf("bob's session after = %d, want a redirect to sign-in", r.code)
	}

	// Unchecked: only the hidden field.
	r = e.post(t, disablePath(carol), url.Values{"csrf": {csrf}, "revoke_tokens": {"false"}}, admin)
	if r.code != http.StatusSeeOther {
		t.Fatalf("disable keeping tokens = %d\n%s", r.code, r.body)
	}
	expect(t, "carol after", e.get(t, r.header.Get("Location"), admin), http.StatusOK, "Active tokens they own keep working.", "Revoke their tokens")
	if code := e.bearerMe(t, carolToken); code != http.StatusOK {
		t.Errorf("carol's kept token = %d, want 200", code)
	}
	if r := e.get(t, "/ui/", carolSession); r.code != http.StatusSeeOther {
		t.Errorf("carol's session after = %d, want a redirect to sign-in", r.code)
	}

	// Already disabled: the page offers the tokens' revoke, nothing else.
	r = e.get(t, disablePath(carol), admin)
	expect(t, "carol's confirmation again", r, http.StatusOK, "was disabled at", "1 active token they own still works", `<input type="hidden" name="revoke_tokens" value="true">`)
	wantNotIn(t, "carol's confirmation again", mainContent(t, r.body), `type="checkbox"`, "Disable user</button>")
	// Without the field at all, a post revokes, like the API's default.
	for range 2 {
		if r = e.post(t, disablePath(carol), url.Values{"csrf": {csrf}}, admin); r.code != http.StatusSeeOther {
			t.Fatalf("disable again = %d\n%s", r.code, r.body)
		}
	}
	if code := e.bearerMe(t, carolToken); code != http.StatusUnauthorized {
		t.Errorf("carol's token after the second disable = %d, want 401", code)
	}
	if code := e.bearerMe(t, service); code != http.StatusOK {
		t.Errorf("the service token = %d, want 200", code)
	}
	if got, want := e.userEvents(t), signedIn("alice", "bob", "carol")+"user_disable/alice/"+id(bob)+" token_revoke/alice/bob-ci user_disable/alice/"+id(carol)+" token_revoke/alice/carol-ci"; got != want {
		t.Errorf("audited %q, want %q", got, want)
	}
	expect(t, "disable of a missing user", e.post(t, "/ui/users/999/disable", url.Values{"csrf": {csrf}}, admin), http.StatusNotFound, "There is no such user.")
}

// TestUserDisableSelf disables the caller's own user, as the API allows:
// the answer says so, signed out, since the session is gone. The only admin
// is refused.
func TestUserDisableSelf(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	expect(t, "disable the only admin", e.post(t, disablePath(e.ssoID(t, "alice")), url.Values{"csrf": {csrf}}, admin),
		http.StatusConflict, "Not disabled.", "the last enabled admin who can sign in", `class="mainnav"`)
	e.signIn(t, "bob", "admins")
	r := e.post(t, disablePath(e.ssoID(t, "alice")), url.Values{"csrf": {csrf}, "revoke_tokens": {"false", "true"}}, admin)
	expect(t, "disable self", r, http.StatusOK, "Your user is disabled", "you are signed out")
	wantNotIn(t, "disable self", r.body, `class="mainnav"`, `class="account"`)
	if r := e.get(t, "/ui/", admin); r.code != http.StatusSeeOther || !strings.HasPrefix(r.header.Get("Location"), session.LoginPath) {
		t.Errorf("own session after = %d to %q, want a redirect to sign-in", r.code, r.header.Get("Location"))
	}
	if r := e.callback(t, "alice", "admins"); r.code == http.StatusSeeOther {
		t.Error("a disabled user signed in again")
	}
}

// TestUserDisableRefused posts the disable as a viewer and with a bad CSRF
// token or origin: each is 403 and nothing changes.
func TestUserDisableRefused(t *testing.T) {
	e := newEnv(t, true)
	bob := e.addSSO(t, meta.User{Subject: "bob", Role: "viewer"})
	e.addToken(t, "bob-ci", bob.ID)
	admin, csrf := e.signIn(t, "alice", "admins")
	_, otherCSRF := e.signIn(t, "dave", "admins")
	viewer, viewerCSRF := e.signIn(t, "victor", "viewers")

	expect(t, "viewer", e.post(t, disablePath(bob.ID), url.Values{"csrf": {viewerCSRF}}, viewer), http.StatusForbidden, "Forbidden", "viewer")
	for _, tc := range []struct {
		name, token string
		hdr         map[string]string
	}{
		{"empty token", "", nil},
		{"wrong token", csrf + "x", nil},
		{"another session's token", otherCSRF, nil},
		{"cross-site origin", csrf, map[string]string{"Origin": "https://evil.example"}},
		{"no origin or referer", csrf, map[string]string{"Origin": ""}},
	} {
		expect(t, tc.name, e.send(t, http.MethodPost, disablePath(bob.ID), url.Values{"csrf": {tc.token}}, tc.hdr, admin),
			http.StatusForbidden, "Request refused")
	}
	u, err := e.store.GetUser(t.Context(), bob.ID)
	tok, terr := e.store.GetRobotToken(t.Context(), "bob-ci")
	if err != nil || terr != nil || u.Disabled() || !tok.RevokedAt.IsZero() {
		t.Errorf("a refused request changed the user or token: %+v %v %+v %v", u, err, tok, terr)
	}
}

// TestHostileUserEscaped puts markup in every field an identity provider
// controls and checks each page that shows one escapes it.
func TestHostileUserEscaped(t *testing.T) {
	e := newEnv(t, true)
	u := e.addSSO(t, meta.User{Subject: "sub" + hostile, Role: "viewer", DisplayName: "name" + hostile, Email: "mail" + hostile})
	e.addToken(t, "ci", u.ID)
	admin, _ := e.signIn(t, "alice", "admins")
	p := "/ui/users/" + id(u.ID)
	for path, shown := range map[string][]string{
		"/ui/users": {"sub", "name", "mail"}, p: {"sub", "name", "mail"}, p + "/disable": {"sub", "name", "mail"},
		"/ui/tokens": {"name"}, "/ui/tokens/ci": {"name"},
	} {
		r := e.get(t, path, admin)
		expect(t, path, r, http.StatusOK)
		wantNotIn(t, path, r.body, "<script>", "alert('x')")
		if slices.ContainsFunc(shown, func(s string) bool { return !strings.Contains(r.body, s+html.EscapeString(hostile)) }) {
			t.Errorf("%s: want %v shown escaped\n%s", path, shown, r.body)
		}
	}
}

// TestBearerWriteOwner posts to a page with an owned token as a bearer: the
// audit row carries the token's owner, as through the API (ADR 0062).
func TestBearerWriteOwner(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "ada", "admins")
	ada, bob := e.ssoID(t, "ada"), e.addSSO(t, meta.User{Subject: "bob", Role: "viewer"})
	secret := e.addToken(t, "ada-laptop", ada)
	// The token went straight to the store; a revoke here loads the set.
	eve := e.addSSO(t, meta.User{Subject: "eve", Role: "viewer"})
	e.addToken(t, "eve-ci", eve.ID)
	if r := e.post(t, disablePath(eve.ID), url.Values{"csrf": {csrf}}, admin); r.code != http.StatusSeeOther {
		t.Fatalf("disable eve = %d\n%s", r.code, r.body)
	}
	if r := e.send(t, http.MethodPost, disablePath(bob.ID), url.Values{}, map[string]string{"Authorization": "Bearer " + secret}); r.code != http.StatusSeeOther {
		t.Fatalf("disable bob with a token = %d\n%s", r.code, r.body)
	}
	if got := e.userEvents(t); !strings.Contains(got, "user_disable/ada-laptop/") {
		t.Fatalf("events = %q, want a user_disable by ada-laptop", got)
	}
	events, err := e.store.ListAudit(t.Context(), meta.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		want := int64(0)
		if ev.Principal == "ada-laptop" {
			want = ada
		}
		if ev.OwnerUserID != want {
			t.Errorf("%s by %s has owner %d, want %d", ev.Action, ev.Principal, ev.OwnerUserID, want)
		}
	}
}

// TestUserEnable enables a disabled user from their page: they can sign in
// again, the revoked token stays revoked, and viewers and forged posts are
// refused.
func TestUserEnable(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, viewerCSRF := e.signIn(t, "victor", "viewers")
	e.signIn(t, "bob", "admins")
	bob := e.ssoID(t, "bob")
	token := e.addToken(t, "bob-ci", bob)
	page, enable := "/ui/users/"+id(bob), "/ui/users/"+id(bob)+"/enable"

	wantNotIn(t, "an enabled user", mainContent(t, e.get(t, page, admin).body), "Enable user")
	if r := e.post(t, disablePath(bob), url.Values{"csrf": {csrf}}, admin); r.code != http.StatusSeeOther {
		t.Fatalf("disable = %d\n%s", r.code, r.body)
	}
	if r := e.callback(t, "bob", "admins"); r.code == http.StatusSeeOther {
		t.Fatal("a disabled user signed in")
	}
	expect(t, "disabled", e.get(t, page+"?done=enabled", admin), http.StatusOK, `action="`+enable+`"`, "Enable user</button>")
	wantNotIn(t, "done=enabled on a disabled user", e.get(t, page+"?done=enabled", admin).body, "User enabled.")

	expect(t, "viewer", e.post(t, enable, url.Values{"csrf": {viewerCSRF}}, viewer), http.StatusForbidden, "Forbidden")
	expect(t, "forged", e.post(t, enable, url.Values{"csrf": {"x"}}, admin), http.StatusForbidden, "Request refused")
	if u, err := e.store.GetUser(t.Context(), bob); err != nil || !u.Disabled() {
		t.Fatalf("a refused request enabled the user: %+v %v", u, err)
	}

	r := e.post(t, enable, url.Values{"csrf": {csrf}}, admin)
	if want := page + "?done=enabled"; r.code != http.StatusSeeOther || r.header.Get("Location") != want {
		t.Fatalf("enable = %d to %q, want %q\n%s", r.code, r.header.Get("Location"), want, r.body)
	}
	expect(t, "enabled", e.get(t, r.header.Get("Location"), admin), http.StatusOK, "User enabled.", ">enabled<", ">revoked<")
	if code := e.bearerMe(t, token); code != http.StatusUnauthorized {
		t.Errorf("the revoked token after enable = %d, want 401", code)
	}
	if r := e.callback(t, "bob", "admins"); r.code != http.StatusSeeOther {
		t.Errorf("sign-in after enable = %d, want 303", r.code)
	}
	expect(t, "a missing user", e.post(t, "/ui/users/999/enable", url.Values{"csrf": {csrf}}, admin), http.StatusNotFound, "There is no such user.")
}

// TestSSORoleLostRevokes signs a person in with no matching group: their
// user is disabled and their token revoked, both audited as "system". A
// token an admin kept at an earlier disable goes the same way.
func TestSSORoleLostRevokes(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	e.signIn(t, "bob", "admins")
	e.signIn(t, "carol", "admins")
	bob, carol := e.ssoID(t, "bob"), e.ssoID(t, "carol")
	bobToken, carolToken, service := e.addToken(t, "bob-ci", bob), e.addToken(t, "carol-ci", carol), e.addToken(t, "svc", 0)

	// Carol was disabled before, with her token kept.
	if r := e.post(t, disablePath(carol), url.Values{"csrf": {csrf}, "revoke_tokens": {"false"}}, admin); r.code != http.StatusSeeOther {
		t.Fatalf("disable carol = %d\n%s", r.code, r.body)
	}
	for _, who := range []string{"bob", "carol"} {
		if r := e.callback(t, who, "staff"); r.code != http.StatusForbidden {
			t.Fatalf("%s's sign-in with no role = %d", who, r.code)
		}
	}
	if u, err := e.store.GetUser(t.Context(), bob); err != nil || !u.Disabled() {
		t.Errorf("bob = %+v, %v; want disabled", u, err)
	}
	for name, tc := range map[string]struct {
		token string
		want  int
	}{"bob's": {bobToken, http.StatusUnauthorized}, "carol's": {carolToken, http.StatusUnauthorized}, "the service": {service, http.StatusOK}} {
		if code := e.bearerMe(t, tc.token); code != tc.want {
			t.Errorf("%s token = %d, want %d", name, code, tc.want)
		}
	}
	want := signedIn("alice", "bob", "carol") + "user_disable/alice/" + id(carol) +
		" user_disable/system/" + id(bob) + " token_revoke/system/bob-ci user_sign_in_refuse/bob/" + id(bob) +
		" token_revoke/system/carol-ci user_sign_in_refuse/carol/" + id(carol)
	if got := e.userEvents(t); got != want {
		t.Errorf("audited %q, want %q", got, want)
	}
}

const (
	oneTime = "one time passphrase"
	noUser  = "There is no such user."
)

// newLocalEnv is newEnv with local users on.
func newLocalEnv(t *testing.T) *env {
	t.Helper()
	return newEnvConfig(t, true, nil, func(c *config.Config) { c.UI.LocalUsers.Enabled = true })
}

// TestUserCreate creates a local user through the form: the browser gets the
// user's page, never the password back, and problems stand at their field.
func TestUserCreate(t *testing.T) {
	e := newLocalEnv(t)
	admin, csrf := e.signIn(t, "alice", "admins")
	expect(t, "list", e.get(t, "/ui/users", admin), http.StatusOK, `href="/ui/users/new"`)
	form := e.get(t, "/ui/users/new", admin)
	expect(t, "form", form, http.StatusOK, `type="password" autocomplete="new-password"`, `<option value="viewer" selected>`)
	wantNotIn(t, "form with roles on repositories off", form.body, `value="none"`)

	post := func(name, role, pw, confirm string) reply {
		return e.post(t, "/ui/users/new", url.Values{"csrf": {csrf}, "username": {name}, "role": {role}, "password": {pw}, "confirm_password": {confirm},
			"display_name": {"Lee" + hostile}, "email": {"lee@example.com"}}, admin)
	}
	for _, tc := range []struct {
		name string
		r    reply
		code int
		want string
	}{
		{"passwords differ", post("lee", "viewer", oneTime, oneTime+"x"), http.StatusBadRequest, `id="password-error">the two passwords differ`},
		{"short password", post("lee", "viewer", "short-one", "short-one"), http.StatusBadRequest, `id="password-error">must be at least 12 characters`},
		{"bad username", post("l e", "viewer", oneTime, oneTime), http.StatusBadRequest, `id="username-error"`},
		{"unknown role", post("lee", "root", oneTime, oneTime), http.StatusBadRequest, `id="role-error"`},
	} {
		expect(t, tc.name, tc.r, tc.code, "Not created.", tc.want)
		wantNotIn(t, tc.name, tc.r.body, oneTime, "short-one", "<script>alert")
	}
	r := post("lee", "viewer", oneTime, oneTime)
	if r.code != http.StatusSeeOther || !strings.HasSuffix(r.header.Get("Location"), "?done=created") {
		t.Fatalf("create = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	u, err := e.store.GetLocalUser(t.Context(), "lee")
	if err != nil || !u.MustChangePassword || u.Role != "viewer" || u.Email != "lee@example.com" {
		t.Fatalf("stored = %+v, %v", u, err)
	}
	page := e.get(t, r.header.Get("Location"), admin)
	expect(t, "created", page, http.StatusOK, "User created.", "lee@example.com")
	wantNotIn(t, "created", page.body, oneTime, u.PasswordHash, "<script>alert")
	expect(t, "the same name", post("LEE", "viewer", oneTime, oneTime), http.StatusConflict, `id="username-error"`, "never reused")
	if got, want := e.userEvents(t), signedIn("alice")+"user_create/alice/"+id(u.ID); got != want {
		t.Errorf("audited %q, want %q", got, want)
	}
	for what, log := range map[string]string{"log": e.logs.String(), "audit": e.audit.String()} {
		wantNotIn(t, what, log, oneTime, "argon2id")
	}
}

// TestUserManage changes a local user's role and password, unlocks and
// deletes them from their pages.
func TestUserManage(t *testing.T) {
	e := newLocalEnv(t)
	admin, csrf := e.signIn(t, "alice", "admins")
	lee := e.addLocal(t, meta.User{Username: "lee", Role: "viewer"})
	keep, gone := e.addToken(t, "lee-ci", lee.ID), "/ui/users/"+id(lee.ID)
	do := func(action string, form url.Values) reply {
		if form == nil {
			form = url.Values{}
		}
		form.Set("csrf", csrf)
		return e.post(t, gone+"/"+action, form, admin)
	}
	follow := func(what string, r reply, want ...string) {
		t.Helper()
		if r.code != http.StatusSeeOther {
			t.Fatalf("%s = %d\n%s", what, r.code, r.body)
		}
		expect(t, what, e.get(t, r.header.Get("Location"), admin), http.StatusOK, want...)
	}
	expect(t, "page", e.get(t, gone, admin), http.StatusOK, "Save role", "Reset password", "Clear lockout", "Delete this user")

	follow("role", do("role", url.Values{"role": {"admin"}}), "Their role is admin.")
	expect(t, "unknown role", do("role", url.Values{"role": {"root"}}), http.StatusBadRequest, "Not changed.", "must be admin, viewer or none")
	follow("unlock", do("unlock", nil), "lockout cleared")

	pw := func(a, b string) url.Values { return url.Values{"password": {a}, "confirm_password": {b}} }
	expect(t, "reset form", e.get(t, gone+"/password", admin), http.StatusOK, `autocomplete="new-password"`, "1 active")
	for what, r := range map[string]reply{"differ": do("password", pw(oneTime, "x")), "short": do("password", pw("short-one", "short-one"))} {
		expect(t, what, r, http.StatusBadRequest, "Not changed.")
		wantNotIn(t, what, r.body, oneTime, "short-one")
	}
	follow("reset", do("password", pw(oneTime, oneTime)), "Password set.")
	if u, err := e.store.GetUser(t.Context(), lee.ID); err != nil || !u.MustChangePassword || u.PasswordHash == testHash {
		t.Errorf("after the reset = %+v, %v", u, err)
	}
	if code := e.bearerMe(t, keep); code != http.StatusOK {
		t.Errorf("a token after a reset that keeps tokens = %d", code)
	}

	expect(t, "no second factor", e.get(t, gone, admin), http.StatusOK, "<dt>Two-step sign-in</dt><dd>off</dd>")
	wantNotIn(t, "no second factor", e.get(t, gone, admin).body, "Reset two-step sign-in")
	testutil.EnrolMFA(t, e.store, lee.ID)
	expect(t, "second factor", e.get(t, gone, admin), http.StatusOK, "on since", "Reset two-step sign-in", `action="`+gone+`/mfa"`)
	follow("second factor reset", do("mfa", nil), "Two-step sign-in reset.", "<dd>off</dd>")

	expect(t, "delete confirmation", e.get(t, gone+"/delete", admin), http.StatusOK, "1 active token they own is revoked", "cannot be undone")
	follow("delete", do("delete", nil), "User deleted.", ">deleted<", ">revoked<")
	wantNotIn(t, "a deleted user's page", mainContent(t, e.get(t, gone, admin).body), "<form", "Enable user", "Save role")
	if code := e.bearerMe(t, keep); code != http.StatusUnauthorized {
		t.Errorf("a token of the deleted user = %d, want 401", code)
	}
	wantNotIn(t, "list", mainContent(t, e.get(t, "/ui/users", admin).body), `href="`+gone+`"`)
	expect(t, "list with deleted", e.get(t, "/ui/users?deleted=true", admin), http.StatusOK, `href="`+gone+`"`, ">deleted<")
	expect(t, "the token's page still names them", e.get(t, "/ui/tokens/lee-ci", admin), http.StatusOK, ">lee<")
	expect(t, "role of a deleted user", do("role", url.Values{"role": {"admin"}}), http.StatusConflict, "the user is deleted")

	n := id(lee.ID)
	if got, want := e.userEvents(t), signedIn("alice")+"user_role_change/alice/"+n+" user_unlock/alice/local:lee user_password_reset/alice/"+n+
		" user_mfa_reset/alice/"+n+" user_delete/alice/"+n+" token_revoke/alice/lee-ci"; got != want {
		t.Errorf("audited %q, want %q", got, want)
	}
	for what, log := range map[string]string{"log": e.logs.String(), "audit": e.audit.String()} {
		wantNotIn(t, what, log, oneTime, "short-one", "argon2id")
	}
}

// TestUserManageRefused: a viewer, a forged post, an SSO user and the
// caller's own user.
func TestUserManageRefused(t *testing.T) {
	e := newLocalEnv(t)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, viewerCSRF := e.signIn(t, "victor", "viewers")
	lee := e.addLocal(t, meta.User{Username: "lee", Role: "viewer"})
	posts := map[string]url.Values{
		"/ui/users/new":                         {"username": {"eve"}, "role": {"admin"}, "password": {oneTime}, "confirm_password": {oneTime}},
		"/ui/users/" + id(lee.ID) + "/role":     {"role": {"admin"}},
		"/ui/users/" + id(lee.ID) + "/password": {"password": {oneTime}, "confirm_password": {oneTime}},
		"/ui/users/" + id(lee.ID) + "/unlock":   {},
		"/ui/users/" + id(lee.ID) + "/mfa":      {},
		"/ui/users/" + id(lee.ID) + "/delete":   {},
	}
	for path, form := range posts {
		form.Set("csrf", viewerCSRF)
		expect(t, path+" as a viewer", e.post(t, path, form, viewer), http.StatusForbidden, "Forbidden")
		form.Set("csrf", viewerCSRF)
		expect(t, path+" with another's CSRF token", e.post(t, path, form, admin), http.StatusForbidden, "Request refused")
		form.Set("csrf", csrf)
		expect(t, path+" cross-site", e.send(t, http.MethodPost, path, form, map[string]string{"Origin": "https://evil.example"}, admin), http.StatusForbidden, "Request refused")
		if missing := strings.Replace(path, id(lee.ID), "9999", 1); missing != path {
			expect(t, missing, e.post(t, missing, form, admin), http.StatusNotFound, noUser)
		}
	}
	for _, path := range []string{"/ui/users/new", "/ui/users/" + id(lee.ID) + "/password", "/ui/users/" + id(lee.ID) + "/delete"} {
		expect(t, path+" as a viewer", e.get(t, path, viewer), http.StatusForbidden, "Forbidden")
	}
	if u, err := e.store.GetUser(t.Context(), lee.ID); err != nil || u.Role != "viewer" || u.PasswordHash != testHash || u.Deleted() {
		t.Errorf("a refused request changed the user: %+v, %v", u, err)
	}

	self := "/ui/users/" + id(e.ssoID(t, "alice"))
	page := e.get(t, self, admin)
	expect(t, "an SSO user", page, http.StatusOK, "identity provider")
	wantNotIn(t, "an SSO user", mainContent(t, page.body), "Save role", "Reset password", "Clear lockout")
	for path, form := range map[string]url.Values{"/role": {"role": {"viewer"}}, "/unlock": {}, "/mfa": {}} {
		form.Set("csrf", csrf)
		expect(t, path+" of an SSO user", e.post(t, self+path, form, admin), http.StatusConflict, "single sign-on")
	}
	expect(t, "delete the only admin", e.post(t, self+"/delete", url.Values{"csrf": {csrf}}, admin), http.StatusConflict, "Not deleted.", "the last enabled admin")
	e.signIn(t, "bob", "admins")
	r := e.post(t, self+"/delete", url.Values{"csrf": {csrf}}, admin)
	expect(t, "delete self", r, http.StatusOK, "Your user is deleted")
	if r := e.callback(t, "alice", "admins"); r.code == http.StatusSeeOther {
		t.Error("a deleted SSO user signed in again")
	}
}

// TestUserFormsLocalOff: with local sign-in off there is no create form and
// no reset.
func TestUserFormsLocalOff(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	lee := e.addLocal(t, meta.User{Username: "lee", Role: "viewer"})
	wantNotIn(t, "list", e.get(t, "/ui/users", admin).body, "/ui/users/new")
	expect(t, "form", e.get(t, "/ui/users/new", admin), http.StatusConflict, "ui.local_users.enabled")
	path := "/ui/users/" + id(lee.ID) + "/password"
	expect(t, "reset form", e.get(t, path, admin), http.StatusOK, "Local users are off")
	expect(t, "reset", e.post(t, path, url.Values{"csrf": {csrf}, "password": {oneTime}, "confirm_password": {oneTime}}, admin), http.StatusConflict, "ui.local_users.enabled")
}
