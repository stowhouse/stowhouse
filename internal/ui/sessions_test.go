package ui_test

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var endForm = regexp.MustCompile(`action="(/ui/[a-z0-9/]*sessions/[0-9]+/end)"`)

// endForms are the paths of the End buttons in a page.
func endForms(body string) []string {
	var out []string
	for _, m := range endForm.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

func (e *env) wantSignedIn(t *testing.T, what string, c *http.Cookie, want bool) {
	t.Helper()
	if r := e.get(t, "/ui/", c); (r.code == http.StatusOK) != want {
		t.Errorf("%s: the overview is %d, want signed in %t", what, r.code, want)
	}
}

// TestOwnSessions: whoever signed in, with whatever role, sees and ends their
// own sessions, and only those.
func TestOwnSessions(t *testing.T) {
	for group, repo := range map[string]string{"admins": "", "viewers": "", "team": "lib"} {
		t.Run(group, func(t *testing.T) {
			e := newEnv(t, true)
			if repo != "" {
				e = rolesEnv(t)
				e.bindGroup(t, group, repo, meta.RepositoryReader)
			}
			bob, _ := e.signIn(t, "bob", "admins")
			here, csrf := e.signIn(t, "vic", group)
			second, _ := e.signIn(t, "vic", group)
			third, _ := e.signIn(t, "vic", group)

			page := e.get(t, "/ui/sessions", here)
			expect(t, "page", page, http.StatusOK, "<title>Your sessions · stowhouse</title>", "this session", "127.0.0.1", "another client",
				"End all other sessions", "with your identity provider", `<a href="/ui/sessions">vic`)
			wantHeaders(t, "page", page)
			ends := endForms(page.body)
			if len(ends) != 2 || strings.Count(mainContent(t, page.body), "Sign out") != 1 {
				t.Fatalf("End buttons for %v, want the 2 other sessions and Sign out for this one:\n%s", ends, page.body)
			}
			do := func(path string) reply {
				t.Helper()
				return e.post(t, path, url.Values{"csrf": {csrf}}, here)
			}
			// The list is newest first: ends[0] is third's.
			r := do(ends[0])
			if r.code != http.StatusSeeOther {
				t.Fatalf("end = %d: %s", r.code, r.body)
			}
			expect(t, "after it", e.get(t, r.header.Get("Location"), here), http.StatusOK, "The session has ended.")
			e.wantSignedIn(t, "the ended one", third, false)
			e.wantSignedIn(t, "another one", second, true)
			wantNotIn(t, "a link that names a session that is there", e.get(t, "/ui/sessions?done=session&session="+strings.Split(ends[1], "/")[3], here).body, "The session has ended.")
			// The button of a page from before.
			if r := do(ends[0]); r.code != http.StatusSeeOther {
				t.Errorf("end again = %d", r.code)
			}

			// Bob's, by its number.
			theirs := endForms(e.get(t, "/ui/users/"+id(e.ssoID(t, "vic")), bob).body)
			if len(theirs) != 2 {
				t.Fatalf("an admin sees End buttons %v, want 2", theirs)
			}
			mine := strings.Join(theirs, " ") + " "
			for n := range int64(10) {
				if !strings.Contains(mine, "/sessions/"+id(n)+"/end ") {
					do("/ui/sessions/" + id(n) + "/end")
				}
			}
			e.wantSignedIn(t, "somebody else's", bob, true)
			e.wantSignedIn(t, "one's own", second, true)

			r = do("/ui/sessions/end-others")
			if r.code != http.StatusSeeOther {
				t.Fatalf("end others = %d: %s", r.code, r.body)
			}
			after := e.get(t, r.header.Get("Location"), here)
			expect(t, "after the others", after, http.StatusOK, "Every other session has ended.")
			wantNotIn(t, "after the others", after.body, "End all other sessions")
			e.wantSignedIn(t, "the other", second, false)
			e.wantSignedIn(t, "this one", here, true)
			e.wantSignedIn(t, "somebody else's", bob, true)

			expect(t, "no such page", do("/ui/sessions/x/end"), http.StatusNotFound, "no such session")
			vic := id(e.ssoID(t, "vic"))
			if got, want := e.userEvents(t), strings.Repeat("user_session_end/vic/"+vic+" ", 2); !strings.HasSuffix(got+" ", " "+want) {
				t.Errorf("audited %q, want it to end in %q", got, want)
			}
		})
	}
}

// TestEndCurrentSession: a post that names the session it comes with signs the
// browser out and says so.
func TestEndCurrentSession(t *testing.T) {
	e := newEnv(t, true)
	c, csrf := e.signIn(t, "alice", "admins")
	other, _ := e.signIn(t, "alice", "admins")
	ends := endForms(e.get(t, "/ui/sessions", other).body) // The other one's view has c's number.
	if len(ends) != 1 {
		t.Fatalf("End buttons for %v, want 1", ends)
	}
	r := e.post(t, ends[0], url.Values{"csrf": {csrf}}, c)
	expect(t, "end the one in use", r, http.StatusOK, "Signed out", "/ui/auth/login")
	wantNotIn(t, "end the one in use", r.body, `class="mainnav"`)
	e.wantSignedIn(t, "it", c, false)
	e.wantSignedIn(t, "the other", other, true)
}

// TestOwnSessionsRefused: a forged post ends nothing, and a token has no
// sessions, whoever owns it.
func TestOwnSessionsRefused(t *testing.T) {
	e := newEnv(t, true)
	c, csrf := e.signIn(t, "alice", "admins")
	other, otherCSRF := e.signIn(t, "alice", "admins")
	ends := endForms(e.get(t, "/ui/sessions", c).body)
	if len(ends) != 1 {
		t.Fatalf("End buttons for %v, want 1", ends)
	}
	for _, path := range []string{ends[0], "/ui/sessions/end-others"} {
		expect(t, path+" with another's CSRF token", e.post(t, path, url.Values{"csrf": {otherCSRF}}, c), http.StatusForbidden, "Request refused")
		expect(t, path+" cross-site", e.send(t, http.MethodPost, path, url.Values{"csrf": {csrf}}, map[string]string{"Origin": "https://evil.example"}, c), http.StatusForbidden, "Request refused")
	}
	bearer := map[string]string{"Authorization": "Bearer " + e.createToken(t, c, tokenForm(csrf, "alice-ci"))}
	expect(t, "the page with a token", e.send(t, http.MethodGet, "/ui/sessions", nil, bearer), http.StatusNotFound, "Only people who signed in have sessions")
	expect(t, "end others with a token", e.send(t, http.MethodPost, "/ui/sessions/end-others", url.Values{}, bearer), http.StatusNotFound, "Only people")
	e.wantSignedIn(t, "this one", c, true)
	e.wantSignedIn(t, "the other", other, true)
	if r := e.get(t, "/ui/sessions", nil); r.code != http.StatusSeeOther {
		t.Errorf("signed out = %d, want the sign-in", r.code)
	}
}

// TestAdminEndsSessions: an admin sees the sessions of any user on their page
// and ends one or all, and nobody else does.
func TestAdminEndsSessions(t *testing.T) {
	e := newLocalEnv(t)
	admin, csrf := e.signIn(t, "alice", "admins")
	first, viewerCSRF := e.signIn(t, "vic", "viewers")
	second, _ := e.signIn(t, "vic", "viewers")
	n := e.ssoID(t, "vic")
	at := "/ui/users/" + id(n)
	page := e.get(t, at, admin)
	ends := endForms(page.body)
	expect(t, "page", page, http.StatusOK, "End all sessions", "127.0.0.1")
	if len(ends) != 2 {
		t.Fatalf("End buttons for %v, want 2", ends)
	}
	for _, path := range []string{ends[0], at + "/sessions/end"} {
		expect(t, path+" as a viewer", e.post(t, path, url.Values{"csrf": {viewerCSRF}}, first), http.StatusForbidden, "Forbidden")
		expect(t, path+" with another's CSRF token", e.post(t, path, url.Values{"csrf": {viewerCSRF}}, admin), http.StatusForbidden, "Request refused")
		expect(t, path+" of no user", e.post(t, strings.Replace(path, at, "/ui/users/9999", 1), url.Values{"csrf": {csrf}}, admin), http.StatusNotFound, noUser)
	}
	wantNotIn(t, "SSO sessions", page.body, "password only")
	lee := e.addLocal(t, meta.User{Username: "lee", Role: "viewer"})
	now := time.Now()
	for hash, factor := range map[string]string{"a": meta.SessionMFATOTP, "b": meta.SessionMFARecovery, "c": ""} { // c: of an older replica.
		if err := e.store.CreateSession(t.Context(), meta.Session{IDHash: strings.Repeat(hash, 64), Subject: "local:lee", Role: "viewer", CSRFToken: "lees-form-token",
			CreatedAt: now, LastSeen: now, ExpiresAt: now.Add(time.Hour), UserID: lee.ID, MFA: factor}); err != nil {
			t.Fatal(err)
		}
	}
	leePage := e.get(t, "/ui/users/"+id(lee.ID), admin)
	expect(t, "a local user's sessions", leePage, http.StatusOK, "with an app code", "with a recovery code", "password only", "not recorded")
	wantNotIn(t, "a local user's sessions", leePage.body, "lees-form-token", strings.Repeat("a", 64), testHash)

	do := func(path string) reply {
		t.Helper()
		r := e.post(t, path, url.Values{"csrf": {csrf}}, admin)
		if r.code != http.StatusSeeOther {
			t.Fatalf("%s = %d: %s", path, r.code, r.body)
		}
		return e.get(t, r.header.Get("Location"), admin)
	}
	expect(t, "one", do(ends[1]), http.StatusOK, "The session has ended.")
	e.wantSignedIn(t, "the first", first, false)
	e.wantSignedIn(t, "the second", second, true)
	expect(t, "all", do(at+"/sessions/end"), http.StatusOK, "They have no session now.", "None. They are not signed in")
	e.wantSignedIn(t, "the second", second, false)

	self := "/ui/users/" + id(e.ssoID(t, "alice"))
	expect(t, "own user", e.get(t, self, admin), http.StatusOK, "This is your own user</strong>: you are signed out too.")
	expect(t, "all of one's own", e.post(t, self+"/sessions/end", url.Values{"csrf": {csrf}}, admin), http.StatusOK, "you are signed out")
	e.wantSignedIn(t, "one's own", admin, false)
}

// TestUserPagePassword: an admin sees how old a password is, and with an
// expiry until when it lasts.
func TestUserPagePassword(t *testing.T) {
	e := newLocalEnv(t)
	admin, _ := e.signIn(t, "alice", "admins")
	lee := e.addLocal(t, meta.User{Username: "lee", Role: "viewer"})
	page := e.get(t, "/ui/users/"+id(lee.ID), admin)
	expect(t, "without an expiry", page, http.StatusOK, "<dt>Password</dt><dd>in use since")
	wantNotIn(t, "without an expiry", page.body, "must be changed by")

	e = newEnvConfig(t, true, nil, func(c *config.Config) {
		c.UI.LocalUsers.Enabled, c.UI.LocalUsers.PasswordMaxAge = true, config.Duration(90*24*time.Hour)
	})
	admin, _ = e.signIn(t, "alice", "admins")
	lee = e.addLocal(t, meta.User{Username: "lee", Role: "viewer"})
	expect(t, "with an expiry", e.get(t, "/ui/users/"+id(lee.ID), admin), http.StatusOK, "in use since", "must be changed by")
	if _, err := e.store.SetPassword(t.Context(), lee.ID, testHash, testHash, false, time.Now().Add(-91*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	expect(t, "expired", e.get(t, "/ui/users/"+id(lee.ID), admin), http.StatusOK, "<dt>Password</dt><dd>has expired")
	wantNotIn(t, "an SSO user", e.get(t, "/ui/users/"+id(e.ssoID(t, "alice")), admin).body, "<dt>Password</dt>")
}
