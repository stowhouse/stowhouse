package api_test

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
)

type sessionReply struct {
	ID      int64  `json:"id"`
	MFA     string `json:"mfa"`
	Current bool   `json:"current"`
}

func (e *env) sessions(t *testing.T, path string, hdr map[string]string, cookies ...*http.Cookie) []sessionReply {
	t.Helper()
	r := e.do(t, http.MethodGet, path, hdr, nil, cookies...)
	wantReply(t, "GET "+path, r, http.StatusOK, `"sessions":[`)
	if s := body(r); strings.Contains(s, "csrf") || strings.Contains(s, "hash") {
		t.Errorf("the list has more than it may: %s", s)
	}
	var out struct{ Sessions []sessionReply }
	if err := decode(t, r, &out); err != nil {
		t.Fatal(err)
	}
	return out.Sessions
}

// TestUserSessions lists and ends sessions as an admin, by token and by
// session, the admin's own included.
func TestUserSessions(t *testing.T) {
	e := newEnv(t, true)
	ada, vic := e.addUser(t, "ada", meta.UserRoleAdmin), e.addUser(t, "vic", meta.UserRoleViewer)
	path := func(u meta.User) string { return "/api/v1/users/" + strconv.FormatInt(u.ID, 10) + "/sessions" }
	one := func(u meta.User, n int64) string { return path(u) + "/" + strconv.FormatInt(n, 10) }
	if got := e.sessions(t, path(vic), admin()); len(got) != 0 {
		t.Errorf("before any sign-in: %+v", got)
	}
	first, _ := e.userSession(t, vic)
	second, _ := e.userSession(t, vic)
	got := e.sessions(t, path(vic), admin())
	if len(got) != 2 || got[0].Current || got[1].Current {
		t.Fatalf("sessions = %+v, want 2, none of them the token's", got)
	}
	// The second one made has the higher number.
	n := min(got[0].ID, got[1].ID)
	wantReply(t, "another user's session", e.do(t, http.MethodDelete, one(ada, n), admin(), nil), http.StatusNotFound, "no such session")
	wantReply(t, "one", e.do(t, http.MethodDelete, one(vic, n), admin(), nil), http.StatusNoContent, "")
	wantReply(t, "one again", e.do(t, http.MethodDelete, one(vic, n), admin(), nil), http.StatusNotFound, "no such session")
	wantReply(t, "the ended one", e.do(t, http.MethodGet, "/api/v1/repositories", nil, nil, first), http.StatusUnauthorized, "")
	wantReply(t, "the other one", e.do(t, http.MethodGet, "/api/v1/repositories", nil, nil, second), http.StatusOK, "")
	wantReply(t, "all", e.do(t, http.MethodDelete, path(vic), admin(), nil), http.StatusNoContent, "")
	wantReply(t, "after all", e.do(t, http.MethodGet, "/api/v1/repositories", nil, nil, second), http.StatusUnauthorized, "")

	// One's own, unlike a password reset: it gives nobody anything.
	sc, csrf := e.userSession(t, ada)
	other, _ := e.userSession(t, ada)
	mine := e.sessions(t, path(ada), nil, sc)
	i := 0
	if len(mine) == 2 && mine[1].Current {
		i = 1
	}
	if len(mine) != 2 || !mine[i].Current || mine[1-i].Current {
		t.Fatalf("own sessions = %+v, want 2 and one current", mine)
	}
	wantReply(t, "own, without CSRF", e.do(t, http.MethodDelete, path(ada), map[string]string{"Origin": e.url}, nil, sc), http.StatusForbidden, "")
	wantReply(t, "the one in use", e.do(t, http.MethodDelete, one(ada, mine[i].ID), e.writeHeaders(csrf), nil, sc), http.StatusNoContent, "")
	wantReply(t, "after it", e.do(t, http.MethodGet, "/api/v1/repositories", nil, nil, sc), http.StatusUnauthorized, "")
	wantReply(t, "the other", e.do(t, http.MethodGet, "/api/v1/repositories", nil, nil, other), http.StatusOK, "")

	for _, bad := range []string{"/x", "/0", "/-1"} {
		wantReply(t, "session "+bad, e.do(t, http.MethodDelete, path(vic)+bad, admin(), nil), http.StatusBadRequest, `"field":"session"`)
	}
	for _, m := range []string{http.MethodGet, http.MethodDelete} {
		wantReply(t, m+" of no user", e.do(t, m, "/api/v1/users/9999/sessions", admin(), nil), http.StatusNotFound, "")
		wantReply(t, m+" of a bad id", e.do(t, m, "/api/v1/users/x/sessions", admin(), nil), http.StatusBadRequest, `"field":"id"`)
	}

	var audited []string
	for _, ev := range e.auditEvents(t) {
		if ev.Action == meta.ActionUserSessionEnd {
			audited = append(audited, ev.Coordinates.Name+ev.Reason[strings.LastIndex(ev.Reason, " "):])
		}
	}
	id := func(n int64) string { return strconv.FormatInt(n, 10) }
	if want := id(vic.ID) + " sessions=" + id(n) + "," + id(vic.ID) + " sessions=all," + id(ada.ID) + " sessions=" + id(mine[i].ID); strings.Join(audited, ",") != want {
		t.Errorf("audited %v, want %s", audited, want)
	}
}

func TestUserSessionsRefused(t *testing.T) {
	e := newEnv(t, true)
	ada, vic := e.addUser(t, "ada", meta.UserRoleAdmin), e.addUser(t, "vic", meta.UserRoleViewer)
	asc, _ := e.userSession(t, ada)
	vsc, vcsrf := e.userSession(t, vic)
	for _, u := range []meta.User{ada, vic} { // A viewer's own too: people have a page for theirs.
		at := "/api/v1/users/" + strconv.FormatInt(u.ID, 10) + "/sessions"
		for _, c := range []struct{ method, path string }{{http.MethodGet, at}, {http.MethodDelete, at}, {http.MethodDelete, at + "/1"}} {
			what := c.method + " " + c.path
			wantReply(t, what+" as a viewer", e.do(t, c.method, c.path, e.writeHeaders(vcsrf), nil, vsc), http.StatusForbidden, "")
			wantReply(t, what+" with a read token", e.do(t, c.method, c.path, bearer(tokenRead), nil), http.StatusForbidden, "")
			wantReply(t, what+" anonymously", e.do(t, c.method, c.path, nil, nil), http.StatusUnauthorized, "")
		}
	}
	for what, c := range map[string]*http.Cookie{"ada's": asc, "vic's": vsc} {
		wantReply(t, what+" session", e.do(t, http.MethodGet, "/api/v1/repositories", nil, nil, c), http.StatusOK, "")
	}
}
