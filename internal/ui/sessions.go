package ui

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Sessions (ADR 0122): everybody who signs in sees and ends their own at
// session.SessionsPath, and an admin those of any user on the user's page.

func (h *Handler) sessionRoutes() []route {
	return []route{
		{"GET " + session.SessionsPath, h.ownSessions},
		{"POST " + session.SessionsPath + "/end-others", h.endOtherSessions},
		{"POST " + session.SessionsPath + "/{session}/end", h.endOwnSession},
	}
}

// Values of the query parameter "done" after a session was ended, whose
// number is then in "session", or after several were.
const (
	doneSession  = "session"
	doneSessions = "sessions"
)

// sessionRow is a session as the pages show it. It copies the fields rather
// than embed meta.Session, so that no template can reach the cookie's hash or
// the CSRF token of a session.
type sessionRow struct {
	ID                  int64
	CreatedAt, LastSeen time.Time
	// Factor is the second factor, for people. It stands below the time: as
	// a column of its own it pushed the End button off a phone.
	Factor            string
	ClientIP, Browser string
	// Current is whether it is the session that asks.
	Current bool
}

// sessionTable is the data of the template of that name.
type sessionTable struct {
	Rows []sessionRow
	// Path is what "/<id>/end" is posted below.
	Path string
	CSRF string
	Now  time.Time
	// Capped is whether there may be more sessions than Rows.
	Capped bool
}

func (h *Handler) sessionTable(id session.Identity, path string, ss []meta.Session) sessionTable {
	t := sessionTable{Rows: make([]sessionRow, len(ss)), Path: path, CSRF: id.CSRFToken, Now: h.now(), Capped: len(ss) == meta.MaxSessionList}
	for i, x := range ss {
		t.Rows[i] = sessionRow{ID: x.ID, CreatedAt: x.CreatedAt, LastSeen: x.LastSeen,
			ClientIP: x.ClientIP, Browser: x.Browser, Current: x.ID == id.SessionID}
		switch x.MFA {
		case meta.SessionMFATOTP:
			t.Rows[i].Factor = "an app code"
		case meta.SessionMFARecovery:
			t.Rows[i].Factor = "a recovery code"
		case meta.SessionMFAKey:
			t.Rows[i].Factor = "a security key"
		}
	}
	return t
}

// Factors is whether a session had a second factor. Only a local user's can:
// that of an identity provider is not known here.
func (t sessionTable) Factors() bool {
	return slices.ContainsFunc(t.Rows, func(x sessionRow) bool { return x.Factor != "" })
}

// Others is whether there is a session but the one that asks.
func (t sessionTable) Others() bool {
	return slices.ContainsFunc(t.Rows, func(x sessionRow) bool { return !x.Current })
}

// endedNotice is the notice after one session was ended, or "" while the
// session the link names is there.
func (t sessionTable) endedNotice(r *http.Request) string {
	n, err := strconv.ParseInt(r.URL.Query().Get("session"), 10, 64)
	if err != nil {
		return ""
	}
	if slices.ContainsFunc(t.Rows, func(x sessionRow) bool { return x.ID == n }) {
		return ""
	}
	return "The session has ended."
}

type ownSessionsPage struct {
	Sessions sessionTable
	// Local is whether the caller has their password here.
	Local bool
}

// noOwnSessions answers a caller that has no sessions, and reports true.
func (h *Handler) noOwnSessions(w http.ResponseWriter, r *http.Request, id session.Identity) bool {
	if api.HasSessions(id) {
		return false
	}
	h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "Only people who signed in have sessions, and you came with a token or with a session from before there were users."})
	return true
}

func (h *Handler) ownSessions(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.noOwnSessions(w, r, id) {
		return
	}
	ss, err := h.svc.OwnSessions(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	v := view{Title: "Your sessions", ID: id}
	p := ownSessionsPage{Sessions: h.sessionTable(id, session.SessionsPath, ss), Local: v.LocalUser()}
	switch r.URL.Query().Get("done") {
	case doneSession:
		v.Notice = p.Sessions.endedNotice(r)
	case doneSessions:
		if !p.Sessions.Others() {
			v.Notice = "Every other session has ended."
		}
	}
	v.Page = p
	h.render(w, r, http.StatusOK, "sessions.html", v)
}

// sessionID reads the {session} path value, or answers why not.
func (h *Handler) sessionID(w http.ResponseWriter, r *http.Request, id session.Identity) (int64, bool) {
	n, err := strconv.ParseInt(r.PathValue("session"), 10, 64)
	if err != nil || n <= 0 {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "There is no such session."})
		return 0, false
	}
	return n, true
}

func (h *Handler) endOwnSession(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.noOwnSessions(w, r, id) {
		return
	}
	n, ok := h.sessionID(w, r, id)
	if !ok {
		return
	}
	h.sessionEnded(w, r, id, n, session.SessionsPath, h.svc.EndOwnSession(r.Context(), id, n))
}

func (h *Handler) endOtherSessions(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.noOwnSessions(w, r, id) {
		return
	}
	if err := h.svc.EndOtherSessions(r.Context(), id); err != nil {
		h.fail(w, r, id, err)
		return
	}
	http.Redirect(w, r, session.SessionsPath+"?done="+doneSessions, http.StatusSeeOther)
}

// endUserSession ends a session of any user, as DELETE
// /api/v1/users/{id}/sessions/{session} does.
func (h *Handler) endUserSession(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, ok := h.userID(w, r, id)
	if !ok {
		return
	}
	x, ok := h.sessionID(w, r, id)
	if !ok {
		return
	}
	h.sessionEnded(w, r, id, x, userPath(n), h.svc.EndSession(r.Context(), id, n, x))
}

// endUserSessions ends every session of a user, as DELETE
// /api/v1/users/{id}/sessions does.
func (h *Handler) endUserSessions(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, ok := h.userID(w, r, id)
	if !ok {
		return
	}
	if err := h.svc.EndSessions(r.Context(), id, n); err != nil {
		h.fail(w, r, id, err)
		return
	}
	if ownUser(id, n) {
		h.signedOut(w)
		return
	}
	http.Redirect(w, r, userPath(n)+"?done="+doneSessions, http.StatusSeeOther) //nolint:gosec // A path on this server with a parsed number in it.
}

// sessionEnded answers after session n was ended, with err. One that was gone
// already is as good: the button was on a page from before.
func (h *Handler) sessionEnded(w http.ResponseWriter, r *http.Request, id session.Identity, n int64, back string, err error) {
	switch {
	case errors.Is(err, admin.ErrSessionNotFound):
	case err != nil:
		h.fail(w, r, id, err)
		return
	case id.Via == session.ViaSession && n == id.SessionID:
		h.signedOut(w)
		return
	}
	http.Redirect(w, r, back+"?done="+doneSession+"&session="+strconv.FormatInt(n, 10), http.StatusSeeOther) //nolint:gosec // A path on this server with parsed numbers in it.
}

// signedOut answers somebody who ended the session they asked with: a
// redirect would end at the sign-in with no word of what happened.
func (h *Handler) signedOut(w http.ResponseWriter) {
	h.writePage(w, http.StatusOK, session.Page{Title: "Signed out", SignIn: true, Message: "You ended the session you were using, so you are signed out."})
}
