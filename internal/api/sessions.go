package api

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Sessions of the web UI (ADR 0122). An admin sees and ends those of every
// user. Everybody else has the methods named Own, which take the user from
// the caller's session and nothing from the request.

// ListSessions returns the user's sessions that can still be used, the last
// seen first. Admins only.
func (s *Service) ListSessions(ctx context.Context, id session.Identity, userID int64) ([]meta.Session, error) {
	if err := Authorize(id, ActionUsers); err != nil {
		return nil, err
	}
	return s.admin.ListSessions(ctx, userID)
}

// EndSession ends one session of the user. Admins only, and for themselves
// too: unlike a new password, it gives whoever holds their session nothing.
func (s *Service) EndSession(ctx context.Context, id session.Identity, userID, sessionID int64) error {
	if err := Authorize(id, ActionUsers); err != nil {
		return err
	}
	return s.admin.EndSession(ctx, id.Principal, userID, sessionID)
}

// EndSessions ends every session of the user. Admins only.
func (s *Service) EndSessions(ctx context.Context, id session.Identity, userID int64) error {
	if err := Authorize(id, ActionUsers); err != nil {
		return err
	}
	return s.admin.EndSessions(ctx, id.Principal, userID)
}

// HasSessions reports whether the caller has sessions of their own to see: a
// token has none, whoever owns it.
func HasSessions(id session.Identity) bool {
	return id.Via == session.ViaSession && id.UserID != 0
}

// OwnSessions returns the caller's own sessions.
func (s *Service) OwnSessions(ctx context.Context, id session.Identity) ([]meta.Session, error) {
	if !HasSessions(id) {
		return nil, ErrForbidden
	}
	return s.admin.ListSessions(ctx, id.UserID)
}

// EndOwnSession ends one of the caller's own sessions, which may be the one
// in use.
func (s *Service) EndOwnSession(ctx context.Context, id session.Identity, sessionID int64) error {
	if !HasSessions(id) {
		return ErrForbidden
	}
	return s.admin.EndSession(ctx, id.Principal, id.UserID, sessionID)
}

// EndOtherSessions ends the caller's own sessions but the one in use.
func (s *Service) EndOtherSessions(ctx context.Context, id session.Identity) error {
	if !HasSessions(id) {
		return ErrForbidden
	}
	return s.admin.EndOtherSessions(ctx, id.Principal, id.UserID, id.SessionID)
}

// sessionJSON is a session as the API shows it: never the cookie, its hash
// or the CSRF token.
type sessionJSON struct {
	ID         int64     `json:"id"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	MFA        string    `json:"mfa,omitempty"`
	ClientIP   string    `json:"client_ip,omitempty"`
	Browser    string    `json:"browser,omitempty"`
	Current    bool      `json:"current,omitempty"`
}

// listSessions answers GET /api/v1/users/{id}/sessions.
func (h *Handler) listSessions(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, err := userID(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ss, err := h.svc.ListSessions(r.Context(), id, n)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Sessions []sessionJSON `json:"sessions"`
	}{Sessions: make([]sessionJSON, len(ss))}
	for i, x := range ss {
		out.Sessions[i] = sessionJSON{ID: x.ID, CreatedAt: x.CreatedAt, LastSeenAt: x.LastSeen, ExpiresAt: x.ExpiresAt,
			MFA: x.MFA, ClientIP: x.ClientIP, Browser: x.Browser, Current: x.ID == id.SessionID}
	}
	writeJSON(w, http.StatusOK, out)
}

// endSessions answers DELETE /api/v1/users/{id}/sessions.
func (h *Handler) endSessions(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, err := userID(r)
	if err == nil {
		err = h.svc.EndSessions(r.Context(), id, n)
	}
	h.writeEnded(w, r, err)
}

// endSession answers DELETE /api/v1/users/{id}/sessions/{session}.
func (h *Handler) endSession(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, err := userID(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	x, err := strconv.ParseInt(r.PathValue("session"), 10, 64)
	if err != nil || x <= 0 {
		h.fail(w, r, &InvalidError{Field: "session", Msg: "must be a session's numeric id"})
		return
	}
	h.writeEnded(w, r, h.svc.EndSession(r.Context(), id, n, x))
}

func (h *Handler) writeEnded(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
