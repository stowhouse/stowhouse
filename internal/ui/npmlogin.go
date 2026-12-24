package ui

import (
	"errors"
	"net/http"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/npmlogin"
	"github.com/stowhouse/stowhouse/internal/session"
)

// The npm login page (ADR 0069) is where `npm login` sends a person: it
// shows what asks for a token and from where, and approves it or denies it.
// Opening it changes nothing. The danger is a link someone else started:
// approving that gives them the token. So the page says where the login was
// started, and when that is not the address the approver has, approving
// needs a second, explicit confirmation.

func (h *Handler) npmLoginRoutes() []route {
	return []route{
		{"GET " + npmlogin.ApprovalPath, h.npmLoginForm},
		{"POST " + npmlogin.ApprovalPath, h.decideNPMLogin},
	}
}

type npmLoginPage struct {
	LoginID string
	npmlogin.Pending
	// OwnIP is the approver's address, and Elsewhere whether the login was
	// started from another.
	OwnIP     string
	Elsewhere bool
	// Publish is the box as submitted.
	Publish bool
	// TokenLifetime is how long the token works, as text.
	TokenLifetime string
	Errors        []string
}

// pendingNPMLogin returns the page of login id, or answers why there is
// none.
func (h *Handler) pendingNPMLogin(w http.ResponseWriter, r *http.Request, id session.Identity, login string) (npmLoginPage, bool) {
	if h.tokenForbidden(w, r, id) {
		return npmLoginPage{}, false
	}
	if id.Via != session.ViaSession || id.UserID == 0 {
		h.npmLoginMessage(w, r, id, http.StatusForbidden, "Sign in again",
			"A token of npm login belongs to a person, and this session has no user. Sign out and in again, then open the link of npm login once more.")
		return npmLoginPage{}, false
	}
	if h.logins == nil {
		h.npmLoginGone(w, r, id)
		return npmLoginPage{}, false
	}
	p, err := h.logins.Pending(r.Context(), id, login)
	if err != nil {
		h.failNPMLogin(w, r, id, err)
		return npmLoginPage{}, false
	}
	own := audit.ClientIP(r, h.cfg.Server.TrustedProxyPrefixes())
	return npmLoginPage{LoginID: login, Pending: p, OwnIP: own, Elsewhere: own != p.ClientIP, TokenLifetime: lifetimeText(npmlogin.TokenLifetime(h.cfg.Auth))}, true
}

func (h *Handler) npmLoginForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if p, ok := h.pendingNPMLogin(w, r, id, r.URL.Query().Get("id")); ok {
		h.renderNPMLogin(w, r, http.StatusOK, id, p)
	}
}

func (h *Handler) decideNPMLogin(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	login := r.PostForm.Get("id")
	p, ok := h.pendingNPMLogin(w, r, id, login)
	if !ok {
		return
	}
	p.Publish = r.PostForm.Get("publish") == "true"
	switch r.PostForm.Get("decision") {
	case "deny":
		if err := h.logins.Deny(r.Context(), id, login); err != nil {
			h.fail(w, r, id, err)
			return
		}
		h.npmLoginMessage(w, r, id, http.StatusOK, "Login denied", "No token was issued. If you did not start this login, someone may have sent you the link to get a token of yours: tell your administrator.")
		return
	case "approve":
	default:
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "Choose to approve or to deny."})
		return
	}
	if p.Elsewhere && r.PostForm.Get("elsewhere") != "true" {
		p.Errors = []string{"The login was started from another address than yours. Confirm that you started it there."}
		h.renderNPMLogin(w, r, http.StatusBadRequest, id, p)
		return
	}
	if p.Publish && p.PublishTo == "" {
		p.Errors = []string{"You may not publish through this repository."}
		h.renderNPMLogin(w, r, http.StatusBadRequest, id, p)
		return
	}
	if err := h.logins.Approve(r.Context(), id, login, p.Publish, p.OwnIP); err != nil {
		st := api.Status(err)
		if errors.Is(err, npmlogin.ErrGone) || st.Status == http.StatusInternalServerError || st.Status == http.StatusForbidden {
			h.failNPMLogin(w, r, id, err)
			return
		}
		for _, fe := range api.FieldErrors(err) {
			p.Errors = append(p.Errors, fe.Msg)
		}
		if len(p.Errors) == 0 {
			p.Errors = []string{st.Message}
		}
		h.renderNPMLogin(w, r, st.Status, id, p)
		return
	}
	h.npmLoginMessage(w, r, id, http.StatusOK, "Login approved", "npm gets its token within a few seconds; you can close this page. The token is then listed under Tokens, where you can revoke it. npm logout revokes it too.")
}

func (h *Handler) renderNPMLogin(w http.ResponseWriter, r *http.Request, code int, id session.Identity, p npmLoginPage) {
	h.render(w, r, code, "npmlogin.html", view{Title: "npm login", Nav: "tokens", ID: id, Page: p})
}

func (h *Handler) failNPMLogin(w http.ResponseWriter, r *http.Request, id session.Identity, err error) {
	if errors.Is(err, npmlogin.ErrGone) {
		h.npmLoginGone(w, r, id)
		return
	}
	h.fail(w, r, id, err)
}

func (h *Handler) npmLoginGone(w http.ResponseWriter, r *http.Request, id session.Identity) {
	h.npmLoginMessage(w, r, id, http.StatusNotFound, "No such login", "This login has expired, or was approved or denied already. Run npm login again and open the link it prints.")
}

func (h *Handler) npmLoginMessage(w http.ResponseWriter, r *http.Request, id session.Identity, code int, title, msg string) {
	h.render(w, r, code, "message.html", view{Title: title, Nav: "tokens", ID: id,
		Page: message{Title: title, Message: msg, Back: TokensPath, BackText: "Tokens"}})
}
