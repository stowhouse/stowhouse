package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// UserPage is a page of users by ID. Next is the cursor of the next page
// (the last ID of this one), or 0 at the end.
type UserPage struct {
	Users []meta.User
	Next  int64
}

// ListUsers returns a page of users with an ID above after, by ID,
// disabled ones included, and deleted ones too if deleted. Admins only: the
// list names every person who signs in. limit is 1 to MaxPageLimit; 0 means
// DefaultPageLimit.
func (s *Service) ListUsers(ctx context.Context, id session.Identity, after int64, limit int, deleted bool) (UserPage, error) {
	if err := Authorize(id, ActionUsers); err != nil {
		return UserPage{}, err
	}
	switch {
	case limit == 0:
		limit = DefaultPageLimit
	case limit < 0 || limit > MaxPageLimit:
		return UserPage{}, &InvalidError{Field: "limit", Msg: "must be between 1 and " + strconv.Itoa(MaxPageLimit)}
	}
	if after < 0 {
		return UserPage{}, &InvalidError{Field: "after", Msg: "must be a non-negative integer"}
	}
	us, err := s.admin.ListUsers(ctx, after, limit+1, deleted)
	if err != nil {
		return UserPage{}, err
	}
	page := UserPage{Users: us}
	if len(us) > limit {
		page.Users = us[:limit]
		page.Next = us[limit-1].ID
	}
	return page, nil
}

// GetUser returns one user. Admins only.
func (s *Service) GetUser(ctx context.Context, id session.Identity, userID int64) (meta.User, error) {
	if err := Authorize(id, ActionUsers); err != nil {
		return meta.User{}, err
	}
	return s.admin.GetUser(ctx, userID)
}

// DisableUser disables a user, ending its sessions, and unless
// revokeTokens is false revokes the tokens it owns (ADR 0062, decision
// 2). Admins only.
func (s *Service) DisableUser(ctx context.Context, id session.Identity, userID int64, revokeTokens bool) (admin.DisabledUser, error) {
	if err := Authorize(id, ActionUsers); err != nil {
		return admin.DisabledUser{}, err
	}
	return s.admin.DisableUser(ctx, id.Principal, userID, revokeTokens)
}

// EnableUser enables a disabled user again. Sessions stay ended and
// revoked tokens stay revoked. Admins only.
func (s *Service) EnableUser(ctx context.Context, id session.Identity, userID int64) (meta.User, error) {
	if err := Authorize(id, ActionUsers); err != nil {
		return meta.User{}, err
	}
	return s.admin.EnableUser(ctx, id.Principal, userID)
}

// CreateUser creates a local user, who must change the password at the
// first sign-in (ADR 0071). Admins only.
func (s *Service) CreateUser(ctx context.Context, id session.Identity, spec admin.UserSpec) (meta.User, error) {
	if err := Authorize(id, ActionUsers); err != nil {
		return meta.User{}, err
	}
	return s.admin.CreateUser(ctx, id.Principal, spec)
}

// SetUserRole gives a local user another role and ends their sessions.
// Admins only.
func (s *Service) SetUserRole(ctx context.Context, id session.Identity, userID int64, role string) (meta.User, error) {
	if err := Authorize(id, ActionUsers); err != nil {
		return meta.User{}, err
	}
	return s.admin.SetUserRole(ctx, id.Principal, userID, role)
}

// ResetPassword gives a local user a one-time password and ends their
// sessions; revokeTokens revokes the tokens they own too. Admins only, and
// not for themselves: the password page asks for the current password, which
// whoever holds only their session or token does not know.
func (s *Service) ResetPassword(ctx context.Context, id session.Identity, userID int64, password string, revokeTokens bool) (admin.DisabledUser, error) {
	if err := Authorize(id, ActionUsers); err != nil {
		return admin.DisabledUser{}, err
	}
	if userID != 0 && (userID == id.UserID || userID == id.OwnerUserID) {
		return admin.DisabledUser{}, ErrOwnPassword
	}
	return s.admin.ResetPassword(ctx, id.Principal, userID, password, revokeTokens)
}

// ErrOwnPassword is the error of resetting one's own password.
var ErrOwnPassword = errors.New("this is your own user: change your password at " + session.PasswordPath + ", which asks for the current one")

// UnlockUser clears a local user's lockout. Admins only.
func (s *Service) UnlockUser(ctx context.Context, id session.Identity, userID int64) (meta.User, error) {
	if err := Authorize(id, ActionUsers); err != nil {
		return meta.User{}, err
	}
	u, _, err := s.admin.UnlockUser(ctx, id.Principal, userID)
	return u, err
}

// ResetMFA removes a local user's second factor and ends their sessions.
// Admins only, and not for themselves, for the reason ResetPassword has: the
// page at session.MFAPath asks for the password and a code.
func (s *Service) ResetMFA(ctx context.Context, id session.Identity, userID int64) (meta.User, error) {
	if err := Authorize(id, ActionUsers); err != nil {
		return meta.User{}, err
	}
	if userID != 0 && (userID == id.UserID || userID == id.OwnerUserID) {
		// An SSO user has no such page: they get the answer they all get.
		if u, err := s.admin.GetUser(ctx, userID); err != nil {
			return meta.User{}, err
		} else if u.Kind == meta.UserLocal {
			return meta.User{}, ErrOwnMFA
		}
	}
	u, _, err := s.admin.ResetMFA(ctx, id.Principal, userID)
	return u, err
}

// ErrOwnMFA is the error of resetting one's own second factor.
var ErrOwnMFA = errors.New("this is your own user: turn two-step sign-in off or set it up again at " + session.MFAPath + ", which asks for the password and a code")

// DeleteUser deletes a user: sessions, role bindings and password go, and
// the tokens they own are revoked. Admins only.
func (s *Service) DeleteUser(ctx context.Context, id session.Identity, userID int64) (admin.DisabledUser, error) {
	if err := Authorize(id, ActionUsers); err != nil {
		return admin.DisabledUser{}, err
	}
	return s.admin.DeleteUser(ctx, id.Principal, userID)
}

// userJSON is a user as the API shows it: who, how they sign in, their
// role and state. Never a password hash, and nothing of the lockout state
// (failed attempts, lockout window), which would help a guesser time an
// attack.
type userJSON struct {
	ID                 int64     `json:"id"`
	Kind               string    `json:"kind"`
	Username           string    `json:"username,omitempty"`
	Issuer             string    `json:"issuer,omitempty"`
	Subject            string    `json:"subject,omitempty"`
	Role               string    `json:"role"`
	DisplayName        string    `json:"display_name,omitempty"`
	Email              string    `json:"email,omitempty"`
	MustChangePassword bool      `json:"must_change_password,omitempty"`
	PasswordChangedAt  time.Time `json:"password_changed_at,omitzero"`
	MFAEnrolledAt      time.Time `json:"mfa_enrolled_at,omitzero"`
	CreatedAt          time.Time `json:"created_at"`
	LastSignInAt       time.Time `json:"last_sign_in_at,omitzero"`
	DisabledAt         time.Time `json:"disabled_at,omitzero"`
	Disabled           bool      `json:"disabled"`
	DeletedAt          time.Time `json:"deleted_at,omitzero"`
	// ProvisionedBy is the scim.clients entry that provisioned the user
	// (ADR 0141), absent for a user no client did.
	ProvisionedBy string `json:"provisioned_by,omitempty"`
}

func toUserJSON(u meta.User) userJSON {
	return userJSON{
		ID: u.ID, Kind: string(u.Kind), Username: u.Username, Issuer: u.Issuer, Subject: u.Subject, Role: u.Role,
		DisplayName: u.DisplayName, Email: u.Email, MustChangePassword: u.MustChangePassword,
		PasswordChangedAt: u.PasswordChangedAt, MFAEnrolledAt: u.MFAEnrolledAt,
		CreatedAt: u.CreatedAt, LastSignInAt: u.LastSignInAt, DisabledAt: u.DisabledAt, Disabled: u.Disabled(), DeletedAt: u.DeletedAt,
		ProvisionedBy: u.ProvisionedBy,
	}
}

// userID reads the {id} path value.
func userID(r *http.Request) (int64, error) {
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || n <= 0 {
		return 0, &InvalidError{Field: "id", Msg: "must be a user's numeric id"}
	}
	return n, nil
}

// listUsers answers GET /api/v1/users: a page by id (after, limit), with
// deleted=true deleted users too.
func (h *Handler) listUsers(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q := r.URL.Query()
	limit, err := queryInt(q, "limit")
	if err == nil && limit == 0 && q.Has("limit") {
		err = &InvalidError{Field: "limit", Msg: "must be between 1 and " + strconv.Itoa(MaxPageLimit)}
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	after, err := queryInt(q, "after")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	deleted := q.Get("deleted")
	if q.Has("deleted") && deleted != "true" && deleted != "false" {
		h.fail(w, r, &InvalidError{Field: "deleted", Msg: "must be true or false"})
		return
	}
	page, err := h.svc.ListUsers(r.Context(), id, after, int(min(limit, MaxPageLimit+1)), deleted == "true")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Users     []userJSON `json:"users"`
		NextAfter int64      `json:"next_after,omitempty"`
	}{Users: make([]userJSON, len(page.Users)), NextAfter: page.Next}
	for i, u := range page.Users {
		out.Users[i] = toUserJSON(u)
	}
	writeJSON(w, http.StatusOK, out)
}

// getUser answers GET /api/v1/users/{id}.
func (h *Handler) getUser(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, err := userID(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	u, err := h.svc.GetUser(r.Context(), id, n)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toUserJSON(u))
}

// disableUser answers POST /api/v1/users/{id}/disable with an optional
// body {"revoke_tokens": bool}, true when absent. It authorizes before
// reading the body, as createToken.
func (h *Handler) disableUser(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionUsers); err != nil {
		h.fail(w, r, err)
		return
	}
	n, err := userID(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	body := struct {
		RevokeTokens *bool `json:"revoke_tokens"`
	}{}
	if r.ContentLength != 0 {
		b, err := readJSONBody(w, r)
		if err != nil {
			h.failBody(w, r, err)
			return
		}
		if len(bytes.TrimSpace(b)) > 0 {
			dec := json.NewDecoder(bytes.NewReader(b))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&body); err != nil {
				h.fail(w, r, &InvalidError{Field: "revoke_tokens", Msg: "the body must be {\"revoke_tokens\": true or false}"})
				return
			}
		}
	}
	revoke := body.RevokeTokens == nil || *body.RevokeTokens
	d, err := h.svc.DisableUser(r.Context(), id, n, revoke)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeUserAndTokens(w, d)
}

// writeUserAndTokens answers with a user and the tokens a write revoked.
func (h *Handler) writeUserAndTokens(w http.ResponseWriter, d admin.DisabledUser) {
	now := time.Now()
	out := struct {
		User          userJSON    `json:"user"`
		RevokedTokens []tokenJSON `json:"revoked_tokens"`
	}{User: toUserJSON(d.User), RevokedTokens: make([]tokenJSON, len(d.Revoked))}
	for i, t := range d.Revoked {
		out.RevokedTokens[i] = h.tokenJSON(t, now)
	}
	writeJSON(w, http.StatusOK, out)
}

// readUserBody authorizes the caller and then reads a JSON what into v, or
// answers why not. No error quotes the body, which may hold a password.
func (h *Handler) readUserBody(w http.ResponseWriter, r *http.Request, id session.Identity, what string, v any) bool {
	if err := Authorize(id, ActionUsers); err != nil {
		h.fail(w, r, err)
		return false
	}
	b, err := readJSONBody(w, r)
	if err == nil {
		err = decodeStrict(b, what, v)
	}
	if err != nil {
		h.failBody(w, r, err)
		return false
	}
	return true
}

// createUser answers POST /api/v1/users.
func (h *Handler) createUser(w http.ResponseWriter, r *http.Request, id session.Identity) {
	var req struct {
		Username    string `json:"username"`
		Role        string `json:"role"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
	}
	if !h.readUserBody(w, r, id, "user", &req) {
		return
	}
	u, err := h.svc.CreateUser(r.Context(), id, admin.UserSpec{Username: req.Username, Role: req.Role, Password: req.Password,
		DisplayName: req.DisplayName, Email: req.Email})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Location", Prefix+"users/"+strconv.FormatInt(u.ID, 10))
	writeJSON(w, http.StatusCreated, toUserJSON(u))
}

// setUserRole answers PUT /api/v1/users/{id}/role.
func (h *Handler) setUserRole(w http.ResponseWriter, r *http.Request, id session.Identity) {
	var req struct {
		Role string `json:"role"`
	}
	if !h.readUserBody(w, r, id, "user role", &req) {
		return
	}
	n, err := userID(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	u, err := h.svc.SetUserRole(r.Context(), id, n, req.Role)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toUserJSON(u))
}

// resetPassword answers PUT /api/v1/users/{id}/password.
func (h *Handler) resetPassword(w http.ResponseWriter, r *http.Request, id session.Identity) {
	var req struct {
		Password     string `json:"password"`
		RevokeTokens bool   `json:"revoke_tokens"`
	}
	if !h.readUserBody(w, r, id, "password reset", &req) {
		return
	}
	n, err := userID(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	d, err := h.svc.ResetPassword(r.Context(), id, n, req.Password, req.RevokeTokens)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeUserAndTokens(w, d)
}

// unlockUser answers POST /api/v1/users/{id}/unlock, which takes no body.
func (h *Handler) unlockUser(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, err := userID(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	u, err := h.svc.UnlockUser(r.Context(), id, n)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toUserJSON(u))
}

// resetMFA answers DELETE /api/v1/users/{id}/mfa.
func (h *Handler) resetMFA(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, err := userID(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	u, err := h.svc.ResetMFA(r.Context(), id, n)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toUserJSON(u))
}

// deleteUser answers DELETE /api/v1/users/{id}.
func (h *Handler) deleteUser(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, err := userID(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	d, err := h.svc.DeleteUser(r.Context(), id, n)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeUserAndTokens(w, d)
}

// enableUser answers POST /api/v1/users/{id}/enable, which takes no body,
// with the user.
func (h *Handler) enableUser(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionUsers); err != nil {
		h.fail(w, r, err)
		return
	}
	n, err := userID(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	u, err := h.svc.EnableUser(r.Context(), id, n)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toUserJSON(u))
}
