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

// RoleBindingPage is a page of role bindings by ID. Next is the cursor of
// the next page (the last ID of this one), or 0 at the end.
type RoleBindingPage struct {
	Bindings []admin.RoleBinding
	Next     int64
}

// ListRoleBindings returns a page of the role bindings q selects with an ID
// above after, by ID, those that grant nothing now included (ADR 0063).
// Admins only: they say who may do what. limit is as for ListUsers.
func (s *Service) ListRoleBindings(ctx context.Context, id session.Identity, q admin.RoleBindingQuery, after int64, limit int) (RoleBindingPage, error) {
	if err := Authorize(id, ActionRoleBindings); err != nil {
		return RoleBindingPage{}, err
	}
	switch {
	case limit == 0:
		limit = DefaultPageLimit
	case limit < 0 || limit > MaxPageLimit:
		return RoleBindingPage{}, &InvalidError{Field: "limit", Msg: "must be between 1 and " + strconv.Itoa(MaxPageLimit)}
	}
	if after < 0 {
		return RoleBindingPage{}, &InvalidError{Field: "after", Msg: "must be a non-negative integer"}
	}
	if q.UserID < 0 {
		return RoleBindingPage{}, &InvalidError{Field: "user_id", Msg: "must be a user's numeric id"}
	}
	if q.GroupID < 0 {
		return RoleBindingPage{}, &InvalidError{Field: "group_id", Msg: "must be a user group's numeric id"}
	}
	bs, err := s.admin.ListRoleBindings(ctx, q, after, limit+1)
	if err != nil {
		return RoleBindingPage{}, err
	}
	page := RoleBindingPage{Bindings: bs}
	if len(bs) > limit {
		page.Bindings = bs[:limit]
		page.Next = bs[limit-1].ID
	}
	return page, nil
}

// UserRoleBindings returns the bindings that count for a user, by ID: those
// on the user and those on the claim values of their last sign-in. Admins
// only.
func (s *Service) UserRoleBindings(ctx context.Context, id session.Identity, userID int64) ([]admin.RoleBinding, error) {
	if err := Authorize(id, ActionRoleBindings); err != nil {
		return nil, err
	}
	return s.admin.UserRoleBindings(ctx, userID)
}

// CountRoleBindings returns how many bindings deleting the runtime
// repository name removes. Admins only.
func (s *Service) CountRoleBindings(ctx context.Context, id session.Identity, name string) (int64, error) {
	if err := Authorize(id, ActionRoleBindings); err != nil {
		return 0, err
	}
	return s.admin.CountRoleBindings(ctx, name)
}

// GetRoleBinding returns one role binding. Admins only.
func (s *Service) GetRoleBinding(ctx context.Context, id session.Identity, bindingID int64) (admin.RoleBinding, error) {
	if err := Authorize(id, ActionRoleBindings); err != nil {
		return admin.RoleBinding{}, err
	}
	return s.admin.GetRoleBinding(ctx, bindingID)
}

// CreateRoleBinding gives a user or a claim value a role on a repository.
// Admins only, and only with auth.repository_roles.enabled.
func (s *Service) CreateRoleBinding(ctx context.Context, id session.Identity, spec admin.RoleBindingSpec) (admin.RoleBinding, error) {
	if err := Authorize(id, ActionRoleBindings); err != nil {
		return admin.RoleBinding{}, err
	}
	return s.admin.CreateRoleBinding(ctx, id.Principal, spec)
}

// SetRoleBindingRole gives a binding another role in one step. Admins only,
// and only with auth.repository_roles.enabled.
func (s *Service) SetRoleBindingRole(ctx context.Context, id session.Identity, bindingID int64, role meta.RepositoryRole) (admin.RoleBinding, error) {
	if err := Authorize(id, ActionRoleBindings); err != nil {
		return admin.RoleBinding{}, err
	}
	return s.admin.SetRoleBindingRole(ctx, id.Principal, bindingID, role)
}

// DeleteRoleBinding removes a role binding. Admins only.
func (s *Service) DeleteRoleBinding(ctx context.Context, id session.Identity, bindingID int64) error {
	if err := Authorize(id, ActionRoleBindings); err != nil {
		return err
	}
	return s.admin.DeleteRoleBinding(ctx, id.Principal, bindingID)
}

// roleBindingJSON is a role binding as the API shows it: user_id, or issuer
// and claim_value, or group_id; and repository, or with source "pattern"
// repositories with paths and exclude_paths.
type roleBindingJSON struct {
	ID         int64  `json:"id"`
	Repository string `json:"repository"`
	Source     string `json:"source"`
	Role       string `json:"role"`
	UserID     int64  `json:"user_id,omitempty"`
	Issuer     string `json:"issuer,omitempty"`
	ClaimValue string `json:"claim_value,omitempty"`
	GroupID    int64  `json:"group_id,omitempty"`
	// Group is the group's name now, for reading.
	Group string `json:"group,omitempty"`
	// Actions are what the role allows now.
	Actions      []string `json:"actions"`
	Repositories []string `json:"repositories,omitempty"`
	Paths        []string `json:"paths,omitempty"`
	ExcludePaths []string `json:"exclude_paths,omitempty"`
	// Grants is whether the binding is in effect; Problem says why not.
	Grants    bool      `json:"grants"`
	Problem   string    `json:"problem,omitempty"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
}

func toRoleBindingJSON(b admin.RoleBinding) roleBindingJSON {
	out := roleBindingJSON{ID: b.ID, Repository: b.Repository, Source: string(b.Source), Role: string(b.Role),
		UserID: b.Subject.UserID, Issuer: b.Subject.Issuer, ClaimValue: b.Subject.ClaimValue, GroupID: b.Subject.GroupID,
		Actions: b.Allows().Names(),
		Grants:  b.Problem == "", Problem: b.Problem, Note: b.Note, CreatedAt: b.CreatedAt, CreatedBy: b.CreatedBy}
	if b.Group != nil {
		out.Group = b.Group.Name
	}
	if b.Scope != nil {
		out.Repositories, out.Paths, out.ExcludePaths = b.Scope.Repositories, b.Scope.Paths, b.Scope.ExcludePaths
	}
	return out
}

// roleBindingRequestJSON is the body of a create. The server decides the
// repository's source, so it is no field, and whose claim value it is unless
// Issuer says so.
type roleBindingRequestJSON struct {
	Repository string `json:"repository"`
	Role       string `json:"role"`
	UserID     int64  `json:"user_id"`
	ClaimValue string `json:"claim_value"`
	Issuer     string `json:"issuer"`
	GroupID    int64  `json:"group_id"`
	// Repositories, Paths and ExcludePaths make a binding with a scope,
	// in place of Repository.
	Repositories []string `json:"repositories"`
	Paths        []string `json:"paths"`
	ExcludePaths []string `json:"exclude_paths"`
}

// roleBindingRoleJSON is the body of a change.
type roleBindingRoleJSON struct {
	Role string `json:"role"`
}

// roleBindingID reads the {id} path value.
func roleBindingID(r *http.Request) (int64, error) {
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || n <= 0 {
		return 0, &InvalidError{Field: "id", Msg: "must be a role binding's numeric id"}
	}
	return n, nil
}

// decodeStrict decodes a body, a JSON what, into v, unknown fields refused.
// Its errors are for failBody.
func decodeStrict(b []byte, what string, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	var inv *InvalidError
	switch {
	case err != nil && errors.As(decodeError(err), &inv):
		return inv
	case err != nil || dec.More():
		return &bodyError{status: http.StatusBadRequest, msg: "the body is not a valid JSON " + what}
	}
	return nil
}

// listRoleBindings answers GET /api/v1/role-bindings: a page by id (after,
// limit), filtered by repository, by user_id, claim_value or group_id, by
// role, and with scoped=true to those with a scope.
func (h *Handler) listRoleBindings(w http.ResponseWriter, r *http.Request, id session.Identity) {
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
	user, err := queryInt(q, "user_id")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	group, err := queryInt(q, "group_id")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	scoped := q.Get("scoped")
	if scoped != "" && scoped != "true" {
		h.fail(w, r, &InvalidError{Field: "scoped", Msg: "must be true, or left out"})
		return
	}
	page, err := h.svc.ListRoleBindings(r.Context(), id, admin.RoleBindingQuery{Repository: q.Get("repository"), UserID: user,
		ClaimValue: q.Get("claim_value"), GroupID: group, Role: q.Get("role"), Scoped: scoped == "true"}, after, int(min(limit, MaxPageLimit+1)))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		RoleBindings []roleBindingJSON `json:"role_bindings"`
		NextAfter    int64             `json:"next_after,omitempty"`
	}{RoleBindings: make([]roleBindingJSON, len(page.Bindings)), NextAfter: page.Next}
	for i, b := range page.Bindings {
		out.RoleBindings[i] = toRoleBindingJSON(b)
	}
	writeJSON(w, http.StatusOK, out)
}

// getRoleBinding answers GET /api/v1/role-bindings/{id}.
func (h *Handler) getRoleBinding(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, err := roleBindingID(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	b, err := h.svc.GetRoleBinding(r.Context(), id, n)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toRoleBindingJSON(b))
}

// createRoleBinding answers POST /api/v1/role-bindings. It authorizes
// before reading the body, as createToken.
func (h *Handler) createRoleBinding(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionRoleBindings); err != nil {
		h.fail(w, r, err)
		return
	}
	body, err := readJSONBody(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	var req roleBindingRequestJSON
	if err := decodeStrict(body, "role binding", &req); err != nil {
		h.failBody(w, r, err)
		return
	}
	b, err := h.svc.CreateRoleBinding(r.Context(), id, admin.RoleBindingSpec{Repository: req.Repository, UserID: req.UserID,
		ClaimValue: req.ClaimValue, Issuer: req.Issuer, GroupID: req.GroupID, Role: meta.RepositoryRole(req.Role),
		Repositories: req.Repositories, Paths: req.Paths, ExcludePaths: req.ExcludePaths})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Location", Prefix+"role-bindings/"+strconv.FormatInt(b.ID, 10))
	writeJSON(w, http.StatusCreated, toRoleBindingJSON(b))
}

// setRoleBindingRole answers PUT /api/v1/role-bindings/{id}, whose body is
// the role: the subject and repository of a binding never change.
func (h *Handler) setRoleBindingRole(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionRoleBindings); err != nil {
		h.fail(w, r, err)
		return
	}
	n, err := roleBindingID(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	body, err := readJSONBody(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	var req roleBindingRoleJSON
	if err := decodeStrict(body, "role binding", &req); err != nil {
		h.failBody(w, r, err)
		return
	}
	b, err := h.svc.SetRoleBindingRole(r.Context(), id, n, meta.RepositoryRole(req.Role))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toRoleBindingJSON(b))
}

// deleteRoleBinding answers DELETE /api/v1/role-bindings/{id}.
func (h *Handler) deleteRoleBinding(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, err := roleBindingID(r)
	if err == nil {
		err = h.svc.DeleteRoleBinding(r.Context(), id, n)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
