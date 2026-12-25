package api

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// This file is the API of groups of users and custom roles (ADR 0139).
// Every operation is for admins only, reads included: like the role
// bindings and the users they say who may do what.

// ListRoles returns the built-in roles, then the custom ones by name.
func (s *Service) ListRoles(ctx context.Context, id session.Identity) ([]admin.Role, error) {
	if err := Authorize(id, ActionAccess); err != nil {
		return nil, err
	}
	return s.admin.ListRoles(ctx)
}

// GetRole returns a role, built in or custom.
func (s *Service) GetRole(ctx context.Context, id session.Identity, name string) (admin.Role, error) {
	if err := Authorize(id, ActionAccess); err != nil {
		return admin.Role{}, err
	}
	return s.admin.GetRole(ctx, name)
}

// CreateCustomRole stores a new custom role.
func (s *Service) CreateCustomRole(ctx context.Context, id session.Identity, spec admin.CustomRoleSpec) (admin.Role, error) {
	if err := Authorize(id, ActionAccess); err != nil {
		return admin.Role{}, err
	}
	return s.admin.CreateCustomRole(ctx, id.Principal, spec)
}

// UpdateCustomRole changes a custom role's description and actions.
func (s *Service) UpdateCustomRole(ctx context.Context, id session.Identity, name string, spec admin.CustomRoleSpec) (admin.Role, error) {
	if err := Authorize(id, ActionAccess); err != nil {
		return admin.Role{}, err
	}
	return s.admin.UpdateCustomRole(ctx, id.Principal, name, spec)
}

// DeleteCustomRole removes a custom role no binding names.
func (s *Service) DeleteCustomRole(ctx context.Context, id session.Identity, name string) error {
	if err := Authorize(id, ActionAccess); err != nil {
		return err
	}
	return s.admin.DeleteCustomRole(ctx, id.Principal, name)
}

// UserGroupPage is a page of groups by ID. Next is the cursor of the next
// page (the last ID of this one), or 0 at the end.
type UserGroupPage struct {
	Groups []meta.UserGroup
	Next   int64
}

// idPageLimit returns the limit of a page by ID: the default for 0.
func idPageLimit(limit int, after int64) (int, error) {
	switch {
	case limit == 0:
		limit = DefaultPageLimit
	case limit < 0 || limit > MaxPageLimit:
		return 0, &InvalidError{Field: "limit", Msg: "must be between 1 and " + strconv.Itoa(MaxPageLimit)}
	}
	if after < 0 {
		return 0, &InvalidError{Field: "after", Msg: "must be a non-negative integer"}
	}
	return limit, nil
}

// ListUserGroups returns a page of groups with an ID above after, by ID,
// those with the name or external ID asked for only.
func (s *Service) ListUserGroups(ctx context.Context, id session.Identity, name, externalID string, after int64, limit int) (UserGroupPage, error) {
	if err := Authorize(id, ActionAccess); err != nil {
		return UserGroupPage{}, err
	}
	limit, err := idPageLimit(limit, after)
	if err != nil {
		return UserGroupPage{}, err
	}
	gs, err := s.admin.ListUserGroups(ctx, meta.UserGroupFilter{Name: name, ExternalID: externalID, After: after, Limit: limit + 1})
	if err != nil {
		return UserGroupPage{}, err
	}
	page := UserGroupPage{Groups: gs}
	if len(gs) > limit {
		page.Groups, page.Next = gs[:limit], gs[limit-1].ID
	}
	return page, nil
}

// GetUserGroup returns one group.
func (s *Service) GetUserGroup(ctx context.Context, id session.Identity, groupID int64) (meta.UserGroup, error) {
	if err := Authorize(id, ActionAccess); err != nil {
		return meta.UserGroup{}, err
	}
	return s.admin.GetUserGroup(ctx, groupID)
}

// CreateUserGroup stores a new group, without members.
func (s *Service) CreateUserGroup(ctx context.Context, id session.Identity, spec admin.UserGroupSpec) (meta.UserGroup, error) {
	if err := Authorize(id, ActionAccess); err != nil {
		return meta.UserGroup{}, err
	}
	return s.admin.CreateUserGroup(ctx, id.Principal, spec)
}

// UpdateUserGroup replaces a group's name, description, external ID and
// mappings.
func (s *Service) UpdateUserGroup(ctx context.Context, id session.Identity, groupID int64, spec admin.UserGroupSpec) (meta.UserGroup, error) {
	if err := Authorize(id, ActionAccess); err != nil {
		return meta.UserGroup{}, err
	}
	return s.admin.UpdateUserGroup(ctx, id.Principal, groupID, spec)
}

// DeleteUserGroup removes a group with its members and the bindings on
// it, and returns how many bindings went.
func (s *Service) DeleteUserGroup(ctx context.Context, id session.Identity, groupID int64) (int64, error) {
	if err := Authorize(id, ActionAccess); err != nil {
		return 0, err
	}
	return s.admin.DeleteUserGroup(ctx, id.Principal, groupID)
}

// UserGroupMemberPage is a page of a group's members by user ID.
type UserGroupMemberPage struct {
	Members []admin.UserGroupMember
	Next    int64
}

// ListUserGroupMembers returns a page of the users added to a group.
func (s *Service) ListUserGroupMembers(ctx context.Context, id session.Identity, groupID, after int64, limit int) (UserGroupMemberPage, error) {
	if err := Authorize(id, ActionAccess); err != nil {
		return UserGroupMemberPage{}, err
	}
	limit, err := idPageLimit(limit, after)
	if err != nil {
		return UserGroupMemberPage{}, err
	}
	ms, err := s.admin.ListUserGroupMembers(ctx, groupID, after, limit+1)
	if err != nil {
		return UserGroupMemberPage{}, err
	}
	page := UserGroupMemberPage{Members: ms}
	if len(ms) > limit {
		page.Members, page.Next = ms[:limit], ms[limit-1].UserID
	}
	return page, nil
}

// AddUserGroupMember adds a user to a group.
func (s *Service) AddUserGroupMember(ctx context.Context, id session.Identity, groupID, userID int64) error {
	if err := Authorize(id, ActionAccess); err != nil {
		return err
	}
	return s.admin.AddUserGroupMember(ctx, id.Principal, groupID, userID)
}

// RemoveUserGroupMember removes a user from a group.
func (s *Service) RemoveUserGroupMember(ctx context.Context, id session.Identity, groupID, userID int64) error {
	if err := Authorize(id, ActionAccess); err != nil {
		return err
	}
	return s.admin.RemoveUserGroupMember(ctx, id.Principal, groupID, userID)
}

// UserGroupsOf returns the groups whose bindings count for a user.
func (s *Service) UserGroupsOf(ctx context.Context, id session.Identity, userID int64) ([]meta.UserGroup, error) {
	if err := Authorize(id, ActionAccess); err != nil {
		return nil, err
	}
	return s.admin.UserGroupsOf(ctx, userID)
}

// roleJSON is a role as the API shows it.
type roleJSON struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Actions     []string `json:"actions"`
	// BuiltIn marks reader, publisher and maintainer, which never change.
	BuiltIn   bool       `json:"built_in"`
	CreatedAt *time.Time `json:"created_at,omitempty"`
	CreatedBy string     `json:"created_by,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

func toRoleJSON(r admin.Role) roleJSON {
	out := roleJSON{Name: r.Name, Description: r.Description, Actions: r.Actions.Names(), BuiltIn: r.BuiltIn}
	if !r.BuiltIn {
		out.CreatedAt, out.CreatedBy, out.UpdatedAt = &r.Custom.CreatedAt, r.Custom.CreatedBy, &r.Custom.UpdatedAt
	}
	return out
}

// roleRequestJSON is the body of a create or, without Name, of a change.
type roleRequestJSON struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Actions     []string `json:"actions"`
}

// listRoles answers GET /api/v1/roles.
func (h *Handler) listRoles(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionAccess); err != nil {
		h.fail(w, r, err)
		return
	}
	roles, err := h.svc.ListRoles(r.Context(), id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Roles []roleJSON `json:"roles"`
	}{Roles: make([]roleJSON, len(roles))}
	for i, role := range roles {
		out.Roles[i] = toRoleJSON(role)
	}
	writeJSON(w, http.StatusOK, out)
}

// getRole answers GET /api/v1/roles/{name}.
func (h *Handler) getRole(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionAccess); err != nil {
		h.fail(w, r, err)
		return
	}
	role, err := h.svc.GetRole(r.Context(), id, r.PathValue("name"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toRoleJSON(role))
}

// roleRequest authorizes, then reads the body of a role write.
func (h *Handler) roleRequest(w http.ResponseWriter, r *http.Request, id session.Identity) (roleRequestJSON, bool) {
	var req roleRequestJSON
	if err := Authorize(id, ActionAccess); err != nil {
		h.fail(w, r, err)
		return req, false
	}
	body, err := readJSONBody(w, r)
	if err == nil {
		err = decodeStrict(body, "role", &req)
	}
	if err != nil {
		h.failBody(w, r, err)
		return req, false
	}
	return req, true
}

// createRole answers POST /api/v1/roles.
func (h *Handler) createRole(w http.ResponseWriter, r *http.Request, id session.Identity) {
	req, ok := h.roleRequest(w, r, id)
	if !ok {
		return
	}
	role, err := h.svc.CreateCustomRole(r.Context(), id, admin.CustomRoleSpec{Name: req.Name, Description: req.Description, Actions: req.Actions})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Location", Prefix+"roles/"+role.Name)
	writeJSON(w, http.StatusCreated, toRoleJSON(role))
}

// updateRole answers PUT /api/v1/roles/{name}: the description and the
// actions. A role's name never changes, because bindings hold it.
func (h *Handler) updateRole(w http.ResponseWriter, r *http.Request, id session.Identity) {
	req, ok := h.roleRequest(w, r, id)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if req.Name != "" && req.Name != name {
		h.fail(w, r, &InvalidError{Field: "name", Msg: "a role's name does not change; leave it out or give the one in the path"})
		return
	}
	role, err := h.svc.UpdateCustomRole(r.Context(), id, name, admin.CustomRoleSpec{Description: req.Description, Actions: req.Actions})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toRoleJSON(role))
}

// deleteRole answers DELETE /api/v1/roles/{name}.
func (h *Handler) deleteRole(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionAccess); err != nil {
		h.fail(w, r, err)
		return
	}
	if err := h.svc.DeleteCustomRole(r.Context(), id, r.PathValue("name")); err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

type groupMappingJSON struct {
	Issuer     string `json:"issuer,omitempty"`
	ClaimValue string `json:"claim_value"`
}

// userGroupJSON is a group of users as the API shows it.
type userGroupJSON struct {
	ID          int64              `json:"id"`
	Name        string             `json:"name"`
	Description string             `json:"description,omitempty"`
	ExternalID  string             `json:"external_id,omitempty"`
	Mappings    []groupMappingJSON `json:"mappings"`
	// Members counts the users added to the group, not those a mapping
	// covers.
	Members   int       `json:"members"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
	UpdatedAt time.Time `json:"updated_at"`
	// ManagedBy is the scim.clients entry that made the group and alone
	// changes it and its members (ADR 0141), absent for a group made here.
	ManagedBy string `json:"managed_by,omitempty"`
}

func toUserGroupJSON(g meta.UserGroup) userGroupJSON {
	out := userGroupJSON{ID: g.ID, Name: g.Name, Description: g.Description, ExternalID: g.ExternalID, Mappings: make([]groupMappingJSON, len(g.Mappings)),
		Members: g.Members, CreatedAt: g.CreatedAt, CreatedBy: g.CreatedBy, UpdatedAt: g.UpdatedAt, ManagedBy: g.ManagedBy}
	for i, m := range g.Mappings {
		out.Mappings[i] = groupMappingJSON{Issuer: m.Issuer, ClaimValue: m.ClaimValue}
	}
	return out
}

// userGroupRequestJSON is the body of a create or a change.
type userGroupRequestJSON struct {
	Name        string             `json:"name"`
	Description string             `json:"description"`
	ExternalID  string             `json:"external_id"`
	Mappings    []groupMappingJSON `json:"mappings"`
}

func (req userGroupRequestJSON) spec() admin.UserGroupSpec {
	spec := admin.UserGroupSpec{Name: req.Name, Description: req.Description, ExternalID: req.ExternalID}
	for _, m := range req.Mappings {
		spec.Mappings = append(spec.Mappings, meta.GroupMapping{Issuer: m.Issuer, ClaimValue: m.ClaimValue})
	}
	return spec
}

// pathID reads a numeric path value.
func pathID(r *http.Request, name, what string) (int64, error) {
	n, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || n <= 0 {
		return 0, &InvalidError{Field: name, Msg: "must be " + what + "'s numeric id"}
	}
	return n, nil
}

// idPageQuery reads after and limit.
func idPageQuery(r *http.Request) (after int64, limit int, err error) {
	q := r.URL.Query()
	n, err := queryInt(q, "limit")
	if err == nil && n == 0 && q.Has("limit") {
		err = &InvalidError{Field: "limit", Msg: "must be between 1 and " + strconv.Itoa(MaxPageLimit)}
	}
	if err != nil {
		return 0, 0, err
	}
	after, err = queryInt(q, "after")
	return after, int(min(n, MaxPageLimit+1)), err
}

// listUserGroups answers GET /api/v1/user-groups: a page by id (after,
// limit), filtered by name and external_id.
func (h *Handler) listUserGroups(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionAccess); err != nil {
		h.fail(w, r, err)
		return
	}
	after, limit, err := idPageQuery(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	page, err := h.svc.ListUserGroups(r.Context(), id, q.Get("name"), q.Get("external_id"), after, limit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		UserGroups []userGroupJSON `json:"user_groups"`
		NextAfter  int64           `json:"next_after,omitempty"`
	}{UserGroups: make([]userGroupJSON, len(page.Groups)), NextAfter: page.Next}
	for i, g := range page.Groups {
		out.UserGroups[i] = toUserGroupJSON(g)
	}
	writeJSON(w, http.StatusOK, out)
}

// getUserGroup answers GET /api/v1/user-groups/{id}.
func (h *Handler) getUserGroup(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionAccess); err != nil {
		h.fail(w, r, err)
		return
	}
	n, err := pathID(r, "id", "a user group")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	g, err := h.svc.GetUserGroup(r.Context(), id, n)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toUserGroupJSON(g))
}

// userGroupRequest authorizes, then reads the body of a group write.
func (h *Handler) userGroupRequest(w http.ResponseWriter, r *http.Request, id session.Identity) (userGroupRequestJSON, bool) {
	var req userGroupRequestJSON
	if err := Authorize(id, ActionAccess); err != nil {
		h.fail(w, r, err)
		return req, false
	}
	body, err := readJSONBody(w, r)
	if err == nil {
		err = decodeStrict(body, "user group", &req)
	}
	if err != nil {
		h.failBody(w, r, err)
		return req, false
	}
	return req, true
}

// createUserGroup answers POST /api/v1/user-groups.
func (h *Handler) createUserGroup(w http.ResponseWriter, r *http.Request, id session.Identity) {
	req, ok := h.userGroupRequest(w, r, id)
	if !ok {
		return
	}
	g, err := h.svc.CreateUserGroup(r.Context(), id, req.spec())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Location", Prefix+"user-groups/"+strconv.FormatInt(g.ID, 10))
	writeJSON(w, http.StatusCreated, toUserGroupJSON(g))
}

// updateUserGroup answers PUT /api/v1/user-groups/{id}: the whole group
// but its members.
func (h *Handler) updateUserGroup(w http.ResponseWriter, r *http.Request, id session.Identity) {
	req, ok := h.userGroupRequest(w, r, id)
	if !ok {
		return
	}
	n, err := pathID(r, "id", "a user group")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	g, err := h.svc.UpdateUserGroup(r.Context(), id, n, req.spec())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toUserGroupJSON(g))
}

// deleteUserGroup answers DELETE /api/v1/user-groups/{id}.
func (h *Handler) deleteUserGroup(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionAccess); err != nil {
		h.fail(w, r, err)
		return
	}
	n, err := pathID(r, "id", "a user group")
	if err == nil {
		_, err = h.svc.DeleteUserGroup(r.Context(), id, n)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// userGroupMemberJSON is a user added to a group.
type userGroupMemberJSON struct {
	UserID int64 `json:"user_id"`
	// Name is how the user is shown: a local user's username, or an SSO
	// user's display name or subject. Absent if the user could not be read.
	Name    string    `json:"name,omitempty"`
	AddedAt time.Time `json:"added_at"`
	AddedBy string    `json:"added_by"`
}

// MemberName is how a user is shown in a list of members.
func MemberName(u *meta.User) string {
	switch {
	case u == nil:
		return ""
	case u.Username != "":
		return u.Username
	case u.DisplayName != "":
		return u.DisplayName
	}
	return u.Subject
}

// listUserGroupMembers answers GET /api/v1/user-groups/{id}/members: a
// page by user id (after, limit).
func (h *Handler) listUserGroupMembers(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionAccess); err != nil {
		h.fail(w, r, err)
		return
	}
	n, err := pathID(r, "id", "a user group")
	var after int64
	var limit int
	if err == nil {
		after, limit, err = idPageQuery(r)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	page, err := h.svc.ListUserGroupMembers(r.Context(), id, n, after, limit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Members   []userGroupMemberJSON `json:"members"`
		NextAfter int64                 `json:"next_after,omitempty"`
	}{Members: make([]userGroupMemberJSON, len(page.Members)), NextAfter: page.Next}
	for i, m := range page.Members {
		out.Members[i] = userGroupMemberJSON{UserID: m.UserID, Name: MemberName(m.User), AddedAt: m.AddedAt, AddedBy: m.AddedBy}
	}
	writeJSON(w, http.StatusOK, out)
}

// setUserGroupMember answers PUT and DELETE
// /api/v1/user-groups/{id}/members/{user_id}; neither has a body.
func (h *Handler) setUserGroupMember(add bool) func(http.ResponseWriter, *http.Request, session.Identity) {
	return func(w http.ResponseWriter, r *http.Request, id session.Identity) {
		if err := Authorize(id, ActionAccess); err != nil {
			h.fail(w, r, err)
			return
		}
		group, err := pathID(r, "id", "a user group")
		var user int64
		if err == nil {
			user, err = pathID(r, "user_id", "a user")
		}
		switch {
		case err != nil:
		case add:
			err = h.svc.AddUserGroupMember(r.Context(), id, group, user)
		default:
			err = h.svc.RemoveUserGroupMember(r.Context(), id, group, user)
		}
		if err != nil {
			h.fail(w, r, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	}
}
