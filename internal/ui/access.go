package ui

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// The pages of custom roles and of groups of users (ADR 0139) list what a
// role binding can name besides a built-in role and a user, and let an
// admin create, change and delete them, through the same Service calls as
// the API. They are for admins only, reads included.

const (
	// RolesPath lists the roles and is the prefix of a custom role's
	// pages, /ui/roles/<name>. A role cannot be called "new": the form
	// that creates one is under another prefix.
	RolesPath = "/ui/roles"
	// NewRolePath is the form that creates a custom role.
	NewRolePath = "/ui/new-role"
	// UserGroupsPath lists the groups of users and is the prefix of a
	// group's pages, /ui/user-groups/<id>.
	UserGroupsPath = "/ui/user-groups"
	// NewUserGroupPath is the form that creates one; an id is a number,
	// so it hides none.
	NewUserGroupPath = UserGroupsPath + "/new"
)

func (h *Handler) accessRoutes() []route {
	return []route{
		{"GET " + RolesPath, h.roles},
		{"GET " + NewRolePath, h.newRoleForm},
		{"POST " + NewRolePath, h.createRole},
		{"GET " + RolesPath + "/{name}", h.role},
		{"POST " + RolesPath + "/{name}", h.updateRole},
		{"POST " + RolesPath + "/{name}/delete", h.deleteRole},
		{"GET " + UserGroupsPath, h.userGroups},
		{"GET " + NewUserGroupPath, h.newUserGroupForm},
		{"POST " + NewUserGroupPath, h.createUserGroup},
		{"GET " + UserGroupsPath + "/{id}", h.userGroup},
		{"POST " + UserGroupsPath + "/{id}", h.updateUserGroup},
		{"POST " + UserGroupsPath + "/{id}/delete", h.deleteUserGroup},
		{"POST " + UserGroupsPath + "/{id}/members", h.addUserGroupMember},
		{"POST " + UserGroupsPath + "/{id}/members/{user}/remove", h.removeUserGroupMember},
	}
}

// accessForbidden answers a caller who may not see roles and groups.
func (h *Handler) accessForbidden(w http.ResponseWriter, r *http.Request, id session.Identity) bool {
	if err := api.Authorize(id, api.ActionAccess); err != nil {
		h.fail(w, r, id, err)
		return true
	}
	return false
}

// actionOption is an action a custom role can allow, in its form.
type actionOption struct {
	Action  meta.RoleAction
	May     string
	Checked bool
}

var actionMay = map[meta.RoleAction]string{
	meta.RoleRead:     "read, browse and search the repository; every role has it",
	meta.RoleWrite:    "publish to it, with a package client or a token; needs annotate and promote",
	meta.RoleAnnotate: "change custom properties of what is in it",
	meta.RolePromote:  "promote versions into it",
	meta.RoleDelete:   "delete from it, yank, and move versions out of it",
	meta.RoleAudit:    "read its audit log, and who a decision was for",
}

func actionOptions(checked []string) []actionOption {
	var out []actionOption
	for _, a := range meta.AllRoleActions() {
		out = append(out, actionOption{Action: a, May: actionMay[a], Checked: slices.Contains(checked, string(a))})
	}
	return out
}

// roleOptions returns the roles a binding can be given: the built-in
// ones, then the custom ones with what they allow.
func (h *Handler) roleOptions(ctx context.Context, id session.Identity) ([]roleOption, error) {
	roles, err := h.svc.ListRoles(ctx, id)
	if err != nil {
		return nil, err
	}
	out := slices.Clone(repositoryRoles)
	for _, r := range roles {
		if !r.BuiltIn {
			out = append(out, roleOption{Role: meta.RepositoryRole(r.Name), May: "custom: " + r.Actions.String()})
		}
	}
	return out, nil
}

type rolesPage struct {
	rolesState
	Roles []admin.Role
}

func (h *Handler) roles(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.accessForbidden(w, r, id) {
		return
	}
	roles, err := h.svc.ListRoles(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	v := view{Title: "Roles", Nav: "roles", ID: id, Page: rolesPage{rolesState: h.rolesState(), Roles: roles}}
	if r.URL.Query().Get("done") == "deleted" {
		v.Notice = "Custom role deleted."
	}
	h.render(w, r, http.StatusOK, "roles.html", v)
}

// roleFormPage is the form of a custom role, to create one or change one.
type roleFormPage struct {
	rolesState
	// New is whether the form creates a role; Name is the role otherwise.
	New         bool
	Name        string
	Description string
	Actions     []actionOption
	// Bindings links to the bindings that name the role.
	Bindings string
	Errors   map[string]string
	General  []string
}

var roleFields = []string{"name", "description", "actions"}

func (h *Handler) renderRoleForm(w http.ResponseWriter, r *http.Request, id session.Identity, status int, p roleFormPage, notice string) {
	p.rolesState = h.rolesState()
	title := "New custom role"
	if !p.New {
		title = "Role " + p.Name
		p.Bindings = withQuery(RoleBindingsPath, url.Values{"role": {p.Name}})
	}
	if p.Errors == nil {
		p.Errors = map[string]string{}
	}
	h.render(w, r, status, "roleform.html", view{Title: title, Nav: "roles", ID: id, Page: p, Notice: notice})
}

func (h *Handler) newRoleForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.accessForbidden(w, r, id) {
		return
	}
	if !h.cfg.Auth.RepositoryRoles.Enabled {
		h.fail(w, r, id, admin.ErrRepositoryRolesDisabled)
		return
	}
	h.renderRoleForm(w, r, id, http.StatusOK, roleFormPage{New: true, Actions: actionOptions([]string{string(meta.RoleRead)})}, "")
}

// accessFormErrors spreads a refused write over a form with the fields named.
func accessFormErrors(err error, known []string) (fields map[string]string, general []string) {
	fields = map[string]string{}
	fes := api.FieldErrors(err)
	if len(fes) == 0 {
		return fields, []string{api.Status(err).Message}
	}
	for _, fe := range fes {
		field, _, _ := strings.Cut(fe.Path, "[")
		switch {
		case !slices.Contains(known, field):
			general = append(general, fe.Path+": "+fe.Msg)
		case fields[field] != "":
			fields[field] += "; " + fe.Msg
		default:
			fields[field] = fe.Msg
		}
	}
	return fields, general
}

// refusedForm reports whether err is one a form shows beside its fields,
// and answers every other error itself.
func (h *Handler) refusedForm(w http.ResponseWriter, r *http.Request, id session.Identity, err error) (int, bool) {
	s := api.Status(err).Status
	if s != http.StatusBadRequest && s != http.StatusConflict {
		h.fail(w, r, id, err)
		return 0, false
	}
	return s, true
}

func (h *Handler) createRole(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.accessForbidden(w, r, id) {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	spec := admin.CustomRoleSpec{Name: strings.TrimSpace(r.PostForm.Get("name")), Description: strings.TrimSpace(r.PostForm.Get("description")),
		Actions: r.PostForm["actions"]}
	role, err := h.svc.CreateCustomRole(r.Context(), id, spec)
	if err != nil {
		status, ok := h.refusedForm(w, r, id, err)
		if !ok {
			return
		}
		p := roleFormPage{New: true, Name: spec.Name, Description: spec.Description, Actions: actionOptions(spec.Actions)}
		p.Errors, p.General = accessFormErrors(err, roleFields)
		h.renderRoleForm(w, r, id, status, p, "")
		return
	}
	http.Redirect(w, r, RolesPath+"/"+url.PathEscape(role.Name)+"?done=created", http.StatusSeeOther)
}

func (h *Handler) role(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.accessForbidden(w, r, id) {
		return
	}
	role, err := h.svc.GetRole(r.Context(), id, r.PathValue("name"))
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	if role.BuiltIn {
		http.Redirect(w, r, RolesPath, http.StatusSeeOther)
		return
	}
	notice := ""
	switch r.URL.Query().Get("done") {
	case "created":
		notice = "Custom role created. It gives nothing until a role binding names it."
	case "changed":
		notice = "Custom role changed. Every binding that names it allows the new actions from the next request; tokens follow on every other replica within " +
			shortDuration(h.cfg.RuntimeRepositories.PollInterval.Std()) + "."
	}
	h.renderRoleForm(w, r, id, http.StatusOK, roleFormPage{Name: role.Name, Description: role.Description, Actions: actionOptions(role.Actions.Names())}, notice)
}

func (h *Handler) updateRole(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.accessForbidden(w, r, id) {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	name := r.PathValue("name")
	spec := admin.CustomRoleSpec{Description: strings.TrimSpace(r.PostForm.Get("description")), Actions: r.PostForm["actions"]}
	if _, err := h.svc.UpdateCustomRole(r.Context(), id, name, spec); err != nil {
		status, ok := h.refusedForm(w, r, id, err)
		if !ok {
			return
		}
		p := roleFormPage{Name: name, Description: spec.Description, Actions: actionOptions(spec.Actions)}
		p.Errors, p.General = accessFormErrors(err, roleFields)
		h.renderRoleForm(w, r, id, status, p, "")
		return
	}
	http.Redirect(w, r, RolesPath+"/"+url.PathEscape(name)+"?done=changed", http.StatusSeeOther)
}

func (h *Handler) deleteRole(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.accessForbidden(w, r, id) {
		return
	}
	name := r.PathValue("name")
	if err := h.svc.DeleteCustomRole(r.Context(), id, name); err != nil {
		status, ok := h.refusedForm(w, r, id, err)
		if !ok {
			return
		}
		role, gerr := h.svc.GetRole(r.Context(), id, name)
		if gerr != nil {
			h.fail(w, r, id, gerr)
			return
		}
		p := roleFormPage{Name: name, Description: role.Description, Actions: actionOptions(role.Actions.Names())}
		_, p.General = accessFormErrors(err, nil)
		h.renderRoleForm(w, r, id, status, p, "")
		return
	}
	http.Redirect(w, r, RolesPath+"?done=deleted", http.StatusSeeOther)
}

// mappingSeparator is between the issuer and the value in a line of a
// group's mappings.
const mappingSeparator = " | "

// parseMappings reads a group's mappings as the form has them: a line is
// a value, or an issuer, the separator and a value.
func parseMappings(s string) []meta.GroupMapping {
	var out []meta.GroupMapping
	for line := range strings.Lines(s) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m := meta.GroupMapping{ClaimValue: line}
		if issuer, value, ok := strings.Cut(line, mappingSeparator); ok {
			m = meta.GroupMapping{Issuer: strings.TrimSpace(issuer), ClaimValue: strings.TrimSpace(value)}
		}
		out = append(out, m)
	}
	return out
}

func formatMappings(ms []meta.GroupMapping) string {
	var b strings.Builder
	for _, m := range ms {
		if m.Issuer != "" {
			b.WriteString(m.Issuer + mappingSeparator)
		}
		b.WriteString(m.ClaimValue + "\n")
	}
	return b.String()
}

type userGroupsPage struct {
	rolesState
	Groups  []meta.UserGroup
	Paged   bool
	NextURL string
}

func (h *Handler) userGroups(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.accessForbidden(w, r, id) {
		return
	}
	after, err := queryID(r.URL.Query(), "after")
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	page, err := h.svc.ListUserGroups(r.Context(), id, "", "", after, 0)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	p := userGroupsPage{rolesState: h.rolesState(), Groups: page.Groups, Paged: after > 0}
	if page.Next != 0 {
		p.NextURL = withQuery(UserGroupsPath, url.Values{"after": {strconv.FormatInt(page.Next, 10)}})
	}
	v := view{Title: "User groups", Nav: "user-groups", ID: id, Page: p}
	if r.URL.Query().Get("done") == "deleted" {
		v.Notice = "User group deleted, with the role bindings on it. What it gave ends at the next request; tokens follow on every other replica within " +
			shortDuration(h.cfg.RuntimeRepositories.PollInterval.Std()) + "."
	}
	h.render(w, r, http.StatusOK, "usergroups.html", v)
}

// userGroupForm is a group's form as submitted, every value as typed.
type userGroupForm struct {
	Name, Description, ExternalID, Mappings string
}

func readUserGroupForm(v url.Values) userGroupForm {
	return userGroupForm{Name: strings.TrimSpace(v.Get("name")), Description: strings.TrimSpace(v.Get("description")),
		ExternalID: strings.TrimSpace(v.Get("external_id")), Mappings: v.Get("mappings")}
}

func (f userGroupForm) spec() admin.UserGroupSpec {
	return admin.UserGroupSpec{Name: f.Name, Description: f.Description, ExternalID: f.ExternalID, Mappings: parseMappings(f.Mappings)}
}

var userGroupFields = []string{"name", "description", "external_id", "mappings"}

// userGroupPage is a group's page, and with New the form that creates one.
type userGroupPage struct {
	rolesState
	New   bool
	Group meta.UserGroup
	Form  userGroupForm
	// Members are the users added to the group, and MoreMembers whether
	// there are more than the page lists.
	Members     []userGroupMemberRow
	MoreMembers bool
	// Users are the users that can be added.
	Users     []userRow
	MoreUsers bool
	// Bindings are the role bindings on the group.
	Bindings     []roleBindingRow
	MoreBindings bool
	Errors       map[string]string
	General      []string
	// MemberError is why a member was not added.
	MemberError string
	// ManagedLive is whether the SCIM client that manages the group
	// (Group.ManagedBy, ADR 0141) is still configured: the group cannot
	// be deleted here then.
	ManagedLive bool
}

type userGroupMemberRow struct {
	admin.UserGroupMember
	// User hides the embedded one, whose password hash no template may
	// reach.
	User *userRow
}

func userGroupPath(n int64) string { return UserGroupsPath + "/" + strconv.FormatInt(n, 10) }

func (h *Handler) newUserGroupForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.accessForbidden(w, r, id) {
		return
	}
	if !h.cfg.Auth.RepositoryRoles.Enabled {
		h.fail(w, r, id, admin.ErrRepositoryRolesDisabled)
		return
	}
	h.render(w, r, http.StatusOK, "usergroup.html", view{Title: "New user group", Nav: "user-groups", ID: id,
		Page: userGroupPage{rolesState: h.rolesState(), New: true, Errors: map[string]string{}}})
}

func (h *Handler) createUserGroup(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.accessForbidden(w, r, id) {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	f := readUserGroupForm(r.PostForm)
	g, err := h.svc.CreateUserGroup(r.Context(), id, f.spec())
	if err != nil {
		status, ok := h.refusedForm(w, r, id, err)
		if !ok {
			return
		}
		p := userGroupPage{rolesState: h.rolesState(), New: true, Form: f}
		p.Errors, p.General = accessFormErrors(err, userGroupFields)
		h.render(w, r, status, "usergroup.html", view{Title: "New user group", Nav: "user-groups", ID: id, Page: p})
		return
	}
	http.Redirect(w, r, userGroupPath(g.ID)+"?done=created", http.StatusSeeOther) //nolint:gosec // A path on this server with a number in it.
}

// loadUserGroup returns the page data of the group the path names, or
// answers why there is none.
func (h *Handler) loadUserGroup(w http.ResponseWriter, r *http.Request, id session.Identity) (userGroupPage, bool) {
	if h.accessForbidden(w, r, id) {
		return userGroupPage{}, false
	}
	ctx := r.Context()
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || n <= 0 {
		h.fail(w, r, id, admin.ErrUserGroupNotFound)
		return userGroupPage{}, false
	}
	g, err := h.svc.GetUserGroup(ctx, id, n)
	if err != nil {
		h.fail(w, r, id, err)
		return userGroupPage{}, false
	}
	p := userGroupPage{rolesState: h.rolesState(), Group: g, Errors: map[string]string{},
		Form: userGroupForm{Name: g.Name, Description: g.Description, ExternalID: g.ExternalID, Mappings: formatMappings(g.Mappings)}}
	if g.ManagedBy != "" {
		_, p.ManagedLive = h.cfg.SCIMClientNamed(g.ManagedBy)
	}
	members, err := h.svc.ListUserGroupMembers(ctx, id, n, 0, api.MaxPageLimit)
	if err != nil {
		h.fail(w, r, id, err)
		return userGroupPage{}, false
	}
	p.MoreMembers = members.Next != 0
	in := map[int64]bool{}
	for _, m := range members.Members {
		row := userGroupMemberRow{UserGroupMember: m}
		row.UserGroupMember.User = nil
		if m.User != nil {
			u := newUserRow(*m.User, id)
			row.User = &u
		}
		in[m.UserID] = true
		p.Members = append(p.Members, row)
	}
	users, err := h.svc.ListUsers(ctx, id, 0, api.MaxPageLimit, false)
	if err != nil {
		h.fail(w, r, id, err)
		return userGroupPage{}, false
	}
	p.MoreUsers = users.Next != 0
	for _, u := range users.Users {
		if !u.Disabled() && !in[u.ID] {
			p.Users = append(p.Users, newUserRow(u, id))
		}
	}
	bindings, err := h.svc.ListRoleBindings(ctx, id, admin.RoleBindingQuery{GroupID: n}, 0, repositoryBindingRows)
	if err != nil {
		h.fail(w, r, id, err)
		return userGroupPage{}, false
	}
	p.Bindings, p.MoreBindings = h.roleBindingRows(bindings.Bindings, id), bindings.Next != 0
	return p, true
}

func (h *Handler) renderUserGroup(w http.ResponseWriter, r *http.Request, id session.Identity, status int, p userGroupPage, notice string) {
	h.render(w, r, status, "usergroup.html", view{Title: "User group " + p.Group.Name, Nav: "user-groups", ID: id, Page: p, Notice: notice})
}

func (h *Handler) userGroup(w http.ResponseWriter, r *http.Request, id session.Identity) {
	p, ok := h.loadUserGroup(w, r, id)
	if !ok {
		return
	}
	soon := "from the next request; tokens follow on every other replica within " + shortDuration(h.cfg.RuntimeRepositories.PollInterval.Std()) + "."
	notice := ""
	switch r.URL.Query().Get("done") {
	case "created":
		notice = "User group created. It gives nothing until it has members and a role binding."
	case "changed":
		notice = "User group changed. People a removed mapping covered lose the group " + soon + " People a new one covers have it from their next sign-in."
	case "added":
		notice = "Member added. They have what the group gives " + soon
	case "removed":
		notice = "Member removed. They lose what the group gave " + soon
	}
	h.renderUserGroup(w, r, id, http.StatusOK, p, notice)
}

func (h *Handler) updateUserGroup(w http.ResponseWriter, r *http.Request, id session.Identity) {
	p, ok := h.loadUserGroup(w, r, id)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	p.Form = readUserGroupForm(r.PostForm)
	if _, err := h.svc.UpdateUserGroup(r.Context(), id, p.Group.ID, p.Form.spec()); err != nil {
		status, ok := h.refusedForm(w, r, id, err)
		if !ok {
			return
		}
		p.Errors, p.General = accessFormErrors(err, userGroupFields)
		h.renderUserGroup(w, r, id, status, p, "")
		return
	}
	http.Redirect(w, r, userGroupPath(p.Group.ID)+"?done=changed", http.StatusSeeOther) //nolint:gosec // A path on this server with a number in it.
}

func (h *Handler) deleteUserGroup(w http.ResponseWriter, r *http.Request, id session.Identity) {
	p, ok := h.loadUserGroup(w, r, id)
	if !ok {
		return
	}
	if _, err := h.svc.DeleteUserGroup(r.Context(), id, p.Group.ID); err != nil {
		h.fail(w, r, id, err)
		return
	}
	http.Redirect(w, r, UserGroupsPath+"?done=deleted", http.StatusSeeOther)
}

func (h *Handler) addUserGroupMember(w http.ResponseWriter, r *http.Request, id session.Identity) {
	p, ok := h.loadUserGroup(w, r, id)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	user, err := strconv.ParseInt(strings.TrimSpace(r.PostForm.Get("user_id")), 10, 64)
	if err != nil || user <= 0 {
		p.MemberError = "Choose one of the users."
		h.renderUserGroup(w, r, id, http.StatusBadRequest, p, "")
		return
	}
	if err := h.svc.AddUserGroupMember(r.Context(), id, p.Group.ID, user); err != nil {
		status, ok := h.refusedForm(w, r, id, err)
		if !ok {
			return
		}
		p.MemberError = api.Status(err).Message
		if fes := api.FieldErrors(err); len(fes) > 0 {
			p.MemberError = fes[0].Msg
		}
		h.renderUserGroup(w, r, id, status, p, "")
		return
	}
	http.Redirect(w, r, userGroupPath(p.Group.ID)+"?done=added", http.StatusSeeOther) //nolint:gosec // A path on this server with a number in it.
}

func (h *Handler) removeUserGroupMember(w http.ResponseWriter, r *http.Request, id session.Identity) {
	p, ok := h.loadUserGroup(w, r, id)
	if !ok {
		return
	}
	user, err := strconv.ParseInt(r.PathValue("user"), 10, 64)
	if err != nil || user <= 0 {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: noSuchUser})
		return
	}
	if err := h.svc.RemoveUserGroupMember(r.Context(), id, p.Group.ID, user); err != nil {
		h.fail(w, r, id, err)
		return
	}
	http.Redirect(w, r, userGroupPath(p.Group.ID)+"?done=removed", http.StatusSeeOther) //nolint:gosec // A path on this server with a number in it.
}

// patternList reads patterns as a form has them: separated by white
// space or commas.
func patternList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
}
