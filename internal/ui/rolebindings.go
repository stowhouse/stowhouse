package ui

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// The role binding pages (ADR 0063) list who has a role on which
// repository, and let an admin give, change and remove one, through the
// same Service calls as the API. They are for admins only, reads included.

const (
	// RoleBindingsPath lists the role bindings and is the prefix of a
	// binding's pages, /ui/role-bindings/<id>.
	RoleBindingsPath = "/ui/role-bindings"
	// NewRoleBindingPath is the form that creates one; an id is a number,
	// so it hides none.
	NewRoleBindingPath = RoleBindingsPath + "/new"
)

// repositoryRoles are the roles the forms offer, the least first.
var repositoryRoles = []roleOption{
	{meta.RepositoryReader, "read, browse and search it"},
	{meta.RepositoryPublisher, "reader, and publish to it"},
	{meta.RepositoryMaintainer, "publisher, and delete from it"},
}

type roleOption struct {
	Role meta.RepositoryRole
	May  string
}

// repositoryBindingRows is how many bindings a repository's page lists.
const repositoryBindingRows = 50

func (h *Handler) roleBindingRoutes() []route {
	return []route{
		{"GET " + RoleBindingsPath, h.roleBindings},
		{"GET " + NewRoleBindingPath, h.newRoleBindingForm},
		{"POST " + NewRoleBindingPath, h.createRoleBinding},
		{"GET " + RoleBindingsPath + "/{id}", h.roleBinding},
		{"POST " + RoleBindingsPath + "/{id}", h.changeRoleBinding},
		{"GET " + RoleBindingsPath + "/{id}/delete", h.deleteRoleBindingForm},
		{"POST " + RoleBindingsPath + "/{id}/delete", h.deleteRoleBinding},
	}
}

// roleBindingRow is a role binding as the pages show it.
type roleBindingRow struct {
	admin.RoleBinding
	// User is the subject's user, nil for a claim value. It hides the
	// embedded one, whose password hash no template may reach.
	User *userRow
	// Linked is whether the repository name has a page.
	Linked bool
	// Adds is false when the user's global role gives all of it already.
	Adds bool
	// Outranked is set on a user's page for a binding that another one
	// of the user's on the repository gives a higher role than.
	Outranked bool
}

func (h *Handler) roleBindingRow(b admin.RoleBinding, id session.Identity) roleBindingRow {
	// A runtime binding goes with its repository.
	r := roleBindingRow{RoleBinding: b, Adds: true, Linked: b.Source == meta.RepositoryAtRuntime || h.cfg.DeclaresRepository(b.Repository)}
	r.RoleBinding.User = nil
	if b.Scope != nil {
		// On names, which may be patterns: nothing to link.
		r.Linked = false
	}
	if b.User != nil {
		u := newUserRow(*b.User, id)
		r.User, r.Adds = &u, addsToRole(b.User.Role, b.Role)
	}
	return r
}

// addsToRole reports whether a role on a repository gives something that
// the global role does not.
func addsToRole(global string, role meta.RepositoryRole) bool {
	switch global {
	case meta.UserRoleAdmin:
		return false
	case meta.UserRoleViewer:
		// A custom role may allow only read too; saying it adds
		// something then is the cautious answer.
		return role != meta.RepositoryReader
	}
	return true
}

func (h *Handler) roleBindingRows(bs []admin.RoleBinding, id session.Identity) []roleBindingRow {
	rows := make([]roleBindingRow, len(bs))
	for i, b := range bs {
		rows[i] = h.roleBindingRow(b, id)
	}
	return rows
}

// rolesState is what every role binding page says of the configuration.
type rolesState struct {
	// Enabled is auth.repository_roles.enabled.
	Enabled bool
	// Anonymous is whether anyone may read some repository without a token.
	// Only the pages that show the repositories set it.
	Anonymous bool
	// SSO are the identity providers whose claim values can be bound, and
	// Directory, the issuer of ui.ldap, is not empty when groups of the
	// directory can.
	SSO       []claimSource
	Directory string
}

// claimSource is an identity provider in the create form: what the form sends
// as the issuer, its name, and the claim whose values are bound. The reverse
// proxy of ui.proxy_sign_in is one too, with the header that has the groups.
type claimSource struct{ Issuer, Label, Claim string }

// AskIssuer is whether the form has to ask whose value it is.
func (s rolesState) AskIssuer() bool {
	return len(s.SSO) > 1 || len(s.SSO) == 1 && s.Directory != ""
}

func (h *Handler) rolesState() rolesState {
	s := rolesState{Enabled: h.cfg.Auth.RepositoryRoles.Enabled}
	providers := h.cfg.UI.SSO()
	proxy := h.cfg.UI.ProxySignIn
	for _, o := range providers {
		c := claimSource{Issuer: o.Issuer, Label: "Identity provider (single sign-on)", Claim: o.GroupsClaim}
		if len(providers) > 1 || proxy != nil || len(h.cfg.UI.SAMLProviders) > 0 {
			c.Label = o.Label()
		}
		if o.Name == config.DefaultOIDCProvider {
			c.Issuer = "" // The one meant when none is named.
		}
		s.SSO = append(s.SSO, c)
	}
	for i := range h.cfg.UI.SAMLProviders {
		p := &h.cfg.UI.SAMLProviders[i]
		s.SSO = append(s.SSO, claimSource{Issuer: p.Issuer(), Label: p.Label(), Claim: p.GroupsAttribute})
	}
	if proxy != nil {
		s.SSO = append(s.SSO, claimSource{Issuer: proxy.Issuer(), Label: proxy.Label(), Claim: proxy.GroupsHeader})
	}
	if l := h.cfg.UI.LDAP; l != nil {
		s.Directory = l.Issuer()
	}
	return s
}

type roleBindingsPage struct {
	rolesState
	Bindings []roleBindingRow
	// The filters as sent. User is the user filtered by, when there is one.
	Repository, ClaimValue, UserID string
	// Role and GroupID filter too; pages link here with them.
	Role, GroupID string
	User          *userRow
	Repos         []string
	Filtered      bool
	// Paged is whether this is not the first page.
	Paged   bool
	NextURL string
	// NewURL is the create form, filled in from the filters.
	NewURL, FirstURL string
}

// roleBindingForbidden answers a caller who may not see role bindings.
func (h *Handler) roleBindingForbidden(w http.ResponseWriter, r *http.Request, id session.Identity) bool {
	if err := api.Authorize(id, api.ActionRoleBindings); err != nil {
		h.fail(w, r, id, err)
		return true
	}
	return false
}

// queryID parses the query parameter name as an ID, 0 when absent.
func queryID(q url.Values, name string) (int64, error) {
	s := strings.TrimSpace(q.Get(name))
	if s == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, &api.InvalidError{Field: name, Msg: "must be a non-negative integer"}
	}
	return n, nil
}

func (h *Handler) roleBindings(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.roleBindingForbidden(w, r, id) {
		return
	}
	ctx, q := r.Context(), r.URL.Query()
	after, err := queryID(q, "after")
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	user, err := queryID(q, "user_id")
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	group, err := queryID(q, "group_id")
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	p := roleBindingsPage{rolesState: h.rolesState(), Repository: strings.TrimSpace(q.Get("repository")),
		ClaimValue: strings.TrimSpace(q.Get("claim_value")), Role: strings.TrimSpace(q.Get("role")), Paged: after > 0}
	if group != 0 {
		p.GroupID = strconv.FormatInt(group, 10)
	}
	if user != 0 {
		p.UserID = strconv.FormatInt(user, 10)
		u, err := h.svc.GetUser(ctx, id, user)
		if err != nil {
			h.fail(w, r, id, err)
			return
		}
		row := newUserRow(u, id)
		p.User = &row
	}
	page, err := h.svc.ListRoleBindings(ctx, id, admin.RoleBindingQuery{Repository: p.Repository, UserID: user, ClaimValue: p.ClaimValue,
		GroupID: group, Role: p.Role}, after, 0)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	p.Bindings = h.roleBindingRows(page.Bindings, id)
	repos, err := h.svc.ListRepositories(ctx, id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	for _, x := range repos {
		p.Anonymous = p.Anonymous || x.AnonymousRead
		p.Repos = append(p.Repos, x.Name)
	}
	filters := url.Values{}
	for k, v := range map[string]string{"repository": p.Repository, "claim_value": p.ClaimValue, "user_id": p.UserID,
		"group_id": p.GroupID, "role": p.Role} {
		if v != "" {
			filters.Set(k, v)
		}
	}
	p.Filtered = len(filters) > 0
	p.FirstURL = withQuery(RoleBindingsPath, filters)
	p.NewURL = withQuery(NewRoleBindingPath, filters)
	if page.Next != 0 {
		filters.Set("after", strconv.FormatInt(page.Next, 10))
		p.NextURL = withQuery(RoleBindingsPath, filters)
	}
	v := view{Title: "Role bindings", Nav: "role-bindings", ID: id, Page: p}
	if q.Get("done") == "deleted" {
		v.Notice = "Role binding deleted. The role it gave ends at the next request; tokens follow on every other replica within " +
			shortDuration(h.cfg.RuntimeRepositories.PollInterval.Std()) + "."
	}
	h.render(w, r, http.StatusOK, "rolebindings.html", v)
}

func withQuery(path string, q url.Values) string {
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}

// roleBindingForm is the create form as submitted, every value as typed.
type roleBindingForm struct {
	Repository, ClaimValue, UserID, Role string
	// GroupID is a group of users; Repositories, Paths and ExcludePaths
	// are the scope of a binding on names (ADR 0139).
	GroupID, Repositories, Paths, ExcludePaths string
	// Issuer is whose value ClaimValue is, where there is a choice; empty is
	// the identity provider's.
	Issuer string
}

func readRoleBindingForm(v url.Values) roleBindingForm {
	return roleBindingForm{Repository: strings.TrimSpace(v.Get("repository")), ClaimValue: strings.TrimSpace(v.Get("claim_value")),
		UserID: strings.TrimSpace(v.Get("user_id")), Role: v.Get("role"), Issuer: v.Get("issuer"),
		GroupID: strings.TrimSpace(v.Get("group_id")), Repositories: strings.TrimSpace(v.Get("repositories")),
		Paths: strings.TrimSpace(v.Get("paths")), ExcludePaths: strings.TrimSpace(v.Get("exclude_paths"))}
}

// roleBindingFields are the form's fields, by the paths validation reports.
var roleBindingFields = []string{"repository", "claim_value", "issuer", "user_id", "role", "group_id", "repositories", "paths", "exclude_paths"}

type roleBindingFormPage struct {
	rolesState
	Form  roleBindingForm
	Roles []roleOption
	// Repos are the repositories to choose from; one whose stored settings
	// cannot be read is left out.
	Repos []admin.Repository
	// Users are the enabled users to choose from: the first page of them,
	// and the one the form names.
	Users []userRow
	// MoreUsers is whether there are users the form does not list.
	MoreUsers bool
	// Groups are the groups of users to choose from.
	Groups  []meta.UserGroup
	Errors  map[string]string
	General []string
}

// roleBindingFormView builds the create form's page.
func (h *Handler) roleBindingFormView(ctx context.Context, id session.Identity, f roleBindingForm, errs map[string]string, general []string) (view, error) {
	p := roleBindingFormPage{rolesState: h.rolesState(), Form: f, Errors: errs, General: general}
	var err error
	if p.Roles, err = h.roleOptions(ctx, id); err != nil {
		return view{}, err
	}
	groups, err := h.svc.ListUserGroups(ctx, id, "", "", 0, api.MaxPageLimit)
	if err != nil {
		return view{}, err
	}
	p.Groups = groups.Groups
	repos, err := h.svc.ListRepositories(ctx, id)
	if err != nil {
		return view{}, err
	}
	for _, x := range repos {
		p.Anonymous = p.Anonymous || x.AnonymousRead
		if x.Config.Name != "" {
			p.Repos = append(p.Repos, x)
		}
	}
	users, err := h.svc.ListUsers(ctx, id, 0, api.MaxPageLimit, false)
	if err != nil {
		return view{}, err
	}
	p.MoreUsers = users.Next != 0
	want, _ := strconv.ParseInt(f.UserID, 10, 64)
	listed := false
	for _, u := range users.Users {
		listed = listed || u.ID == want
		if !u.Disabled() || u.ID == want {
			p.Users = append(p.Users, newUserRow(u, id))
		}
	}
	if want > 0 && !listed && p.MoreUsers {
		if u, err := h.svc.GetUser(ctx, id, want); err == nil {
			p.Users = append(p.Users, newUserRow(u, id))
		}
	}
	return view{Title: "New role binding", Nav: "role-bindings", ID: id, Page: p}, nil
}

func (h *Handler) renderRoleBindingForm(w http.ResponseWriter, r *http.Request, id session.Identity, status int, f roleBindingForm, errs map[string]string, general []string) {
	v, err := h.roleBindingFormView(r.Context(), id, f, errs, general)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	h.render(w, r, status, "rolebindingform.html", v)
}

func (h *Handler) newRoleBindingForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.roleBindingForbidden(w, r, id) {
		return
	}
	if !h.cfg.Auth.RepositoryRoles.Enabled {
		h.fail(w, r, id, admin.ErrRepositoryRolesDisabled)
		return
	}
	f := readRoleBindingForm(r.URL.Query())
	f.Role = string(meta.RepositoryReader)
	h.renderRoleBindingForm(w, r, id, http.StatusOK, f, map[string]string{}, nil)
}

func (h *Handler) createRoleBinding(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.roleBindingForbidden(w, r, id) {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	f := readRoleBindingForm(r.PostForm)
	spec := admin.RoleBindingSpec{Repository: f.Repository, ClaimValue: f.ClaimValue, Role: meta.RepositoryRole(f.Role),
		Repositories: patternList(f.Repositories), Paths: patternList(f.Paths), ExcludePaths: patternList(f.ExcludePaths)}
	if f.GroupID != "" {
		n, err := strconv.ParseInt(f.GroupID, 10, 64)
		if err != nil || n <= 0 {
			h.renderRoleBindingForm(w, r, id, http.StatusBadRequest, f, map[string]string{"group_id": "must be one of the user groups"}, nil)
			return
		}
		spec.GroupID = n
	}
	if f.ClaimValue != "" {
		// The choice is always sent, also with a user.
		spec.Issuer = f.Issuer
	}
	if f.UserID != "" {
		n, err := strconv.ParseInt(f.UserID, 10, 64)
		if err != nil || n <= 0 {
			h.renderRoleBindingForm(w, r, id, http.StatusBadRequest, f, map[string]string{"user_id": "must be one of the users"}, nil)
			return
		}
		spec.UserID = n
	}
	b, err := h.svc.CreateRoleBinding(r.Context(), id, spec)
	if err != nil {
		p := api.Status(err)
		if p.Status == http.StatusInternalServerError || p.Status == http.StatusForbidden {
			h.fail(w, r, id, err)
			return
		}
		errs, general := roleBindingFormErrors(err)
		h.renderRoleBindingForm(w, r, id, p.Status, f, errs, general)
		return
	}
	http.Redirect(w, r, roleBindingPath(b.ID)+"?done=created", http.StatusSeeOther)
}

// roleBindingFormErrors spreads a refused write over the form.
func roleBindingFormErrors(err error) (fields map[string]string, general []string) {
	fields = map[string]string{}
	fes := api.FieldErrors(err)
	if len(fes) == 0 {
		return fields, []string{api.Status(err).Message}
	}
	for _, fe := range fes {
		// A pattern's error is at "paths[1]": shown at the field.
		field, _, _ := strings.Cut(fe.Path, "[")
		switch {
		case !slices.Contains(roleBindingFields, field):
			general = append(general, fe.Path+": "+fe.Msg)
		case fields[field] != "":
			fields[field] += "; " + fe.Msg
		default:
			fields[field] = fe.Msg
		}
	}
	return fields, general
}

// roleBindingPath returns the path of a binding's page.
func roleBindingPath(n int64) string { return RoleBindingsPath + "/" + strconv.FormatInt(n, 10) }

type roleBindingPage struct {
	rolesState
	Binding roleBindingRow
	// Roles are the roles it may be given: reader alone for a group, and
	// none when its repository is gone.
	Roles []roleOption
	Group bool
	// Error is why a change was refused, and Role the one asked for.
	Error string
	Role  meta.RepositoryRole
}

// loadRoleBinding returns the page data of the binding the path names, or
// answers why there is none.
func (h *Handler) loadRoleBinding(w http.ResponseWriter, r *http.Request, id session.Identity) (roleBindingPage, bool) {
	if h.roleBindingForbidden(w, r, id) {
		return roleBindingPage{}, false
	}
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || n <= 0 {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: noSuchRoleBinding})
		return roleBindingPage{}, false
	}
	b, err := h.svc.GetRoleBinding(r.Context(), id, n)
	if err != nil {
		h.failRoleBinding(w, r, id, err)
		return roleBindingPage{}, false
	}
	p := roleBindingPage{rolesState: h.rolesState(), Binding: h.roleBindingRow(b, id), Role: b.Role}
	if b.Source == meta.RepositoryPatterns && p.Enabled {
		// On names: any role, whatever repositories there are.
		if p.Roles, err = h.roleOptions(r.Context(), id); err != nil {
			h.fail(w, r, id, err)
			return roleBindingPage{}, false
		}
	} else if b.Grants(h.cfg.DeclaresRepository) && p.Enabled {
		repo, err := h.svc.GetRepository(r.Context(), id, b.Repository)
		if err != nil && api.Status(err).Status != http.StatusNotFound {
			h.fail(w, r, id, err)
			return roleBindingPage{}, false
		}
		if err == nil {
			if p.Group = repo.Config.Type == config.TypeGroup; p.Group {
				p.Roles = repositoryRoles[:1]
			} else if p.Roles, err = h.roleOptions(r.Context(), id); err != nil {
				h.fail(w, r, id, err)
				return roleBindingPage{}, false
			}
		}
	}
	return p, true
}

// noSuchRoleBinding is the message of a page whose binding does not exist.
const noSuchRoleBinding = "There is no such role binding. It may have been deleted, or its repository was."

func (h *Handler) failRoleBinding(w http.ResponseWriter, r *http.Request, id session.Identity, err error) {
	if api.Status(err).Status == http.StatusNotFound {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: noSuchRoleBinding})
		return
	}
	h.fail(w, r, id, err)
}

func (h *Handler) roleBinding(w http.ResponseWriter, r *http.Request, id session.Identity) {
	p, ok := h.loadRoleBinding(w, r, id)
	if !ok {
		return
	}
	v := view{Title: "Role binding " + strconv.FormatInt(p.Binding.ID, 10), Nav: "role-bindings", ID: id, Page: p}
	switch r.URL.Query().Get("done") {
	case "created":
		v.Notice = "Role binding created."
		if p.Binding.Subject.UserID == 0 {
			v.Notice += " People who hold the value have the role from their next sign-in."
		}
	case "changed":
		v.Notice = "Role changed. It holds from the next request; tokens follow on every other replica within " +
			shortDuration(h.cfg.RuntimeRepositories.PollInterval.Std()) + "."
	}
	h.render(w, r, http.StatusOK, "rolebinding.html", v)
}

func (h *Handler) changeRoleBinding(w http.ResponseWriter, r *http.Request, id session.Identity) {
	p, ok := h.loadRoleBinding(w, r, id)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	role := meta.RepositoryRole(r.PostForm.Get("role"))
	if _, err := h.svc.SetRoleBindingRole(r.Context(), id, p.Binding.ID, role); err != nil {
		s := api.Status(err)
		if s.Status != http.StatusBadRequest && s.Status != http.StatusConflict {
			h.failRoleBinding(w, r, id, err)
			return
		}
		p.Error, p.Role = s.Message, role
		if fes := api.FieldErrors(err); len(fes) > 0 {
			p.Error = fes[0].Msg
		}
		h.render(w, r, s.Status, "rolebinding.html", view{Title: "Role binding " + strconv.FormatInt(p.Binding.ID, 10), Nav: "role-bindings", ID: id, Page: p})
		return
	}
	http.Redirect(w, r, roleBindingPath(p.Binding.ID)+"?done=changed", http.StatusSeeOther) //nolint:gosec // A path on this server with a number in it.
}

func (h *Handler) deleteRoleBindingForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	p, ok := h.loadRoleBinding(w, r, id)
	if !ok {
		return
	}
	h.render(w, r, http.StatusOK, "rolebindingdelete.html", view{Title: "Delete role binding " + strconv.FormatInt(p.Binding.ID, 10), Nav: "role-bindings", ID: id, Page: p})
}

func (h *Handler) deleteRoleBinding(w http.ResponseWriter, r *http.Request, id session.Identity) {
	p, ok := h.loadRoleBinding(w, r, id)
	if !ok {
		return
	}
	if err := h.svc.DeleteRoleBinding(r.Context(), id, p.Binding.ID); err != nil {
		h.failRoleBinding(w, r, id, err)
		return
	}
	http.Redirect(w, r, RoleBindingsPath+"?done=deleted", http.StatusSeeOther)
}

// boundView is the role bindings of one repository, on its page and on the
// page that deletes it.
type boundView struct {
	Name     string
	Enabled  bool
	Bindings []roleBindingRow
	More     bool
	// Going is how many bindings deleting the repository removes.
	Going int64
}

// boundView returns the bindings on repo, or nil for a caller who may not
// see them.
func (h *Handler) boundView(ctx context.Context, id session.Identity, repo admin.Repository) (*boundView, error) {
	page, err := h.svc.ListRoleBindings(ctx, id, admin.RoleBindingQuery{Repository: repo.Name}, 0, repositoryBindingRows)
	switch {
	case errors.Is(err, api.ErrForbidden):
		return nil, nil
	case err != nil:
		return nil, err
	}
	b := &boundView{Name: repo.Name, Enabled: h.cfg.Auth.RepositoryRoles.Enabled, Bindings: h.roleBindingRows(page.Bindings, id), More: page.Next != 0}
	if repo.Source == admin.SourceRuntime {
		if b.Going, err = h.svc.CountRoleBindings(ctx, id, repo.Name); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// userAccess is what a user may do and where it comes from.
type userAccess struct {
	rolesState
	// Bindings are those that count for the user, by repository, the
	// highest role first.
	Bindings []roleBindingRow
	// StaleClaims is set for an SSO user whose last sign-in was on a
	// replica of the previous release, which stores no claim values: roles
	// on those wait for the next sign-in.
	StaleClaims bool
	// Groups are the groups of users whose bindings count for the user.
	Groups []meta.UserGroup
}

func (h *Handler) userAccess(ctx context.Context, id session.Identity, u meta.User) (userAccess, error) {
	bs, err := h.svc.UserRoleBindings(ctx, id, u.ID)
	if err != nil {
		return userAccess{}, err
	}
	a := userAccess{rolesState: h.rolesState(), Bindings: h.roleBindingRows(bs, id),
		StaleClaims: u.Kind == meta.UserSSO && !u.ClaimsAsOf.Equal(u.LastSignInAt)}
	if a.Groups, err = h.svc.UserGroupsOf(ctx, id, u.ID); err != nil {
		return userAccess{}, err
	}
	// Only the built-in roles on one repository are a ladder; a custom
	// role and a binding with a scope are never outranked.
	ladder := func(b *roleBindingRow) bool { return b.Role.Valid() && b.Scope == nil }
	highest := map[string]meta.RepositoryRole{}
	for i := range a.Bindings {
		b := &a.Bindings[i]
		// One on a claim value knows no user: say here what it does for
		// this one.
		b.Adds = addsToRole(u.Role, b.Role)
		if b.Problem == "" && u.Disabled() {
			b.Note = admin.NoteDisabled
		}
		if b.Problem == "" && ladder(b) && !highest[b.Repository].AtLeast(b.Role) {
			highest[b.Repository] = b.Role
		}
	}
	for i := range a.Bindings {
		b := &a.Bindings[i]
		b.Outranked = b.Problem == "" && ladder(b) && !b.Role.AtLeast(highest[b.Repository])
	}
	slices.SortStableFunc(a.Bindings, func(x, y roleBindingRow) int {
		if x.Repository != y.Repository {
			return strings.Compare(x.Repository, y.Repository)
		}
		if x.Role == y.Role || !ladder(&x) || !ladder(&y) {
			return 0
		} else if x.Role.AtLeast(y.Role) {
			return -1
		}
		return 1
	})
	return a, nil
}
