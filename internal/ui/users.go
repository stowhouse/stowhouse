package ui

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// The user pages (ADR 0062, ADR 0071) list the people who sign in, show one
// with the robot tokens they own, and let an admin create and change them,
// through the same Service calls as the API. They are for admins only, reads
// included: the list names every person who signs in. They never show a
// password, its hash or the lockout state.

const (
	// UsersPath lists the users and is the prefix of a user's pages,
	// /ui/users/<id>.
	UsersPath = "/ui/users"
	// NewUserPath is the form that creates a local user; an id is a number,
	// so it hides none.
	NewUserPath = UsersPath + "/new"
)

// revokeTokensField is the disable form's choice. The form sends "false"
// from a hidden field and "true" from the checkbox when it is checked, so
// an unchecked box is told apart from a post without the field, which
// revokes, like the API's default.
const revokeTokensField = "revoke_tokens"

func (h *Handler) userRoutes() []route {
	return []route{
		{"GET " + UsersPath, h.users},
		{"GET " + NewUserPath, h.newUserForm},
		{"POST " + NewUserPath, h.createUser},
		{"GET " + UsersPath + "/{id}", h.user},
		{"POST " + UsersPath + "/{id}/role", h.setUserRole},
		{"GET " + UsersPath + "/{id}/password", h.resetPasswordForm},
		{"POST " + UsersPath + "/{id}/password", h.resetPassword},
		{"POST " + UsersPath + "/{id}/unlock", h.unlockUser},
		{"POST " + UsersPath + "/{id}/mfa", h.resetUserMFA},
		{"POST " + UsersPath + "/{id}/sessions/end", h.endUserSessions},
		{"POST " + UsersPath + "/{id}/sessions/{session}/end", h.endUserSession},
		{"GET " + UsersPath + "/{id}/delete", h.deleteUserForm},
		{"POST " + UsersPath + "/{id}/delete", h.deleteUser},
		{"GET " + UsersPath + "/{id}/disable", h.disableUserForm},
		{"POST " + UsersPath + "/{id}/disable", h.disableUser},
		{"POST " + UsersPath + "/{id}/enable", h.enableUser},
	}
}

// userRow is a user as the pages show it. It copies the fields a page may
// show rather than embed meta.User, so that no template can reach the
// password hash or the lockout state.
type userRow struct {
	ID int64
	// Local is whether the user signs in with a password, not SSO.
	Local bool
	// Kind is how the user signs in, for people: local, SSO, LDAP or Proxy.
	Kind string
	// Login is what identifies the user at sign-in: a local user's
	// username or an SSO user's subject.
	Login              string
	Issuer             string
	Name, Email        string
	Role               string
	MustChangePassword bool
	MFAEnrolledAt      time.Time
	CreatedAt          time.Time
	LastSignInAt       time.Time
	DisabledAt         time.Time
	Disabled           bool
	DeletedAt          time.Time
	Deleted            bool
	// Self is whether the user is the caller's own.
	Self bool
	// ProvisionedBy is the SCIM client that provisioned the user (ADR
	// 0141), "" for none.
	ProvisionedBy string
	// Active and Tokens count the robot tokens the user owns: those that
	// work now, and all of them. Only the user pages fill them.
	Active, Tokens int
}

func newUserRow(u meta.User, id session.Identity) userRow {
	r := userRow{ID: u.ID, Local: u.Kind == meta.UserLocal, Login: u.Username, Issuer: u.Issuer, Name: u.DisplayName, Email: u.Email,
		Role: u.Role, MustChangePassword: u.MustChangePassword, MFAEnrolledAt: u.MFAEnrolledAt, CreatedAt: u.CreatedAt, LastSignInAt: u.LastSignInAt,
		DisabledAt: u.DisabledAt, Disabled: u.Disabled(), DeletedAt: u.DeletedAt, Deleted: u.Deleted(), Self: ownUser(id, u.ID), ProvisionedBy: u.ProvisionedBy}
	switch r.Kind = "local"; {
	case r.Local:
	case strings.HasPrefix(u.Issuer, config.DirectoryIssuerPrefix):
		r.Kind, r.Login = "LDAP", u.Subject
	case strings.HasPrefix(u.Issuer, config.ProxyIssuerPrefix):
		r.Kind, r.Login = "Proxy", u.Subject
	case strings.HasPrefix(u.Issuer, config.SAMLIssuerPrefix):
		r.Kind, r.Login = "SAML", u.Subject
	default:
		r.Kind, r.Login = "SSO", u.Subject
	}
	return r
}

// Label is the user's name in a heading or link: a local user's username,
// which is unique, or the best an SSO user has.
func (u userRow) Label() string {
	if u.Local {
		return u.Login
	}
	return cmp.Or(strings.TrimSpace(u.Name), strings.TrimSpace(u.Email), u.Login)
}

// ownUser reports whether the caller is signed in as user n.
func ownUser(id session.Identity, n int64) bool {
	return id.Via == session.ViaSession && id.UserID != 0 && id.UserID == n
}

// userPath returns the path of a user's page.
func userPath(n int64) string { return UsersPath + "/" + strconv.FormatInt(n, 10) }

// maySeeUsers reports whether the service would let id read users.
func maySeeUsers(id session.Identity) bool { return api.Authorize(id, api.ActionUsers) == nil }

// tokenRows returns ts as rows, each with its owner for a caller who may
// see users. Anyone else gets the owner's number only, which is all the
// API tells them.
func (h *Handler) tokenRows(ctx context.Context, id session.Identity, ts []meta.RobotToken) ([]tokenRow, error) {
	owners, err := h.tokenOwners(ctx, id, ts)
	if err != nil {
		return nil, err
	}
	now, own := h.now(), h.svc.OwnTokensOnly(id)
	rows := make([]tokenRow, len(ts))
	for i, t := range ts {
		rows[i] = newTokenRow(t, now)
		if u, ok := owners[t.OwnerUserID]; ok {
			rows[i].Owner = &u
		}
		rows[i].Mine = own
		rows[i].OverMax = rows[i].State == tokenActive && t.Outlives(h.cfg.Auth.MaxTokenLifetime.Std())
	}
	return rows, nil
}

// tokenOwners returns the owners of ts by user ID, or nil for a caller who
// may not see users. It reads users by the page, skipping to the next
// owner not read yet, so it makes far fewer calls than there are tokens.
func (h *Handler) tokenOwners(ctx context.Context, id session.Identity, ts []meta.RobotToken) (map[int64]userRow, error) {
	if !maySeeUsers(id) {
		return nil, nil
	}
	var want []int64
	for _, t := range ts {
		if t.OwnerUserID != 0 {
			want = append(want, t.OwnerUserID)
		}
	}
	slices.Sort(want)
	want = slices.Compact(want)
	out := make(map[int64]userRow, len(want))
	if len(want) == 1 {
		u, err := h.svc.GetUser(ctx, id, want[0])
		if err != nil {
			return nil, fmt.Errorf("ui: token owner: %w", err)
		}
		out[u.ID] = newUserRow(u, id)
		return out, nil
	}
	for len(want) > 0 {
		page, err := h.svc.ListUsers(ctx, id, want[0]-1, api.MaxPageLimit, true)
		if err != nil {
			return nil, fmt.Errorf("ui: token owners: %w", err)
		}
		for _, u := range page.Users {
			if _, ok := slices.BinarySearch(want, u.ID); ok {
				out[u.ID] = newUserRow(u, id)
			}
		}
		if page.Next == 0 {
			break
		}
		i, _ := slices.BinarySearch(want, page.Next+1)
		want = want[i:]
	}
	return out, nil
}

type usersPage struct {
	Users []userRow
	// Paged is whether this is not the first page.
	Paged bool
	// NextURL is the next page, or "".
	NextURL string
	// Deleted is whether deleted users are listed too.
	Deleted bool
	// Local is whether local users can sign in, and so be created.
	Local bool
}

func (h *Handler) users(w http.ResponseWriter, r *http.Request, id session.Identity) {
	var after int64
	if s := r.URL.Query().Get("after"); s != "" {
		var err error
		if after, err = strconv.ParseInt(s, 10, 64); err != nil {
			h.fail(w, r, id, &api.InvalidError{Field: "after", Msg: "must be a non-negative integer"})
			return
		}
	}
	deleted := r.URL.Query().Get("deleted") == "true"
	page, err := h.svc.ListUsers(r.Context(), id, after, 0, deleted)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	ts, err := h.svc.ListTokens(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	now := h.now()
	active, total := map[int64]int{}, map[int64]int{}
	for _, t := range ts {
		total[t.OwnerUserID]++
		if t.Active(now) {
			active[t.OwnerUserID]++
		}
	}
	p := usersPage{Users: make([]userRow, len(page.Users)), Paged: after > 0, Deleted: deleted, Local: h.cfg.UI.LocalUsers.Enabled}
	for i, u := range page.Users {
		p.Users[i] = newUserRow(u, id)
		p.Users[i].Active, p.Users[i].Tokens = active[u.ID], total[u.ID]
	}
	p.Users = besideSameEmail(p.Users)
	if page.Next != 0 {
		q := url.Values{"after": {strconv.FormatInt(page.Next, 10)}}
		if deleted {
			q.Set("deleted", "true")
		}
		p.NextURL = withQuery(UsersPath, q)
	}
	h.render(w, r, http.StatusOK, "users.html", view{Title: "Users", Nav: "users", ID: id, Page: p})
}

// besideSameEmail keeps us in order, except that a user follows the first
// one with the same email: a person's local and SSO users are two users,
// never merged, that an admin should see side by side.
func besideSameEmail(us []userRow) []userRow {
	first := map[string]int{}
	rank := make(map[int64]int, len(us))
	for i, u := range us {
		rank[u.ID] = i
		k := strings.ToLower(strings.TrimSpace(u.Email))
		if k == "" {
			continue
		}
		if j, ok := first[k]; ok {
			rank[u.ID] = j
			continue
		}
		first[k] = i
	}
	slices.SortStableFunc(us, func(a, b userRow) int { return cmp.Compare(rank[a.ID], rank[b.ID]) })
	return us
}

// userRoleOption is a global role a form offers.
type userRoleOption struct{ Role, May string }

// userRoles are the roles an admin may give a local user. none is among
// them only while roles on repositories are on, as it gives nothing without.
func (h *Handler) userRoles() []userRoleOption {
	rs := []userRoleOption{{meta.UserRoleViewer, "read everything, change nothing"}, {meta.UserRoleAdmin, "everything, users included"}}
	if h.cfg.Auth.RepositoryRoles.Enabled {
		rs = append(rs, userRoleOption{meta.UserRoleNone, "only the repositories a role binding names"})
	}
	return rs
}

// userPage is the data of user.html, userdisable.html, userdelete.html and
// userpassword.html.
type userPage struct {
	User userRow
	// Access is what the user may do; only user.html shows it.
	Access *userAccess
	// Tokens are the robot tokens the user owns, revoked ones included.
	Tokens []tokenRow
	// Poll is how soon every replica follows a revoke.
	Poll time.Duration
	// Roles are the roles the user may be given; only user.html shows them.
	Roles []userRoleOption
	// Local is whether local users can sign in, and so get a password.
	Local bool
	// PasswordChangedAt is when a local user's password was set, and
	// PasswordExpiresAt when it has to be changed, zero for never.
	PasswordChangedAt, PasswordExpiresAt time.Time
	// PasswordExpired is whether that is past.
	PasswordExpired bool
	// Sessions are the user's own; only user.html shows them.
	Sessions sessionTable
	// Error is why a change was refused.
	Error string
}

// loadUser returns the page data of the user the path names, or answers
// why there is none.
func (h *Handler) loadUser(w http.ResponseWriter, r *http.Request, id session.Identity) (userPage, bool) {
	n, ok := h.userID(w, r, id)
	if !ok {
		return userPage{}, false
	}
	u, err := h.svc.GetUser(r.Context(), id, n)
	if err != nil {
		h.fail(w, r, id, err)
		return userPage{}, false
	}
	ts, err := h.svc.ListTokens(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return userPage{}, false
	}
	access, err := h.userAccess(r.Context(), id, u)
	if err != nil {
		h.fail(w, r, id, err)
		return userPage{}, false
	}
	ss, err := h.svc.ListSessions(r.Context(), id, n)
	if err != nil {
		h.fail(w, r, id, err)
		return userPage{}, false
	}
	p := userPage{User: newUserRow(u, id), Access: &access, Poll: h.cfg.RuntimeRepositories.PollInterval.Std(),
		Roles: h.userRoles(), Local: h.cfg.UI.LocalUsers.Enabled}
	now := h.now()
	for _, t := range ts {
		if t.OwnerUserID != n {
			continue
		}
		row := newTokenRow(t, now)
		if row.State == tokenActive {
			p.User.Active++
		}
		p.Tokens = append(p.Tokens, row)
	}
	p.User.Tokens = len(p.Tokens)
	p.Sessions = h.sessionTable(id, userPath(n)+"/sessions", ss)
	p.PasswordChangedAt, p.PasswordExpiresAt = u.PasswordChangedAt, h.cfg.UI.LocalUsers.PasswordExpiresAt(u.PasswordChangedAt)
	p.PasswordExpired = !p.PasswordExpiresAt.IsZero() && !now.Before(p.PasswordExpiresAt)
	return p, true
}

// userID authorizes the caller and reads the {id} path value, or answers
// why not. A path that is no number names no user.
func (h *Handler) userID(w http.ResponseWriter, r *http.Request, id session.Identity) (int64, bool) {
	if err := api.Authorize(id, api.ActionUsers); err != nil {
		h.fail(w, r, id, err)
		return 0, false
	}
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || n <= 0 {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: noSuchUser})
		return 0, false
	}
	return n, true
}

// noSuchUser is the message of a user page whose user does not exist.
const noSuchUser = "There is no such user."

func (h *Handler) user(w http.ResponseWriter, r *http.Request, id session.Identity) {
	p, ok := h.loadUser(w, r, id)
	if !ok {
		return
	}
	v := view{Title: p.User.Label(), Nav: "users", ID: id, Page: p}
	// The notice follows the user's state, not the link alone, so a
	// crafted link cannot make an enabled user look disabled.
	if r.URL.Query().Get("done") == "disabled" && p.User.Disabled {
		v.Notice = "User disabled. Their sessions have ended."
		switch {
		case p.User.Active > 0:
			v.Notice += " Active tokens they own keep working."
		case p.User.Tokens > 0:
			v.Notice += " This replica refuses their tokens now; every other replica within " + shortDuration(p.Poll) + "."
		}
	}
	if r.URL.Query().Get("done") == "enabled" && !p.User.Disabled {
		v.Notice = "User enabled. They can sign in again; revoked tokens stay revoked."
	}
	switch u := p.User; r.URL.Query().Get("done") {
	case "created":
		if u.Local && u.MustChangePassword && !u.Disabled {
			v.Notice = "User created. Give them the password; they must change it at the first sign-in."
		}
	case "password":
		if u.Local && u.MustChangePassword {
			v.Notice = "Password set. They must change it at the next sign-in; their sessions have ended."
		}
	case "role":
		if u.Local && !u.Deleted {
			v.Notice = "Their role is " + u.Role + ". They have to sign in again."
		}
	case "unlocked":
		if u.Local && !u.Deleted {
			v.Notice = "Failed sign-ins and any lockout cleared."
		}
	case "mfa":
		if u.Local && !u.Deleted && u.MFAEnrolledAt.IsZero() {
			v.Notice = "Two-step sign-in reset. Their sessions have ended."
		}
	case doneSession:
		v.Notice = p.Sessions.endedNotice(r)
	case doneSessions:
		if len(p.Sessions.Rows) == 0 {
			v.Notice = "They have no session now."
		}
	case "deleted":
		if u.Deleted {
			v.Notice = "User deleted. Their sessions have ended and their role bindings are gone."
			if u.Tokens > 0 {
				v.Notice += " This replica refuses their tokens now; every other replica within " + shortDuration(p.Poll) + "."
			}
		}
	}
	h.render(w, r, http.StatusOK, "user.html", v)
}

// enableUser enables a disabled user, as POST /api/v1/users/{id}/enable
// does. It takes nothing away, so there is no confirmation page.
func (h *Handler) enableUser(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, ok := h.userID(w, r, id)
	if !ok {
		return
	}
	if _, err := h.svc.EnableUser(r.Context(), id, n); err != nil {
		h.fail(w, r, id, err)
		return
	}
	http.Redirect(w, r, userPath(n)+"?done=enabled", http.StatusSeeOther) //nolint:gosec // A path on this server with a parsed number in it.
}

func (h *Handler) disableUserForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	p, ok := h.loadUser(w, r, id)
	if !ok {
		return
	}
	h.render(w, r, http.StatusOK, "userdisable.html", view{Title: "Disable " + p.User.Label(), Nav: "users", ID: id, Page: p})
}

// disableUser disables the user, as POST /api/v1/users/{id}/disable does:
// also the caller's own user, and a disabled one, whose tokens it revokes
// when asked.
func (h *Handler) disableUser(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, ok := h.userID(w, r, id)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	choice := r.PostForm[revokeTokensField]
	revoke := len(choice) == 0 || slices.Contains(choice, "true")
	if _, err := h.svc.DisableUser(r.Context(), id, n, revoke); err != nil {
		h.refusedUserWrite(w, r, id, "userdisable.html", "", err)
		return
	}
	if ownUser(id, n) {
		// The caller's session is gone, so a redirect to the user's page
		// would only end at the sign-in, with no word of what happened.
		h.writePage(w, http.StatusOK, session.Page{Title: "Your user is disabled",
			Message: "You disabled your own user, so you are signed out and cannot sign in with it until another admin enables it."})
		return
	}
	http.Redirect(w, r, userPath(n)+"?done=disabled", http.StatusSeeOther) //nolint:gosec // A path on this server with a parsed number in it.
}

// userForm is the create form as submitted, but for the password, which is
// never shown again.
type userForm struct {
	Username, Role, DisplayName, Email string
}

// userFields are the create form's fields, by the paths validation reports.
var userFields = []string{"username", "role", "password", "display_name", "email"}

type userFormPage struct {
	Form    userForm
	Roles   []userRoleOption
	Errors  map[string]string
	General []string
}

func (h *Handler) renderUserForm(w http.ResponseWriter, r *http.Request, id session.Identity, status int, f userForm, errs map[string]string, general []string) {
	h.render(w, r, status, "userform.html", view{Title: "New local user", Nav: "users", ID: id,
		Page: userFormPage{Form: f, Roles: h.userRoles(), Errors: errs, General: general}})
}

func (h *Handler) newUserForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := api.Authorize(id, api.ActionUsers); err != nil {
		h.fail(w, r, id, err)
		return
	}
	if !h.cfg.UI.LocalUsers.Enabled {
		h.fail(w, r, id, admin.ErrLocalUsersDisabled)
		return
	}
	h.renderUserForm(w, r, id, http.StatusOK, userForm{Role: meta.UserRoleViewer}, map[string]string{}, nil)
}

// createUser creates a local user, as POST /api/v1/users does.
func (h *Handler) createUser(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := api.Authorize(id, api.ActionUsers); err != nil {
		h.fail(w, r, id, err)
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	f := userForm{Username: strings.TrimSpace(r.PostForm.Get("username")), Role: r.PostForm.Get("role"),
		DisplayName: strings.TrimSpace(r.PostForm.Get("display_name")), Email: strings.TrimSpace(r.PostForm.Get("email"))}
	password := r.PostForm.Get("password")
	if password != r.PostForm.Get("confirm_password") {
		h.renderUserForm(w, r, id, http.StatusBadRequest, f, map[string]string{"password": passwordsDiffer}, nil)
		return
	}
	u, err := h.svc.CreateUser(r.Context(), id, admin.UserSpec{Username: f.Username, Role: f.Role, Password: password,
		DisplayName: f.DisplayName, Email: f.Email})
	if err != nil {
		p := api.Status(err)
		if p.Status == http.StatusInternalServerError || p.Status == http.StatusForbidden {
			h.fail(w, r, id, err)
			return
		}
		errs, general := userFormErrors(err)
		h.renderUserForm(w, r, id, p.Status, f, errs, general)
		return
	}
	http.Redirect(w, r, userPath(u.ID)+"?done=created", http.StatusSeeOther)
}

const passwordsDiffer = "the two passwords differ"

// userFormErrors spreads a refused create over the form.
func userFormErrors(err error) (fields map[string]string, general []string) {
	fields = map[string]string{}
	fes := api.FieldErrors(err)
	if p := api.Status(err); len(fes) == 0 && slices.Contains(userFields, p.Field) {
		fields[p.Field] = p.Message
	} else if len(fes) == 0 {
		general = []string{p.Message}
	}
	for _, fe := range fes {
		fields[fe.Path] = fe.Msg
	}
	return fields, general
}

// refusedUserWrite shows the page of the user the path names again, with why
// the write was refused, or an error page when it is no refusal to explain
// there.
func (h *Handler) refusedUserWrite(w http.ResponseWriter, r *http.Request, id session.Identity, page, title string, err error) {
	p := api.Status(err)
	switch p.Status {
	case http.StatusBadRequest, http.StatusConflict, http.StatusServiceUnavailable:
	default:
		h.fail(w, r, id, err)
		return
	}
	up, ok := h.loadUser(w, r, id)
	if !ok {
		return
	}
	up.Error = p.Message
	h.render(w, r, p.Status, page, view{Title: cmp.Or(title, up.User.Label()), Nav: "users", ID: id, Page: up})
}

// setUserRole changes a local user's role, as PUT /api/v1/users/{id}/role
// does.
func (h *Handler) setUserRole(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, ok := h.userID(w, r, id)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	before, err := h.svc.GetUser(r.Context(), id, n)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	u, err := h.svc.SetUserRole(r.Context(), id, n, r.PostForm.Get("role"))
	if err != nil {
		h.refusedUserWrite(w, r, id, "user.html", "", err)
		return
	}
	if ownUser(id, n) && u.Role != before.Role {
		h.writePage(w, http.StatusOK, session.Page{Title: "Your role has changed", SignIn: true,
			Message: "Your role is now " + u.Role + ", so you are signed out. Sign in again to go on with it."})
		return
	}
	http.Redirect(w, r, userPath(n)+"?done=role", http.StatusSeeOther) //nolint:gosec // A path on this server with a parsed number in it.
}

func (h *Handler) resetPasswordForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	p, ok := h.loadUser(w, r, id)
	if !ok {
		return
	}
	h.render(w, r, http.StatusOK, "userpassword.html", view{Title: resetTitle, Nav: "users", ID: id, Page: p})
}

const resetTitle = "Reset a password"

// resetPassword sets a one-time password, as PUT
// /api/v1/users/{id}/password does.
func (h *Handler) resetPassword(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, ok := h.userID(w, r, id)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	password := r.PostForm.Get("password")
	var err error
	if password != r.PostForm.Get("confirm_password") {
		err = &api.InvalidError{Field: "password", Msg: passwordsDiffer}
	} else {
		_, err = h.svc.ResetPassword(r.Context(), id, n, password, slices.Contains(r.PostForm[revokeTokensField], "true"))
	}
	if err != nil {
		h.refusedUserWrite(w, r, id, "userpassword.html", resetTitle, err)
		return
	}
	http.Redirect(w, r, userPath(n)+"?done=password", http.StatusSeeOther) //nolint:gosec // A path on this server with a parsed number in it.
}

// unlockUser clears a local user's lockout, as POST
// /api/v1/users/{id}/unlock does.
func (h *Handler) unlockUser(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, ok := h.userID(w, r, id)
	if !ok {
		return
	}
	if _, err := h.svc.UnlockUser(r.Context(), id, n); err != nil {
		h.refusedUserWrite(w, r, id, "user.html", "", err)
		return
	}
	http.Redirect(w, r, userPath(n)+"?done=unlocked", http.StatusSeeOther) //nolint:gosec // A path on this server with a parsed number in it.
}

// resetUserMFA removes a local user's second factor, as DELETE
// /api/v1/users/{id}/mfa does.
func (h *Handler) resetUserMFA(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, ok := h.userID(w, r, id)
	if !ok {
		return
	}
	if _, err := h.svc.ResetMFA(r.Context(), id, n); err != nil {
		h.refusedUserWrite(w, r, id, "user.html", "", err)
		return
	}
	http.Redirect(w, r, userPath(n)+"?done=mfa", http.StatusSeeOther) //nolint:gosec // A path on this server with a parsed number in it.
}

func (h *Handler) deleteUserForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	p, ok := h.loadUser(w, r, id)
	if !ok {
		return
	}
	h.render(w, r, http.StatusOK, "userdelete.html", view{Title: "Delete " + p.User.Label(), Nav: "users", ID: id, Page: p})
}

// deleteUser deletes the user, as DELETE /api/v1/users/{id} does.
func (h *Handler) deleteUser(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, ok := h.userID(w, r, id)
	if !ok {
		return
	}
	if _, err := h.svc.DeleteUser(r.Context(), id, n); err != nil {
		h.refusedUserWrite(w, r, id, "userdelete.html", "", err)
		return
	}
	if ownUser(id, n) {
		h.writePage(w, http.StatusOK, session.Page{Title: "Your user is deleted",
			Message: "You deleted your own user, so you are signed out and cannot sign in with it."})
		return
	}
	http.Redirect(w, r, userPath(n)+"?done=deleted", http.StatusSeeOther) //nolint:gosec // A path on this server with a parsed number in it.
}
