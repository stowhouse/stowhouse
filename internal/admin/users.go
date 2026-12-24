package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/users"
)

// Users (ADR 0062, ADR 0071) are managed here; signing in is
// internal/session's. The row of a deleted user stays. Disabling one ends its
// sessions (meta.Users.DisableUser) and, unless the admin keeps them,
// revokes the robot tokens it owns: a leaver's personal tokens stop with
// the leaver. Service tokens, which have no owner, are never touched.

var (
	// ErrUserNotFound is wrapped by errors for a user that does not exist.
	// It wraps ErrNotFound.
	ErrUserNotFound error = &kindError{"user not found", ErrNotFound}
	// ErrSessionNotFound is wrapped by the error of ending a session the user
	// does not have, or no longer. It wraps ErrNotFound.
	ErrSessionNotFound error = &kindError{"the user has no such session; it may have ended", ErrNotFound}
	// ErrOwnerDisabled is the error of minting or rotating a personal token
	// of a disabled user.
	ErrOwnerDisabled = errors.New("the token's owner is disabled")
	// ErrUserConflict is wrapped by the error of creating a local user whose
	// username is or was somebody's. It wraps ErrConflict.
	ErrUserConflict error = &kindError{"a local user has or had that username; usernames are never reused, as the audit log names people by them", ErrConflict}
	// ErrUserDeleted is the error of changing a deleted user.
	ErrUserDeleted = errors.New("the user is deleted")
	// ErrLastAdmin is the error of disabling, deleting or demoting the only
	// enabled admin who can sign in.
	ErrLastAdmin = errors.New("this is the last enabled admin who can sign in; create or enable another admin first")
	// ErrSSOUser is the error of an operation only a local user has.
	ErrSSOUser = errors.New("this user signs in through single sign-on or a directory: they have no password or lockout here, and their role comes from their groups there")
	// ErrLocalUsersDisabled is wrapped by errors for setting a password
	// while local sign-in is off. It wraps ErrDisabled.
	ErrLocalUsersDisabled error = &kindError{"local users are off (ui.local_users.enabled)", ErrDisabled}
	// ErrPasswordBusy is the error of setting a password while every slot
	// to hash one stayed taken.
	ErrPasswordBusy = errors.New("too many password checks are in progress; try again in a moment")
	// errNoUsers is the error of a user operation on a Service built
	// without a user store.
	errNoUsers = errors.New("admin: users are not available")
)

// capPersonalScopes checks a personal token's scopes against its owner's
// role (auth.PersonalTokenScope, which internal/auth applies again at every
// use) as the user row holds it now, not as a session remembers it, so a
// session that outlived a demotion cannot mint past it. It is the check
// while auth.repository_roles is off; see tokenOwner for on. It returns one
// *config.FieldError per scope over the cap, or an error for a missing or
// disabled owner.
func (s *Service) capPersonalScopes(ctx context.Context, spec TokenSpec) ([]error, error) {
	if s.users == nil {
		return nil, errNoUsers
	}
	u, err := s.users.GetUser(ctx, spec.OwnerUserID)
	if err != nil {
		return nil, userStoreError(err, "token owner", spec.OwnerUserID)
	}
	if u.Disabled() {
		return nil, fmt.Errorf("admin: create token %q: %w", spec.Name, ErrOwnerDisabled)
	}
	if u.Role != meta.UserRoleAdmin && u.Role != meta.UserRoleViewer {
		// The store refuses other roles; refuse rather than guess.
		return []error{&config.FieldError{Path: "scopes", Msg: fmt.Sprintf("your role %q may not mint tokens", u.Role)}}, nil
	}
	var errs []error
	for i, sc := range spec.Scopes {
		if !auth.PersonalTokenScope(u.Role, sc) {
			errs = append(errs, &config.FieldError{Path: fmt.Sprintf("scopes[%d]", i),
				Msg: fmt.Sprintf("%q is more than your role (%s) allows; a viewer's token may carry read and viewer only", sc, u.Role)})
		}
	}
	return errs, nil
}

// ListUsers returns at most limit users with an ID above after, by ID,
// disabled ones included, and deleted ones too if deleted.
func (s *Service) ListUsers(ctx context.Context, after int64, limit int, deleted bool) ([]meta.User, error) {
	if s.users == nil {
		return nil, errNoUsers
	}
	list := s.users.ListCurrentUsers
	if deleted {
		list = s.users.ListUsers
	}
	us, err := list(ctx, after, limit)
	if err != nil {
		return nil, fmt.Errorf("admin: list users: %w", err)
	}
	return us, nil
}

// GetUser returns the user id, or an error wrapping ErrUserNotFound.
func (s *Service) GetUser(ctx context.Context, id int64) (meta.User, error) {
	if s.users == nil {
		return meta.User{}, errNoUsers
	}
	u, err := s.users.GetUser(ctx, id)
	return u, userStoreError(err, "get", id)
}

// DisabledUser is what DisableUser, DeleteUser or ResetPassword did.
type DisabledUser struct {
	User meta.User
	// Revoked are the tokens the operation revoked, by name; empty (not
	// nil) when the admin kept them or the user owned none still active.
	Revoked []meta.RobotToken
}

// adminGuard returns which users can sign in as this server is configured,
// so that one enabled admin among them is kept.
func (s *Service) adminGuard() meta.AdminGuard {
	if !s.cfg.UI.Enabled {
		return meta.AdminGuard{}
	}
	return meta.AdminGuard{Local: s.cfg.UI.LocalUsers.Enabled, Issuer: s.issuer(), Directory: s.directory(), Providers: s.providers()}
}

// userForWrite returns the user id for a write by actor, before it.
func (s *Service) userForWrite(ctx context.Context, actor, action string, id int64) (meta.User, error) {
	if s.users == nil {
		return meta.User{}, errNoUsers
	}
	if actor == "" {
		return meta.User{}, errors.New("admin: a write needs an actor")
	}
	u, err := s.users.GetUser(ctx, id)
	return u, userStoreError(err, action, id)
}

// UserStore is the part of the metadata store user management uses.
type UserStore interface {
	meta.Users
	meta.LocalMFA
	meta.UserSessions
}

// localForWrite is userForWrite for a write only a local user takes.
func (s *Service) localForWrite(ctx context.Context, actor, action string, id int64) (meta.User, error) {
	u, err := s.userForWrite(ctx, actor, action, id)
	switch {
	case err != nil:
		return meta.User{}, err
	case u.Kind != meta.UserLocal:
		return meta.User{}, fmt.Errorf("admin: %s user %d: %w", action, id, ErrSSOUser)
	case u.Deleted():
		return meta.User{}, fmt.Errorf("admin: %s user %d: %w", action, id, ErrUserDeleted)
	}
	return u, nil
}

// DisableUser disables the user id, which ends its sessions, and, when
// revokeTokens, revokes every robot token it owns and stops accepting
// them on this replica at once (others follow within their poll
// interval). Disabling a disabled user disables nothing again but still
// revokes its tokens when asked, so an admin who kept them at first can
// revoke them later the same way. Each write is audited: the disable when
// it happened, and each revoked token as a token_revoke. The last enabled
// admin who can sign in is refused with ErrLastAdmin.
func (s *Service) DisableUser(ctx context.Context, actor string, id int64, revokeTokens bool) (DisabledUser, error) {
	return s.disableUser(ctx, actor, id, revokeTokens, func(at time.Time) (meta.User, error) {
		return s.users.DisableUserGuarded(ctx, id, at, s.adminGuard())
	})
}

// DisableLeaver is DisableUser, revoking the tokens, for a user whose
// sign-in showed that the identity provider gives them no role any more. It
// has no last-admin check: that they are the last does not make them one.
func (s *Service) DisableLeaver(ctx context.Context, actor string, id int64) (DisabledUser, error) {
	return s.disableUser(ctx, actor, id, true, func(at time.Time) (meta.User, error) { return s.users.DisableUser(ctx, id, at) })
}

func (s *Service) disableUser(ctx context.Context, actor string, id int64, revokeTokens bool, disable func(at time.Time) (meta.User, error)) (DisabledUser, error) {
	before, err := s.userForWrite(ctx, actor, "disable", id)
	if err != nil {
		return DisabledUser{}, err
	}
	u, err := disable(s.now())
	if err != nil {
		return DisabledUser{}, userStoreError(err, "disable", id)
	}
	if !before.Disabled() {
		// Audited before the revoke, so a revoke that fails leaves the
		// disable, which did happen, on record.
		s.auditUser(ctx, meta.ActionUserDisable, actor, u, fmt.Sprintf(" revoke_tokens=%t", revokeTokens),
			slog.Bool("revoke_tokens", revokeTokens))
	}
	out := DisabledUser{User: u, Revoked: []meta.RobotToken{}}
	if revokeTokens {
		out.Revoked, err = s.revokeOwned(ctx, actor, id)
	}
	return out, err
}

// revokeOwned revokes the tokens the user id owns.
func (s *Service) revokeOwned(ctx context.Context, actor string, id int64) ([]meta.RobotToken, error) {
	if s.tokens == nil {
		return []meta.RobotToken{}, errNoTokens
	}
	ts, err := s.tokens.RevokeRobotTokensByOwner(ctx, id, s.now())
	if err != nil {
		return []meta.RobotToken{}, fmt.Errorf("admin: revoke the tokens of user %d: %w", id, err)
	}
	return s.revokedOwned(ctx, actor, id, ts), nil
}

// revokedOwned stops accepting ts, tokens of the user id the store has
// revoked, and audits each. It returns them, never nil.
func (s *Service) revokedOwned(ctx context.Context, actor string, id int64, ts []meta.RobotToken) []meta.RobotToken {
	for _, t := range ts {
		s.forgetToken(t)
	}
	if len(ts) > 0 {
		s.applyTokens(ctx, "revoke", "owner:"+strconv.FormatInt(id, 10))
	}
	for _, t := range ts {
		s.auditToken(ctx, meta.ActionTokenRevoke, actor, t)
	}
	if ts == nil {
		return []meta.RobotToken{}
	}
	return ts
}

// UserSpec is a local user to create.
type UserSpec struct {
	Username string
	// Role is one of the user roles; none needs auth.repository_roles.
	Role string
	// Password is one-time: the user must change it at the first sign-in.
	Password string
	// DisplayName and Email are optional and for display only.
	DisplayName string
	Email       string
}

// maxUserText bounds a display name and an email, in bytes.
const maxUserText = 256

// CreateUser creates a local user, who must change the password at the first
// sign-in. Validation errors join one *config.FieldError per problem
// ("username", "role", "password", "display_name", "email"); none quotes the
// password.
func (s *Service) CreateUser(ctx context.Context, actor string, spec UserSpec) (meta.User, error) {
	if s.users == nil {
		return meta.User{}, errNoUsers
	}
	if actor == "" {
		return meta.User{}, errors.New("admin: a write needs an actor")
	}
	if s.passwords == nil {
		return meta.User{}, fmt.Errorf("admin: create user: %w", ErrLocalUsersDisabled)
	}
	var errs []error
	if err := users.ValidateUsername(spec.Username); err != nil {
		errs = append(errs, &config.FieldError{Path: "username", Msg: strings.TrimPrefix(err.Error(), "users: ")})
	}
	errs = append(errs, s.checkUserRole(spec.Role), checkPassword(spec.Password),
		checkUserText("display_name", spec.DisplayName), checkUserText("email", spec.Email))
	if err := errors.Join(errs...); err != nil {
		return meta.User{}, err
	}
	hash, err := s.hashPassword(ctx, spec.Password)
	if err != nil {
		return meta.User{}, fmt.Errorf("admin: create user: %w", err)
	}
	u, err := s.users.CreateLocalUser(ctx, meta.User{Kind: meta.UserLocal, Username: spec.Username, PasswordHash: hash,
		Role: spec.Role, DisplayName: spec.DisplayName, Email: spec.Email, MustChangePassword: true, CreatedAt: s.now()})
	if errors.Is(err, meta.ErrConflict) {
		return meta.User{}, fmt.Errorf("admin: create user: %w", ErrUserConflict)
	}
	if err != nil {
		return meta.User{}, fmt.Errorf("admin: create user: %w", err)
	}
	s.auditUser(ctx, meta.ActionUserCreate, actor, u, " role="+u.Role, slog.String("role", u.Role))
	return u, nil
}

// checkUserRole checks a role an admin gives a local user.
func (s *Service) checkUserRole(role string) error {
	switch role {
	case meta.UserRoleAdmin, meta.UserRoleViewer:
		return nil
	case meta.UserRoleNone:
		if s.cfg.Auth.RepositoryRoles.Enabled {
			return nil
		}
		return &config.FieldError{Path: "role", Msg: "none gives no access while roles on repositories are off (auth.repository_roles.enabled)"}
	}
	return &config.FieldError{Path: "role", Msg: "must be admin, viewer or none"}
}

func checkPassword(password string) error {
	if users.ValidatePassword(password) == nil {
		return nil
	}
	return &config.FieldError{Path: "password", Msg: fmt.Sprintf("must be at least %d characters and at most %d bytes of UTF-8",
		users.MinPasswordRunes, users.MaxPasswordBytes)}
}

func checkUserText(field, v string) error {
	switch {
	case len(v) > maxUserText:
		return &config.FieldError{Path: field, Msg: fmt.Sprintf("is longer than %d bytes", maxUserText)}
	case !utf8.ValidString(v) || strings.ContainsFunc(v, unicode.IsControl):
		return &config.FieldError{Path: field, Msg: "is not valid UTF-8 or has a control character"}
	}
	return nil
}

// hashPassword hashes a password that passed checkPassword.
func (s *Service) hashPassword(ctx context.Context, password string) (string, error) {
	hash, err := s.passwords.Hash(ctx, password)
	if errors.Is(err, users.ErrBusy) {
		return "", ErrPasswordBusy
	}
	return hash, err
}

// SetUserRole gives a local user another role and ends their sessions. Their
// tokens stay, capped by the new role from then on
// (auth.PersonalTokenScope). The role they have already changes nothing and
// is not audited. ErrSSOUser, ErrUserDeleted, ErrLastAdmin.
func (s *Service) SetUserRole(ctx context.Context, actor string, id int64, role string) (meta.User, error) {
	if _, err := s.localForWrite(ctx, actor, "change the role of", id); err != nil {
		return meta.User{}, err
	}
	if err := s.checkUserRole(role); err != nil {
		return meta.User{}, err
	}
	u, was, err := s.users.SetUserRole(ctx, id, role, s.adminGuard())
	if err != nil {
		return meta.User{}, userStoreError(err, "change the role of", id)
	}
	if was != role {
		s.applyTokens(ctx, "role change", "owner:"+strconv.FormatInt(id, 10))
		s.auditUser(ctx, meta.ActionUserRoleChange, actor, u, " role="+role+" was="+was, slog.String("role", role), slog.String("was", was))
	}
	return u, nil
}

// ResetPassword gives a local user a one-time password, which they must
// change at the next sign-in, clears their lockout and ends their sessions.
// Their tokens stay unless revokeTokens. A disabled user stays disabled.
// ErrSSOUser, ErrUserDeleted.
func (s *Service) ResetPassword(ctx context.Context, actor string, id int64, password string, revokeTokens bool) (DisabledUser, error) {
	if _, err := s.localForWrite(ctx, actor, "reset the password of", id); err != nil {
		return DisabledUser{}, err
	}
	if s.passwords == nil {
		return DisabledUser{}, fmt.Errorf("admin: reset password: %w", ErrLocalUsersDisabled)
	}
	if err := checkPassword(password); err != nil {
		return DisabledUser{}, err
	}
	hash, err := s.hashPassword(ctx, password)
	if err != nil {
		return DisabledUser{}, fmt.Errorf("admin: reset password: %w", err)
	}
	u, err := s.users.ResetPassword(ctx, id, hash, s.now())
	if err != nil {
		return DisabledUser{}, userStoreError(err, "reset the password of", id)
	}
	s.auditUser(ctx, meta.ActionUserPasswordReset, actor, u, fmt.Sprintf(" revoke_tokens=%t", revokeTokens), slog.Bool("revoke_tokens", revokeTokens))
	out := DisabledUser{User: u, Revoked: []meta.RobotToken{}}
	if revokeTokens {
		out.Revoked, err = s.revokeOwned(ctx, actor, id)
	}
	return out, err
}

// UnlockUser clears a local user's failed sign-ins and lockout, of the
// password and of the second factor's codes, and nothing else: a disabled user stays disabled. It returns the user as they were
// before too. ErrSSOUser, ErrUserDeleted.
func (s *Service) UnlockUser(ctx context.Context, actor string, id int64) (u, before meta.User, err error) {
	if before, err = s.localForWrite(ctx, actor, "unlock", id); err != nil {
		return meta.User{}, meta.User{}, err
	}
	if u, err = s.users.UnlockUser(ctx, id); err != nil {
		return meta.User{}, meta.User{}, userStoreError(err, "unlock", id)
	}
	s.auditUser(ctx, meta.ActionUserUnlock, actor, u, fmt.Sprintf(" failed_attempts=%d locked=%t", before.FailedAttempts, before.Locked(s.now())),
		slog.Bool("disabled", u.Disabled()))
	return u, before, nil
}

// ResetMFA removes a local user's second factor (ADR 0120), for one who lost
// their authenticator and the recovery codes, and ends their sessions. The
// password alone signs them in then, unless a second factor is required, when
// they have to set up one first. It needs neither the key of the secrets nor
// local sign-in. Without a second factor it changes nothing and is not
// audited, and removed is false. ErrSSOUser, ErrUserDeleted.
func (s *Service) ResetMFA(ctx context.Context, actor string, id int64) (u meta.User, removed bool, err error) {
	if _, err = s.localForWrite(ctx, actor, "reset the second factor of", id); err != nil {
		return meta.User{}, false, err
	}
	if u, removed, err = s.users.RemoveMFA(ctx, id); err != nil {
		return meta.User{}, false, userStoreError(err, "reset the second factor of", id)
	}
	if removed {
		s.auditUser(ctx, meta.ActionUserMFAReset, actor, u, " second factor and recovery codes removed", slog.Bool("disabled", u.Disabled()))
	}
	return u, removed, nil
}

// ListSessions returns the user's sessions that can still be used, the last
// seen first, at most meta.MaxSessionList (ADR 0122).
func (s *Service) ListSessions(ctx context.Context, id int64) ([]meta.Session, error) {
	if _, err := s.GetUser(ctx, id); err != nil {
		return nil, err
	}
	now := s.now()
	ss, err := s.users.ListSessionsByUser(ctx, id, now, now.Add(-s.cfg.UI.SessionIdleTimeout.Std()))
	return ss, userStoreError(err, "list the sessions of", id)
}

// EndSession ends one session of the user, and as every way to end one here
// their npm logins and sign-ins in progress (meta.UserSessions). An admin may
// end their own too, the one in use included: it takes access away and gives
// none. ErrSessionNotFound.
func (s *Service) EndSession(ctx context.Context, actor string, id, session int64) error {
	u, err := s.userForWrite(ctx, actor, "end a session of", id)
	if err != nil {
		return err
	}
	if err := s.users.DeleteUserSession(ctx, id, session); errors.Is(err, meta.ErrNotFound) {
		return fmt.Errorf("admin: end session %d of user %d: %w", session, id, ErrSessionNotFound)
	} else if err != nil {
		return userStoreError(err, "end a session of", id)
	}
	s.auditSessionEnd(ctx, actor, u, strconv.FormatInt(session, 10))
	return nil
}

// EndSessions ends every session of the user. It is audited when there was
// none too: a sign-in in progress may have been stopped.
func (s *Service) EndSessions(ctx context.Context, actor string, id int64) error {
	u, err := s.userForWrite(ctx, actor, "end the sessions of", id)
	if err != nil {
		return err
	}
	if _, err := s.users.DeleteSessionsByUser(ctx, id); err != nil {
		return userStoreError(err, "end the sessions of", id)
	}
	s.auditSessionEnd(ctx, actor, u, "all")
	return nil
}

// EndOtherSessions ends every session of the user but keep.
func (s *Service) EndOtherSessions(ctx context.Context, actor string, id, keep int64) error {
	u, err := s.userForWrite(ctx, actor, "end the other sessions of", id)
	if err != nil {
		return err
	}
	if err := s.users.DeleteOtherSessions(ctx, id, keep); err != nil {
		return userStoreError(err, "end the other sessions of", id)
	}
	s.auditSessionEnd(ctx, actor, u, "others")
	return nil
}

func (s *Service) auditSessionEnd(ctx context.Context, actor string, u meta.User, which string) {
	s.auditUser(ctx, meta.ActionUserSessionEnd, actor, u, " sessions="+which, slog.String("sessions", which))
}

// DeleteUser deletes a user (meta.Users.DeleteUser): their sessions, role
// bindings and password go, their tokens are revoked, and the row stays, so
// that nobody else gets the username. Deleting a deleted user changes
// nothing and is not audited. ErrLastAdmin.
func (s *Service) DeleteUser(ctx context.Context, actor string, id int64) (DisabledUser, error) {
	before, err := s.userForWrite(ctx, actor, "delete", id)
	if err != nil {
		return DisabledUser{}, err
	}
	u, revoked, err := s.users.DeleteUser(ctx, id, s.now(), s.adminGuard())
	if err != nil {
		return DisabledUser{}, userStoreError(err, "delete", id)
	}
	if !before.Deleted() {
		s.auditUser(ctx, meta.ActionUserDelete, actor, u, fmt.Sprintf(" role=%s tokens_revoked=%d", before.Role, len(revoked)),
			slog.String("role", before.Role), slog.Int("tokens_revoked", len(revoked)))
	}
	return DisabledUser{User: u, Revoked: s.revokedOwned(ctx, actor, id, revoked)}, nil
}

// EnableUser enables a disabled user again and returns it. It gives back
// the right to sign in and nothing else: sessions stay ended, revoked
// tokens stay revoked, a local user keeps the password and any lockout,
// and an SSO user's role is still computed from the claims at the next
// sign-in, which disables them again if none matches. Enabling an enabled
// user changes nothing and is not audited. A deleted SSO user comes back the
// same way, with no token and no role binding; a deleted local user does not
// (ErrUserDeleted).
func (s *Service) EnableUser(ctx context.Context, actor string, id int64) (meta.User, error) {
	before, err := s.userForWrite(ctx, actor, "enable", id)
	if err != nil {
		return meta.User{}, err
	}
	u, err := s.users.EnableUser(ctx, id)
	if err != nil {
		return meta.User{}, userStoreError(err, "enable", id)
	}
	if before.Disabled() {
		s.auditUser(ctx, meta.ActionUserEnable, actor, u, "")
	}
	return u, nil
}

// auditUser records a write to u by actor: which user, never a password,
// its hash or, but for an unlock, the lockout. more ends the reason. The
// tokens a write revokes are audited one by one as token_revoke.
func (s *Service) auditUser(ctx context.Context, action, actor string, u meta.User, more string, attrs ...slog.Attr) {
	if s.audit == nil {
		return
	}
	name, reason := strconv.FormatInt(u.ID, 10), "kind="+string(u.Kind)
	attrs = append([]slog.Attr{slog.Int64("user_id", u.ID), slog.String("kind", string(u.Kind))}, attrs...)
	if u.Kind == meta.UserLocal {
		reason += " user=" + meta.LocalPrincipalPrefix + u.Username
		attrs = append(attrs, slog.String("user", meta.LocalPrincipalPrefix+u.Username))
		if action == meta.ActionUserUnlock {
			// As `stowhouse admin unlock` named it before the API could.
			name = meta.LocalPrincipalPrefix + u.Username
		}
	}
	err := s.audit.Activity(ctx, audit.Request{Principal: actor}, audit.Activity{
		Action: action, Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemUser, Name: name},
		Reason: reason + more, Attrs: attrs,
	})
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "admin: audit user event", slog.String("action", action),
			slog.Int64("user_id", u.ID), slog.String("error", err.Error()))
	}
}

// userStoreError maps the store's errors for user id.
func userStoreError(err error, action string, id int64) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, meta.ErrNotFound):
		return fmt.Errorf("admin: %s user %d: %w", action, id, ErrUserNotFound)
	case errors.Is(err, meta.ErrLastAdmin):
		return fmt.Errorf("admin: %s user %d: %w", action, id, ErrLastAdmin)
	case errors.Is(err, meta.ErrUserDeleted):
		return fmt.Errorf("admin: %s user %d: %w", action, id, ErrUserDeleted)
	}
	return fmt.Errorf("admin: %s user %d: %w", action, id, err)
}
