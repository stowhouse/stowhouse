package meta

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"
)

// UserKind is how a user signs in (ADR 0062).
type UserKind string

const (
	// UserLocal signs in with a username and a password.
	UserLocal UserKind = "local"
	// UserSSO signs in through the identity provider or, with an issuer
	// that starts with config.DirectoryIssuerPrefix, the LDAP directory
	// (ADR 0087), keyed by (issuer, subject).
	UserSSO UserKind = "sso"
)

// User roles. A user row holds one of these; the store refuses others.
const (
	UserRoleAdmin  = "admin"
	UserRoleViewer = "viewer"
	// UserRoleNone is no role on the registry as a whole (ADR 0063): the
	// user may do only what role bindings give, and nothing without any.
	// Every check of a global role must refuse it, as it does a role it
	// does not know.
	UserRoleNone = "none"
)

// LesserUserRole returns the one of two user roles that allows less. One it
// does not know allows nothing.
func LesserUserRole(a, b string) string {
	for _, r := range []string{UserRoleAdmin, UserRoleViewer, UserRoleNone} {
		// Down from the most: the first that one of them is, the other is
		// at most.
		if a == r {
			return b
		}
		if b == r {
			return a
		}
	}
	return a
}

// LocalPrincipalPrefix starts a local user's principal, "local:<username>"
// (ADR 0062); usernames cannot contain ':', so it cannot be forged.
const LocalPrincipalPrefix = "local:"

// User audit actions. Their Coordinates are {Ecosystem: AuditEcosystemUser,
// Name: <the user's principal>}. ActionUserBootstrap is the startup
// bootstrap of the first local admin (Principal AuditPrincipalSystem,
// Reason whether it created the user, never the value);
// ActionUserSignIn a sign-in to the web UI, ActionUserSignOut a sign-out and
// ActionUserPasswordChange a user changing their own password (Principal the
// user). An SSO user's Name in them is the user's ID, as a subject may be no
// valid name.
const (
	ActionUserBootstrap      = "user_bootstrap"
	ActionUserSignIn         = "user_sign_in"
	ActionUserSignOut        = "user_sign_out"
	ActionUserPasswordChange = "user_password_change"
	// ActionUserSignInRefuse is a refused sign-in, ActionUserLockout an
	// account locked by wrong passwords and ActionUserPasswordChangeRefuse a
	// password change with the wrong current password. One event may stand
	// for many (ADR 0085). The Name is the user concerned, or "unknown";
	// the Principal is "anonymous" unless somebody proved who they are.
	ActionUserSignInRefuse         = "user_sign_in_refuse"
	ActionUserLockout              = "user_lockout"
	ActionUserPasswordChangeRefuse = "user_password_change_refuse"
	// ActionUserSessionEnd is one, all others or all of a user's sessions
	// ended by themselves or an admin (ADR 0122). The Name is the user's ID;
	// the Reason names the session by its number, never by its cookie or the
	// hash of it.
	ActionUserSessionEnd = "user_session_end"
	// ActionUserDisable records a user disabled through the admin API. Its
	// Reason says whether the user's tokens were revoked.
	ActionUserDisable = "user_disable"
	// ActionUserEnable records a disabled user enabled again through the
	// admin API.
	ActionUserEnable = "user_enable"
	// ActionUserUnlock records an operator clearing a local user's lockout
	// with `stowhouse admin unlock` (Principal the operator, "cli:<name>"),
	// or an admin doing so through the admin API.
	ActionUserUnlock = "user_unlock"
	// The admin actions of ADR 0071. Their Coordinates.Name is the user's
	// ID, as a disable's is; the Reason has the username, and of a password
	// only that it was set.
	ActionUserCreate        = "user_create"
	ActionUserDelete        = "user_delete"
	ActionUserRoleChange    = "user_role_change"
	ActionUserPasswordReset = "user_password_reset"
	// The second factor of local users (ADR 0120): the user enrols an
	// authenticator, in place of the one they had if any, turns it off, or
	// gets new recovery codes; ActionUserMFAReset is an operator or admin
	// removing it. ActionUserMFARefuse is such a change by the user with a
	// wrong password or code, one event for many as with a refused password
	// change. None ever has a code, a recovery code or a secret.
	ActionUserMFAEnrol         = "user_mfa_enrol"
	ActionUserMFADisable       = "user_mfa_disable"
	ActionUserMFARecoveryCodes = "user_mfa_recovery_codes"
	ActionUserMFAReset         = "user_mfa_reset"
	ActionUserMFARefuse        = "user_mfa_refuse"
	// The user adds or removes a security key (ADR 0142). The reason has
	// the name they gave it.
	ActionUserMFAKeyAdd    = "user_mfa_key_add"
	ActionUserMFAKeyRemove = "user_mfa_key_remove"
)

var (
	// ErrLastAdmin is wrapped by the error of a write that would leave no
	// enabled admin who can sign in (AdminGuard).
	ErrLastAdmin = errors.New("the last enabled admin")
	// ErrUserDeleted is wrapped by the error of a write to a deleted user.
	ErrUserDeleted = errors.New("the user is deleted")
)

// AdminGuard says which users can sign in as this installation is
// configured, for the writes that must leave one enabled admin among them
// (ADR 0071). The zero value counts nobody, so it refuses nothing.
type AdminGuard struct {
	// Local is whether local users can sign in (ui.local_users.enabled).
	Local bool
	// Issuer is the identity provider whose users can (ui.oidc.issuer),
	// compared exactly; empty without one.
	Issuer string
	// Directory is the same for the LDAP directory (ui.ldap).
	Directory string
	// Providers are the same for the issuers of ui.oidc_providers and of
	// ui.proxy_sign_in.
	Providers []string
}

// Counts reports whether u is an enabled admin who can sign in. A lockout
// or a password to change does not matter: both pass.
func (g AdminGuard) Counts(u User) bool {
	if u.Role != UserRoleAdmin || u.Disabled() {
		return false
	}
	if u.Kind == UserLocal {
		return g.Local
	}
	return u.Issuer != "" && slices.Contains(g.issuers(), u.Issuer)
}

// issuers are all the issuers g names. One may be empty.
func (g AdminGuard) issuers() []string {
	return append([]string{g.Issuer, g.Directory}, g.Providers...)
}

// AuditEcosystemUser is the Coordinates.Ecosystem of user events.
const AuditEcosystemUser = "user"

// MaxUserList bounds ListUsers' limit.
const MaxUserList = 1000

// User is a person who signs in to the web UI (ADR 0062). The row of a
// deleted user stays (ADR 0071), so the owner of a token and the audit trail
// stay resolvable and nobody else gets the username.
//
// Invariants for a local user: Username is 1 to 64 printable ASCII
// characters with no ':' (the audit principal is "local:<username>"),
// PasswordHash is non-empty, Issuer and Subject are empty. For an SSO user:
// Issuer and Subject are non-empty, Username and PasswordHash are empty and
// MustChangePassword is false. For both: Role is one of the user roles,
// CreatedAt is non-zero, and every string is storable.
type User struct {
	// ID is assigned by the store; IDs start at 1.
	ID   int64
	Kind UserKind
	// Username is a local user's sign-in name, matched case-insensitively
	// (ASCII letters only, as Postgres lower() under the C collation does).
	Username string
	// Issuer and Subject are an SSO user's identity provider issuer, as
	// configured and compared exactly, and its sub claim.
	Issuer  string
	Subject string
	// PasswordHash is a local user's argon2id PHC string. The store does
	// not interpret it.
	PasswordHash string
	Role         string
	// DisplayName and Email are for display only, and never link users.
	DisplayName        string
	Email              string
	MustChangePassword bool
	// PasswordChangedAt is when a local user's password was set (ADR 0122),
	// by them or an admin; a rehash does not move it. Zero for an SSO and
	// for a deleted user.
	PasswordChangedAt time.Time
	// MFAEnrolledAt is since when a local user has a second factor (ADR
	// 0120); zero without one. LocalMFA's methods write it.
	MFAEnrolledAt time.Time
	// FailedAttempts counts sign-in failures since the last success.
	FailedAttempts int
	// LockedUntil is when the per-account lockout ends; zero if none.
	LockedUntil time.Time
	CreatedAt   time.Time
	// LastSignInAt is the last successful sign-in; zero if never.
	LastSignInAt time.Time
	// DisabledAt is when the user was disabled; zero while enabled.
	DisabledAt time.Time
	// DeletedAt is when the user was deleted; zero otherwise. A deleted
	// user is disabled too and has role none, so code that checks only
	// those refuses them.
	DeletedAt time.Time
	// ClaimValues are the values of the groups claim at an SSO user's
	// sign-in that some role binding named then (ADR 0063), sorted; nil if
	// none. They are true as of ClaimsAsOf. A previous-release replica
	// moves LastSignInAt alone, so they say nothing of the user once the
	// two differ; GetUserRoles applies that rule.
	ClaimValues []string
	ClaimsAsOf  time.Time
	// ProvisionedBy is the provisioning client (scim.clients[].name) that
	// provisioned an SSO user (ADR 0141); "" for one nobody provisioned,
	// and for a deleted user.
	ProvisionedBy string
}

// Disabled reports whether u is disabled.
func (u User) Disabled() bool { return !u.DisabledAt.IsZero() }

// MFAEnrolled reports whether u signs in with a second factor.
func (u User) MFAEnrolled() bool { return !u.MFAEnrolledAt.IsZero() }

// Deleted reports whether u is deleted.
func (u User) Deleted() bool { return !u.DeletedAt.IsZero() }

// Locked reports whether u's lockout window is still open at now.
func (u User) Locked(now time.Time) bool { return !u.LockedUntil.IsZero() && now.Before(u.LockedUntil) }

// Users stores users. Every method that takes a user ID returns an error
// wrapping ErrNotFound for an ID with no row. Disabled users are returned
// like any other, with DisabledAt set: never hidden.
type Users interface {
	// CreateLocalUser stores a new local user and returns it as stored.
	// u.Kind must be UserLocal; ID, PasswordChangedAt (it becomes CreatedAt),
	// MFAEnrolledAt, FailedAttempts, LockedUntil,
	// LastSignInAt, DisabledAt and DeletedAt are ignored. A local user of
	// that username in any case already existing (disabled or deleted ones
	// too) fails with ErrConflict.
	CreateLocalUser(ctx context.Context, u User) (User, error)
	// GetLocalUser returns the local user whose username matches username
	// case-insensitively, or an error wrapping ErrNotFound. A deleted user
	// is not found.
	GetLocalUser(ctx context.Context, username string) (User, error)
	// GetUser returns the user of that ID.
	GetUser(ctx context.Context, id int64) (User, error)
	// GetSSOUser returns the SSO user of (issuer, subject), both compared
	// exactly, or an error wrapping ErrNotFound.
	GetSSOUser(ctx context.Context, issuer, subject string) (User, error)
	// UpsertSSOUser records an SSO sign-in at at: it creates the user keyed
	// by (u.Issuer, u.Subject), or updates an enabled one's Role,
	// DisplayName, Email, ClaimValues, ClaimsAsOf and LastSignInAt (the
	// last two both to at), and returns the row. A disabled user is
	// returned as stored, unchanged and still disabled: the caller refuses
	// the sign-in. Only Issuer, Subject, Role, DisplayName, Email and
	// ClaimValues of u are read. Pass as ClaimValues only values a binding
	// names (SignInRoles), never the person's whole list of groups.
	UpsertSSOUser(ctx context.Context, u User, at time.Time) (User, error)
	// DisableUser sets the user's DisabledAt to at, unless it is already
	// disabled, and deletes every session of the user in the same
	// transaction; it returns the user as stored. It does not touch the
	// user's tokens (RevokeRobotTokensByOwner does). It disables the last
	// admin too: it is for the sign-in that shows the identity provider
	// took a person's roles away. An admin's disable is DisableUserGuarded.
	DisableUser(ctx context.Context, id int64, at time.Time) (User, error)
	// DisableUserGuarded is DisableUser, but fails with ErrLastAdmin,
	// changing nothing, when g counts the user and no other. Guarded writes
	// are serialised with each other and with every write that takes an
	// admin away, on every replica.
	DisableUserGuarded(ctx context.Context, id int64, at time.Time, g AdminGuard) (User, error)
	// SetUserRole sets a local user's role and, when that changes it, ends
	// every session of the user in the same transaction. It returns the
	// user and the role they had. ErrInvalid for a user that is not local or
	// an unknown role, ErrUserDeleted, ErrLastAdmin as DisableUserGuarded.
	SetUserRole(ctx context.Context, id int64, role string, g AdminGuard) (u User, was string, err error)
	// DeleteUser deletes a user in one transaction: it sets DeletedAt and,
	// unless set, DisabledAt to at, sets the role to none, drops the
	// password hash, the second factor, the lockout and the claim values,
	// ends the user's sessions, deletes the role bindings that name the user, and revokes
	// the tokens they own, which it returns by name. The row stays. A
	// deleted user is returned as stored, with nothing changed. ErrLastAdmin
	// as DisableUserGuarded.
	DeleteUser(ctx context.Context, id int64, at time.Time, g AdminGuard) (User, []RobotToken, error)
	// EnableUser clears a disabled user's DisabledAt and returns the user.
	// In the same transaction it deletes every session of the user: one
	// that a sign-in racing the disable created must not come alive with
	// the user. An enabled user is returned as stored, with nothing
	// changed and their sessions kept. It changes no other field (not the
	// lockout, UnlockUser does) and no token. A deleted SSO user is no
	// longer deleted either, and has no role until they sign in; a deleted
	// local user fails with ErrUserDeleted.
	EnableUser(ctx context.Context, id int64) (User, error)
	// SetPassword replaces a local user's password hash from by to, sets
	// the must-change flag and returns the user. A hash that is no longer
	// from fails with ErrConflict, so that a password change or a rehash
	// cannot undo a reset made since the caller read the user. A user that
	// is not local fails with ErrInvalid. It does not end sessions or clear
	// a lockout. at is when the password was changed; zero for a rehash,
	// which leaves the password as old as it is.
	SetPassword(ctx context.Context, id int64, from, to string, mustChange bool, at time.Time) (User, error)
	// ResetPassword sets a local user's password hash whatever it was, and
	// the must-change flag, clears the failed attempts and lockout, which
	// were about the old password, and ends every session of the user, in
	// one transaction. at is when. ErrInvalid for a user that is not local,
	// ErrUserDeleted.
	ResetPassword(ctx context.Context, id int64, passwordHash string, at time.Time) (User, error)
	// RecordSignInSuccess sets LastSignInAt to at and clears
	// FailedAttempts and LockedUntil, and returns the user.
	RecordSignInSuccess(ctx context.Context, id int64, at time.Time) (User, error)
	// RecordSignInFailure adds one to FailedAttempts and, when
	// lockFor(the new count) is positive, extends LockedUntil to at plus
	// that window (never shortening it), atomically, and returns the user.
	// lockFor is the caller's growing window; it runs inside the store's
	// transaction, so it must be fast and must not call the store.
	RecordSignInFailure(ctx context.Context, id int64, at time.Time, lockFor func(failedAttempts int) time.Duration) (User, error)
	// UnlockUser clears a local user's FailedAttempts and LockedUntil, those
	// of their authenticator (TOTP) too, and nothing else, so a disabled user stays disabled, and returns the
	// user. A user that is not local fails with ErrInvalid.
	UnlockUser(ctx context.Context, id int64) (User, error)
	// ListUsers returns at most limit users (1 to MaxUserList) with an ID
	// above after, ordered by ID, disabled and deleted ones included. Pass
	// the last ID returned as after to read the next page; 0 starts at the
	// first.
	ListUsers(ctx context.Context, after int64, limit int) ([]User, error)
	// ListCurrentUsers is ListUsers without the deleted users.
	ListCurrentUsers(ctx context.Context, after int64, limit int) ([]User, error)
	// BootstrapLocalAdmin creates u, a local admin, from the bootstrap
	// value whose SHA-256 is valueSHA256, in one transaction serialised
	// with every other bootstrap, only when no enabled local admin exists
	// and valueSHA256 has never been used; it then records valueSHA256 as
	// used. It reports whether it created the user. When it creates
	// nothing it records nothing, and returns the zero User. A username
	// already taken fails with ErrConflict and records nothing.
	BootstrapLocalAdmin(ctx context.Context, u User, valueSHA256 [sha256.Size]byte, at time.Time) (User, bool, error)
}

// printableASCIIUsername reports whether s is a username the store
// accepts: 1 to 64 printable ASCII characters, no ':'. ASCII only, so the
// store's case folding and Postgres lower() under the C collation agree.
func printableASCIIUsername(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		if c := s[i]; c <= ' ' || c > '~' || c == ':' {
			return false
		}
	}
	return true
}

func validUserRole(r string) bool {
	return r == UserRoleAdmin || r == UserRoleViewer || r == UserRoleNone
}

// ValidateLocal checks u's invariants for CreateLocalUser and
// BootstrapLocalAdmin and returns an error wrapping ErrInvalid. Stores
// call it; callers need not.
func (u User) ValidateLocal() error {
	switch {
	case u.Kind != UserLocal:
		return invalid("local user: kind %q is not local", u.Kind)
	case !printableASCIIUsername(u.Username):
		return invalid("local user: username %q is not 1 to 64 printable ASCII characters without ':'", u.Username)
	case u.Issuer != "" || u.Subject != "":
		return invalid("local user %q: issuer and subject must be empty", u.Username)
	case u.PasswordHash == "" || !storable(u.PasswordHash):
		// Never echoed: a hash of a password.
		return invalid("local user %q: password hash is empty or not storable", u.Username)
	case !validUserRole(u.Role):
		return invalid("local user %q: role %q is not admin, viewer or none", u.Username, u.Role)
	case u.CreatedAt.IsZero():
		return invalid("local user %q: creation time is required", u.Username)
	}
	return checkStorable("local user", "display name", u.DisplayName, "email", u.Email)
}

// ValidateSSO checks the fields UpsertSSOUser reads and returns an error
// wrapping ErrInvalid. Stores call it; callers need not.
func (u User) ValidateSSO() error {
	switch {
	case u.Issuer == "" || u.Subject == "":
		return invalid("sso user: issuer and subject are required")
	case !validUserRole(u.Role):
		return invalid("sso user %q: role %q is not admin, viewer or none", u.Subject, u.Role)
	}
	for _, v := range u.ClaimValues {
		if v == "" || !storable(v) {
			return invalid("sso user %q: claim value %q is empty or not storable", u.Subject, v)
		}
	}
	return checkStorable("sso user", "issuer", u.Issuer, "subject", u.Subject,
		"display name", u.DisplayName, "email", u.Email)
}

// ValidateUserList checks ListUsers' arguments and returns an error
// wrapping ErrInvalid.
func ValidateUserList(after int64, limit int) error {
	if after < 0 || limit < 1 || limit > MaxUserList {
		return invalid("list users: after must be 0 or more and limit 1 to %d", MaxUserList)
	}
	return nil
}
