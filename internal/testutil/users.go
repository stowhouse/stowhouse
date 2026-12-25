package testutil

import (
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// users is the in-memory meta.Users of Store, with the documented
// semantics (case-insensitive local usernames, one row per SSO identity,
// disable deleting sessions, single-use bootstrap values), so that Servers
// sharing one Store share users like replicas sharing a database. Its
// mutex is taken before sess.mu when both are held.
type users struct {
	mu   sync.Mutex
	byID []meta.User // byID[i] has ID i+1.
	used map[[sha256.Size]byte]bool
	// bindings are the role bindings, which reads of a user join.
	bindings roleBindings
	// roles and groups are the custom roles and the groups of users (ADR
	// 0139), which reads of a user's bindings join too.
	roles  customRoles
	groups userGroups
	// scim are the attributes of the provisioned users (ADR 0141).
	scim scimUsers
	// projects are the projects, their repositories and members (ADR
	// 0156).
	projects projects
}

// get returns a pointer to the user of id, or nil. Call with mu held.
func (x *users) get(id int64) *meta.User {
	if id < 1 || id > int64(len(x.byID)) {
		return nil
	}
	return &x.byID[id-1]
}

// asciiLower lowercases ASCII letters only, as Postgres lower() under the
// C collation does (strings.ToLower would also fold, say, the Kelvin sign).
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, s)
}

// local returns the local user named username in any case, or nil. Call
// with mu held.
func (x *users) local(username string) *meta.User {
	want := asciiLower(username)
	for i := range x.byID {
		if u := &x.byID[i]; u.Kind == meta.UserLocal && asciiLower(u.Username) == want {
			return u
		}
	}
	return nil
}

// insertLocal stores a validated local user. Call with mu held.
func (x *users) insertLocal(u meta.User, what string) (meta.User, error) {
	if x.local(u.Username) != nil {
		return meta.User{}, fmt.Errorf("%s: username exists: %w", what, meta.ErrConflict)
	}
	u.ID = int64(len(x.byID)) + 1
	u.FailedAttempts, u.LockedUntil, u.LastSignInAt, u.DisabledAt = 0, time.Time{}, time.Time{}, time.Time{}
	u.CreatedAt, u.DeletedAt, u.ClaimValues, u.ClaimsAsOf = dbTime(u.CreatedAt), time.Time{}, nil, time.Time{}
	u.MFAEnrolledAt, u.PasswordChangedAt = time.Time{}, u.CreatedAt
	x.byID = append(x.byID, u)
	return u, nil
}

// claimValueSet returns values as Postgres' store keeps them: a sorted copy
// without duplicates, nil when empty.
func claimValueSet(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := slices.Clone(values)
	slices.Sort(out)
	return slices.Compact(out)
}

func userNotFound(id int64) error { return notFound("user %d", id) }

// CreateLocalUser implements meta.Users.
func (s *Store) CreateLocalUser(_ context.Context, u meta.User) (meta.User, error) {
	if err := u.ValidateLocal(); err != nil {
		return meta.User{}, err
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	return s.users.insertLocal(u, "create local user")
}

// GetLocalUser implements meta.Users.
func (s *Store) GetLocalUser(_ context.Context, username string) (meta.User, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	if u := s.users.local(username); u != nil && !u.Deleted() {
		return *u, nil
	}
	return meta.User{}, notFound("local user %q", username)
}

// GetUser implements meta.Users.
func (s *Store) GetUser(_ context.Context, id int64) (meta.User, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	if u := s.users.get(id); u != nil {
		return *u, nil
	}
	return meta.User{}, userNotFound(id)
}

// GetSSOUser implements meta.Users.
func (s *Store) GetSSOUser(_ context.Context, issuer, subject string) (meta.User, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	for _, u := range s.users.byID {
		if u.Kind == meta.UserSSO && u.Issuer == issuer && u.Subject == subject {
			return u, nil
		}
	}
	return meta.User{}, notFound("sso user %q", subject)
}

// UpsertSSOUser implements meta.Users.
func (s *Store) UpsertSSOUser(_ context.Context, u meta.User, at time.Time) (meta.User, error) {
	if err := u.ValidateSSO(); err != nil {
		return meta.User{}, err
	}
	if at.IsZero() {
		return meta.User{}, fmt.Errorf("upsert sso user: time: %w", meta.ErrInvalid)
	}
	at = dbTime(at)
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	for i := range s.users.byID {
		x := &s.users.byID[i]
		if x.Kind != meta.UserSSO || x.Issuer != u.Issuer || x.Subject != u.Subject {
			continue
		}
		if x.Disabled() {
			return *x, nil
		}
		x.Role, x.DisplayName, x.Email, x.LastSignInAt = u.Role, u.DisplayName, u.Email, at
		x.ClaimValues, x.ClaimsAsOf = claimValueSet(u.ClaimValues), at
		return *x, nil
	}
	n := meta.User{ID: int64(len(s.users.byID)) + 1, Kind: meta.UserSSO, Issuer: u.Issuer, Subject: u.Subject,
		Role: u.Role, DisplayName: u.DisplayName, Email: u.Email, CreatedAt: at, LastSignInAt: at,
		ClaimValues: claimValueSet(u.ClaimValues), ClaimsAsOf: at}
	s.users.byID = append(s.users.byID, n)
	return n, nil
}

// DisableUser implements meta.Users.
func (s *Store) DisableUser(_ context.Context, id int64, at time.Time) (meta.User, error) {
	if at.IsZero() {
		return meta.User{}, fmt.Errorf("disable user %d: time: %w", id, meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	u := s.users.get(id)
	if u == nil {
		return meta.User{}, userNotFound(id)
	}
	s.disable(u, at)
	return *u, nil
}

// disable disables *u and ends its sessions. Call with users.mu held.
func (s *Store) disable(u *meta.User, at time.Time) {
	if u.DisabledAt.IsZero() {
		u.DisabledAt = dbTime(at)
	}
	s.endSessions(u.ID)
}

// endSessions deletes every session of the user id and the npm logins they
// approved, and returns how many sessions. users.mu may be held.
func (s *Store) endSessions(id int64) int64 {
	return s.endSessionsIf(id, func(meta.Session) bool { return true })
}

// endSessionsIf is endSessions of the sessions match reports true for.
func (s *Store) endSessionsIf(id int64, match func(meta.Session) bool) int64 {
	s.sess.mu.Lock()
	defer s.sess.mu.Unlock()
	s.npmLogins.deleteByUser(id)
	s.mfaSignIns.deleteByUser(id)
	n := len(s.sess.byHash)
	maps.DeleteFunc(s.sess.byHash, func(_ string, x meta.Session) bool { return x.UserID == id && match(x) })
	return int64(n - len(s.sess.byHash))
}

// lastAdmin reports whether g counts u and nobody else. Call with mu held.
func (x *users) lastAdmin(u meta.User, g meta.AdminGuard) bool {
	return g.Counts(u) && !slices.ContainsFunc(x.byID, func(o meta.User) bool { return o.ID != u.ID && g.Counts(o) })
}

// DisableUserGuarded implements meta.Users.
func (s *Store) DisableUserGuarded(_ context.Context, id int64, at time.Time, g meta.AdminGuard) (meta.User, error) {
	if at.IsZero() {
		return meta.User{}, fmt.Errorf("disable user %d: time: %w", id, meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	u := s.users.get(id)
	if u == nil {
		return meta.User{}, userNotFound(id)
	}
	if s.users.lastAdmin(*u, g) {
		return meta.User{}, fmt.Errorf("disable user %d: %w", id, meta.ErrLastAdmin)
	}
	s.disable(u, at)
	return *u, nil
}

// SetUserRole implements meta.Users.
func (s *Store) SetUserRole(_ context.Context, id int64, role string, g meta.AdminGuard) (meta.User, string, error) {
	if role != meta.UserRoleAdmin && role != meta.UserRoleViewer && role != meta.UserRoleNone {
		return meta.User{}, "", fmt.Errorf("set role of user %d: %w", id, meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	u, err := s.users.editableLocal(id, "set role")
	switch {
	case err != nil:
		return meta.User{}, "", err
	case u.Role == role:
		return *u, role, nil
	case s.users.lastAdmin(*u, g):
		return meta.User{}, "", fmt.Errorf("set role of user %d: %w", id, meta.ErrLastAdmin)
	}
	was := u.Role
	u.Role = role
	s.endSessions(id)
	return *u, was, nil
}

// editableLocal returns the local user id, not deleted, for a write named
// what. Call with mu held.
func (x *users) editableLocal(id int64, what string) (*meta.User, error) {
	u := x.get(id)
	switch {
	case u == nil:
		return nil, userNotFound(id)
	case u.Kind != meta.UserLocal:
		return nil, fmt.Errorf("%s of user %d: not local: %w", what, id, meta.ErrInvalid)
	case u.Deleted():
		return nil, fmt.Errorf("%s of user %d: %w", what, id, meta.ErrUserDeleted)
	}
	return u, nil
}

// DeleteUser implements meta.Users.
func (s *Store) DeleteUser(_ context.Context, id int64, at time.Time, g meta.AdminGuard) (meta.User, []meta.RobotToken, error) {
	if at.IsZero() {
		return meta.User{}, nil, fmt.Errorf("delete user %d: time: %w", id, meta.ErrInvalid)
	}
	// robots.mu first, as CreateRobotToken takes them.
	s.robots.mu.Lock()
	defer s.robots.mu.Unlock()
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	u := s.users.get(id)
	switch {
	case u == nil:
		return meta.User{}, nil, userNotFound(id)
	case u.Deleted():
		return *u, nil, nil
	case s.users.lastAdmin(*u, g):
		return meta.User{}, nil, fmt.Errorf("delete user %d: %w", id, meta.ErrLastAdmin)
	}
	s.disable(u, at)
	u.DeletedAt, u.Role, u.MustChangePassword = dbTime(at), meta.UserRoleNone, false
	if u.Kind == meta.UserLocal {
		u.PasswordHash = "!"
	}
	u.FailedAttempts, u.LockedUntil, u.ClaimValues, u.ClaimsAsOf = 0, time.Time{}, nil, time.Time{}
	u.MFAEnrolledAt, u.PasswordChangedAt, u.ProvisionedBy = time.Time{}, time.Time{}, ""
	delete(s.users.scim, id)
	s.mfa.remove(id)
	x := &s.users.bindings
	x.list = slices.DeleteFunc(x.list, func(b meta.RoleBinding) bool { return b.Subject.UserID == id })
	for _, g := range s.users.groups.list {
		delete(g.members, id)
	}
	pm := &s.users.projects
	pm.members = slices.DeleteFunc(pm.members, func(m meta.ProjectMember) bool { return m.Subject.UserID == id })
	s.robots.gen++
	return *u, s.robots.revokeByOwner(id, at), nil
}

// EnableUser implements meta.Users.
func (s *Store) EnableUser(_ context.Context, id int64) (meta.User, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	u := s.users.get(id)
	if u == nil {
		return meta.User{}, userNotFound(id)
	}
	if !u.Disabled() {
		return *u, nil
	}
	if u.Deleted() && u.Kind == meta.UserLocal {
		return meta.User{}, fmt.Errorf("enable user %d: %w", id, meta.ErrUserDeleted)
	}
	u.DisabledAt, u.DeletedAt = time.Time{}, time.Time{}
	s.endSessions(id)
	return *u, nil
}

// SetPassword implements meta.Users.
func (s *Store) SetPassword(_ context.Context, id int64, from, to string, mustChange bool, at time.Time) (meta.User, error) {
	if to == "" || !storableAll(to) {
		return meta.User{}, fmt.Errorf("set password of user %d: hash: %w", id, meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	u, err := s.users.editableLocal(id, "set password")
	if err != nil {
		return meta.User{}, err
	}
	if u.PasswordHash != from {
		return meta.User{}, fmt.Errorf("set password of user %d: %w", id, meta.ErrConflict)
	}
	u.PasswordHash, u.MustChangePassword = to, mustChange
	if !at.IsZero() {
		u.PasswordChangedAt = dbTime(at)
	}
	return *u, nil
}

// ResetPassword implements meta.Users.
func (s *Store) ResetPassword(_ context.Context, id int64, passwordHash string, at time.Time) (meta.User, error) {
	if passwordHash == "" || !storableAll(passwordHash) || at.IsZero() {
		return meta.User{}, fmt.Errorf("reset password of user %d: hash: %w", id, meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	u, err := s.users.editableLocal(id, "reset password")
	if err != nil {
		return meta.User{}, err
	}
	u.PasswordHash, u.MustChangePassword, u.FailedAttempts, u.LockedUntil = passwordHash, true, 0, time.Time{}
	u.PasswordChangedAt = dbTime(at)
	s.endSessions(id)
	return *u, nil
}

// RecordSignInSuccess implements meta.Users.
func (s *Store) RecordSignInSuccess(_ context.Context, id int64, at time.Time) (meta.User, error) {
	if at.IsZero() {
		return meta.User{}, fmt.Errorf("record sign-in of user %d: time: %w", id, meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	u := s.users.get(id)
	if u == nil {
		return meta.User{}, userNotFound(id)
	}
	u.LastSignInAt, u.FailedAttempts, u.LockedUntil = dbTime(at), 0, time.Time{}
	return *u, nil
}

// RecordSignInFailure implements meta.Users.
func (s *Store) RecordSignInFailure(_ context.Context, id int64, at time.Time, lockFor func(int) time.Duration) (meta.User, error) {
	if at.IsZero() || lockFor == nil {
		return meta.User{}, fmt.Errorf("record sign-in failure of user %d: %w", id, meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	u := s.users.get(id)
	if u == nil {
		return meta.User{}, userNotFound(id)
	}
	if u.FailedAttempts < math.MaxInt32 {
		u.FailedAttempts++
	}
	if d := lockFor(u.FailedAttempts); d > 0 {
		if until := dbTime(at.Add(d)); until.After(u.LockedUntil) {
			u.LockedUntil = until
		}
	}
	return *u, nil
}

// UnlockUser implements meta.Users.
func (s *Store) UnlockUser(_ context.Context, id int64) (meta.User, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	u := s.users.get(id)
	if u == nil {
		return meta.User{}, userNotFound(id)
	}
	if u.Kind != meta.UserLocal {
		return meta.User{}, fmt.Errorf("unlock user %d: not local: %w", id, meta.ErrInvalid)
	}
	u.FailedAttempts, u.LockedUntil = 0, time.Time{}
	if t, ok := s.mfa.totp[id]; ok {
		t.FailedAttempts, t.LockedUntil = 0, time.Time{}
		s.mfa.totp[id] = t
	}
	return *u, nil
}

// ListUsers implements meta.Users.
func (s *Store) ListUsers(_ context.Context, after int64, limit int) ([]meta.User, error) {
	return s.listUsers(after, limit, func(meta.User) bool { return true })
}

// ListCurrentUsers implements meta.Users.
func (s *Store) ListCurrentUsers(_ context.Context, after int64, limit int) ([]meta.User, error) {
	return s.listUsers(after, limit, func(u meta.User) bool { return !u.Deleted() })
}

func (s *Store) listUsers(after int64, limit int, match func(meta.User) bool) ([]meta.User, error) {
	if err := meta.ValidateUserList(after, limit); err != nil {
		return nil, err
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	out := []meta.User{}
	for _, u := range s.users.byID {
		if u.ID > after && len(out) < limit && match(u) {
			out = append(out, u)
		}
	}
	return out, nil
}

// BootstrapLocalAdmin implements meta.Users.
func (s *Store) BootstrapLocalAdmin(_ context.Context, u meta.User, valueSHA256 [sha256.Size]byte, at time.Time) (meta.User, bool, error) {
	if err := u.ValidateLocal(); err != nil {
		return meta.User{}, false, err
	}
	if u.Role != meta.UserRoleAdmin || at.IsZero() {
		return meta.User{}, false, fmt.Errorf("bootstrap local admin: role or time: %w", meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	if s.users.used[valueSHA256] {
		return meta.User{}, false, nil
	}
	for _, x := range s.users.byID {
		if x.Kind == meta.UserLocal && x.Role == meta.UserRoleAdmin && !x.Disabled() {
			return meta.User{}, false, nil
		}
	}
	out, err := s.users.insertLocal(u, "bootstrap local admin")
	if err != nil {
		return meta.User{}, false, err
	}
	if s.users.used == nil {
		s.users.used = map[[sha256.Size]byte]bool{}
	}
	s.users.used[valueSHA256] = true
	return out, true, nil
}

// userExists reports whether a user of id exists.
func (s *Store) userDisabled(id int64) bool {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	u := s.users.get(id)
	return u != nil && u.Disabled()
}

func (s *Store) userExists(id int64) bool {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	return s.users.get(id) != nil
}
