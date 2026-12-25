package testutil

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// robotTokens is the in-memory meta.RobotTokens of Store, with the
// documented semantics (unique names and digests, a generation bumped by
// creates, rotations and revokes only), so that Servers sharing one Store see one
// another's tokens like replicas sharing a database.
type robotTokens struct {
	mu     sync.Mutex
	gen    int64
	nextID int64
	byName map[string]meta.RobotToken
}

func cloneRobotToken(t meta.RobotToken) meta.RobotToken {
	t.Repositories, t.Scopes, t.Paths = slices.Clone(t.Repositories), slices.Clone(t.Scopes), slices.Clone(t.Paths)
	t.AllowedCIDRs = slices.Clone(t.AllowedCIDRs)
	if t.Paths == nil {
		t.Paths = []string{}
	}
	if len(t.Grants) == 0 {
		t.Grants = nil
		return t
	}
	t.Repositories, t.Scopes, t.Grants = []string{}, []string{}, slices.Clone(t.Grants)
	for i, g := range t.Grants {
		t.Grants[i] = meta.RobotGrant{Repositories: slices.Clone(g.Repositories), Scopes: slices.Clone(g.Scopes)}
	}
	return t
}

func zeroOrDB(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}
	return dbTime(t)
}

// CreateRobotToken implements meta.RobotTokens.
func (s *Store) CreateRobotToken(_ context.Context, t meta.RobotToken) (meta.RobotToken, error) {
	if err := t.Validate(); err != nil {
		return meta.RobotToken{}, err
	}
	if t.OwnerUserID != 0 && !s.userExists(t.OwnerUserID) {
		return meta.RobotToken{}, notFound("create robot token %q: owner user %d", t.Name, t.OwnerUserID)
	}
	r := &s.robots
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byName == nil {
		r.byName = map[string]meta.RobotToken{}
	}
	if t.Project != "" && !s.projectExists(t.Project) {
		return meta.RobotToken{}, notFound("create robot token %q: project %q", t.Name, t.Project)
	}
	if t.OwnerUserID != 0 && s.userDisabled(t.OwnerUserID) {
		return meta.RobotToken{}, fmt.Errorf("create robot token %q: owner user %d: %w", t.Name, t.OwnerUserID, meta.ErrOwnerDisabled)
	}
	for _, x := range r.byName {
		if x.Name == t.Name || x.SHA256 == t.SHA256 {
			return meta.RobotToken{}, fmt.Errorf("create robot token %q: name or digest exists: %w", t.Name, meta.ErrConflict)
		}
	}
	r.nextID++
	r.gen++
	t = cloneRobotToken(t)
	t.ID = r.nextID
	t.CreatedAt, t.ExpiresAt = dbTime(t.CreatedAt), zeroOrDB(t.ExpiresAt)
	t.RevokedAt, t.LastUsedAt = time.Time{}, time.Time{}
	t.RotatedAt, t.PreviousSHA256, t.PreviousExpiresAt = time.Time{}, "", time.Time{}
	r.byName[t.Name] = t
	return cloneRobotToken(t), nil
}

// RotateRobotToken implements meta.RobotTokens.
func (s *Store) RotateRobotToken(_ context.Context, rot meta.RobotTokenRotation) (meta.RobotToken, error) {
	r := &s.robots
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := rot.Validate(); err != nil {
		return meta.RobotToken{}, err
	}
	t, ok := r.byName[rot.Name]
	if !ok {
		return meta.RobotToken{}, notFound("rotate robot token %q", rot.Name)
	}
	if t.SHA256 != rot.FromSHA256 || !t.RevokedAt.IsZero() {
		return meta.RobotToken{}, fmt.Errorf("rotate robot token %q: rotated or revoked meanwhile: %w", rot.Name, meta.ErrConflict)
	}
	if t.OwnerUserID != 0 && s.userDisabled(t.OwnerUserID) {
		return meta.RobotToken{}, fmt.Errorf("rotate robot token %q: owner user %d: %w", rot.Name, t.OwnerUserID, meta.ErrOwnerDisabled)
	}
	for _, x := range r.byName {
		if x.SHA256 == rot.SHA256 {
			return meta.RobotToken{}, fmt.Errorf("rotate robot token %q: digest exists: %w", rot.Name, meta.ErrConflict)
		}
	}
	r.gen++
	t.PreviousSHA256, t.SHA256 = t.SHA256, rot.SHA256
	t.RotatedAt, t.ExpiresAt, t.PreviousExpiresAt = dbTime(rot.At), zeroOrDB(rot.ExpiresAt), dbTime(rot.PreviousExpiresAt)
	r.byName[rot.Name] = t
	return cloneRobotToken(t), nil
}

// GetRobotToken implements meta.RobotTokens.
func (s *Store) GetRobotToken(_ context.Context, name string) (meta.RobotToken, error) {
	r := &s.robots
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.byName[name]
	if !ok {
		return meta.RobotToken{}, notFound("robot token %q", name)
	}
	return cloneRobotToken(t), nil
}

// GetRobotTokenByDigest implements meta.RobotTokens.
func (s *Store) GetRobotTokenByDigest(_ context.Context, sha256Hex string) (meta.RobotToken, error) {
	r := &s.robots
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.byName {
		if t.SHA256 == sha256Hex {
			return cloneRobotToken(t), nil
		}
	}
	return meta.RobotToken{}, notFound("robot token")
}

// ListRobotTokens implements meta.RobotTokens.
func (s *Store) ListRobotTokens(context.Context) ([]meta.RobotToken, int64, error) {
	r := &s.robots
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]meta.RobotToken, 0, len(r.byName))
	for _, t := range r.byName {
		out = append(out, cloneRobotToken(t))
	}
	slices.SortFunc(out, func(a, b meta.RobotToken) int { return cmp.Compare(a.Name, b.Name) })
	return out, r.gen, nil
}

// ListUnrevokedRobotTokens implements meta.RobotTokens.
func (s *Store) ListUnrevokedRobotTokens(ctx context.Context) ([]meta.RobotToken, int64, error) {
	ts, gen, err := s.ListRobotTokens(ctx)
	return slices.DeleteFunc(ts, func(t meta.RobotToken) bool { return !t.RevokedAt.IsZero() }), gen, err
}

// CountActiveRobotTokens implements meta.RobotTokens.
func (s *Store) CountActiveRobotTokens(ctx context.Context, userID int64, now time.Time) (int, error) {
	ts, _, err := s.ListRobotTokens(ctx)
	n := 0
	for _, t := range ts {
		if t.OwnerUserID == userID && t.Active(now) {
			n++
		}
	}
	return n, err
}

// RevokeRobotToken implements meta.RobotTokens.
func (s *Store) RevokeRobotToken(_ context.Context, name string, at time.Time) (meta.RobotToken, error) {
	if at.IsZero() {
		return meta.RobotToken{}, fmt.Errorf("revoke robot token %q: time: %w", name, meta.ErrInvalid)
	}
	r := &s.robots
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.byName[name]
	if !ok {
		return meta.RobotToken{}, notFound("revoke robot token %q", name)
	}
	r.gen++
	if t.RevokedAt.IsZero() {
		t.RevokedAt = dbTime(at)
		r.byName[name] = t
	}
	return cloneRobotToken(t), nil
}

// RevokeRobotTokensByOwner implements meta.RobotTokens.
func (s *Store) RevokeRobotTokensByOwner(_ context.Context, userID int64, at time.Time) ([]meta.RobotToken, error) {
	if userID <= 0 || at.IsZero() {
		return nil, fmt.Errorf("revoke robot tokens of user %d: owner and time: %w", userID, meta.ErrInvalid)
	}
	r := &s.robots
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gen++
	return r.revokeByOwner(userID, at), nil
}

// revokeByOwner revokes the unrevoked tokens of the user userID and returns
// them by name. Call with mu held.
func (r *robotTokens) revokeByOwner(userID int64, at time.Time) []meta.RobotToken {
	out := []meta.RobotToken{}
	for name, t := range r.byName {
		if t.OwnerUserID == userID && t.RevokedAt.IsZero() {
			t.RevokedAt = dbTime(at)
			r.byName[name] = t
			out = append(out, cloneRobotToken(t))
		}
	}
	slices.SortFunc(out, func(a, b meta.RobotToken) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// TouchRobotToken implements meta.RobotTokens.
func (s *Store) TouchRobotToken(_ context.Context, name string, at time.Time) error {
	r := &s.robots
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.byName[name]
	if !ok {
		return notFound("touch robot token %q", name)
	}
	if at = dbTime(at); at.After(t.LastUsedAt) {
		t.LastUsedAt = at
		r.byName[name] = t
	}
	return nil
}

// ListRobotTokenOwners implements meta.RobotTokens.
func (s *Store) ListRobotTokenOwners(context.Context) ([]meta.RobotTokenOwner, error) {
	owns := map[int64]bool{}
	s.robots.mu.Lock()
	for _, t := range s.robots.byName {
		if t.OwnerUserID != 0 && t.RevokedAt.IsZero() {
			owns[t.OwnerUserID] = true
		}
	}
	s.robots.mu.Unlock()
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	out := []meta.RobotTokenOwner{}
	for _, u := range s.users.byID {
		if owns[u.ID] {
			out = append(out, meta.RobotTokenOwner{UserID: u.ID, Role: u.Role, CreatedAt: u.CreatedAt, LastSignInAt: u.LastSignInAt,
				Bound: s.users.bound(u)})
		}
	}
	return out, nil
}

// RobotTokenGeneration implements meta.RobotTokens.
func (s *Store) RobotTokenGeneration(context.Context) (int64, error) {
	r := &s.robots
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.gen, nil
}
