package testutil

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// npmLogins is the in-memory meta.NPMLogins of Store, by IDHash.
type npmLogins struct {
	mu   sync.Mutex
	byID map[string]meta.NPMLogin
}

// PutNPMLogin implements meta.NPMLogins.
func (s *Store) PutNPMLogin(_ context.Context, l meta.NPMLogin) error {
	if !hexHash(l.IDHash) || !hexHash(l.PollHash) || l.Repository == "" || l.CreatedAt.IsZero() ||
		!dbTime(l.ExpiresAt).After(dbTime(l.CreatedAt)) || l.Approval != (meta.NPMLoginApproval{}) ||
		!storableAll(l.Repository, l.ClientIP, l.UserAgent) {
		return fmt.Errorf("npm login: %w", meta.ErrInvalid)
	}
	s.npmLogins.mu.Lock()
	defer s.npmLogins.mu.Unlock()
	for _, o := range s.npmLogins.byID {
		if o.IDHash == l.IDHash || o.PollHash == l.PollHash {
			return fmt.Errorf("npm login: %w", meta.ErrConflict)
		}
	}
	if s.npmLogins.byID == nil {
		s.npmLogins.byID = map[string]meta.NPMLogin{}
	}
	l.CreatedAt, l.ExpiresAt = dbTime(l.CreatedAt), dbTime(l.ExpiresAt)
	s.npmLogins.byID[l.IDHash] = l
	return nil
}

// waiting returns the login of idHash that waits at now. Call with mu held.
func (x *npmLogins) waiting(idHash string, now time.Time) (meta.NPMLogin, error) {
	l, ok := x.byID[idHash]
	if !ok || l.Approval.UserID != 0 || !l.ExpiresAt.After(dbTime(now)) {
		return meta.NPMLogin{}, fmt.Errorf("npm login: %w", meta.ErrNotFound)
	}
	return l, nil
}

// GetNPMLogin implements meta.NPMLogins.
func (s *Store) GetNPMLogin(_ context.Context, idHash string, now time.Time) (meta.NPMLogin, error) {
	s.npmLogins.mu.Lock()
	defer s.npmLogins.mu.Unlock()
	return s.npmLogins.waiting(idHash, now)
}

// ApproveNPMLogin implements meta.NPMLogins.
func (s *Store) ApproveNPMLogin(_ context.Context, idHash string, a meta.NPMLoginApproval, now time.Time) error {
	if a.UserID <= 0 || a.Principal == "" || a.Role == "" || !storableAll(a.Principal, a.Role) {
		return fmt.Errorf("npm login approval: %w", meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	if s.users.get(a.UserID) == nil {
		return fmt.Errorf("npm login approval: user %d: %w", a.UserID, meta.ErrNotFound)
	}
	s.npmLogins.mu.Lock()
	defer s.npmLogins.mu.Unlock()
	l, err := s.npmLogins.waiting(idHash, now)
	if err != nil {
		return err
	}
	l.Approval = a
	s.npmLogins.byID[idHash] = l
	return nil
}

// DenyNPMLogin implements meta.NPMLogins.
func (s *Store) DenyNPMLogin(_ context.Context, idHash string) error {
	s.npmLogins.mu.Lock()
	defer s.npmLogins.mu.Unlock()
	if l, ok := s.npmLogins.byID[idHash]; ok && l.Approval.UserID == 0 {
		delete(s.npmLogins.byID, idHash)
	}
	return nil
}

// TakeNPMLogin implements meta.NPMLogins.
func (s *Store) TakeNPMLogin(_ context.Context, pollHash, repository string, now time.Time) (meta.NPMLogin, bool, error) {
	s.npmLogins.mu.Lock()
	defer s.npmLogins.mu.Unlock()
	for id, l := range s.npmLogins.byID {
		if l.PollHash != pollHash || l.Repository != repository || !l.ExpiresAt.After(dbTime(now)) {
			continue
		}
		if l.Approval.UserID == 0 {
			return l, false, nil
		}
		delete(s.npmLogins.byID, id)
		return l, true, nil
	}
	return meta.NPMLogin{}, false, fmt.Errorf("npm login: %w", meta.ErrNotFound)
}

// deleteByUser removes the logins userID, not 0, approved.
func (x *npmLogins) deleteByUser(userID int64) {
	x.mu.Lock()
	defer x.mu.Unlock()
	for id, l := range x.byID {
		if l.Approval.UserID == userID {
			delete(x.byID, id)
		}
	}
}

// deleteExpired removes what expired at or before now and returns how many.
func (x *npmLogins) deleteExpired(now time.Time) int64 {
	x.mu.Lock()
	defer x.mu.Unlock()
	var n int64
	for id, l := range x.byID {
		if !l.ExpiresAt.After(now) {
			delete(x.byID, id)
			n++
		}
	}
	return n
}
