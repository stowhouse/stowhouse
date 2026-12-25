package testutil

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

func cloneKey(k meta.SecurityKey) meta.SecurityKey {
	k.ID, k.PublicKey = bytes.Clone(k.ID), bytes.Clone(k.PublicKey)
	return k
}

// AddSecurityKey implements meta.SecurityKeys.
func (s *Store) AddSecurityKey(_ context.Context, k meta.SecurityKey, session string, was time.Time, have [][]byte) error {
	if err := k.Validate(); err != nil {
		return err
	}
	if was.IsZero() {
		return fmt.Errorf("add a security key of user %d: no second factor: %w", k.UserID, meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	if _, err := s.changeMFA(k.UserID, session, was, "add a security key"); err != nil {
		return err
	}
	var ids [][]byte
	for _, o := range s.mfa.keys {
		if o.UserID == k.UserID {
			ids = append(ids, o.ID)
		}
	}
	switch {
	case !meta.SameSecurityKeys(ids, have):
		return fmt.Errorf("add a security key of user %d: keys changed: %w", k.UserID, meta.ErrConflict)
	case len(ids) >= meta.MaxSecurityKeys:
		return fmt.Errorf("add a security key of user %d: too many: %w", k.UserID, meta.ErrInvalid)
	case slices.ContainsFunc(s.mfa.keys, func(o meta.SecurityKey) bool { return bytes.Equal(o.ID, k.ID) }):
		return fmt.Errorf("add a security key of user %d: registered already: %w", k.UserID, meta.ErrConflict)
	}
	k = cloneKey(k)
	k.CreatedAt, k.LastUsedAt = dbTime(k.CreatedAt), time.Time{}
	s.mfa.keys = append(s.mfa.keys, k)
	return nil
}

// ListSecurityKeys implements meta.SecurityKeys.
func (s *Store) ListSecurityKeys(_ context.Context, userID int64) ([]meta.SecurityKey, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	var out []meta.SecurityKey
	for _, k := range s.mfa.keys {
		if k.UserID == userID {
			out = append(out, cloneKey(k))
		}
	}
	slices.SortStableFunc(out, func(a, b meta.SecurityKey) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out, nil
}

func (s *Store) securityKey(userID int64, id []byte) int {
	return slices.IndexFunc(s.mfa.keys, func(k meta.SecurityKey) bool { return k.UserID == userID && bytes.Equal(k.ID, id) })
}

// UseSecurityKey implements meta.SecurityKeys.
func (s *Store) UseSecurityKey(_ context.Context, userID int64, id []byte, at time.Time, check func(meta.SecurityKey) (uint32, error)) (meta.SecurityKey, error) {
	if at.IsZero() || check == nil {
		return meta.SecurityKey{}, fmt.Errorf("use a security key of user %d: %w", userID, meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	i := s.securityKey(userID, id)
	if i < 0 {
		return meta.SecurityKey{}, notFound("security key of user %d", userID)
	}
	count, err := check(cloneKey(s.mfa.keys[i]))
	if err != nil {
		return meta.SecurityKey{}, err
	}
	s.mfa.keys[i].SignCount, s.mfa.keys[i].LastUsedAt = count, dbTime(at)
	return cloneKey(s.mfa.keys[i]), nil
}

// DeleteSecurityKey implements meta.SecurityKeys.
func (s *Store) DeleteSecurityKey(_ context.Context, userID int64, id []byte) (meta.SecurityKey, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	i := s.securityKey(userID, id)
	if i < 0 {
		return meta.SecurityKey{}, notFound("security key of user %d", userID)
	}
	k := s.mfa.keys[i]
	s.mfa.keys = slices.Delete(s.mfa.keys, i, i+1)
	return k, nil
}
