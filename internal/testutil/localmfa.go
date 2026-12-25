package testutil

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// localMFA is the in-memory second factors of meta.LocalMFA, by user ID.
type localMFA struct {
	totp     map[int64]meta.TOTP
	recovery map[int64]map[[sha256.Size]byte]bool
	// keys are the security keys of all users, oldest first.
	keys []meta.SecurityKey
}

func (x *localMFA) remove(id int64) {
	delete(x.totp, id)
	delete(x.recovery, id)
	x.keys = slices.DeleteFunc(x.keys, func(k meta.SecurityKey) bool { return k.UserID == id })
}

func (x *localMFA) setRecovery(id int64, codes [][sha256.Size]byte) {
	if x.recovery == nil {
		x.recovery = map[int64]map[[sha256.Size]byte]bool{}
	}
	m := map[[sha256.Size]byte]bool{}
	for _, c := range codes {
		m[c] = true
	}
	x.recovery[id] = m
}

// changeMFA returns the user for a change of their own second factor in
// session. Call with users.mu held.
func (s *Store) changeMFA(id int64, session string, was time.Time, what string) (*meta.User, error) {
	u, err := s.users.editableLocal(id, what)
	if err != nil {
		return nil, err
	}
	s.sess.mu.Lock()
	defer s.sess.mu.Unlock()
	if x, ok := s.sess.byHash[session]; !ok || x.UserID != id || !u.MFAEnrolledAt.Equal(dbTime(was)) {
		return nil, fmt.Errorf("%s of user %d: %w", what, id, meta.ErrConflict)
	}
	return u, nil
}

// EnrolTOTP implements meta.LocalMFA.
func (s *Store) EnrolTOTP(_ context.Context, t meta.TOTP, recovery [][sha256.Size]byte, session string, was time.Time) (meta.User, error) {
	if err := t.Validate(recovery); err != nil {
		return meta.User{}, err
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	u, err := s.changeMFA(t.UserID, session, was, "enrol")
	if err != nil {
		return meta.User{}, err
	}
	t.EnrolledAt, t.Secret, t.FailedAttempts, t.LockedUntil = dbTime(t.EnrolledAt), bytes.Clone(t.Secret), 0, time.Time{}
	if s.mfa.totp == nil {
		s.mfa.totp = map[int64]meta.TOTP{}
	}
	s.mfa.totp[t.UserID] = t
	s.mfa.setRecovery(t.UserID, recovery)
	u.MFAEnrolledAt = t.EnrolledAt
	s.endSessions(t.UserID)
	return *u, nil
}

// GetTOTP implements meta.LocalMFA.
func (s *Store) GetTOTP(_ context.Context, userID int64) (meta.TOTP, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	t, ok := s.mfa.totp[userID]
	if !ok {
		return meta.TOTP{}, notFound("authenticator of user %d", userID)
	}
	return t, nil
}

// CheckTOTP implements meta.LocalMFA.
func (s *Store) CheckTOTP(_ context.Context, userID int64, at time.Time, match func(meta.TOTP) (int64, bool, error), lockFor func(int) time.Duration) (meta.TOTPCheck, error) {
	if at.IsZero() || match == nil || lockFor == nil {
		return meta.TOTPCheck{}, fmt.Errorf("check code of user %d: %w", userID, meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	t, ok := s.mfa.totp[userID]
	if !ok {
		return meta.TOTPCheck{}, notFound("authenticator of user %d", userID)
	}
	c, step, err := t.Check(at, match, lockFor)
	if err != nil {
		return meta.TOTPCheck{}, err
	}
	t.LastStep, t.FailedAttempts, t.LockedUntil = step, c.FailedAttempts, c.LockedUntil
	s.mfa.totp[userID] = t
	return c, nil
}

// UseRecoveryCode implements meta.LocalMFA.
func (s *Store) UseRecoveryCode(_ context.Context, userID int64, hash [sha256.Size]byte) (int, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	if !s.mfa.recovery[userID][hash] {
		return 0, notFound("recovery code of user %d", userID)
	}
	delete(s.mfa.recovery[userID], hash)
	return len(s.mfa.recovery[userID]), nil
}

// CountRecoveryCodes implements meta.LocalMFA.
func (s *Store) CountRecoveryCodes(_ context.Context, userID int64) (int, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	return len(s.mfa.recovery[userID]), nil
}

// ReplaceRecoveryCodes implements meta.LocalMFA.
func (s *Store) ReplaceRecoveryCodes(_ context.Context, userID int64, recovery [][sha256.Size]byte, session string, was time.Time) error {
	if len(recovery) == 0 || was.IsZero() {
		return fmt.Errorf("replace recovery codes of user %d: %w", userID, meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	if _, err := s.changeMFA(userID, session, was, "replace recovery codes"); err != nil {
		return err
	}
	s.mfa.setRecovery(userID, recovery)
	s.endSessions(userID)
	return nil
}

// RemoveMFA implements meta.LocalMFA.
func (s *Store) RemoveMFA(_ context.Context, userID int64) (meta.User, bool, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	u, err := s.users.editableLocal(userID, "remove the second factor")
	if err != nil {
		return meta.User{}, false, err
	}
	if !u.MFAEnrolled() {
		return *u, false, nil
	}
	u.MFAEnrolledAt = time.Time{}
	s.mfa.remove(userID)
	s.endSessions(userID)
	return *u, true, nil
}

// ListTOTP implements meta.LocalMFA.
func (s *Store) ListTOTP(_ context.Context, after int64, limit int) ([]meta.TOTP, error) {
	if err := meta.ValidateUserList(after, limit); err != nil {
		return nil, err
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	var out []meta.TOTP
	for _, id := range slices.Sorted(maps.Keys(s.mfa.totp)) {
		if id > after && len(out) < limit {
			out = append(out, s.mfa.totp[id])
		}
	}
	return out, nil
}

// ResealTOTP implements meta.LocalMFA.
func (s *Store) ResealTOTP(_ context.Context, userID int64, from, to []byte) error {
	if len(to) == 0 || bytes.Equal(from, to) {
		return fmt.Errorf("reseal secret of user %d: %w", userID, meta.ErrInvalid)
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	t, ok := s.mfa.totp[userID]
	if !ok || !bytes.Equal(t.Secret, from) {
		return fmt.Errorf("reseal secret of user %d: %w", userID, meta.ErrConflict)
	}
	t.Secret = bytes.Clone(to)
	s.mfa.totp[userID] = t
	return nil
}

// mfaSignIns is the in-memory sign-ins of meta.LocalMFA that wait for a
// code, by IDHash.
type mfaSignIns struct {
	mu   sync.Mutex
	byID map[string]meta.MFASignIn
}

// PutMFASignIn implements meta.LocalMFA.
func (s *Store) PutMFASignIn(_ context.Context, p meta.MFASignIn) error {
	if err := p.Validate(); err != nil {
		return err
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	if s.users.get(p.UserID) == nil {
		return notFound("mfa sign-in: user %d", p.UserID)
	}
	x := &s.mfaSignIns
	x.mu.Lock()
	defer x.mu.Unlock()
	if _, ok := x.byID[p.IDHash]; ok {
		return fmt.Errorf("mfa sign-in: %w", meta.ErrConflict)
	}
	if x.byID == nil {
		x.byID = map[string]meta.MFASignIn{}
	}
	p.CreatedAt, p.ExpiresAt = dbTime(p.CreatedAt), dbTime(p.ExpiresAt)
	x.byID[p.IDHash] = p
	return nil
}

// GetMFASignIn implements meta.LocalMFA.
func (s *Store) GetMFASignIn(_ context.Context, idHash string, now time.Time) (meta.MFASignIn, error) {
	x := &s.mfaSignIns
	x.mu.Lock()
	defer x.mu.Unlock()
	p, ok := x.byID[idHash]
	if !ok || !p.ExpiresAt.After(now) {
		return meta.MFASignIn{}, notFound("mfa sign-in")
	}
	return p, nil
}

// TakeMFASignIn implements meta.LocalMFA.
func (s *Store) TakeMFASignIn(_ context.Context, idHash string, now time.Time) (meta.MFASignIn, error) {
	x := &s.mfaSignIns
	x.mu.Lock()
	defer x.mu.Unlock()
	p, ok := x.byID[idHash]
	delete(x.byID, idHash)
	if !ok || !p.ExpiresAt.After(now) {
		return meta.MFASignIn{}, notFound("mfa sign-in")
	}
	return p, nil
}

func (x *mfaSignIns) deleteByUser(userID int64) {
	x.mu.Lock()
	defer x.mu.Unlock()
	maps.DeleteFunc(x.byID, func(_ string, p meta.MFASignIn) bool { return p.UserID == userID })
}

func (x *mfaSignIns) deleteExpired(now time.Time) int64 {
	x.mu.Lock()
	defer x.mu.Unlock()
	n := len(x.byID)
	maps.DeleteFunc(x.byID, func(_ string, p meta.MFASignIn) bool { return !p.ExpiresAt.After(now) })
	return int64(n - len(x.byID))
}

// EnrolMFA gives the local user id a second factor whose secret no key opens,
// for tests of what an admin sees and resets.
func EnrolMFA(t testing.TB, s *Store, id int64) {
	t.Helper()
	now, session := time.Now(), fmt.Sprintf("%064x", id)
	if err := s.CreateSession(t.Context(), meta.Session{IDHash: session, Subject: "test", Role: meta.UserRoleViewer, CSRFToken: "x",
		CreatedAt: now, LastSeen: now, ExpiresAt: now.Add(time.Hour), UserID: id}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnrolTOTP(t.Context(), meta.TOTP{UserID: id, Secret: []byte("sealed"), EnrolledAt: now}, [][sha256.Size]byte{{1}}, session, time.Time{}); err != nil {
		t.Fatal(err)
	}
}
