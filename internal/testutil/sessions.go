package testutil

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// sessions is the in-memory meta.Sessions of Store, with the documented
// semantics (single-use login states, expiry on take, conflicts, GC), so
// that Servers sharing one Store share sign-ins like replicas sharing a
// database. Times are kept as given, truncated to the microsecond in UTC as
// Postgres would.
type sessions struct {
	mu     sync.Mutex
	states map[string]meta.LoginState
	byHash map[string]meta.Session
	lastID int64
}

func (x *sessions) init() {
	if x.states == nil {
		x.states = map[string]meta.LoginState{}
		x.byHash = map[string]meta.Session{}
	}
}

func dbTime(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

// storableAll reports whether every value fits a Postgres text column.
func storableAll(vals ...string) bool {
	for _, v := range vals {
		if !utf8.ValidString(v) || strings.IndexByte(v, 0) >= 0 {
			return false
		}
	}
	return true
}

func hexHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// PutLoginState implements meta.Sessions.
func (s *Store) PutLoginState(_ context.Context, l meta.LoginState) error {
	if !hexHash(l.StateHash) || l.Nonce == "" || l.Verifier == "" || l.ReturnPath == "" ||
		l.CreatedAt.IsZero() || !dbTime(l.ExpiresAt).After(dbTime(l.CreatedAt)) ||
		!storableAll(l.Nonce, l.Verifier, l.ReturnPath) {
		return fmt.Errorf("login state: %w", meta.ErrInvalid)
	}
	s.sess.mu.Lock()
	defer s.sess.mu.Unlock()
	s.sess.init()
	if _, ok := s.sess.states[l.StateHash]; ok {
		return fmt.Errorf("login state: %w", meta.ErrConflict)
	}
	l.CreatedAt, l.ExpiresAt = dbTime(l.CreatedAt), dbTime(l.ExpiresAt)
	s.sess.states[l.StateHash] = l
	return nil
}

// TakeLoginState implements meta.Sessions.
func (s *Store) TakeLoginState(_ context.Context, stateHash string, now time.Time) (meta.LoginState, error) {
	s.sess.mu.Lock()
	defer s.sess.mu.Unlock()
	l, ok := s.sess.states[stateHash]
	if !ok {
		return meta.LoginState{}, fmt.Errorf("login state: %w", meta.ErrNotFound)
	}
	delete(s.sess.states, stateHash)
	if !l.ExpiresAt.After(now) {
		return meta.LoginState{}, fmt.Errorf("login state: expired: %w", meta.ErrNotFound)
	}
	return l, nil
}

// CreateSession implements meta.Sessions.
func (s *Store) CreateSession(_ context.Context, x meta.Session) error {
	if !hexHash(x.IDHash) || x.Subject == "" || x.Role == "" || x.CSRFToken == "" || x.CreatedAt.IsZero() || x.UserID < 0 ||
		x.MFA != "" && x.MFA != meta.SessionMFATOTP && x.MFA != meta.SessionMFARecovery && x.MFA != meta.SessionMFAKey ||
		x.LastSeen.Before(x.CreatedAt) || !dbTime(x.ExpiresAt).After(dbTime(x.CreatedAt)) ||
		!storableAll(x.Subject, x.Name, x.Email, x.Role, x.CSRFToken, x.ClientIP, x.Browser) {
		return fmt.Errorf("session: %w", meta.ErrInvalid)
	}
	if x.UserID != 0 {
		// Held across the insert, as a foreign key would, so DisableUser
		// cannot run between the check and the insert.
		s.users.mu.Lock()
		defer s.users.mu.Unlock()
		if s.users.get(x.UserID) == nil {
			return fmt.Errorf("session: user %d: %w", x.UserID, meta.ErrNotFound)
		}
	}
	s.sess.mu.Lock()
	defer s.sess.mu.Unlock()
	s.sess.init()
	if _, ok := s.sess.byHash[x.IDHash]; ok {
		return fmt.Errorf("session: %w", meta.ErrConflict)
	}
	s.sess.lastID++
	x.ID = s.sess.lastID
	x.CreatedAt, x.LastSeen, x.ExpiresAt = dbTime(x.CreatedAt), dbTime(x.LastSeen), dbTime(x.ExpiresAt)
	s.sess.byHash[x.IDHash] = x
	return nil
}

// GetSession implements meta.Sessions.
func (s *Store) GetSession(_ context.Context, idHash string) (meta.Session, error) {
	s.sess.mu.Lock()
	defer s.sess.mu.Unlock()
	x, ok := s.sess.byHash[idHash]
	if !ok {
		return meta.Session{}, fmt.Errorf("session: %w", meta.ErrNotFound)
	}
	return x, nil
}

// TouchSession implements meta.Sessions.
func (s *Store) TouchSession(_ context.Context, idHash string, seen time.Time) error {
	s.sess.mu.Lock()
	defer s.sess.mu.Unlock()
	x, ok := s.sess.byHash[idHash]
	if !ok {
		return fmt.Errorf("touch session: %w", meta.ErrNotFound)
	}
	if seen = dbTime(seen); seen.After(x.LastSeen) {
		x.LastSeen = seen
		s.sess.byHash[idHash] = x
	}
	return nil
}

// DeleteSessionsByUser implements meta.Sessions.
func (s *Store) DeleteSessionsByUser(_ context.Context, userID int64) (int64, error) {
	if userID == 0 {
		return 0, nil
	}
	return s.endSessions(userID), nil
}

// ListSessionsByUser implements meta.UserSessions.
func (s *Store) ListSessionsByUser(_ context.Context, userID int64, now, idleBefore time.Time) ([]meta.Session, error) {
	s.sess.mu.Lock()
	defer s.sess.mu.Unlock()
	out := []meta.Session{}
	for _, x := range s.sess.byHash {
		if userID != 0 && x.UserID == userID && x.ExpiresAt.After(dbTime(now)) && !x.LastSeen.Before(dbTime(idleBefore)) {
			x.IDHash, x.CSRFToken = "", ""
			out = append(out, x)
		}
	}
	slices.SortFunc(out, func(a, b meta.Session) int { return cmp.Or(b.LastSeen.Compare(a.LastSeen), cmp.Compare(b.ID, a.ID)) })
	return out[:min(len(out), meta.MaxSessionList)], nil
}

// DeleteUserSession implements meta.UserSessions.
func (s *Store) DeleteUserSession(_ context.Context, userID, id int64) error {
	s.sess.mu.Lock()
	found := false
	for _, x := range s.sess.byHash {
		found = found || userID != 0 && x.UserID == userID && x.ID == id
	}
	s.sess.mu.Unlock()
	if !found || s.endSessionsIf(userID, func(x meta.Session) bool { return x.ID == id }) == 0 {
		return notFound("session %d of user %d", id, userID)
	}
	return nil
}

// DeleteOtherSessions implements meta.UserSessions.
func (s *Store) DeleteOtherSessions(_ context.Context, userID, keep int64) error {
	if userID != 0 {
		s.endSessionsIf(userID, func(x meta.Session) bool { return x.ID != keep })
	}
	return nil
}

// DeleteSession implements meta.Sessions.
func (s *Store) DeleteSession(_ context.Context, idHash string) error {
	s.sess.mu.Lock()
	defer s.sess.mu.Unlock()
	delete(s.sess.byHash, idHash)
	return nil
}

// DeleteExpiredSessions implements meta.Sessions.
func (s *Store) DeleteExpiredSessions(_ context.Context, now, idleBefore time.Time) (int64, error) {
	s.sess.mu.Lock()
	defer s.sess.mu.Unlock()
	now, idleBefore = dbTime(now), dbTime(idleBefore)
	var n int64
	for h, x := range s.sess.byHash {
		if !x.ExpiresAt.After(now) || x.LastSeen.Before(idleBefore) {
			delete(s.sess.byHash, h)
			n++
		}
	}
	for h, l := range s.sess.states {
		if !l.ExpiresAt.After(now) {
			delete(s.sess.states, h)
			n++
		}
	}
	return n + s.npmLogins.deleteExpired(now) + s.mfaSignIns.deleteExpired(now), nil
}

// Sessions returns how many sessions are stored, for tests that check a
// sign-out or a refused sign-in.
func (s *Store) Sessions() int {
	s.sess.mu.Lock()
	defer s.sess.mu.Unlock()
	return len(s.sess.byHash)
}
