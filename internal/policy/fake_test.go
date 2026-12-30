package policy

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// fakeStore implements Store and GCStore in memory with the documented
// semantics of meta.Decisions, meta.Malicious and meta.Locker.
type fakeStore struct {
	mu        sync.Mutex
	decisions map[string]meta.Decision
	malicious map[string][]meta.MaliciousRecord // by ecosystem
	feeds     map[string]meta.FeedState
	held      map[string]bool
	firstSeen map[string]time.Time
	// seenErr fails FirstSeen.
	seenErr error
	getErr  error
	putErr  error
	feedErr error
	gets    int
	puts    int
	// batchGets and batchPuts count GetDecisions and PutDecisions calls.
	batchGets int
	batchPuts int
	// batchSeen counts FirstSeenMany calls.
	batchSeen int
	// maliciousGets counts MaliciousFor calls, which fail with maliciousErr.
	maliciousGets int
	maliciousErr  error
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		decisions: map[string]meta.Decision{},
		malicious: map[string][]meta.MaliciousRecord{},
		feeds:     map[string]meta.FeedState{},
		held:      map[string]bool{},
		firstSeen: map[string]time.Time{},
	}
}

// PeekFirstSeen implements meta.FirstSeen.
func (s *fakeStore) PeekFirstSeen(_ context.Context, repo string, c coord.Coordinates, now time.Time) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.firstSeen[repo+"|"+c.String()]; ok {
		return t, s.seenErr
	}
	return now, s.seenErr
}

// FirstSeen implements meta.FirstSeen: the first time recorded is kept.
func (s *fakeStore) FirstSeen(_ context.Context, repo string, c coord.Coordinates, now time.Time) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seenErr != nil {
		return time.Time{}, s.seenErr
	}
	k := repo + "|" + c.String()
	if t, ok := s.firstSeen[k]; ok {
		return t, nil
	}
	s.firstSeen[k] = now
	return now, nil
}

// FirstSeenMany implements meta.FirstSeen.
func (s *fakeStore) FirstSeenMany(ctx context.Context, repo string, cs []coord.Coordinates, now time.Time) (map[coord.Coordinates]time.Time, error) {
	s.mu.Lock()
	s.batchSeen++
	s.mu.Unlock()
	out := map[coord.Coordinates]time.Time{}
	for _, c := range cs {
		t, err := s.FirstSeen(ctx, repo, c, now)
		if err != nil {
			return nil, err
		}
		out[c] = t
	}
	return out, nil
}

func decisionKey(c coord.Coordinates, hash string) string { return c.String() + "|" + hash }

func (s *fakeStore) GetDecision(_ context.Context, c coord.Coordinates, hash string, now time.Time) (meta.Decision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gets++
	if s.getErr != nil {
		return meta.Decision{}, s.getErr
	}
	d, ok := s.decisions[decisionKey(c, hash)]
	if !ok || !d.ExpiresAt.After(now) {
		return meta.Decision{}, fmt.Errorf("decision: %w", meta.ErrNotFound)
	}
	return d, nil
}

func (s *fakeStore) PutDecision(_ context.Context, d meta.Decision) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.puts++
	if s.putErr != nil {
		return s.putErr
	}
	if d.Coordinates.Version == "" || d.RuleSetHash == "" || d.Verdict == "" ||
		!d.ExpiresAt.Truncate(time.Microsecond).After(d.DecidedAt.Truncate(time.Microsecond)) {
		return fmt.Errorf("%w: decision %+v", meta.ErrInvalid, d)
	}
	s.decisions[decisionKey(d.Coordinates, d.RuleSetHash)] = d
	return nil
}

func (s *fakeStore) GetDecisionsKeyed(_ context.Context, keys []meta.DecisionKey, now time.Time) (map[meta.DecisionKey]meta.Decision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batchGets++
	if s.getErr != nil {
		return nil, s.getErr
	}
	out := map[meta.DecisionKey]meta.Decision{}
	for _, k := range keys {
		if d, ok := s.decisions[decisionKey(k.Coordinates, k.RuleSetHash)]; ok && d.ExpiresAt.After(now) {
			out[k] = d
		}
	}
	return out, nil
}

func (s *fakeStore) GetDecisions(_ context.Context, cs []coord.Coordinates, hash string, now time.Time) (map[coord.Coordinates]meta.Decision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batchGets++
	if s.getErr != nil {
		return nil, s.getErr
	}
	out := map[coord.Coordinates]meta.Decision{}
	for _, c := range cs {
		if d, ok := s.decisions[decisionKey(c, hash)]; ok && d.ExpiresAt.After(now) {
			out[c] = d
		}
	}
	return out, nil
}

func (s *fakeStore) PutDecisions(_ context.Context, ds []meta.Decision) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batchPuts++
	if s.putErr != nil {
		return s.putErr
	}
	for _, d := range ds {
		if d.Coordinates.Version == "" || d.RuleSetHash == "" || d.Verdict == "" ||
			!d.ExpiresAt.Truncate(time.Microsecond).After(d.DecidedAt.Truncate(time.Microsecond)) {
			return fmt.Errorf("%w: decision %+v", meta.ErrInvalid, d)
		}
	}
	for _, d := range ds {
		s.decisions[decisionKey(d.Coordinates, d.RuleSetHash)] = d
	}
	return nil
}

func (s *fakeStore) DeleteExpiredDecisions(_ context.Context, now time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for k, d := range s.decisions {
		if !d.ExpiresAt.After(now) {
			delete(s.decisions, k)
			n++
		}
	}
	return n, nil
}

func (s *fakeStore) ReplaceMalicious(_ context.Context, eco string, recs []meta.MaliciousRecord, st meta.FeedState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.malicious[eco] = recs
	st.Records = len(recs)
	s.feeds[eco] = st
	return nil
}

func (s *fakeStore) MaliciousNames(_ context.Context, eco string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, r := range s.malicious[eco] {
		out = append(out, r.Name)
	}
	return out, nil
}

func (s *fakeStore) MaliciousFor(_ context.Context, eco, name string) ([]meta.MaliciousRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maliciousGets++
	if s.maliciousErr != nil {
		return nil, s.maliciousErr
	}
	out := []meta.MaliciousRecord{}
	for _, r := range s.malicious[eco] {
		if r.Name == name {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *fakeStore) GetFeedState(_ context.Context, eco string) (meta.FeedState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.feedErr != nil {
		return meta.FeedState{}, s.feedErr
	}
	st, ok := s.feeds[eco]
	if !ok {
		return meta.FeedState{}, fmt.Errorf("feed: %w", meta.ErrNotFound)
	}
	return st, nil
}

func (s *fakeStore) PutFeedState(_ context.Context, st meta.FeedState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st.Records = s.feeds[st.Ecosystem].Records
	s.feeds[st.Ecosystem] = st
	return nil
}

func (s *fakeStore) TryLock(_ context.Context, name string) (func(), bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held[name] {
		return nil, false, nil
	}
	s.held[name] = true
	return func() {
		s.mu.Lock()
		delete(s.held, name)
		s.mu.Unlock()
	}, true, nil
}
