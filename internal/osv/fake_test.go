package osv

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// fakeStore implements Store in memory with the documented semantics of
// meta.Malicious and meta.Locker.
type fakeStore struct {
	mu       sync.Mutex
	records  map[string][]meta.MaliciousRecord // by ecosystem
	feeds    map[string]meta.FeedState
	held     map[string]bool
	failNext error // returned once by the next ReplaceMalicious
}

func newFakeStore() *fakeStore {
	return &fakeStore{records: map[string][]meta.MaliciousRecord{}, feeds: map[string]meta.FeedState{}, held: map[string]bool{}}
}

func (s *fakeStore) ReplaceMalicious(_ context.Context, eco string, recs []meta.MaliciousRecord, st meta.FeedState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.failNext; err != nil {
		s.failNext = nil
		return err
	}
	for _, r := range recs {
		if r.Ecosystem != eco || r.Name == "" || r.ID == "" {
			return fmt.Errorf("%w: bad record %+v", meta.ErrInvalid, r)
		}
		for _, f := range []string{r.Name, r.ID, r.Summary} {
			if !storable(f) {
				return fmt.Errorf("%w: unstorable %q", meta.ErrInvalid, f)
			}
		}
	}
	s.records[eco] = slices.Clone(recs)
	st.Records = len(recs)
	s.feeds[eco] = st
	return nil
}

func (s *fakeStore) MaliciousNames(_ context.Context, eco string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, r := range s.records[eco] {
		out = append(out, r.Name)
	}
	return out, nil
}

func (s *fakeStore) MaliciousFor(_ context.Context, eco, name string) ([]meta.MaliciousRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []meta.MaliciousRecord{}
	for _, r := range s.records[eco] {
		if r.Name == name {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b meta.MaliciousRecord) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

func (s *fakeStore) GetFeedState(_ context.Context, eco string) (meta.FeedState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.feeds[eco]
	if !ok {
		return meta.FeedState{}, fmt.Errorf("feed %s: %w", eco, meta.ErrNotFound)
	}
	return st, nil
}

func (s *fakeStore) PutFeedState(_ context.Context, st meta.FeedState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !storable(st.LastError) {
		return fmt.Errorf("%w: last error", meta.ErrInvalid)
	}
	st.Records = s.feeds[st.Ecosystem].Records
	s.feeds[st.Ecosystem] = st
	return nil
}

func (s *fakeStore) TryLock(_ context.Context, name string) (func(), bool, error) {
	if name == "" {
		return nil, false, errors.New("empty lock name")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held[name] {
		return nil, false, nil
	}
	s.held[name] = true
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.held, name)
			s.mu.Unlock()
		})
	}, true, nil
}

func (s *fakeStore) feed(eco string) meta.FeedState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.feeds[eco]
}
