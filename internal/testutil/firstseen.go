package testutil

import (
	"context"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// FirstSeenMany implements meta.FirstSeen.
func (s *MemStore) FirstSeenMany(ctx context.Context, repo string, cs []coord.Coordinates, now time.Time) (map[coord.Coordinates]time.Time, error) {
	out := make(map[coord.Coordinates]time.Time, len(cs))
	for _, c := range cs {
		t, err := s.FirstSeen(ctx, repo, c, now)
		if err != nil {
			return nil, err
		}
		out[c] = t
	}
	return out, nil
}

// FirstSeen implements meta.FirstSeen: the first record is kept, and a
// version without one is seeded from its earliest artifact index entry in
// repo, as in Postgres.
func (s *MemStore) FirstSeen(_ context.Context, repo string, c coord.Coordinates, now time.Time) (time.Time, error) {
	return s.seen(repo, c, now, true)
}

// PeekFirstSeen implements meta.FirstSeen.
func (s *MemStore) PeekFirstSeen(_ context.Context, repo string, c coord.Coordinates, now time.Time) (time.Time, error) {
	return s.seen(repo, c, now, false)
}

func (s *MemStore) seen(repo string, c coord.Coordinates, now time.Time, record bool) (time.Time, error) {
	if err := meta.ValidateFirstSeen(repo, c, now); err != nil {
		return time.Time{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := repo + "\x00" + c.String()
	if t, ok := s.firstSeen[key]; ok {
		return t, nil
	}
	t := dbTime(now)
	for _, a := range s.arts {
		if a.Repo == repo && a.Coordinates == c && a.CreatedAt.Before(t) {
			t = dbTime(a.CreatedAt)
		}
	}
	if record {
		s.firstSeen[key] = t
	}
	return t, nil
}
