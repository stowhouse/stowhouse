package testutil

import (
	"context"
	"fmt"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// PathDate implements meta.PathDates as Postgres does: the first record
// of a content is kept, and no two contents of a path hold one second.
func (s *MemStore) PathDate(_ context.Context, repo, path string, d blob.Digest, candidate time.Time) (time.Time, error) {
	if err := meta.ValidatePathDate(repo, path, d, candidate); err != nil {
		return time.Time{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := repo + "\x00" + path
	held := s.pathDates[key]
	if held == nil {
		held = map[time.Time]blob.Digest{}
		s.pathDates[key] = held
	}
	for t, got := range held {
		if got == d {
			return t, nil
		}
	}
	sec := candidate.UTC().Truncate(time.Second)
	for range 64 {
		if _, taken := held[sec]; !taken {
			held[sec] = d
			return sec, nil
		}
		sec = sec.Add(time.Second)
	}
	return time.Time{}, fmt.Errorf("%w: path date of %s in %s: no free second", meta.ErrInvalid, path, repo)
}

// ClosePathSecond marks the second of t at path in repo as held by no
// content, as migration 0034 does for a second two contents shared.
func (s *MemStore) ClosePathSecond(repo, path string, t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := repo + "\x00" + path
	if s.pathDates[key] == nil {
		s.pathDates[key] = map[time.Time]blob.Digest{}
	}
	s.pathDates[key][t.UTC().Truncate(time.Second)] = blob.Digest{}
}

// RemoveArtifact removes the artifact index entry of k, as retention or
// an administrator's delete does, and reports whether there was one.
func (s *MemStore) RemoveArtifact(k meta.ArtifactKey) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.arts[artKey(k)]
	delete(s.arts, artKey(k))
	return ok
}
