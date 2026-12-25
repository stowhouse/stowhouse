package testutil

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// lfsLocks are the Git LFS locks, by ascending ID.
type lfsLocks struct {
	mu    sync.Mutex
	last  int64
	locks []meta.LFSLock
}

// CreateLFSLock implements meta.LFSLocks.
func (s *Store) CreateLFSLock(_ context.Context, l meta.LFSLock) (meta.LFSLock, error) {
	if err := l.Validate(); err != nil {
		return meta.LFSLock{}, err
	}
	s.lfs.mu.Lock()
	defer s.lfs.mu.Unlock()
	for _, o := range s.lfs.locks {
		if o.Repo == l.Repo && o.Project == l.Project && o.Path == l.Path {
			return o, fmt.Errorf("lock %q of %s/%s: locked by %s: %w", l.Path, l.Repo, l.Project, o.Owner, meta.ErrConflict)
		}
	}
	s.lfs.last++
	l.ID, l.LockedAt = s.lfs.last, dbTime(l.LockedAt)
	s.lfs.locks = append(s.lfs.locks, l)
	return l, nil
}

// ListLFSLocks implements meta.LFSLocks.
func (s *Store) ListLFSLocks(_ context.Context, f meta.LFSLockFilter) ([]meta.LFSLock, error) {
	limit := f.Limit
	if limit < 1 || limit > meta.MaxLFSLockPage {
		limit = meta.MaxLFSLockPage
	}
	s.lfs.mu.Lock()
	defer s.lfs.mu.Unlock()
	var out []meta.LFSLock
	for _, l := range s.lfs.locks {
		if l.Repo != f.Repo || l.Project != f.Project || l.ID <= f.After || f.Path != "" && l.Path != f.Path || f.ID > 0 && l.ID != f.ID {
			continue
		}
		if out = append(out, l); len(out) == limit {
			break
		}
	}
	return out, nil
}

// DeleteLFSLock implements meta.LFSLocks.
func (s *Store) DeleteLFSLock(_ context.Context, repo, project string, id int64, owner string) (meta.LFSLock, error) {
	s.lfs.mu.Lock()
	defer s.lfs.mu.Unlock()
	i := slices.IndexFunc(s.lfs.locks, func(l meta.LFSLock) bool { return l.ID == id && l.Repo == repo && l.Project == project })
	if i < 0 {
		return meta.LFSLock{}, fmt.Errorf("unlock %d of %s/%s: %w", id, repo, project, meta.ErrNotFound)
	}
	l := s.lfs.locks[i]
	if owner != "" && l.Owner != owner {
		return l, fmt.Errorf("unlock %d of %s/%s: held by %s: %w", id, repo, project, l.Owner, meta.ErrConflict)
	}
	s.lfs.locks = slices.Delete(s.lfs.locks, i, i+1)
	return l, nil
}

// DeleteLFSLocks implements meta.LFSLocks.
func (s *Store) DeleteLFSLocks(_ context.Context, repo string) (int64, error) {
	s.lfs.mu.Lock()
	defer s.lfs.mu.Unlock()
	n := len(s.lfs.locks)
	s.lfs.locks = slices.DeleteFunc(s.lfs.locks, func(l meta.LFSLock) bool { return l.Repo == repo })
	return int64(n - len(s.lfs.locks)), nil
}
