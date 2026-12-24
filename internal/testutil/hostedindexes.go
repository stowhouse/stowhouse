package testutil

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// hostedIndexes is the in-memory meta.HostedIndexes of Store, with
// Postgres' semantics, so that handlers sharing one Store share their
// generated indexes like replicas sharing a database.
type hostedIndexes struct {
	mu   sync.Mutex
	rows map[string]meta.HostedIndex // by hostedKey(repo, path)
}

// TouchHostedIndexes implements meta.HostedIndexes.
func (s *Store) TouchHostedIndexes(_ context.Context, t meta.HostedIndexTouch) ([]string, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	repo, paths, at := t.Repo, t.Paths, t.At
	h := &s.indexes
	h.mu.Lock()
	defer h.mu.Unlock()
	at = at.UTC().Truncate(time.Microsecond)
	current := map[string]bool{}
	var missing []string
	for _, p := range paths {
		if current[p] {
			continue
		}
		current[p] = true
		x, ok := h.rows[hostedKey(repo, p)]
		if !ok {
			missing = append(missing, p)
			continue
		}
		if at.After(x.CurrentAt) {
			x.CurrentAt = at
			h.rows[hostedKey(repo, p)] = x
		}
	}
	var others []meta.HostedIndex
	for k, x := range h.rows {
		switch {
		case x.Repo != repo || current[x.Path] || !strings.HasPrefix(x.Path, t.Prefix):
		case x.CurrentAt.Before(t.Expired):
			delete(h.rows, k)
		default:
			others = append(others, x)
		}
	}
	slices.SortFunc(others, func(a, b meta.HostedIndex) int {
		return cmp.Or(b.CurrentAt.Compare(a.CurrentAt), cmp.Compare(a.Path, b.Path))
	})
	var total int64
	for _, x := range others {
		if total += int64(len(x.Body)); total > t.KeepBytes {
			delete(h.rows, hostedKey(repo, x.Path))
		}
	}
	return missing, nil
}

// PutHostedIndex implements meta.HostedIndexes.
func (s *Store) PutHostedIndex(_ context.Context, x meta.HostedIndex) error {
	if err := x.Validate(); err != nil {
		return err
	}
	h := &s.indexes
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.rows == nil {
		h.rows = map[string]meta.HostedIndex{}
	}
	x.Body, x.CurrentAt = bytes.Clone(x.Body), x.CurrentAt.UTC().Truncate(time.Microsecond)
	if x.Body == nil {
		x.Body = []byte{}
	}
	if old, ok := h.rows[hostedKey(x.Repo, x.Path)]; ok && old.CurrentAt.After(x.CurrentAt) {
		x.CurrentAt = old.CurrentAt
	}
	h.rows[hostedKey(x.Repo, x.Path)] = x
	return nil
}

// GetHostedIndex implements meta.HostedIndexes.
func (s *Store) GetHostedIndex(_ context.Context, repo, path string) (meta.HostedIndex, error) {
	h := &s.indexes
	h.mu.Lock()
	defer h.mu.Unlock()
	x, ok := h.rows[hostedKey(repo, path)]
	if !ok {
		return meta.HostedIndex{}, fmt.Errorf("hosted index %s in %s: %w", path, repo, meta.ErrNotFound)
	}
	x.Body = bytes.Clone(x.Body)
	return x, nil
}
