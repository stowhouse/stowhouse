package testutil

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// heldNames is the in-memory meta.HeldNames of Store, with the documented
// semantics, so that Servers sharing one Store see one another's holds and
// decisions like replicas sharing a database.
type heldNames struct {
	mu    sync.Mutex
	gen   int64
	names []meta.HeldName // by ID; ID = index+1
}

// RecordHeldName implements meta.HeldNames.
func (s *Store) RecordHeldName(_ context.Context, r meta.HeldNameRecord) error {
	if err := meta.ValidateHeldNameRecord(r); err != nil {
		return err
	}
	h := &s.held
	h.mu.Lock()
	defer h.mu.Unlock()
	at := dbTime(r.Time)
	for i := range h.names {
		n := &h.names[i]
		if n.Rule == r.Rule && n.Ecosystem == r.Ecosystem && n.Name == r.Name {
			n.Repo, n.SimilarTo, n.Reason = r.Repo, r.SimilarTo, r.Reason
			if at.After(n.LastHeldAt) {
				n.LastHeldAt = at
			}
			return nil
		}
	}
	h.names = append(h.names, meta.HeldName{
		ID: int64(len(h.names) + 1), Rule: r.Rule, Ecosystem: r.Ecosystem, Name: r.Name, Repo: r.Repo,
		SimilarTo: r.SimilarTo, Reason: r.Reason, FirstHeldAt: at, LastHeldAt: at,
	})
	return nil
}

// ListHeldNames implements meta.HeldNames.
func (s *Store) ListHeldNames(_ context.Context, f meta.HeldNameFilter) ([]meta.HeldName, error) {
	out := []meta.HeldName{}
	if !storableAll(f.Rule, f.Decision) {
		return out, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultHeldNameLimit
	}
	h := &s.held
	h.mu.Lock()
	defer h.mu.Unlock()
	names := slices.Clone(h.names)
	if !f.Oldest {
		slices.Reverse(names)
	}
	for _, n := range names {
		if n.ID <= f.AfterID {
			continue
		}
		if (!f.All && n.Decision != f.Decision) || (f.Rule != "" && n.Rule != f.Rule) || (f.BeforeID != 0 && n.ID >= f.BeforeID) {
			continue
		}
		out = append(out, n)
		if len(out) == limit {
			break
		}
	}
	return out, nil
}

// GetHeldName implements meta.HeldNames.
func (s *Store) GetHeldName(_ context.Context, id int64) (meta.HeldName, error) {
	h := &s.held
	h.mu.Lock()
	defer h.mu.Unlock()
	if id <= 0 || id > int64(len(h.names)) {
		return meta.HeldName{}, fmt.Errorf("testutil: held name %d: %w", id, meta.ErrNotFound)
	}
	return h.names[id-1], nil
}

// DecideHeldName implements meta.HeldNames.
func (s *Store) DecideHeldName(_ context.Context, d meta.HeldNameDecision) (meta.HeldName, bool, error) {
	if err := meta.ValidateHeldNameDecision(d); err != nil {
		return meta.HeldName{}, false, err
	}
	h := &s.held
	h.mu.Lock()
	defer h.mu.Unlock()
	if d.ID <= 0 || d.ID > int64(len(h.names)) {
		return meta.HeldName{}, false, fmt.Errorf("testutil: decide held name %d: %w", d.ID, meta.ErrNotFound)
	}
	n := &h.names[d.ID-1]
	if n.Decision == d.Decision && n.Note == d.Note {
		return *n, false, nil
	}
	h.gen++
	n.Decision, n.DecidedBy, n.DecidedAt, n.Note, n.Version = d.Decision, d.Actor, dbTime(d.Time), d.Note, h.gen
	return *n, true, nil
}

// ListHeldNameDecisions implements meta.HeldNames.
func (s *Store) ListHeldNameDecisions(context.Context) ([]meta.HeldName, int64, error) {
	h := &s.held
	h.mu.Lock()
	defer h.mu.Unlock()
	out := []meta.HeldName{}
	for _, n := range h.names {
		if n.Decision != meta.HeldPending {
			out = append(out, n)
		}
	}
	return out, h.gen, nil
}

// HeldNameGeneration implements meta.HeldNames.
func (s *Store) HeldNameGeneration(context.Context) (int64, error) {
	h := &s.held
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.gen, nil
}
