package testutil

import (
	"cmp"
	"context"
	"slices"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// inspections is the in-memory meta.Inspections of Store, held to the
// documented semantics by meta's inspection conformance tests.
type inspections struct {
	mu   sync.Mutex
	rows map[inspectionKey]meta.Inspection
}

type inspectionKey struct {
	c coord.Coordinates
	d blob.Digest
}

func (r *inspections) deleteOlder(c coord.Coordinates, before time.Time) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	var n int64
	for k, i := range r.rows {
		if k.c == c && i.InspectedAt.Before(before) {
			delete(r.rows, k)
			n++
		}
	}
	return n
}

// InspectionQueue implements meta.Inspections.
func (s *Store) InspectionQueue(_ context.Context, q meta.InspectionQueueQuery) ([]meta.InspectionTarget, error) {
	out := []meta.InspectionTarget{}
	seen := map[inspectionKey]bool{}
	repos := slices.Clone(q.Repos)
	slices.SortFunc(repos, func(a, b meta.SBOMRepo) int { return cmp.Compare(a.Name, b.Name) })
	for _, r := range repos {
		if !meta.InspectedContent(r.Content) || r.Name == "" || !storableAll(r.Name, r.Ecosystem) {
			continue
		}
		files, counted := s.sbomContent(r)
		for v, fs := range files {
			if r.Content == meta.SBOMContentOCI && !counted[v] {
				continue
			}
			for _, f := range fs {
				k := inspectionKey{coord.Coordinates{Ecosystem: r.Ecosystem, Name: v.name, Version: v.version}, f.digest}
				if seen[k] {
					continue
				}
				seen[k] = true
				s.inspect.mu.Lock()
				prev, ok := s.inspect.rows[k]
				s.inspect.mu.Unlock()
				var p *meta.Inspection
				if ok {
					p = &prev
				}
				if !meta.InspectionDue(p, q) {
					continue
				}
				path := f.path
				if r.Content != meta.SBOMContentHosted {
					path = ""
				}
				out = append(out, meta.InspectionTarget{Repo: r.Name, Content: r.Content, Coordinates: k.c, Path: path, Digest: f.digest})
			}
		}
	}
	slices.SortFunc(out, func(a, b meta.InspectionTarget) int {
		return cmp.Or(cmp.Compare(a.Coordinates.String(), b.Coordinates.String()), cmp.Compare(a.Digest.String(), b.Digest.String()))
	})
	limit := q.Limit
	if limit <= 0 {
		limit = meta.DefaultInspectionQueueLimit
	}
	return out[:min(len(out), limit)], nil
}

// PutInspection implements meta.Inspections.
func (s *Store) PutInspection(_ context.Context, i meta.Inspection) error {
	if err := i.Validate(); err != nil {
		return err
	}
	r := &s.inspect
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.rows == nil {
		r.rows = map[inspectionKey]meta.Inspection{}
	}
	k := inspectionKey{i.Coordinates, i.ArtifactDigest}
	prev := r.rows[k]
	switch {
	case i.State != meta.InspectionFailed:
		i.Attempts = 0
	case prev.State == meta.InspectionFailed:
		i.Attempts = prev.Attempts + 1
	default:
		i.Attempts = 1
	}
	i.InspectedAt = dbTime(i.InspectedAt)
	r.rows[k] = i
	return nil
}

// ListInspections implements meta.Inspections.
func (s *Store) ListInspections(_ context.Context, f meta.InspectionFilter) ([]meta.Inspection, error) {
	r := &s.inspect
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []meta.Inspection{}
	for _, i := range r.rows {
		if f.State == "" || i.State == f.State {
			out = append(out, i)
		}
	}
	slices.SortFunc(out, func(a, b meta.Inspection) int {
		return cmp.Or(b.InspectedAt.Compare(a.InspectedAt), cmp.Compare(a.Coordinates.String(), b.Coordinates.String()))
	})
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultInspectionLimit
	}
	return out[:min(len(out), limit)], nil
}

// CountInspections implements meta.Inspections.
func (s *Store) CountInspections(context.Context) (map[string]int64, error) {
	r := &s.inspect
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]int64{}
	for _, i := range r.rows {
		out[i.State]++
	}
	return out, nil
}

// DeleteGeneratedSBOMs implements meta.Inspections.
func (s *Store) DeleteGeneratedSBOMs(_ context.Context, c coord.Coordinates, artifact, keep blob.Digest) (int64, error) {
	b := &s.sboms
	b.mu.Lock()
	var ids []int64
	b.rows = slices.DeleteFunc(b.rows, func(r meta.SBOM) bool {
		if r.Coordinates == c && r.ArtifactDigest == artifact && r.Source == meta.SBOMSourceGenerated && r.DocumentDigest != keep {
			delete(b.components, r.ID)
			ids = append(ids, r.ID)
			return true
		}
		return false
	})
	b.mu.Unlock()
	if len(ids) == 0 {
		return 0, nil
	}
	sc := &s.scans
	sc.mu.Lock()
	for k := range sc.rows {
		if slices.Contains(ids, k.id) {
			delete(sc.rows, k)
			delete(sc.detected, k)
		}
	}
	sc.mu.Unlock()
	s.scans.bump()
	return int64(len(ids)), nil
}
