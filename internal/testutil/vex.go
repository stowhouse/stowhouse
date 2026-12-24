package testutil

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// vexDocuments is the in-memory meta.VEXDocuments of Store, held to the
// documented semantics by meta's conformance tests.
type vexDocuments struct {
	mu     sync.Mutex
	nextID int64
	rows   []meta.VEXDocument
}

func cloneVEX(d meta.VEXDocument) meta.VEXDocument {
	d.Statements = slices.Clone(d.Statements)
	for i, st := range d.Statements {
		st.Aliases, st.Components = slices.Clone(st.Aliases), slices.Clone(st.Components)
		d.Statements[i] = st
	}
	return d
}

// PutVEX implements meta.VEXDocuments.
func (s *Store) PutVEX(_ context.Context, d meta.VEXDocument) (meta.VEXDocument, bool, error) {
	if err := d.Validate(); err != nil {
		return meta.VEXDocument{}, false, err
	}
	v := &s.vex
	v.mu.Lock()
	defer v.mu.Unlock()
	same := func(x meta.VEXDocument) bool {
		return x.Coordinates == d.Coordinates && x.ArtifactDigest == d.ArtifactDigest && x.CreatedBy == d.CreatedBy
	}
	n := 0
	for i := len(v.rows) - 1; i >= 0; i-- { // Appended in ID order.
		x := v.rows[i]
		if !same(x) {
			continue
		}
		if n == 0 && x.DocumentDigest == d.DocumentDigest && x.Source == d.Source && x.Personal == d.Personal {
			return cloneVEX(x), false, nil
		}
		n++
	}
	if d.Source == meta.VEXSourceUpload {
		v.rows = slices.DeleteFunc(v.rows, func(x meta.VEXDocument) bool { return same(x) && x.Source == d.Source })
	} else {
		n = 0
		for i := len(v.rows) - 1; i >= 0; i-- {
			if x := v.rows[i]; !same(x) || x.Source != d.Source {
				continue
			}
			if n++; n >= meta.MaxVEXReferrers {
				v.rows = slices.Delete(v.rows, i, i+1)
			}
		}
	}
	v.nextID++
	d = cloneVEX(d)
	d.ID, d.CreatedAt = v.nextID, dbTime(d.CreatedAt)
	v.rows = append(v.rows, d)
	s.scans.bump()
	return cloneVEX(d), true, nil
}

// ListVEX implements meta.VEXDocuments.
func (s *Store) ListVEX(_ context.Context, f meta.VEXFilter) ([]meta.VEXDocument, error) {
	v := &s.vex
	v.mu.Lock()
	defer v.mu.Unlock()
	out := []meta.VEXDocument{}
	for i := len(v.rows) - 1; i >= 0; i-- {
		x := v.rows[i]
		if x.Coordinates != f.Coordinates || !f.ArtifactDigest.IsZero() && x.ArtifactDigest != f.ArtifactDigest ||
			f.CreatedBy != nil && !x.CountsFor(f.CreatedBy) || f.CreatedBy == nil && len(out) == meta.MaxVEXListed {
			continue
		}
		out = append(out, cloneVEX(x))
	}
	return out, nil
}

// deleteOlder is that of sboms.
func (v *vexDocuments) deleteOlder(c coord.Coordinates, before time.Time) int64 {
	v.mu.Lock()
	defer v.mu.Unlock()
	n := len(v.rows)
	v.rows = slices.DeleteFunc(v.rows, func(x meta.VEXDocument) bool { return x.Coordinates == c && x.CreatedAt.Before(before) })
	return int64(n - len(v.rows))
}
