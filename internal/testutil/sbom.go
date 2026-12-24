package testutil

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// sboms is the in-memory meta.SBOMs of Store, with the documented
// semantics (one row per coordinates, artifact digest and document digest;
// a repeated put returns the stored row, taking the source of a trusted one;
// at most SBOM.PerVersionCap per version), held to them by meta's SBOM conformance tests.
type sboms struct {
	mu         sync.Mutex
	nextID     int64
	rows       []meta.SBOM
	components map[int64][]meta.SBOMComponent
}

// cloneComponents copies components, reading an empty licence list back
// as nil, as Postgres does.
func cloneComponents(cs []meta.SBOMComponent) []meta.SBOMComponent {
	out := make([]meta.SBOMComponent, len(cs))
	for i, c := range cs {
		c.Licences = slices.Clone(c.Licences)
		if len(c.Licences) == 0 {
			c.Licences = nil
		}
		out[i] = c
	}
	return out
}

// PutSBOM implements meta.SBOMs.
func (s *Store) PutSBOM(_ context.Context, sb meta.SBOM, components []meta.SBOMComponent) (meta.SBOM, bool, error) {
	if err := sb.Validate(components); err != nil {
		return meta.SBOM{}, false, err
	}
	release, err := s.guardRefs(meta.BlobRef{Digest: sb.DocumentDigest, Pin: sb.Pin})
	if err != nil {
		return meta.SBOM{}, false, fmt.Errorf("sbom for %s: %w", sb.Coordinates, err)
	}
	defer release()
	sb.Pin = 0
	r := &s.sboms
	r.mu.Lock()
	defer r.mu.Unlock()
	n, taken := 0, -1
	for i, x := range r.rows {
		if x.Coordinates != sb.Coordinates {
			continue
		}
		if x.ArtifactDigest == sb.ArtifactDigest && x.DocumentDigest == sb.DocumentDigest {
			if !sb.Trusted() || x.Trusted() {
				return x, false, nil
			}
			taken = i
			continue
		}
		if x.Trusted() == sb.Trusted() {
			n++
		}
	}
	if n >= sb.PerVersionCap() {
		return meta.SBOM{}, false, fmt.Errorf("sbom for %s: the version already has %d SBOMs: %w",
			sb.Coordinates, sb.PerVersionCap(), meta.ErrInvalid)
	}
	if taken >= 0 {
		x := &r.rows[taken]
		x.Source, x.CreatedAt, x.CreatedBy = sb.Source, dbTime(sb.CreatedAt), sb.CreatedBy
		s.scans.bump()
		return *x, true, nil
	}
	r.nextID++
	sb.ID, sb.CreatedAt = r.nextID, dbTime(sb.CreatedAt)
	r.rows = append(r.rows, sb)
	if r.components == nil {
		r.components = map[int64][]meta.SBOMComponent{}
	}
	r.components[sb.ID] = cloneComponents(components)
	return sb, true, nil
}

func (s *Store) listSBOMs(limit int, match func(meta.SBOM) bool) []meta.SBOM {
	r := &s.sboms
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []meta.SBOM{}
	for _, x := range r.rows { // Appended in ID order.
		if len(out) == limit {
			break
		}
		if match(x) {
			out = append(out, x)
		}
	}
	return out
}

// ListSBOMs implements meta.SBOMs.
func (s *Store) ListSBOMs(_ context.Context, f meta.SBOMFilter) ([]meta.SBOM, error) {
	c := f.Coordinates
	if valid := c.Validate() == nil; !valid || !storableAll(c.String()) {
		return []meta.SBOM{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultSBOMLimit
	}
	return s.listSBOMs(limit, func(x meta.SBOM) bool {
		return x.Coordinates.Ecosystem == c.Ecosystem && x.Coordinates.Name == c.Name &&
			(c.Version == "" || x.Coordinates.Version == c.Version) &&
			(f.ArtifactDigest.IsZero() || x.ArtifactDigest == f.ArtifactDigest)
	}), nil
}

// ListSBOMsByDigest implements meta.SBOMs.
func (s *Store) ListSBOMsByDigest(_ context.Context, d blob.Digest) ([]meta.SBOM, error) {
	return s.listSBOMs(-1, func(x meta.SBOM) bool { return x.ArtifactDigest == d }), nil
}

// ListSBOMComponents implements meta.SBOMs.
func (s *Store) ListSBOMComponents(_ context.Context, id int64) ([]meta.SBOMComponent, error) {
	r := &s.sboms
	r.mu.Lock()
	defer r.mu.Unlock()
	cs, ok := r.components[id]
	if !ok {
		return nil, fmt.Errorf("sbom %d: %w", id, meta.ErrNotFound)
	}
	return cloneComponents(cs), nil
}

// deleteOlder removes c's SBOMs stored before before, with their
// components, and returns how many it removed (the orphaned facts sweep).
func (b *sboms) deleteOlder(c coord.Coordinates, before time.Time) int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(b.rows)
	b.rows = slices.DeleteFunc(b.rows, func(r meta.SBOM) bool {
		if r.Coordinates == c && r.CreatedAt.Before(before) {
			delete(b.components, r.ID)
			return true
		}
		return false
	})
	return int64(n - len(b.rows))
}
