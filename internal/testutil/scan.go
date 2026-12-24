package testutil

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// scans is the in-memory meta.Scans of Store, held to the documented
// semantics by meta's scan conformance tests.
type scans struct {
	mu         sync.Mutex
	generation int64
	rows       map[scanKey]meta.ScanResult
	// detected is, per result, when each of its findings was first
	// reported (meta.RepositoryFinding.DetectedAt), parallel to Findings.
	detected map[scanKey][]time.Time
	rescan   meta.Rescan
	// known is when each advisory identifier, in lower case, was first
	// reported by any scan.
	known map[string]time.Time
}

type scanKey struct {
	id      int64
	scanner string
}

func cloneFindings(fs []meta.ScanFinding) []meta.ScanFinding {
	out := make([]meta.ScanFinding, len(fs))
	for i, f := range fs {
		f.Aliases, f.FixedVersions = cloneOrNil(f.Aliases), cloneOrNil(f.FixedVersions)
		out[i] = f
	}
	return out
}

// cloneOrNil copies ss, reading an empty list back as nil, as the JSON
// Postgres stores does.
func cloneOrNil(ss []string) []string {
	if len(ss) == 0 {
		return nil
	}
	return slices.Clone(ss)
}

func cloneResult(r meta.ScanResult) meta.ScanResult {
	r.Findings = cloneFindings(r.Findings)
	return r
}

// sbomExists reports whether the SBOM with ID id is stored.
func (s *Store) sbomExists(id int64) bool {
	r := &s.sboms
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.components[id]
	return ok
}

// PutScanResult implements meta.Scans.
func (s *Store) PutScanResult(_ context.Context, r meta.ScanResult) (meta.ScanResult, error) {
	if _, err := r.Validate(); err != nil {
		return meta.ScanResult{}, err
	}
	if !s.sbomExists(r.SBOMID) {
		return meta.ScanResult{}, fmt.Errorf("sbom %d: %w", r.SBOMID, meta.ErrNotFound)
	}
	sc := &s.scans
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if sc.rows == nil {
		sc.rows = map[scanKey]meta.ScanResult{}
	}
	k := scanKey{r.SBOMID, r.Scanner}
	old, ok := sc.rows[k]
	r.Findings = cloneFindings(r.Findings)
	r.ScannedAt = dbTime(r.ScannedAt)
	r.AttemptedAt, r.AttemptDBVersion, r.Error, r.Failures = r.ScannedAt, r.DBVersion, "", 0
	if r.DBVersion == "" {
		r.AttemptDBVersion = old.AttemptDBVersion
	}
	if ok && old.Scanned() && reflect.DeepEqual(old.Findings, r.Findings) {
		r.Generation = old.Generation
	} else {
		sc.generation++
		r.Generation = sc.generation
		// As the scan_findings trigger does: a finding the result already
		// held keeps its time, a new one takes the scan's.
		type ident struct{ id, pkg, version, purl string }
		was := map[ident]time.Time{}
		for i, f := range old.Findings {
			id := ident{f.ID, f.Package, f.Version, f.PURL}
			if t, ok := was[id]; !ok || sc.detected[k][i].Before(t) {
				was[id] = sc.detected[k][i]
			}
		}
		det := make([]time.Time, len(r.Findings))
		for i, f := range r.Findings {
			det[i] = r.ScannedAt
			if t, ok := was[ident{f.ID, f.Package, f.Version, f.PURL}]; ok {
				det[i] = t
			}
		}
		if sc.detected == nil {
			sc.detected = map[scanKey][]time.Time{}
		}
		sc.detected[k] = det
		if sc.known == nil {
			sc.known = map[string]time.Time{}
		}
		for i, f := range r.Findings {
			noteAdvisories(sc.known, f.Identifiers(), det[i])
		}
	}
	sc.rows[k] = r
	return cloneResult(r), nil
}

// RecordScanFailure implements meta.Scans.
func (s *Store) RecordScanFailure(_ context.Context, f meta.ScanFailure) error {
	if err := f.Validate(); err != nil {
		return err
	}
	if !s.sbomExists(f.SBOMID) {
		return fmt.Errorf("sbom %d: %w", f.SBOMID, meta.ErrNotFound)
	}
	sc := &s.scans
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if sc.rows == nil {
		sc.rows = map[scanKey]meta.ScanResult{}
	}
	k := scanKey{f.SBOMID, f.Scanner}
	r, ok := sc.rows[k]
	if !ok {
		r = meta.ScanResult{SBOMID: f.SBOMID, Scanner: f.Scanner, Driver: f.Driver, Findings: []meta.ScanFinding{}}
	}
	r.AttemptedAt, r.Error = dbTime(f.At), f.Error
	if f.DBVersion != "" {
		r.AttemptDBVersion = f.DBVersion
	}
	r.Failures++
	sc.rows[k] = r
	return nil
}

// ListScanResults implements meta.Scans.
func (s *Store) ListScanResults(_ context.Context, ids []int64) ([]meta.ScanResult, error) {
	sc := &s.scans
	sc.mu.Lock()
	defer sc.mu.Unlock()
	out := []meta.ScanResult{}
	for k, r := range sc.rows {
		// A removed SBOM's results go with it, as Postgres cascades.
		if slices.Contains(ids, k.id) && s.sbomExists(k.id) {
			out = append(out, cloneResult(r))
		}
	}
	slices.SortFunc(out, func(a, b meta.ScanResult) int {
		if a.SBOMID != b.SBOMID {
			return int(a.SBOMID - b.SBOMID)
		}
		if a.Scanner < b.Scanner {
			return -1
		}
		if a.Scanner > b.Scanner {
			return 1
		}
		return 0
	})
	return out, nil
}

// ScanQueue implements meta.Scans.
func (s *Store) ScanQueue(_ context.Context, q meta.ScanQueueQuery) ([]meta.SBOM, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = meta.DefaultScanQueueLimit
	}
	sc := &s.scans
	sc.mu.Lock()
	rows := map[int64]meta.ScanResult{}
	for k, r := range sc.rows {
		if k.scanner == q.Scanner {
			rows[k.id] = r
		}
	}
	sc.mu.Unlock()
	stale := dbTime(q.StaleBefore)
	return s.listSBOMs(limit, func(x meta.SBOM) bool {
		if x.ID <= q.AfterID {
			return false
		}
		r, ok := rows[x.ID]
		if q.Unscanned {
			return !ok
		}
		if !ok {
			return false
		}
		if !r.Scanned() && q.RetryBase > 0 {
			wait := q.Now.Sub(q.StaleBefore)
			if b := q.RetryBase << min(max(r.Failures-1, 0), 40); b > 0 && b < wait {
				wait = b
			}
			return r.AttemptedAt.Before(dbTime(q.Now).Add(-wait))
		}
		return (q.DBVersion != "" && r.AttemptDBVersion != q.DBVersion) || r.AttemptedAt.Before(stale)
	}), nil
}

// bump moves the scan generation, as Postgres's trigger does when a
// result goes with its SBOM, and as PutSBOM does.
func (sc *scans) bump() {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	sc.generation++
}

// ScanAdvisoriesKnownSince implements meta.Scans.
func (s *Store) ScanAdvisoriesKnownSince(_ context.Context, ids []string) (map[string]time.Time, error) {
	sc := &s.scans
	sc.mu.Lock()
	defer sc.mu.Unlock()
	out := map[string]time.Time{}
	for _, id := range ids {
		if t := knownSince(sc.known, []string{id}); !t.IsZero() {
			out[strings.ToLower(id)] = t
		}
	}
	return out, nil
}

// ScanGeneration implements meta.Scans.
func (s *Store) ScanGeneration(context.Context) (int64, error) {
	sc := &s.scans
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.generation, nil
}
