package testutil

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// heldSBOM is an SBOM a repository holds the bytes of.
type heldSBOM struct {
	repo, path string
	sbom       meta.SBOM
}

// heldSBOMs returns each (repository, SBOM) pair of repos where the
// repository holds the bytes the SBOM describes, as ListRepositorySBOMs
// ties them.
func (s *Store) heldSBOMs(repos []meta.SBOMRepo) []heldSBOM {
	var out []heldSBOM
	rows := s.sbomRows()
	for _, r := range repos {
		switch r.Content {
		case meta.SBOMContentHosted, meta.SBOMContentCached, meta.SBOMContentOCI, meta.SBOMContentCachedOCI:
		default:
			continue
		}
		if r.Name == "" || !storableAll(r.Name, r.Ecosystem) {
			continue
		}
		files, _ := s.sbomContent(r)
		for _, x := range rows {
			if x.Coordinates.Ecosystem != r.Ecosystem {
				continue
			}
			if path, ok := heldPath(files[heldVersion{x.Coordinates.Name, x.Coordinates.Version}], x); ok {
				out = append(out, heldSBOM{repo: r.Name, path: path, sbom: x})
			}
		}
	}
	return out
}

// scanned returns the successful results of scanners by SBOM ID, with
// when each of their findings was first reported.
func (s *Store) scanned(scanners []string) map[int64][]scannedResult {
	sc := &s.scans
	sc.mu.Lock()
	defer sc.mu.Unlock()
	out := map[int64][]scannedResult{}
	for k, r := range sc.rows {
		if r.Scanned() && slices.Contains(scanners, k.scanner) {
			out[k.id] = append(out[k.id], scannedResult{withKnown(cloneResult(r), sc.known), slices.Clone(sc.detected[k])})
		}
	}
	return out
}

// withKnown sets when each finding of r was first known.
func withKnown(r meta.ScanResult, known map[string]time.Time) meta.ScanResult {
	for i := range r.Findings {
		r.Findings[i].KnownSince = knownSince(known, r.Findings[i].Identifiers())
	}
	return r
}

type scannedResult struct {
	meta.ScanResult
	detected []time.Time
}

// ListRepositoryFindings implements meta.ScanFindings.
func (s *Store) ListRepositoryFindings(_ context.Context, f meta.RepositoryFindingFilter) ([]meta.RepositoryFinding, error) {
	out := []meta.RepositoryFinding{}
	if f.Severity != "" && meta.SeverityRank(f.Severity) < 0 || !storableAll(f.Package, f.Version, f.Advisory) {
		return out, nil
	}
	results := s.scanned(f.Scanners)
	for _, h := range s.heldSBOMs(f.Repos) {
		if f.Package != "" && h.sbom.Coordinates.Name != f.Package || f.Version != "" && h.sbom.Coordinates.Version != f.Version {
			continue
		}
		for _, r := range results[h.sbom.ID] {
			for i, fd := range r.Findings {
				if f.Severity != "" && fd.Severity != f.Severity || f.Fixable && !fd.Fixable() || f.Advisory != "" && !fd.HasAdvisory(f.Advisory) {
					continue
				}
				out = append(out, meta.RepositoryFinding{Repo: h.repo, Path: h.path, SBOM: h.sbom, Scanner: r.Scanner,
					ScannerVersion: r.ScannerVersion, DBVersion: r.DBVersion, ScannedAt: r.ScannedAt, Ordinal: i + 1, Finding: fd,
					DetectedAt: r.detected[i]})
			}
		}
	}
	order := func(a, b *meta.RepositoryFindingCursor) int {
		return cmp.Or(cmp.Compare(meta.SeverityRank(b.Severity), meta.SeverityRank(a.Severity)), cmp.Compare(b.SBOMID, a.SBOMID),
			strings.Compare(a.Scanner, b.Scanner), cmp.Compare(a.Ordinal, b.Ordinal), strings.Compare(a.Repo, b.Repo))
	}
	slices.SortFunc(out, func(a, b meta.RepositoryFinding) int { return order(a.Cursor(), b.Cursor()) })
	if f.After != nil {
		out = slices.DeleteFunc(out, func(x meta.RepositoryFinding) bool { return order(x.Cursor(), f.After) <= 0 })
	}
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultFindingLimit
	}
	out = out[min(max(f.Offset, 0), meta.MaxFindingOffset, len(out)):]
	return out[:min(len(out), limit)], nil
}

// SummarizeFindings implements meta.ScanFindings.
func (s *Store) SummarizeFindings(_ context.Context, repos []meta.SBOMRepo, scanners []string) (meta.FindingSummary, error) {
	sum := meta.FindingSummary{}
	for _, name := range meta.SeveritiesDescending() {
		sum.Severities = append(sum.Severities, meta.SeverityCount{Severity: name})
	}
	results := s.scanned(scanners)
	seen, affected := map[int64]bool{}, map[string]bool{}
	for _, h := range s.heldSBOMs(repos) {
		rs := results[h.sbom.ID]
		for _, r := range rs {
			if len(r.Findings) > 0 {
				affected[h.repo] = true
			}
		}
		if seen[h.sbom.ID] {
			continue
		}
		seen[h.sbom.ID] = true
		sum.SBOMs++
		if len(scanners) > 0 && len(rs) == len(scanners) {
			sum.Scanned++
		}
		for _, r := range rs {
			for _, fd := range r.Findings {
				c := &sum.Severities[len(meta.Severities)-1-meta.SeverityRank(fd.Severity)]
				c.Findings++
				if fd.Fixable() {
					c.Fixable++
				}
			}
		}
	}
	sum.Repositories = len(affected)
	return sum, nil
}

// CountPromoteRefusals implements meta.ScanFindings.
func (s *Store) CountPromoteRefusals(_ context.Context, repos, rules []string, since time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for _, e := range s.audit {
		if e.Action == meta.ActionPromoteRefuse && !e.Time.Before(dbTime(since)) && e.Rule != "" &&
			slices.Contains(repos, e.Repo) && slices.Contains(rules, e.Rule) {
			n++
		}
	}
	return n, nil
}

// RequestRescan implements meta.ScanFindings.
func (s *Store) RequestRescan(_ context.Context, actor string, at time.Time) (meta.Rescan, bool, error) {
	if at.IsZero() || !storableAll(actor) {
		return meta.Rescan{}, false, fmt.Errorf("%w: rescan request needs a time and a storable actor", meta.ErrInvalid)
	}
	sc := &s.scans
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if sc.rescan.Pending() {
		return sc.rescan, false, nil
	}
	at = dbTime(at)
	if !sc.rescan.FinishedAt.IsZero() && !at.After(sc.rescan.FinishedAt) {
		at = sc.rescan.FinishedAt.Add(time.Microsecond)
	}
	sc.rescan.RequestedAt, sc.rescan.RequestedBy = at, actor
	return sc.rescan, true, nil
}

// RescanState implements meta.ScanFindings.
func (s *Store) RescanState(context.Context) (meta.Rescan, error) {
	sc := &s.scans
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.rescan, nil
}

// FinishRescan implements meta.ScanFindings.
func (s *Store) FinishRescan(_ context.Context, requestedAt, at time.Time) error {
	sc := &s.scans
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if sc.rescan.RequestedAt.IsZero() || !sc.rescan.RequestedAt.Equal(dbTime(requestedAt)) {
		return nil
	}
	at = dbTime(at)
	if at.Before(sc.rescan.RequestedAt) {
		at = sc.rescan.RequestedAt
	}
	sc.rescan.FinishedAt = at
	return nil
}
