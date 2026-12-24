package testutil

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/osv"
)

// vulnerabilities is MemStore's half of meta.Vulnerabilities, guarded by
// MemStore.mu.
type vulnerabilities struct {
	records map[string][]meta.VulnerabilityRecord
	feeds   map[string]meta.FeedState
	// known is when each advisory identifier, in lower case, was first
	// stored.
	known map[string]time.Time
	// lookups counts VulnerabilitiesFor calls.
	lookups int
}

// VulnerabilityLookups returns how often VulnerabilitiesFor was called.
func (s *MemStore) VulnerabilityLookups() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.vulns.lookups
}

// ReplaceVulnerabilities implements the meta method of that name.
func (s *MemStore) ReplaceVulnerabilities(_ context.Context, eco string, recs []meta.VulnerabilityRecord, st meta.FeedState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.vulns.records == nil {
		s.vulns.records, s.vulns.feeds = map[string][]meta.VulnerabilityRecord{}, map[string]meta.FeedState{}
	}
	if s.vulns.known == nil {
		s.vulns.known = map[string]time.Time{}
	}
	at := st.LastSuccess
	if at.IsZero() {
		at = time.Now()
	}
	for _, r := range recs {
		noteAdvisories(s.vulns.known, append([]string{r.ID}, r.Aliases...), dbTime(at))
	}
	s.vulns.records[eco] = slices.Clone(recs)
	st.Records = len(recs)
	s.vulns.feeds[eco] = st
	return nil
}

// VulnerableNames implements the meta method of that name.
func (s *MemStore) VulnerableNames(_ context.Context, eco string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := map[string]bool{}
	for _, r := range s.vulns.records[eco] {
		names[r.Name] = true
	}
	return slices.Collect(maps.Keys(names)), nil
}

// VulnerabilitiesFor implements the meta method of that name.
func (s *MemStore) VulnerabilitiesFor(_ context.Context, eco, name string) ([]meta.VulnerabilityRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vulns.lookups++
	out := []meta.VulnerabilityRecord{}
	for _, r := range s.vulns.records[eco] {
		if r.Name == name {
			r.KnownSince = knownSince(s.vulns.known, append([]string{r.ID}, r.Aliases...))
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b meta.VulnerabilityRecord) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

// GetVulnerabilityFeed implements the meta method of that name.
func (s *MemStore) GetVulnerabilityFeed(_ context.Context, eco string) (meta.FeedState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.vulns.feeds[eco]
	if !ok {
		return meta.FeedState{}, fmt.Errorf("vulnerability feed: %w", meta.ErrNotFound)
	}
	return st, nil
}

// PutVulnerabilityFeed implements the meta method of that name.
func (s *MemStore) PutVulnerabilityFeed(_ context.Context, st meta.FeedState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.vulns.feeds == nil {
		s.vulns.records, s.vulns.feeds = map[string][]meta.VulnerabilityRecord{}, map[string]meta.FeedState{}
	}
	st.Records = s.vulns.feeds[st.Ecosystem].Records
	s.vulns.feeds[st.Ecosystem] = st
	return nil
}

// ListAdvisedCachedVersions implements the meta method of that name.
func (s *MemStore) ListAdvisedCachedVersions(_ context.Context, f meta.AdvisedVersionFilter) ([]meta.CachedVersion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := map[string]meta.CachedVersion{}
	for _, a := range s.arts {
		i := slices.IndexFunc(f.Repos, func(r meta.AdvisedRepo) bool { return r.Name == a.Repo })
		if i < 0 || a.Coordinates.Version == "" || f.Package != "" && f.Package != a.Coordinates.Name ||
			f.Version != "" && f.Version != a.Coordinates.Version {
			continue
		}
		eco := f.Repos[i].OSVEcosystem
		named, severity, advisory := false, f.Severity == "", f.Advisory == ""
		for _, r := range s.vulns.records[eco] {
			if r.Name != osv.NormalizeName(eco, a.Coordinates.Name) {
				continue
			}
			named = true
			severity = severity || r.Severity == f.Severity
			advisory = advisory || slices.ContainsFunc(append([]string{r.ID}, r.Aliases...), func(id string) bool { return strings.EqualFold(id, f.Advisory) })
		}
		if !named || !severity || !advisory {
			continue
		}
		k := a.Repo + "\x00" + a.Coordinates.Name + "\x00" + a.Coordinates.Version
		if v, ok := found[k]; !ok || a.CreatedAt.Before(v.CachedAt) {
			found[k] = meta.CachedVersion{Repo: a.Repo, Coordinates: a.Coordinates, CachedAt: a.CreatedAt}
		}
	}
	keys := make([]string, 0, len(found))
	for k := range found {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if a := f.After; a != nil {
		at := a.Repo + "\x00" + a.Coordinates.Name + "\x00" + a.Coordinates.Version
		keys = slices.DeleteFunc(keys, func(k string) bool { return k <= at })
	}
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultCachedVersionLimit
	}
	out := []meta.CachedVersion{}
	for _, k := range keys[min(max(f.Offset, 0), len(keys)):] {
		if len(out) == limit {
			break
		}
		out = append(out, found[k])
	}
	return out, nil
}
