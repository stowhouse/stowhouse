package testutil

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// MemStore is an in-memory metadata store with the documented semantics of
// the meta interfaces format handlers' dependencies use (documents,
// artifacts and their browsing, decisions, malicious records, feed state),
// for handler tests.
// Postgres is not available in local test runs; the real store is covered
// by meta's conformance suite.
type MemStore struct {
	mu        sync.Mutex
	docs      map[string]meta.Document
	arts      map[string]meta.Artifact
	decisions map[string]meta.Decision
	malicious map[string][]meta.MaliciousRecord
	feeds     map[string]meta.FeedState
	vulns     vulnerabilities
	exploits  exploits
	firstSeen map[string]time.Time
	// pathDates maps repo, NUL, path to the digest holding each second.
	pathDates map[string]map[time.Time]blob.Digest

	gc gcMem
	// refsHook and refsByHook add the references of tables a Store keeps
	// beside MemStore's: every digest they reference, and the
	// "table.column" names referencing one. referrersHook names the rows.
	refsHook      func() []blob.Digest
	refsByHook    func(blob.Digest) []string
	referrersHook func(blob.Digest) []meta.BlobReferrer
}

// NewMemStore returns an empty MemStore.
func NewMemStore() *MemStore {
	return &MemStore{
		docs:      map[string]meta.Document{},
		arts:      map[string]meta.Artifact{},
		decisions: map[string]meta.Decision{},
		malicious: map[string][]meta.MaliciousRecord{},
		feeds:     map[string]meta.FeedState{},
		firstSeen: map[string]time.Time{},
		pathDates: map[string]map[time.Time]blob.Digest{},
		gc:        newGCMem(),
	}
}

// GetDocument implements the meta method of that name.
func (s *MemStore) GetDocument(_ context.Context, repo, key string) (meta.Document, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[repo+"\x00"+key]
	if !ok {
		return meta.Document{}, fmt.Errorf("document: %w", meta.ErrNotFound)
	}
	return d, nil
}

// PutDocument implements the meta method of that name.
func (s *MemStore) PutDocument(_ context.Context, d meta.Document) error {
	release, err := s.guardRefs(meta.BlobRef{Digest: d.Digest, Pin: d.Pin})
	if err != nil {
		return fmt.Errorf("put document %s %q: %w", d.Repo, d.Key, err)
	}
	defer release()
	d.Pin = 0
	s.mu.Lock()
	defer s.mu.Unlock()
	s.docs[d.Repo+"\x00"+d.Key] = d
	return nil
}

// DeleteDocument implements the meta method of that name.
func (s *MemStore) DeleteDocument(_ context.Context, repo, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.docs, repo+"\x00"+key)
	return nil
}

// DeleteDocumentIf implements the meta method of that name.
func (s *MemStore) DeleteDocumentIf(_ context.Context, d meta.Document) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := d.Repo + "\x00" + d.Key
	have, ok := s.docs[k]
	if !ok || !meta.SameDocument(have, d) {
		return false, nil
	}
	delete(s.docs, k)
	return true, nil
}

// DeleteExpiredNegatives implements the meta method of that name.
func (s *MemStore) DeleteExpiredNegatives(_ context.Context, before time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for k, d := range s.docs {
		if d.NotFound && d.FetchedAt.Before(before) {
			delete(s.docs, k)
			n++
		}
	}
	return n, nil
}

// ListDocumentKeys implements the meta method of that name.
func (s *MemStore) ListDocumentKeys(_ context.Context, repo, after string, limit int) ([]meta.DocumentKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []meta.DocumentKey
	for _, d := range s.docs {
		if d.Repo == repo && d.Key > after {
			out = append(out, meta.DocumentKey{Key: d.Key, NotFound: d.NotFound})
		}
	}
	slices.SortFunc(out, func(a, b meta.DocumentKey) int { return strings.Compare(a.Key, b.Key) })
	return out[:min(len(out), limit)], nil
}

// ExpireDocuments implements the meta method of that name.
func (s *MemStore) ExpireDocuments(_ context.Context, repo string, keys []string, to time.Time) (expired, negatives int64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range keys {
		k := repo + "\x00" + key
		d, ok := s.docs[k]
		switch {
		case !ok:
		case d.NotFound:
			delete(s.docs, k)
			negatives++
		default:
			if to = dbTime(to); d.FetchedAt.After(to) {
				d.FetchedAt = to
				s.docs[k] = d
			}
			expired++
		}
	}
	return expired, negatives, nil
}

func artKey(k meta.ArtifactKey) string {
	return k.Repo + "\x00" + k.Coordinates.String() + "\x00" + k.Filename
}

// GetArtifact implements the meta method of that name.
func (s *MemStore) GetArtifact(_ context.Context, k meta.ArtifactKey) (meta.Artifact, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.arts[artKey(k)]
	if !ok {
		return meta.Artifact{}, fmt.Errorf("artifact: %w", meta.ErrNotFound)
	}
	return a, nil
}

// PutArtifact implements the meta method of that name. As in Postgres, a
// replaced artifact keeps its original CreatedAt, and an unset one is now.
func (s *MemStore) PutArtifact(_ context.Context, a meta.Artifact) error {
	release, err := s.guardRefs(meta.BlobRef{Digest: a.Digest, Pin: a.Pin})
	if err != nil {
		return fmt.Errorf("put artifact %s %s: %w", a.Repo, a.Filename, err)
	}
	defer release()
	a.Pin = 0
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.arts[artKey(a.ArtifactKey)]; ok {
		a.CreatedAt = old.CreatedAt
		if a.SHA1.IsZero() && a.Digest == old.Digest {
			a.SHA1 = old.SHA1
		}
		if a.Licences == nil && a.Digest == old.Digest {
			a.Licences = old.Licences
		}
	} else if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now()
	}
	if a.Licences != nil {
		a.Licences = meta.DeclaredLicences(a.Licences)
	}
	s.arts[artKey(a.ArtifactKey)] = a
	return nil
}

// SetArtifactLicences implements the meta method of that name.
func (s *MemStore) SetArtifactLicences(_ context.Context, a meta.Artifact) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.arts[artKey(a.ArtifactKey)]; ok && old.Digest == a.Digest && old.Licences == nil {
		old.Licences = meta.DeclaredLicences(a.Licences)
		s.arts[artKey(a.ArtifactKey)] = old
	}
	return nil
}

// ListPackages implements the meta method of that name.
func (s *MemStore) ListPackages(_ context.Context, f meta.PackageFilter) ([]string, error) {
	out := []string{}
	if f.Repo == "" || !storableAll(f.Repo, f.Prefix, f.After) {
		return out, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultPackageLimit
	}
	s.mu.Lock()
	seen := map[string]bool{}
	for _, a := range s.arts {
		if n := a.Coordinates.Name; a.Repo == f.Repo && n > f.After && strings.HasPrefix(n, f.Prefix) && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	s.mu.Unlock()
	slices.Sort(out)
	return out[:min(len(out), limit)], nil
}

// ListPackageArtifacts implements the meta method of that name, ordering
// by CreatedAt truncated to the microsecond as Postgres stores it.
func (s *MemStore) ListPackageArtifacts(_ context.Context, repo, name string, limit int) ([]meta.Artifact, error) {
	out := []meta.Artifact{}
	if !storableAll(repo, name) {
		return out, nil
	}
	if limit <= 0 {
		limit = meta.DefaultArtifactLimit
	}
	s.mu.Lock()
	for _, a := range s.arts {
		if a.Repo == repo && a.Coordinates.Name == name {
			a.CreatedAt = dbTime(a.CreatedAt)
			out = append(out, a)
		}
	}
	s.mu.Unlock()
	slices.SortFunc(out, func(a, b meta.Artifact) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), strings.Compare(a.Coordinates.Version, b.Coordinates.Version),
			strings.Compare(a.Filename, b.Filename), strings.Compare(a.Coordinates.Ecosystem, b.Coordinates.Ecosystem))
	})
	return out[:min(len(out), limit)], nil
}

// ListVersionArtifacts implements the meta method of that name.
func (s *MemStore) ListVersionArtifacts(_ context.Context, repo string, c coord.Coordinates) ([]meta.Artifact, error) {
	out := []meta.Artifact{}
	if c.Version == "" || !storableAll(repo, c.Ecosystem, c.Name, c.Version) {
		return out, nil
	}
	s.mu.Lock()
	for _, a := range s.arts {
		if a.Repo == repo && a.Coordinates == c {
			a.CreatedAt = dbTime(a.CreatedAt)
			out = append(out, a)
		}
	}
	s.mu.Unlock()
	slices.SortFunc(out, func(a, b meta.Artifact) int { return strings.Compare(a.Filename, b.Filename) })
	return out, nil
}

// DigestReferenced implements the meta method of that name.
func (s *MemStore) DigestReferenced(_ context.Context, d blob.Digest) (bool, error) {
	return s.refExists(d), nil
}

// GetDecision implements the meta method of that name.
func (s *MemStore) GetDecision(_ context.Context, c coord.Coordinates, hash string, now time.Time) (meta.Decision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.decisions[c.String()+"|"+hash]
	if !ok || !d.ExpiresAt.After(now) {
		return meta.Decision{}, fmt.Errorf("decision: %w", meta.ErrNotFound)
	}
	return d, nil
}

// PutDecision implements the meta method of that name.
func (s *MemStore) PutDecision(_ context.Context, d meta.Decision) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.decisions[d.Coordinates.String()+"|"+d.RuleSetHash] = d
	return nil
}

// GetDecisions implements the meta method of that name.
func (s *MemStore) GetDecisions(_ context.Context, cs []coord.Coordinates, hash string, now time.Time) (map[coord.Coordinates]meta.Decision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[coord.Coordinates]meta.Decision, len(cs))
	for _, c := range cs {
		if d, ok := s.decisions[c.String()+"|"+hash]; ok && d.ExpiresAt.After(now) {
			out[c] = d
		}
	}
	return out, nil
}

// GetDecisionsKeyed implements the meta method of that name.
func (s *MemStore) GetDecisionsKeyed(_ context.Context, keys []meta.DecisionKey, now time.Time) (map[meta.DecisionKey]meta.Decision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[meta.DecisionKey]meta.Decision, len(keys))
	for _, k := range keys {
		if k.Coordinates.Validate() != nil || k.Coordinates.Version == "" {
			return nil, fmt.Errorf("%w: decision key %s has no valid version", meta.ErrInvalid, k.Coordinates)
		}
		if d, ok := s.decisions[k.Coordinates.String()+"|"+k.RuleSetHash]; ok && d.ExpiresAt.After(now) {
			out[k] = d
		}
	}
	return out, nil
}

// PutDecisions implements the meta method of that name.
func (s *MemStore) PutDecisions(_ context.Context, ds []meta.Decision) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range ds {
		s.decisions[d.Coordinates.String()+"|"+d.RuleSetHash] = d
	}
	return nil
}

// DeleteExpiredDecisions implements the meta method of that name.
func (s *MemStore) DeleteExpiredDecisions(context.Context, time.Time) (int64, error) { return 0, nil }

// ReplaceMalicious implements the meta method of that name.
func (s *MemStore) ReplaceMalicious(_ context.Context, eco string, recs []meta.MaliciousRecord, st meta.FeedState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.malicious[eco] = recs
	st.Records = len(recs)
	s.feeds[eco] = st
	return nil
}

// MaliciousNames implements the meta method of that name.
func (s *MemStore) MaliciousNames(_ context.Context, eco string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := map[string]bool{}
	for _, r := range s.malicious[eco] {
		names[r.Name] = true
	}
	return slices.Collect(maps.Keys(names)), nil
}

// MaliciousFor implements the meta method of that name.
func (s *MemStore) MaliciousFor(_ context.Context, eco, name string) ([]meta.MaliciousRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []meta.MaliciousRecord{}
	for _, r := range s.malicious[eco] {
		if r.Name == name {
			out = append(out, r)
		}
	}
	return out, nil
}

// GetFeedState implements the meta method of that name.
func (s *MemStore) GetFeedState(_ context.Context, eco string) (meta.FeedState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.feeds[eco]
	if !ok {
		return meta.FeedState{}, fmt.Errorf("feed: %w", meta.ErrNotFound)
	}
	return st, nil
}

// PutFeedState implements the meta method of that name.
func (s *MemStore) PutFeedState(_ context.Context, st meta.FeedState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st.Records = s.feeds[st.Ecosystem].Records
	s.feeds[st.Ecosystem] = st
	return nil
}
