package testutil

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// bundleImports is the in-memory bundle_imports table of Store.
type bundleImports struct {
	mu   sync.Mutex
	rows []meta.BundleImport // In ID order; ID = index+1.
}

// ImportHostedClaim implements meta.Imports.
func (s *Store) ImportHostedClaim(_ context.Context, c meta.HostedClaim) (bool, error) {
	if err := meta.ValidateImportedClaim(c); err != nil {
		return false, err
	}
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	k := hostedKey(c.Repo, c.Name)
	if _, ok := h.claims[k]; ok {
		return false, nil
	}
	c.ClaimedAt = dbTime(c.ClaimedAt)
	h.claims[k] = c
	return true, nil
}

// ReplaceHostedClaim implements meta.Imports.
func (s *Store) ReplaceHostedClaim(_ context.Context, c meta.HostedClaim) (created, replaced bool, err error) {
	if err := meta.ValidateImportedClaim(c); err != nil {
		return false, false, err
	}
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	k := hostedKey(c.Repo, c.Name)
	c.ClaimedAt = dbTime(c.ClaimedAt)
	old, ok := h.claims[k]
	if ok && old.ClaimedAt.Equal(c.ClaimedAt) && old.ClaimedBy == c.ClaimedBy {
		return false, false, nil
	}
	h.claims[k] = c
	return !ok, ok, nil
}

// ImportPromotion implements meta.Imports.
func (s *Store) ImportPromotion(_ context.Context, p meta.Promotion) (bool, error) {
	if err := meta.ValidateImportedPromotion(p); err != nil {
		return false, err
	}
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	log := &s.promo
	for _, r := range log.rows {
		if r.Origin == p.Origin {
			return false, nil
		}
	}
	log.nextID++
	p.ID, p.Time = log.nextID, dbTime(p.Time)
	log.rows = append(log.rows, clonePromotion(p))
	return true, nil
}

// ImportRuntimeRule implements meta.Imports.
func (s *Store) ImportRuntimeRule(_ context.Context, w meta.RuntimeImport) (meta.RuntimeRule, error) {
	if err := w.Validate("runtime rule"); err != nil {
		return meta.RuntimeRule{}, err
	}
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	s.rt.init()
	if _, ok := s.rt.rules[w.Name]; ok && !w.Replace {
		return meta.RuntimeRule{}, fmt.Errorf("runtime rule import %q: already exists: %w", w.Name, meta.ErrConflict)
	}
	r := meta.RuntimeRule{Name: w.Name, Spec: slices.Clone(w.Spec), CreatedBy: w.CreatedBy, CreatedAt: dbTime(w.CreatedAt),
		UpdatedBy: w.UpdatedBy, UpdatedAt: dbTime(w.UpdatedAt)}
	r.Version = s.record(meta.ChangeKindRule, meta.ChangeImport, w.Name, w.Actor, w.Time, 0, w.Spec)
	s.rt.rules[w.Name] = r
	return cloneRule(r), nil
}

// ImportRuntimeRepository implements meta.Imports.
func (s *Store) ImportRuntimeRepository(_ context.Context, w meta.RuntimeImport) (meta.RuntimeRepository, error) {
	if err := w.Validate("runtime repository"); err != nil {
		return meta.RuntimeRepository{}, err
	}
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	s.rt.init()
	if _, ok := s.rt.repos[w.Name]; ok && !w.Replace {
		return meta.RuntimeRepository{}, fmt.Errorf("runtime repository import %q: already exists: %w", w.Name, meta.ErrConflict)
	}
	if err := s.checkRuleRefs(meta.ChangeImport, w.Name, w.RuleRefs); err != nil {
		return meta.RuntimeRepository{}, err
	}
	if err := s.checkMemberRefs(meta.ChangeImport, w.Name, w.MemberRefs); err != nil {
		return meta.RuntimeRepository{}, err
	}
	var refused []string
	for _, name := range slices.Sorted(maps.Keys(s.rt.repos)) {
		g := s.rt.repos[name].Spec
		if slices.Contains(meta.GroupMembers(g), w.Name) && !meta.GroupAccepts(g, w.Name, w.Spec) {
			refused = append(refused, name)
		}
	}
	if refused != nil {
		return meta.RuntimeRepository{}, fmt.Errorf("runtime repository import %q: %w", w.Name, &meta.MemberMismatchError{Repository: w.Name, Groups: refused})
	}
	r := meta.RuntimeRepository{Name: w.Name, Spec: slices.Clone(w.Spec), RuleRefs: append([]string{}, w.RuleRefs...),
		CreatedBy: w.CreatedBy, CreatedAt: dbTime(w.CreatedAt), UpdatedBy: w.UpdatedBy, UpdatedAt: dbTime(w.UpdatedAt)}
	r.Version = s.record(meta.ChangeKindRepository, meta.ChangeImport, w.Name, w.Actor, w.Time, 0, w.Spec)
	s.rt.repos[w.Name] = r
	return cloneRepo(r), nil
}

// ImportFederationRule implements meta.Imports.
func (s *Store) ImportFederationRule(_ context.Context, w meta.RuntimeImport) (meta.FederationRule, error) {
	if err := w.Validate("federation rule"); err != nil {
		return meta.FederationRule{}, err
	}
	f := &s.federation
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rules == nil {
		f.rules = map[string]meta.FederationRule{}
	}
	if _, ok := f.rules[w.Name]; ok && !w.Replace {
		return meta.FederationRule{}, fmt.Errorf("federation rule import %q: already exists: %w", w.Name, meta.ErrConflict)
	}
	f.gen++
	r := meta.FederationRule{Name: w.Name, Spec: slices.Clone(w.Spec), Version: f.gen, CreatedBy: w.CreatedBy,
		CreatedAt: dbTime(w.CreatedAt), UpdatedBy: w.UpdatedBy, UpdatedAt: dbTime(w.UpdatedAt)}
	f.rules[w.Name] = r
	f.record(meta.ChangeImport, meta.FederationRuleWrite{Name: w.Name, Actor: w.Actor, Time: w.Time}, w.Spec)
	return cloneFederationRule(r), nil
}

func cloneBundleImport(b meta.BundleImport) meta.BundleImport {
	b.Options, b.Counts = slices.Clone(b.Options), slices.Clone(b.Counts)
	b.ManifestPin, b.SignaturePin = 0, 0
	return b
}

func orEmptyObject(b []byte) []byte {
	if b == nil {
		return []byte("{}")
	}
	return b
}

// StartBundleImport implements meta.Imports.
func (s *Store) StartBundleImport(_ context.Context, b meta.BundleImport) (int64, error) {
	if err := b.Validate(true); err != nil {
		return 0, err
	}
	release, err := s.guardRefs(meta.BlobRef{Digest: b.ManifestDigest, Pin: b.ManifestPin},
		meta.BlobRef{Digest: b.SignatureDigest, Pin: b.SignaturePin})
	if err != nil {
		return 0, fmt.Errorf("bundle import %q: %w", b.BundleID, err)
	}
	defer release()
	bi := &s.imports
	bi.mu.Lock()
	defer bi.mu.Unlock()
	b.ID = int64(len(bi.rows) + 1)
	b.StartedAt, b.Options, b.Counts = dbTime(b.StartedAt), orEmptyObject(b.Options), orEmptyObject(b.Counts)
	if !b.FinishedAt.IsZero() {
		b.FinishedAt = dbTime(b.FinishedAt)
	}
	bi.rows = append(bi.rows, cloneBundleImport(b))
	return b.ID, nil
}

// UpdateBundleImport implements meta.Imports.
func (s *Store) UpdateBundleImport(_ context.Context, b meta.BundleImport) error {
	if err := b.Validate(false); err != nil {
		return err
	}
	bi := &s.imports
	bi.mu.Lock()
	defer bi.mu.Unlock()
	if b.ID < 1 || b.ID > int64(len(bi.rows)) {
		return notFound("bundle import %d", b.ID)
	}
	r := &bi.rows[b.ID-1]
	r.State, r.ProgressKind, r.ProgressRecords = b.State, b.ProgressKind, b.ProgressRecords
	r.Counts, r.Error, r.FinishedAt = slices.Clone(orEmptyObject(b.Counts)), b.Error, b.FinishedAt
	if !r.FinishedAt.IsZero() {
		r.FinishedAt = dbTime(r.FinishedAt)
	}
	return nil
}

// ListBundleImports implements meta.Imports.
func (s *Store) ListBundleImports(_ context.Context, bundleID string, limit int) ([]meta.BundleImport, error) {
	out := []meta.BundleImport{}
	if limit <= 0 {
		limit = meta.DefaultAuditLimit
	}
	bi := &s.imports
	bi.mu.Lock()
	defer bi.mu.Unlock()
	for i := len(bi.rows) - 1; i >= 0 && len(out) < limit; i-- {
		if bundleID == "" || bi.rows[i].BundleID == bundleID {
			out = append(out, cloneBundleImport(bi.rows[i]))
		}
	}
	return out, nil
}

// importRefs lists the digests bundle_imports references, with repeats,
// and appends to out the registered columns of it that reference d.
func (s *Store) importRefs(d blob.Digest, by *[]string) []blob.Digest {
	bi := &s.imports
	bi.mu.Lock()
	defer bi.mu.Unlock()
	var out []blob.Digest
	var m, sg bool
	for _, r := range bi.rows {
		out = append(out, r.ManifestDigest, r.SignatureDigest)
		m = m || r.ManifestDigest == d
		sg = sg || r.SignatureDigest == d
	}
	if by != nil && m {
		*by = append(*by, "bundle_imports.manifest_digest")
	}
	if by != nil && sg {
		*by = append(*by, "bundle_imports.signature_digest")
	}
	return out
}
