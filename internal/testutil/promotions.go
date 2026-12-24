package testutil

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// promotionLog is the in-memory promotions log of Store. It is guarded by
// the hosted content's mutex, so that a promotion's copy, its move and its
// log row are one atomic step, as in Postgres.
type promotionLog struct {
	nextID int64
	rows   []meta.Promotion // In ID order.
}

func clonePromotion(p meta.Promotion) meta.Promotion {
	p.Files = slices.Clone(p.Files)
	return p
}

// PromoteHosted implements meta.Promotions with its documented semantics,
// held to them by meta's promotion conformance tests.
func (s *Store) PromoteHosted(_ context.Context, p meta.HostedPromotion) (meta.HostedPromoteResult, error) {
	p, err := p.Normalize()
	if err != nil {
		return meta.HostedPromoteResult{}, err
	}
	// The guard first, as in Postgres: each digest p expects is proved by
	// the source's file rows, and the GC lock it holds to the end keeps a
	// sweep from deciding on it until the copies exist.
	refs := make([]meta.BlobRef, len(p.Expect))
	for i, f := range p.Expect {
		refs[i] = meta.BlobRef{Digest: f.Digest}
	}
	if p.Cache != nil {
		// Proved by the cache's artifact index entries.
		for _, f := range p.Cache.Files {
			refs = append(refs, meta.BlobRef{Digest: f.File.Digest})
		}
	}
	release, err := s.guardRefs(refs...)
	if err != nil {
		// Only a digest the source no longer references fails the guard.
		return meta.HostedPromoteResult{}, fmt.Errorf("hosted promotion %s %q %q: %w: %w", p.From, p.Name, p.Version, meta.ErrSourceChanged, err)
	}
	defer release()
	s.hosted.mu.Lock()
	defer s.hosted.mu.Unlock()
	s.hosted.init()
	return s.promoteHostedLocked(p)
}

// promoteHostedLocked is PromoteHosted of a normalized p, under the hosted
// mutex and the blob guard.
func (s *Store) promoteHostedLocked(p meta.HostedPromotion) (meta.HostedPromoteResult, error) {
	h := &s.hosted
	var src meta.HostedVersion
	var files []meta.HostedFile
	var tags []string
	if p.Cache != nil {
		// The cache's entries must still hold the bytes the files were
		// built from. The artifact index has a mutex of its own, taken
		// after the hosted one here and never before it.
		for _, f := range p.Cache.Files {
			a, err := s.GetArtifact(context.Background(), f.Key)
			if err != nil || !f.CachedMatches(a) {
				return meta.HostedPromoteResult{}, fmt.Errorf("hosted promotion %s %q %q: %w", p.From, p.Name, p.Version, meta.ErrSourceChanged)
			}
		}
		src, files = p.Cache.Version, p.Cache.HostedFiles()
		if p.CopyDistTags {
			tags = p.Cache.DistTags
		}
	} else {
		var ok bool
		if src, ok = h.versions[hostedKey(p.From, p.Name, p.Version)]; !ok {
			return meta.HostedPromoteResult{}, notFound("hosted promotion %s %q %q: source version", p.From, p.Name, p.Version)
		}
		for _, f := range h.files {
			if f.Repo == p.From && f.Name == p.Name && f.Version == p.Version {
				files = append(files, cloneHostedFile(f))
			}
		}
		slices.SortFunc(files, func(a, b meta.HostedFile) int { return cmp.Compare(a.Path, b.Path) })
		if !p.Matches(files) || !p.MatchesVersion(src) {
			return meta.HostedPromoteResult{}, fmt.Errorf("hosted promotion %s %q %q: %w", p.From, p.Name, p.Version, meta.ErrSourceChanged)
		}
		if p.CopyDistTags {
			for tag, tv := range h.tags[hostedKey(p.From, p.Name)] {
				if tv == p.Version {
					tags = append(tags, tag)
				}
			}
			slices.Sort(tags)
		}
	}

	// Check everything before writing anything.
	vk := hostedKey(p.To, p.Name, p.Version)
	_, exists := h.versions[vk]
	if exists && !p.Redeploy {
		return meta.HostedPromoteResult{}, &meta.ExistsError{Repo: p.To, Name: p.Name, Version: p.Version}
	}
	replaced := exists
	for _, f := range files {
		if _, taken := h.files[hostedKey(p.To, f.Path)]; taken {
			if !p.Redeploy {
				return meta.HostedPromoteResult{}, &meta.ExistsError{Repo: p.To, Name: p.Name, Version: p.Version, Path: f.Path}
			}
			replaced = true
		}
	}

	// nsDelta is what the promotion adds to its own namespace: a replaced
	// file of another namespace frees bytes there, not here.
	ns := meta.HostedNamespace(p.Name)
	var delta, nsDelta int64
	paths := map[string]bool{}
	for _, f := range files {
		paths[f.Path] = true
		delta += f.Size
		nsDelta += f.Size
		if old, ok := h.files[hostedKey(p.To, f.Path)]; ok {
			delta -= old.Size
			if meta.HostedNamespace(old.Name) == ns {
				nsDelta -= old.Size
			}
		}
	}
	if exists {
		for _, f := range h.files {
			if f.Repo == p.To && f.Name == p.Name && f.Version == p.Version && !paths[f.Path] {
				delta -= f.Size
				nsDelta -= f.Size
			}
		}
	}
	if err := overQuota(p.To, h.bytes(p.To), delta, p.MaxBytes); err != nil {
		return meta.HostedPromoteResult{}, err
	}
	if err := overNamespaceQuota(p.To, ns, h.namespaceBytes, nsDelta, p.NamespaceMaxBytes); err != nil {
		return meta.HostedPromoteResult{}, err
	}

	if k := hostedKey(p.To, p.Name); p.Claim {
		if _, ok := h.claims[k]; !ok {
			h.claims[k] = meta.HostedClaim{Repo: p.To, Name: p.Name, ClaimedAt: p.Time, ClaimedBy: p.Actor}
		}
	}
	var superseded []meta.HostedFile
	if exists {
		superseded = h.deleteFiles(p.To, func(f meta.HostedFile) bool {
			return f.Name == p.Name && f.Version == p.Version && !paths[f.Path]
		})
	}
	s.forgetDecisions(p.Forget)
	v := cloneHostedVersion(src)
	v.Repo = p.To
	h.versions[vk] = v
	copied := make([]meta.HostedFile, len(files))
	var newest time.Time
	for i, f := range files {
		f.Repo = p.To
		h.files[hostedKey(p.To, f.Path)] = cloneHostedFile(f)
		copied[i] = f
		if f.CreatedAt.After(newest) {
			newest = f.CreatedAt
		}
	}
	if len(files) > 0 {
		h.changed(p.To, newest)
	}
	for _, tag := range tags {
		k := hostedKey(p.To, p.Name)
		if h.tags[k] == nil {
			h.tags[k] = map[string]string{}
		}
		h.tags[k][tag] = p.Version
	}
	var removed []meta.HostedFile
	if p.Move {
		delete(h.versions, hostedKey(p.From, p.Name, p.Version))
		tags := h.tags[hostedKey(p.From, p.Name)]
		for tag, tv := range tags {
			if tv == p.Version {
				delete(tags, tag)
			}
		}
		removed = h.deleteFiles(p.From, func(f meta.HostedFile) bool { return f.Name == p.Name && f.Version == p.Version })
		s.dropAccess(p.From, p.Name, p.Version)
	}
	log := &s.promo
	log.nextID++
	rec := p.Record(files, replaced)
	rec.ID = log.nextID
	log.rows = append(log.rows, clonePromotion(rec))
	return meta.HostedPromoteResult{Promotion: rec, Version: cloneHostedVersion(v), Files: copied,
		Superseded: superseded, Removed: removed, DistTags: tags}, nil
}

// PromoteHostedFile implements meta.Promotions with its documented
// semantics, held to them by meta's promotion conformance tests.
func (s *Store) PromoteHostedFile(_ context.Context, p meta.FilePromotion) (meta.FilePromoteResult, error) {
	p, err := p.Normalize()
	if err != nil {
		return meta.FilePromoteResult{}, err
	}
	release, err := s.guardRefs(meta.BlobRef{Digest: p.Expect.Digest})
	if err != nil {
		return meta.FilePromoteResult{}, fmt.Errorf("file promotion %s %q: %w: %w", p.From, p.Path, meta.ErrSourceChanged, err)
	}
	defer release()
	s.hosted.mu.Lock()
	defer s.hosted.mu.Unlock()
	s.hosted.init()
	return s.promoteFileLocked(p)
}

// promoteFileLocked is PromoteHostedFile of a normalized p, under the hosted
// mutex and the blob guard.
func (s *Store) promoteFileLocked(p meta.FilePromotion) (meta.FilePromoteResult, error) {
	h := &s.hosted
	src, ok := h.files[hostedKey(p.From, p.Path)]
	switch {
	case !ok || src.Version != "":
		return meta.FilePromoteResult{}, notFound("file promotion %s %q: source file", p.From, p.Path)
	case !p.Matches(src):
		return meta.FilePromoteResult{}, fmt.Errorf("file promotion %s %q: %w", p.From, p.Path, meta.ErrSourceChanged)
	}
	key := hostedKey(p.To, p.ToPath)
	held, exists := h.files[key]
	res := meta.FilePromoteResult{File: p.Copy(cloneHostedFile(src))}
	if exists && held.Version == "" && held.Digest == src.Digest {
		res.File, res.Unchanged = cloneHostedFile(held), true
		if !p.Move {
			return res, nil
		}
	} else {
		if exists && !p.Redeploy {
			return meta.FilePromoteResult{}, &meta.ExistsError{Repo: p.To, Name: p.ToPath, Path: p.ToPath}
		}
		delta := src.Size - held.Size
		if err := overQuota(p.To, h.bytes(p.To), delta, p.MaxBytes); err != nil {
			return meta.FilePromoteResult{}, err
		}
		if err := overNamespaceQuota(p.To, meta.HostedNamespace(p.ToPath), h.namespaceBytes, delta, p.NamespaceMaxBytes); err != nil {
			return meta.FilePromoteResult{}, err
		}
		h.files[key] = cloneHostedFile(res.File)
		h.changed(p.To, src.CreatedAt)
	}
	if h.claims[key].Name == "" {
		h.claims[key] = meta.HostedClaim{Repo: p.To, Name: p.ToPath, ClaimedAt: p.Time, ClaimedBy: p.Actor}
	}
	if p.Move {
		h.deleteFiles(p.From, func(f meta.HostedFile) bool { return f.Path == p.Path })
		s.dropAccess(p.From, p.Path, "")
	}
	log := &s.promo
	log.nextID++
	res.Promotion = p.Record(src, exists && !res.Unchanged)
	res.Promotion.ID = log.nextID
	log.rows = append(log.rows, clonePromotion(res.Promotion))
	return res, nil
}

// forgetDecisions removes the cached decisions of cs under every rule
// set, as the Postgres store's promotion does.
func (s *Store) forgetDecisions(cs []coord.Coordinates) {
	m := s.MemStore
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range cs {
		prefix := c.String() + "|"
		for k := range m.decisions {
			if strings.HasPrefix(k, prefix) {
				delete(m.decisions, k)
			}
		}
	}
}

// ListPromotions implements meta.Promotions.
func (s *Store) ListPromotions(_ context.Context, f meta.PromotionFilter) ([]meta.Promotion, error) {
	out := []meta.Promotion{}
	if !storableAll(f.Repo, f.Name) {
		return out, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultAuditLimit
	}
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	rows := s.promo.rows
	for i := len(rows) - 1; i >= 0 && len(out) < limit; i-- {
		p := rows[i]
		if (f.Repo == "" || p.From == f.Repo || p.To == f.Repo) && (f.Name == "" || p.Name == f.Name) &&
			(f.BeforeID == 0 || p.ID < f.BeforeID) &&
			(f.Readable == nil || slices.Contains(f.Readable, p.From) && slices.Contains(f.Readable, p.To)) {
			out = append(out, clonePromotion(p))
		}
	}
	return out, nil
}

// PromoteOCI implements meta.Promotions with its documented semantics,
// held to them by meta's promotion conformance tests: checked whole, then
// written, under the hosted mutex (the log's) and the oci one, taken in
// that order.
func (s *Store) PromoteOCI(ctx context.Context, p meta.OCIPromotion) (meta.OCIPromoteResult, error) {
	p, err := p.Normalize()
	if err != nil {
		return meta.OCIPromoteResult{}, err
	}
	refs := make([]meta.BlobRef, 0, len(p.Manifests)+len(p.Links))
	for _, d := range p.Digests() {
		refs = append(refs, meta.BlobRef{Digest: d})
	}
	release, err := s.guardRefs(refs...)
	switch {
	case errors.Is(err, meta.ErrBlobUnpinned):
		// As in Postgres: a digest the source no longer references.
		return meta.OCIPromoteResult{}, fmt.Errorf("oci promotion %s %q %s: %w: %w", p.From, p.Name, p.Version, meta.ErrSourceChanged, err)
	case err != nil:
		return meta.OCIPromoteResult{}, fmt.Errorf("oci promotion %s %q %s: %w", p.From, p.Name, p.Version, err)
	}
	defer release()
	s.hosted.mu.Lock()
	defer s.hosted.mu.Unlock()
	s.oci.mu.Lock()
	defer s.oci.mu.Unlock()
	s.oci.init()
	return s.promoteOCILocked(ctx, p)
}

// promoteOCILocked is PromoteOCI of a normalized p, under both mutexes and the
// blob guard.
func (s *Store) promoteOCILocked(ctx context.Context, p meta.OCIPromotion) (meta.OCIPromoteResult, error) {
	h, o := &s.hosted, &s.oci
	changed := func(what string) error {
		return fmt.Errorf("oci promotion %s %q %s: %s: %w", p.From, p.Name, p.Version, what, meta.ErrSourceChanged)
	}
	if p.Cache != nil {
		// The source rows are the cache's: artifact index entries and
		// tag documents, under MemStore's own mutex.
		if what := s.ociCacheChanged(p); what != "" {
			return meta.OCIPromoteResult{}, changed(what)
		}
	}
	for _, l := range p.Links {
		if p.Cache != nil {
			break
		}
		if _, ok := o.links[ociKey(p.From, p.Name, l.Digest.String())]; !ok {
			return meta.OCIPromoteResult{}, changed("blob " + l.Digest.String() + " is no longer linked")
		}
	}
	for _, pm := range p.Manifests {
		if p.Cache != nil {
			break
		}
		m, ok := o.manifests[ociKey(p.From, p.Name, pm.Manifest.Digest.String())]
		if !ok {
			return meta.OCIPromoteResult{}, changed("manifest " + pm.Manifest.Digest.String() + " is no longer held")
		}
		if !m.CreatedAt.Equal(pm.Manifest.CreatedAt) || m.CreatedBy != pm.Manifest.CreatedBy {
			return meta.OCIPromoteResult{}, changed("manifest " + pm.Manifest.Digest.String() + " was pushed again")
		}
	}
	var moved []string
	for _, t := range p.Tags {
		if d, ok := o.tags[ociKey(p.From, p.Name, t.Tag)]; p.Cache == nil && (!ok || d != t.Digest) {
			return meta.OCIPromoteResult{}, changed("tag " + t.Tag + " moved or was deleted")
		}
		if old, ok := o.tags[ociKey(p.To, p.Name, t.Tag)]; ok && old != t.Digest {
			if !t.MoveTag {
				return meta.OCIPromoteResult{}, &meta.OCITagExistsError{Repo: p.To, Name: p.Name, Tag: t.Tag, Digest: old}
			}
			moved = append(moved, t.Tag)
		}
	}
	if what := o.targetChanged(p); what != "" {
		return meta.OCIPromoteResult{}, fmt.Errorf("oci promotion %s %q %s: %s of %s: %w", p.From, p.Name, p.Version, what, p.To, meta.ErrTargetChanged)
	}
	var delta int64
	unmeasuredNew := false
	for _, l := range p.Links {
		if _, ok := o.links[ociKey(p.To, p.Name, l.Digest.String())]; !ok {
			delta += l.Size
			unmeasuredNew = unmeasuredNew || l.Size == 0 && l.Digest != blob.Sum(nil)
		}
	}
	for _, pm := range p.Manifests {
		if _, ok := o.manifests[ociKey(p.To, p.Name, pm.Manifest.Digest.String())]; !ok {
			delta += pm.Manifest.Size
		}
	}
	if err := o.overQuotas(p.To, p.Name, delta, p.MaxBytes, p.NamespaceMaxBytes); err != nil {
		return meta.OCIPromoteResult{}, err
	}
	// A source link without a size is copied unmeasured: the promotion
	// itself then leaves the target with a limit that cannot be checked,
	// as the Postgres store's check at the commit sees it.
	if delta > 0 && unmeasuredNew {
		if p.MaxBytes > 0 {
			return meta.OCIPromoteResult{}, &meta.QuotaError{Repo: p.To, Max: p.MaxBytes, Unmeasured: true}
		}
		if ns := meta.OCINamespace(p.Name); meta.NamespaceLimit(p.NamespaceMaxBytes, ns) > 0 {
			return meta.OCIPromoteResult{}, &meta.QuotaError{Repo: p.To, Namespace: ns, Max: p.NamespaceMaxBytes[ns], Unmeasured: true}
		}
	}

	res := meta.OCIPromoteResult{Moved: moved}
	// The name is claimed in the target as a push claims it (the hosted
	// mutex is held already, so not through claimOCIName).
	h.init()
	if k := hostedKey(p.To, p.Name); h.claims[k].Name == "" {
		h.claims[k] = meta.HostedClaim{Repo: p.To, Name: p.Name, ClaimedAt: p.Time, ClaimedBy: p.Actor}
		meta.ReportClaimInserted(ctx)
	}
	for _, l := range p.Links {
		if k := ociKey(p.To, p.Name, l.Digest.String()); !hasKey(o.links, k) {
			l.Repo = p.To
			o.links[k] = l
			if l.Size == 0 && l.Digest != blob.Sum(nil) {
				// A source link that was never measured is copied
				// unmeasured, as Postgres stores it.
				if o.unsized == nil {
					o.unsized = map[string]bool{}
				}
				o.unsized[k] = true
			}
		}
	}
	for _, pm := range p.Manifests {
		k := ociKey(p.To, p.Name, pm.Manifest.Digest.String())
		if hasKey(o.manifests, k) {
			continue
		}
		m := pm.Manifest
		m.Repo = p.To
		o.manifests[k] = m
		o.refs[k] = slices.Clone(pm.Refs)
		res.Created++
	}
	for _, t := range p.Tags {
		k := ociKey(p.To, p.Name, t.Tag)
		if old, ok := o.tags[k]; !ok || old != t.Digest || p.Time.After(o.tagTimes[k]) {
			o.tagTimes[k] = p.Time
		}
		o.tags[k] = t.Digest
	}
	for _, pm := range p.Manifests {
		s.touchAccess(p.To, p.Name, meta.OCIDigestVersion(pm.Manifest.Digest), p.Time)
	}
	s.forgetDecisions(p.Forget)
	log := &s.promo
	log.nextID++
	rec := p.Record(moved)
	rec.ID = log.nextID
	log.rows = append(log.rows, clonePromotion(rec))
	res.Promotion = rec
	return res, nil
}

func hasKey[V any](m map[string]V, k string) bool {
	_, ok := m[k]
	return ok
}

// targetChanged says what of p.To differs from p.Judged, or "" when it
// holds what the promotion was judged against. The caller holds o.mu.
func (o *ociContent) targetChanged(p meta.OCIPromotion) string {
	j := p.Judged
	for _, l := range j.Links {
		if hasKey(o.links, ociKey(p.To, p.Name, l.Digest.String())) != l.Held {
			return "blob " + l.Digest.String() + " was linked or unlinked"
		}
	}
	for _, m := range j.Manifests {
		got, ok := o.manifests[ociKey(p.To, p.Name, m.Digest.String())]
		switch {
		case ok != m.Held:
			return "manifest " + m.Digest.String() + " was pushed or deleted"
		case ok && (!got.CreatedAt.Equal(m.CreatedAt) || got.CreatedBy != m.CreatedBy):
			return "manifest " + m.Digest.String() + " was pushed again"
		}
	}
	prefix := ociKey(p.To, p.Name, "")
	first := func(ds []blob.Digest, limit int) []blob.Digest {
		slices.SortFunc(ds, func(a, b blob.Digest) int { return slices.Compare(a[:], b[:]) })
		return ds[:min(len(ds), limit)]
	}
	for _, l := range j.Referrers {
		var got []blob.Digest
		for k, m := range o.manifests {
			if strings.HasPrefix(k, prefix) && m.Subject == l.Of {
				got = append(got, m.Digest)
			}
		}
		if !slices.Equal(first(got, l.Limit), l.Digests) {
			return "the referrers of " + l.Of.String() + " changed"
		}
	}
	for _, l := range j.Indexes {
		var got []blob.Digest
		for k, refs := range o.refs {
			if strings.HasPrefix(k, prefix) && slices.Contains(refs, meta.OCIRef{Kind: meta.OCIRefManifest, Digest: l.Of}) {
				got = append(got, o.manifests[k].Digest)
			}
		}
		if !slices.Equal(first(got, l.Limit), l.Digests) {
			return "the indexes listing " + l.Of.String() + " changed"
		}
	}
	for _, t := range j.Tags {
		if o.tags[ociKey(p.To, p.Name, t.Tag)] != t.Digest {
			return "tag " + t.Tag + " moved, was set or was deleted"
		}
	}
	return ""
}

// ociCacheChanged says what of p's source, a proxy's cache (p.Cache),
// is no longer as p read it, or "" when it all is: every link and
// manifest an artifact index entry of its digest (a manifest's with the
// creation time judged), every tag a cached document of its manifest's
// digest.
func (s *Store) ociCacheChanged(p meta.OCIPromotion) string {
	m := s.MemStore
	m.mu.Lock()
	defer m.mu.Unlock()
	entry := func(d blob.Digest, file string) (meta.Artifact, bool) {
		a, ok := m.arts[artKey(meta.ArtifactKey{Repo: p.From, Filename: file,
			Coordinates: coord.Coordinates{Ecosystem: "oci", Name: p.Cache.Name, Version: d.String()}})]
		return a, ok && a.Digest == d
	}
	for _, l := range p.Links {
		if _, ok := entry(l.Digest, meta.OCICachedBlobFilename); !ok {
			return "blob " + l.Digest.String() + " is no longer cached"
		}
	}
	for _, pm := range p.Manifests {
		a, ok := entry(pm.Manifest.Digest, meta.OCICachedManifestFilename)
		if !ok {
			return "manifest " + pm.Manifest.Digest.String() + " is no longer cached"
		}
		if !a.CreatedAt.Truncate(time.Microsecond).Equal(pm.Manifest.CreatedAt) {
			return "manifest " + pm.Manifest.Digest.String() + " was cached again"
		}
	}
	for _, t := range p.Tags {
		if d, ok := m.docs[p.From+"\x00"+p.Cache.TagKeys[t.Tag]]; !ok || d.Digest != t.Digest {
			return "tag " + t.Tag + " moved or is no longer cached"
		}
	}
	return ""
}
