package testutil

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// releases are the in-memory releases of Store. The mutex is taken after the
// content's (hosted, then oci).
type releases struct {
	mu          sync.Mutex
	nextID      int64
	nextPromote int64
	rows        []meta.Release // In ID order, with their Promotions.
	claims      map[string]meta.BuildClaim
}

func cloneRelease(r meta.Release) meta.Release {
	r.Entries = cloneArtifacts(r.Entries)
	r.Manifest, r.Signatures = slices.Clone(r.Manifest), slices.Clone(r.Signatures)
	r.Promotions = append([]meta.ReleasePromoted{}, r.Promotions...)
	for i := range r.Promotions {
		r.Promotions[i].Targets = slices.Clone(r.Promotions[i].Targets)
	}
	return r
}

// lockReleases locks the content and the releases and returns the unlock.
func (s *Store) lockReleases() func() {
	s.hosted.mu.Lock()
	s.hosted.init()
	s.oci.mu.Lock()
	s.oci.init()
	s.releases.mu.Lock()
	return func() {
		s.releases.mu.Unlock()
		s.oci.mu.Unlock()
		s.hosted.mu.Unlock()
	}
}

// ReleaseNameClaim implements meta.Releases.
func (s *Store) ReleaseNameClaim(_ context.Context, name string) (meta.BuildClaim, error) {
	s.releases.mu.Lock()
	defer s.releases.mu.Unlock()
	c, ok := s.releases.claims[name]
	if !ok {
		return c, notFound("release name %q", name)
	}
	return c, nil
}

// PutRelease implements meta.Releases.
func (s *Store) PutRelease(ctx context.Context, r meta.Release, claim meta.BuildClaim, seal meta.SealRelease) (meta.Release, bool, error) {
	r, err := r.Normalize()
	if err != nil {
		return meta.Release{}, false, err
	}
	if claim.Repo == "" || claim.Package == "" {
		return meta.Release{}, false, fmt.Errorf("release claim: %w", meta.ErrInvalid)
	}
	gc, err := s.GCState(ctx)
	if err != nil {
		return meta.Release{}, false, err
	}
	defer s.lockReleases()()
	rs := &s.releases
	if held, ok := rs.claims[r.Name]; ok && held != claim {
		return meta.Release{}, false, meta.ErrReleaseClaimed
	}
	for _, old := range rs.rows {
		if old.Name == r.Name && old.Version == r.Version {
			return s.withReleaseStates(old), false, nil
		}
	}
	r = cloneRelease(r)
	if err := s.setStored(r.Entries); err != nil {
		return meta.Release{}, false, err
	}
	if err := meta.CheckReleaseEntries(r.Entries); err != nil {
		return meta.Release{}, false, err
	}
	if r.Manifest, r.Signatures, err = seal(cloneRelease(r), gc.InstallID); err != nil {
		return meta.Release{}, false, err
	}
	rs.nextID++
	r.ID = rs.nextID
	rs.rows = append(rs.rows, cloneRelease(r))
	if rs.claims == nil {
		rs.claims = map[string]meta.BuildClaim{}
	}
	rs.claims[r.Name] = claim
	return s.withReleaseStates(r), true, nil
}

// withReleaseStates is r as GetRelease returns it, under every mutex.
func (s *Store) withReleaseStates(r meta.Release) meta.Release {
	r = cloneRelease(r)
	s.setStates(r.Entries)
	slices.Reverse(r.Promotions)
	return r
}

// GetRelease implements meta.Releases.
func (s *Store) GetRelease(_ context.Context, name, version string) (meta.Release, error) {
	defer s.lockReleases()()
	for _, r := range s.releases.rows {
		if r.Name == name && r.Version == version {
			return s.withReleaseStates(r), nil
		}
	}
	return meta.Release{}, notFound("release %q %q", name, version)
}

// ListReleases implements meta.Releases.
func (s *Store) ListReleases(_ context.Context, f meta.ReleaseFilter) ([]meta.Release, error) {
	s.releases.mu.Lock()
	defer s.releases.mu.Unlock()
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultAuditLimit
	}
	out := []meta.Release{}
	for _, r := range slices.Backward(s.releases.rows) {
		if len(out) == limit {
			break
		}
		if f.Name != "" && r.Name != f.Name || f.BeforeID != 0 && r.ID >= f.BeforeID ||
			f.Readable != nil && !slices.ContainsFunc(r.Entries, func(e meta.BuildArtifact) bool { return slices.Contains(f.Readable, e.Repo) }) {
			continue
		}
		r = cloneRelease(r)
		r.Manifest, r.Signatures, r.Promotions = nil, nil, nil
		for i := range r.Entries {
			r.Entries[i].Files = nil
		}
		out = append(out, r)
	}
	return out, nil
}

// PromoteRelease implements meta.Releases: checked as a whole, then written
// unit by unit, and put back as it was when one fails.
func (s *Store) PromoteRelease(ctx context.Context, p meta.ReleasePromotion) (meta.ReleasePromoteResult, error) {
	fail := func(err error) (meta.ReleasePromoteResult, error) { return meta.ReleasePromoteResult{}, err }
	p, order, err := p.Normalize()
	if err != nil {
		return fail(err)
	}
	var refs []meta.BlobRef
	for _, d := range p.Digests() {
		refs = append(refs, meta.BlobRef{Digest: d})
	}
	release, err := s.guardRefs(refs...)
	if err != nil {
		return fail(fmt.Errorf("promotion of release %d: %w: %w", p.ReleaseID, meta.ErrSourceChanged, err))
	}
	defer release()
	defer s.lockReleases()()
	i := slices.IndexFunc(s.releases.rows, func(r meta.Release) bool { return r.ID == p.ReleaseID })
	if i < 0 {
		return fail(notFound("release %d", p.ReleaseID))
	}
	rel := &s.releases.rows[i]
	if err := p.CheckPins(rel.Entries); err != nil {
		return fail(err)
	}
	res := meta.ReleasePromoteResult{Units: make([]meta.ReleaseUnitResult, len(p.Units))}
	for _, i := range order {
		held, err := s.releaseUnitHeld(p.Units[i])
		if err != nil {
			return fail(&meta.ReleaseUnitError{Index: i, Err: err})
		}
		res.Units[i].Unchanged = held
	}
	restore := s.snapshotContent()
	for _, i := range order {
		u := p.Units[i]
		if res.Units[i].Unchanged {
			if u.OCI != nil {
				for _, pm := range u.OCI.Manifests {
					s.touchAccess(u.OCI.To, u.OCI.Name, meta.OCIDigestVersion(pm.Manifest.Digest), p.Time)
				}
			}
			continue
		}
		rec, err := s.promoteUnitLocked(ctx, u)
		if err != nil {
			restore()
			if qe := (*meta.QuotaError)(nil); errors.As(err, &qe) {
				return fail(err) // As in Postgres, of the whole.
			}
			return fail(&meta.ReleaseUnitError{Index: i, Err: err})
		}
		res.Units[i].Promotion = rec
	}
	res.Record = p.Record(res.Units)
	if !meta.Recorded(rel.Promotions, res.Record.Targets) {
		s.releases.nextPromote++
		res.Record.ID = s.releases.nextPromote
		row := res.Record
		row.Targets = slices.Clone(row.Targets)
		rel.Promotions = append(rel.Promotions, row)
	}
	return res, nil
}

// releaseUnitHeld says whether the target of u holds its content, and fails
// when the source or target is not what an image was judged against. The other
// kinds compare their source when they are written.
func (s *Store) releaseUnitHeld(u meta.ReleaseUnit) (bool, error) {
	switch {
	case u.Hosted != nil:
		p := u.Hosted
		files, _ := s.storedBuildFiles(meta.BuildArtifact{Repo: p.To, Name: p.Name, Version: p.Version})
		same := len(files) > 0 && slices.EqualFunc(p.Expect, files, func(a meta.HostedFile, b meta.PromotedFile) bool {
			return a.Path == b.Path && a.Digest == b.Digest
		})
		src, ok := s.storedBuildFiles(meta.BuildArtifact{Repo: p.From, Name: p.Name, Version: p.Version})
		switch {
		case !ok:
			return false, notFound("version %q %q", p.Name, p.Version)
		case !slices.EqualFunc(p.Expect, src, func(a meta.HostedFile, b meta.PromotedFile) bool { return a.Path == b.Path && a.Digest == b.Digest }):
			return false, meta.ErrSourceChanged
		}
		return same, nil
	case u.File != nil:
		p := u.File
		src, ok := s.hosted.files[hostedKey(p.From, p.Path)]
		switch {
		case !ok || src.Version != "":
			return false, notFound("file %q", p.Path)
		case !p.Matches(src):
			return false, meta.ErrSourceChanged
		}
		held, ok := s.hosted.files[hostedKey(p.To, p.ToPath)]
		return ok && held.Version == "" && held.Digest == src.Digest, nil
	}
	p, o := u.OCI, &s.oci
	for _, m := range p.Manifests {
		if !hasKey(o.manifests, ociKey(p.From, p.Name, m.Manifest.Digest.String())) {
			return false, meta.ErrSourceChanged
		}
	}
	for _, t := range p.Tags {
		if o.tags[ociKey(p.From, p.Name, t.Tag)] != t.Digest {
			return false, meta.ErrSourceChanged
		}
	}
	if what := o.targetChanged(*p); what != "" {
		return false, fmt.Errorf("%s: %w", what, meta.ErrTargetChanged)
	}
	held := func(d blob.Digest) string { return ociKey(p.To, p.Name, d.String()) }
	return !slices.ContainsFunc(p.Manifests, func(m meta.OCIPromotedManifest) bool { return !hasKey(o.manifests, held(m.Manifest.Digest)) }) &&
		!slices.ContainsFunc(p.Links, func(l meta.OCIBlobLink) bool { return !hasKey(o.links, held(l.Digest)) }) &&
		!slices.ContainsFunc(p.Tags, func(t meta.OCIPromotedTag) bool { return o.tags[ociKey(p.To, p.Name, t.Tag)] != t.Digest }), nil
}

func (s *Store) promoteUnitLocked(ctx context.Context, u meta.ReleaseUnit) (meta.Promotion, error) {
	switch {
	case u.Hosted != nil:
		r, err := s.promoteHostedLocked(*u.Hosted)
		return r.Promotion, err
	case u.File != nil:
		r, err := s.promoteFileLocked(*u.File)
		return r.Promotion, err
	}
	p := *u.OCI
	// Compared before anything was written; what other units write since is
	// no change.
	p.Judged = meta.OCITargetState{}
	r, err := s.promoteOCILocked(ctx, p)
	return r.Promotion, err
}

// snapshotContent returns a func that puts the hosted content and the
// promotions log back as they are now. The caller holds their mutexes until
// then.
func (s *Store) snapshotContent() func() {
	h, o := &s.hosted, &s.oci
	versions, files, claims, revisions := maps.Clone(h.versions), maps.Clone(h.files), maps.Clone(h.claims), maps.Clone(h.revisions)
	manifests, refs, tags, times, links, unsized := maps.Clone(o.manifests), maps.Clone(o.refs), maps.Clone(o.tags), maps.Clone(o.tagTimes), maps.Clone(o.links), maps.Clone(o.unsized)
	log := s.promo
	return func() {
		h.versions, h.files, h.claims, h.revisions = versions, files, claims, revisions
		o.manifests, o.refs, o.tags, o.tagTimes, o.links, o.unsized = manifests, refs, tags, times, links, unsized
		s.promo = log
	}
}
