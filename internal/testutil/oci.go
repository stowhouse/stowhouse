package testutil

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// ociContent is the in-memory meta.OCI of Store, with the documented
// semantics (reference checks, immutable tags, keyset listing), so that
// Servers sharing one Store share oci content like replicas sharing a
// database. One mutex makes every put atomic.
type ociContent struct {
	mu        sync.Mutex
	manifests map[string]meta.OCIManifest // by ociKey(repo, name, digest)
	refs      map[string][]meta.OCIRef    // by ociKey(repo, name, parent digest)
	tags      map[string]blob.Digest      // by ociKey(repo, name, tag)
	tagTimes  map[string]time.Time        // when each tag was last pushed, by ociKey(repo, name, tag)
	links     map[string]meta.OCIBlobLink // by ociKey(repo, name, digest)
	uploads   map[string]meta.OCIUpload   // by id
	claims    map[string]string           // claim token by upload id
	// unsized are the links UnsizeBlobLink marked as never measured, by
	// ociKey(repo, name, digest).
	unsized map[string]bool
}

func (o *ociContent) init() {
	if o.manifests == nil {
		o.manifests = map[string]meta.OCIManifest{}
		o.refs = map[string][]meta.OCIRef{}
		o.tags = map[string]blob.Digest{}
		o.tagTimes = map[string]time.Time{}
		o.links = map[string]meta.OCIBlobLink{}
		o.uploads = map[string]meta.OCIUpload{}
		o.claims = map[string]string{}
	}
}

func ociKey(repo, name, s string) string { return hostedKey(repo, name, s) }

// PutOCIManifest implements meta.OCI.
func (s *Store) PutOCIManifest(ctx context.Context, p meta.OCIManifestPut) (meta.OCIPutResult, error) {
	p, err := p.Normalize()
	if err != nil {
		return meta.OCIPutResult{}, err
	}
	release, err := s.guardRefs(meta.BlobRef{Digest: p.Manifest.Digest, Pin: p.Pin})
	if err != nil {
		return meta.OCIPutResult{}, fmt.Errorf("oci manifest %s: %w", p.Manifest.Digest, err)
	}
	defer release()
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	o.init()
	m := p.Manifest
	for _, r := range p.Refs {
		var held bool
		if r.Kind == meta.OCIRefBlob {
			_, held = o.links[ociKey(m.Repo, m.Name, r.Digest.String())]
		} else {
			_, held = o.manifests[ociKey(m.Repo, m.Name, r.Digest.String())]
		}
		if !held {
			return meta.OCIPutResult{}, &meta.OCIRefUnknownError{Repo: m.Repo, Name: m.Name, Ref: r}
		}
	}
	var res meta.OCIPutResult
	tagKey := ociKey(m.Repo, m.Name, p.Tag)
	if old, ok := o.tags[tagKey]; p.Tag != "" && ok && old != m.Digest {
		if !p.MoveTag {
			return meta.OCIPutResult{}, &meta.OCITagExistsError{Repo: m.Repo, Name: m.Name, Tag: p.Tag, Digest: old}
		}
		res.Moved = old
	}
	for _, t := range p.Tags {
		if old, ok := o.tags[ociKey(m.Repo, m.Name, t.Tag)]; ok && old != m.Digest {
			if !t.Move {
				return meta.OCIPutResult{}, &meta.OCITagExistsError{Repo: m.Repo, Name: m.Name, Tag: t.Tag, Digest: old}
			}
			res.MovedTags = append(res.MovedTags, meta.OCITagMove{Tag: t.Tag, From: old})
		}
	}
	key := ociKey(m.Repo, m.Name, m.Digest.String())
	if _, ok := o.manifests[key]; !ok {
		if err := o.overQuotas(m.Repo, m.Name, m.Size, p.MaxBytes, p.NamespaceMaxBytes); err != nil {
			return meta.OCIPutResult{}, err
		}
	}
	if _, ok := o.manifests[key]; !ok {
		o.manifests[key] = m
		o.refs[key] = p.Refs
		res.Created = true
	}
	set := func(tag string) {
		k := ociKey(m.Repo, m.Name, tag)
		if old, ok := o.tags[k]; !ok || old != m.Digest || p.Time.After(o.tagTimes[k]) {
			o.tagTimes[k] = p.Time
		}
		o.tags[k] = m.Digest
	}
	if p.Tag != "" {
		set(p.Tag)
	}
	for _, t := range p.Tags {
		set(t.Tag)
	}
	s.claimOCIName(ctx, m.Repo, m.Name, p.Time, p.Actor)
	return res, nil
}

// GetOCIManifest implements meta.OCI.
func (s *Store) GetOCIManifest(_ context.Context, repo, name string, d blob.Digest) (meta.OCIManifest, error) {
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	m, ok := o.manifests[ociKey(repo, name, d.String())]
	if !ok || d.IsZero() {
		return meta.OCIManifest{}, notFound("oci manifest %s %q %s", repo, name, d)
	}
	return m, nil
}

// GetOCITag implements meta.OCI.
func (s *Store) GetOCITag(_ context.Context, repo, name, tag string) (blob.Digest, error) {
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	d, ok := o.tags[ociKey(repo, name, tag)]
	if !ok || tag == "" {
		return blob.Digest{}, notFound("oci tag %s %s:%s", repo, name, tag)
	}
	return d, nil
}

// ListOCITags implements meta.OCI.
func (s *Store) ListOCITags(_ context.Context, f meta.OCITagFilter) ([]string, error) {
	out := []string{}
	if f.Repo == "" || f.Name == "" || !storableAll(f.Repo, f.Name, f.After) {
		return out, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultPackageLimit
	}
	prefix := ociKey(f.Repo, f.Name, "")
	o := &s.oci
	o.mu.Lock()
	for k := range o.tags {
		if tag, ok := strings.CutPrefix(k, prefix); ok && tag > f.After {
			out = append(out, tag)
		}
	}
	o.mu.Unlock()
	slices.Sort(out)
	return out[:min(len(out), limit)], nil
}

// HasOCIName implements meta.OCI.
func (s *Store) HasOCIName(_ context.Context, repo, name string) (bool, error) {
	prefix := ociKey(repo, name, "")
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	for k := range o.manifests {
		if strings.HasPrefix(k, prefix) {
			return true, nil
		}
	}
	for k := range o.links {
		if strings.HasPrefix(k, prefix) {
			return true, nil
		}
	}
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.claims[hostedKey(repo, name)]
	return ok, nil
}

// CatalogOCINames implements meta.OCI.
func (s *Store) CatalogOCINames(_ context.Context, f meta.OCICatalogFilter) ([]meta.OCICatalogName, error) {
	out := []meta.OCICatalogName{}
	if f.Repo == "" || !storableAll(f.Repo, f.Prefix, f.After) {
		return out, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultPackageLimit
	}
	names := map[string]bool{} // whether the name has a manifest
	if f.Cached {
		s.MemStore.mu.Lock()
		for _, a := range s.arts {
			if name := a.Coordinates.Name; a.Repo == f.Repo {
				names[name] = names[name] || a.Coordinates.Ecosystem == "oci" && a.Filename == meta.OCICachedManifestFilename
			}
		}
		s.MemStore.mu.Unlock()
	} else {
		s.oci.mu.Lock()
		s.hosted.mu.Lock()
		for _, c := range s.hosted.claims {
			if c.Repo == f.Repo {
				names[c.Name] = false
			}
		}
		s.hosted.mu.Unlock()
		for _, m := range s.oci.manifests {
			if _, ok := names[m.Name]; ok && m.Repo == f.Repo {
				names[m.Name] = true
			}
		}
		s.oci.mu.Unlock()
	}
	for name, manifests := range names {
		if name > f.After && strings.HasPrefix(name, f.Prefix) {
			out = append(out, meta.OCICatalogName{Name: name, Manifests: manifests})
		}
	}
	slices.SortFunc(out, func(a, b meta.OCICatalogName) int { return strings.Compare(a.Name, b.Name) })
	return out[:min(len(out), limit)], nil
}

// claimOCIName claims image name of repo unless it is claimed, as the
// Postgres store does in the transaction of every oci write. The caller
// holds oci.mu; hosted.mu is always taken after it.
func (s *Store) claimOCIName(ctx context.Context, repo, name string, at time.Time, by string) {
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	if k := hostedKey(repo, name); h.claims[k].Name == "" {
		h.claims[k] = meta.HostedClaim{Repo: repo, Name: name, ClaimedAt: at, ClaimedBy: by}
		meta.ReportClaimInserted(ctx)
	}
}

// ClaimOCIName implements meta.OCIWrites.
func (s *Store) ClaimOCIName(ctx context.Context, c meta.HostedClaim) error {
	if err := meta.ValidateImportedClaim(c); err != nil {
		return err
	}
	s.claimOCIName(ctx, c.Repo, c.Name, dbTime(c.ClaimedAt), c.ClaimedBy)
	return nil
}

// inUse reports whether image name of repo has a manifest, a blob link or
// an upload session. The caller holds o.mu.
func (o *ociContent) inUse(repo, name string) bool {
	prefix := ociKey(repo, name, "")
	for k := range o.manifests {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	for k := range o.links {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	for _, u := range o.uploads {
		if u.Repo == repo && u.Name == name {
			return true
		}
	}
	return false
}

// LinkOCIBlob implements meta.OCI.
func (s *Store) LinkOCIBlob(ctx context.Context, l meta.OCIBlobLink) error {
	l, err := l.Normalize()
	if err != nil {
		return err
	}
	release, err := s.guardRefs(meta.BlobRef{Digest: l.Digest, Pin: l.Pin})
	if err != nil {
		return fmt.Errorf("oci blob link %s: %w", l.Digest, err)
	}
	defer release()
	l.Pin = 0
	limit := l.MaxBytes
	l.MaxBytes = 0
	nsLimits := l.NamespaceMaxBytes
	l.NamespaceMaxBytes = nil
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	o.init()
	key := ociKey(l.Repo, l.Name, l.Digest.String())
	if _, ok := o.links[key]; !ok {
		if err := o.overQuotas(l.Repo, l.Name, l.Size, limit, nsLimits); err != nil {
			return err
		}
		o.links[key] = l
		if l.Size == 0 && l.Digest != blob.Sum(nil) {
			// Unknown, as Postgres stores it: the reconcile measures it.
			// The empty blob's size is known from its digest.
			if o.unsized == nil {
				o.unsized = map[string]bool{}
			}
			o.unsized[key] = true
		}
	}
	s.claimOCIName(ctx, l.Repo, l.Name, l.CreatedAt, l.CreatedBy)
	return nil
}

// GetOCIBlobLink implements meta.OCI.
func (s *Store) GetOCIBlobLink(_ context.Context, repo, name string, d blob.Digest) (meta.OCIBlobLink, error) {
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	l, ok := o.links[ociKey(repo, name, d.String())]
	if !ok || d.IsZero() {
		return meta.OCIBlobLink{}, notFound("oci blob link %s %q %s", repo, name, d)
	}
	return l, nil
}

// ListOCIIndexes implements meta.OCI.
func (s *Store) ListOCIIndexes(_ context.Context, repo, name string, child blob.Digest, limit int) ([]blob.Digest, error) {
	out := []blob.Digest{}
	if repo == "" || name == "" || child.IsZero() {
		return out, nil
	}
	if limit <= 0 {
		limit = meta.DefaultPackageLimit
	}
	prefix := ociKey(repo, name, "")
	o := &s.oci
	o.mu.Lock()
	for k, refs := range o.refs {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		for _, r := range refs {
			if r.Kind == meta.OCIRefManifest && r.Digest == child {
				out = append(out, o.manifests[k].Digest)
			}
		}
	}
	o.mu.Unlock()
	slices.SortFunc(out, func(a, b blob.Digest) int { return slices.Compare(a[:], b[:]) })
	return out[:min(len(out), limit)], nil
}
