package testutil

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// The in-memory meta.OCIWrites of Store, under the same mutex as the rest
// of its oci content, so every check and write is one atomic step.

func uploadNotFound(id string) error { return notFound("oci upload %q", id) }

// CreateOCIUpload implements meta.OCIWrites.
func (s *Store) CreateOCIUpload(ctx context.Context, u meta.OCIUpload, maxOpen int) error {
	u, err := u.Normalize()
	if err != nil {
		return err
	}
	refs := make([]meta.BlobRef, len(u.Chunks))
	for i, c := range u.Chunks {
		refs[i] = meta.BlobRef{Digest: c}
	}
	release, err := s.guardRefs(refs...)
	if err != nil {
		return fmt.Errorf("oci upload %q: %w", u.ID, err)
	}
	defer release()
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	o.init()
	if _, ok := o.uploads[u.ID]; ok {
		return meta.ErrExists
	}
	if maxOpen > 0 {
		open := 0
		for _, v := range o.uploads {
			if v.CreatedBy == u.CreatedBy && v.ExpiresAt.After(u.CreatedAt) {
				open++
			}
		}
		if open >= maxOpen {
			return meta.ErrOCIUploadLimit
		}
	}
	u.Chunks = slices.Clone(u.Chunks)
	o.uploads[u.ID] = u
	s.claimOCIName(ctx, u.Repo, u.Name, u.CreatedAt, u.CreatedBy)
	return nil
}

// claimed reports whether a claim holds u at now. The caller holds o.mu.
func (o *ociContent) claimed(u meta.OCIUpload, now time.Time) bool { return u.ClaimedUntil.After(now) }

// GetOCIUpload implements meta.OCIWrites.
func (s *Store) GetOCIUpload(_ context.Context, id string, now time.Time) (meta.OCIUpload, error) {
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	u, ok := o.uploads[id]
	if !ok || !u.ExpiresAt.After(now) {
		return meta.OCIUpload{}, uploadNotFound(id)
	}
	u.Chunks = slices.Clone(u.Chunks)
	return u, nil
}

// AppendOCIUpload implements meta.OCIWrites.
func (s *Store) AppendOCIUpload(_ context.Context, a meta.OCIUploadAppend) (meta.OCIUpload, error) {
	if a.ID == "" || a.Offset < 0 || a.Size < 0 || a.Chunk.IsZero() || a.ExpiresAt.IsZero() || a.Now.IsZero() {
		return meta.OCIUpload{}, meta.ErrInvalid
	}
	release, err := s.guardRefs(meta.BlobRef{Digest: a.Chunk, Pin: a.Pin})
	if err != nil {
		return meta.OCIUpload{}, fmt.Errorf("oci upload %q: %w", a.ID, err)
	}
	defer release()
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	u, ok := o.uploads[a.ID]
	switch {
	case !ok || !u.ExpiresAt.After(a.Now):
		return meta.OCIUpload{}, uploadNotFound(a.ID)
	case o.claimed(u, a.Now):
		return meta.OCIUpload{}, meta.ErrOCIUploadClaimed
	case u.Size != a.Offset:
		return meta.OCIUpload{}, &meta.OCIUploadOffsetError{ID: a.ID, Size: u.Size}
	}
	u.Size += a.Size
	u.Chunks = append(slices.Clone(u.Chunks), a.Chunk)
	u.ExpiresAt = dbTime(a.ExpiresAt)
	o.uploads[a.ID] = u
	u.Chunks = slices.Clone(u.Chunks)
	return u, nil
}

// ClaimOCIUpload implements meta.OCIWrites.
func (s *Store) ClaimOCIUpload(_ context.Context, c meta.OCIUploadClaim) (meta.OCIUpload, error) {
	if c.ID == "" || c.Token == "" || c.Now.IsZero() || !c.Until.After(c.Now) || !storableAll(c.Token) {
		return meta.OCIUpload{}, meta.ErrInvalid
	}
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	u, ok := o.uploads[c.ID]
	switch {
	case !ok || !u.ExpiresAt.After(c.Now):
		return meta.OCIUpload{}, uploadNotFound(c.ID)
	case o.claimed(u, c.Now):
		return meta.OCIUpload{}, meta.ErrOCIUploadClaimed
	}
	u.ClaimedUntil = dbTime(c.Until)
	if u.ClaimedUntil.After(u.ExpiresAt) {
		u.ExpiresAt = u.ClaimedUntil
	}
	o.uploads[c.ID] = u
	o.claims[c.ID] = c.Token
	u.Chunks = slices.Clone(u.Chunks)
	return u, nil
}

// ReleaseOCIUpload implements meta.OCIWrites.
func (s *Store) ReleaseOCIUpload(_ context.Context, id, token string) error {
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	if u, ok := o.uploads[id]; ok && token != "" && o.claims[id] == token {
		u.ClaimedUntil = time.Time{}
		o.uploads[id] = u
		delete(o.claims, id)
	}
	return nil
}

// DeleteOCIUpload implements meta.OCIWrites.
func (s *Store) DeleteOCIUpload(_ context.Context, id, token string, now time.Time) error {
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	u, ok := o.uploads[id]
	switch {
	case !ok:
		return uploadNotFound(id)
	case token != "":
		if o.claims[id] != token {
			return uploadNotFound(id)
		}
	case !u.ExpiresAt.After(now):
		return uploadNotFound(id)
	case o.claimed(u, now):
		return meta.ErrOCIUploadClaimed
	}
	delete(o.uploads, id)
	delete(o.claims, id)
	return nil
}

// DeleteExpiredOCIUploads implements meta.OCIWrites.
func (s *Store) DeleteExpiredOCIUploads(_ context.Context, now time.Time) (int, error) {
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for id, u := range o.uploads {
		if !u.ExpiresAt.After(now) && !o.claimed(u, now) {
			delete(o.uploads, id)
			delete(o.claims, id)
			n++
		}
	}
	return n, nil
}

// ociReferencedBy returns the first manifest of image name (in digest
// order) that references d of kind, or false. The caller holds o.mu.
func (o *ociContent) ociReferencedBy(repo, name, kind string, d blob.Digest) (blob.Digest, bool) {
	prefix := ociKey(repo, name, "")
	var by []blob.Digest
	for k, refs := range o.refs {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		for _, r := range refs {
			if r.Kind == kind && r.Digest == d {
				by = append(by, o.manifests[k].Digest)
			}
		}
	}
	if len(by) == 0 {
		return blob.Digest{}, false
	}
	return slices.MinFunc(by, func(a, b blob.Digest) int { return slices.Compare(a[:], b[:]) }), true
}

// DeleteOCIManifest implements meta.OCIWrites.
func (s *Store) DeleteOCIManifest(_ context.Context, d meta.OCIManifestDelete) ([]string, error) {
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	key := ociKey(d.Repo, d.Name, d.Digest.String())
	if _, ok := o.manifests[key]; !ok || d.Digest.IsZero() {
		return nil, notFound("oci manifest %s %q %s", d.Repo, d.Name, d.Digest)
	}
	if by, ok := o.ociReferencedBy(d.Repo, d.Name, meta.OCIRefManifest, d.Digest); ok {
		return nil, &meta.OCIReferencedError{Repo: d.Repo, Name: d.Name, Digest: d.Digest, By: by}
	}
	prefix := ociKey(d.Repo, d.Name, "")
	tags := []string{}
	for k, v := range o.tags {
		if tag, ok := strings.CutPrefix(k, prefix); ok && v == d.Digest {
			if meta.MatchOCITag(d.Immutable, tag) {
				return nil, &meta.OCITagImmutableError{Repo: d.Repo, Name: d.Name, Tag: tag}
			}
			tags = append(tags, tag)
		}
	}
	for _, tag := range tags {
		delete(o.tags, prefix+tag)
	}
	delete(o.manifests, key)
	delete(o.refs, key)
	s.dropAccess(d.Repo, d.Name, meta.OCIDigestVersion(d.Digest))
	slices.Sort(tags)
	return tags, nil
}

// DeleteOCITag implements meta.OCIWrites.
func (s *Store) DeleteOCITag(_ context.Context, repo, name, tag string) (blob.Digest, error) {
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	key := ociKey(repo, name, tag)
	d, ok := o.tags[key]
	if !ok || tag == "" {
		return blob.Digest{}, notFound("oci tag %s %s:%s", repo, name, tag)
	}
	delete(o.tags, key)
	return d, nil
}

// DeleteOCIBlobLink implements meta.OCIWrites.
func (s *Store) DeleteOCIBlobLink(_ context.Context, repo, name string, d blob.Digest) error {
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	key := ociKey(repo, name, d.String())
	if _, ok := o.links[key]; !ok || d.IsZero() {
		return notFound("oci blob link %s %q %s", repo, name, d)
	}
	if by, ok := o.ociReferencedBy(repo, name, meta.OCIRefBlob, d); ok {
		return &meta.OCIReferencedError{Repo: repo, Name: name, Digest: d, By: by}
	}
	delete(o.links, key)
	delete(o.unsized, key)
	return nil
}

// ListOCIReferrers implements meta.OCIWrites.
func (s *Store) ListOCIReferrers(_ context.Context, f meta.OCIReferrerFilter) ([]meta.OCIManifest, error) {
	out := []meta.OCIManifest{}
	if f.Repo == "" || f.Name == "" || f.Subject.IsZero() || !storableAll(f.Repo, f.Name, f.ArtifactType) {
		return out, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultPackageLimit
	}
	prefix := ociKey(f.Repo, f.Name, "")
	o := &s.oci
	o.mu.Lock()
	for k, m := range o.manifests {
		if strings.HasPrefix(k, prefix) && m.Subject == f.Subject && (f.ArtifactType == "" || m.ArtifactType == f.ArtifactType) &&
			(f.After.IsZero() || slices.Compare(m.Digest[:], f.After[:]) > 0) {
			out = append(out, m)
		}
	}
	o.mu.Unlock()
	slices.SortFunc(out, func(a, b meta.OCIManifest) int { return slices.Compare(a.Digest[:], b.Digest[:]) })
	return out[:min(len(out), limit)], nil
}
