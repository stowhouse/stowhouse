package oci

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Promotion out of a proxy's cache (ADR 0035). A proxy holds an image as
// artifact index entries (its manifests and blobs, by digest) and cached
// documents (its tags and referrer listings), not as the rows a hosted
// repository holds. CacheStore shows the first as the second, read-only,
// so that PromotionClosure works a closure out of a cache as it does out
// of a hosted repository.

// UpstreamName is the name of image name of proxy repository repo on its
// upstream, the name its cache is keyed by: name itself, or on Docker Hub
// "library/<name>" for a one-component name.
func UpstreamName(repo config.Repository, name string) string {
	if isDockerHub(repo) && !strings.Contains(name, "/") {
		return "library/" + name
	}
	return name
}

// isDockerHub reports whether proxy repository repo's upstream is Docker
// Hub, whose one-component names are short for "library/<name>".
func isDockerHub(repo config.Repository) bool {
	u, err := url.Parse(repo.Upstream.URL)
	return err == nil && slices.Contains(dockerHubHosts, strings.ToLower(u.Hostname()))
}

// CacheSource is what a CacheStore reads a proxy's cache from.
type CacheSource interface {
	meta.OCI
	meta.Artifacts
	meta.Documents
}

// CacheStore is a meta.OCI whose reads of one image of one proxy
// repository are answered from the proxy's cache: a manifest is the
// artifact index entry of its digest, with the entry's creation time (the
// first time the proxy fetched the bytes); a blob link is a blob's entry,
// when the blob store holds the bytes; a tag is the tag's cached document;
// the referrers of a manifest are the manifests its cached referrers
// listing names that the cache holds. Everything else is the underlying
// store's answer. It writes nothing. Not for concurrent use.
type CacheStore struct {
	CacheSource
	blobs      blob.Store
	repo, name string
	upstream   string
	by         string
	missing    string
	tagKeys    map[string]string
}

// NewCacheStore returns the CacheStore of image name (as clients of the
// proxy spell it) of proxy repository repo. by is recorded as who stored
// the rows it shows.
func NewCacheStore(src CacheSource, blobs blob.Store, repo config.Repository, name, by string) *CacheStore {
	return &CacheStore{CacheSource: src, blobs: blobs, repo: repo.Name, name: name, upstream: UpstreamName(repo, name), by: by,
		tagKeys: map[string]string{}}
}

// Upstream is the image's name in the cache (UpstreamName).
func (s *CacheStore) Upstream() string { return s.upstream }

// Missing names the first manifest or blob of the image that was asked
// for and that the cache does not hold, or is "".
func (s *CacheStore) Missing() string { return s.missing }

// TagKeys are the document cache keys of the tags read so far, by tag
// (meta.OCICachedSource.TagKeys).
func (s *CacheStore) TagKeys() map[string]string { return s.tagKeys }

func (s *CacheStore) cached(repo, name string) bool { return repo == s.repo && name == s.name }

// entry returns the artifact index entry of d under file.
func (s *CacheStore) entry(ctx context.Context, d blob.Digest, file string) (meta.Artifact, error) {
	a, err := s.GetArtifact(ctx, meta.ArtifactKey{Repo: s.repo, Coordinates: coords(s.upstream, d), Filename: file})
	if err == nil && a.Digest != d {
		err = fmt.Errorf("oci: cached %s %s of %s: %w", file, d, s.upstream, meta.ErrNotFound)
	}
	return a, err
}

func (s *CacheStore) miss(what string, d blob.Digest) {
	if s.missing == "" {
		s.missing = what + " " + d.String()
	}
}

// GetOCIManifest implements meta.OCI.
func (s *CacheStore) GetOCIManifest(ctx context.Context, repo, name string, d blob.Digest) (meta.OCIManifest, error) {
	if !s.cached(repo, name) {
		return s.CacheSource.GetOCIManifest(ctx, repo, name, d)
	}
	m, err := s.manifest(ctx, d)
	if errors.Is(err, meta.ErrNotFound) {
		s.miss("manifest", d)
	}
	return m, err
}

// manifest returns the row of cached manifest d.
func (s *CacheStore) manifest(ctx context.Context, d blob.Digest) (meta.OCIManifest, error) {
	a, err := s.entry(ctx, d, manifestFile)
	if err != nil {
		return meta.OCIManifest{}, err
	}
	body, err := readBlob(ctx, s.blobs, d, MaxManifestBytes)
	switch {
	case errors.Is(err, blob.ErrNotFound):
		return meta.OCIManifest{}, fmt.Errorf("oci: cached manifest %s of %s: %w", d, s.upstream, meta.ErrNotFound)
	case err != nil:
		return meta.OCIManifest{}, err
	}
	m, err := parseUpstreamManifest(body)
	if err != nil {
		return meta.OCIManifest{}, fmt.Errorf("oci: cached manifest %s of %s: %w", d, s.upstream, err)
	}
	annotations, err := storedAnnotations(m.Annotations)
	if err != nil {
		return meta.OCIManifest{}, fmt.Errorf("oci: annotations of cached manifest %s of %s: %w", d, s.upstream, err)
	}
	return meta.OCIManifest{Repo: s.repo, Name: s.name, Digest: d, MediaType: m.MediaType, ArtifactType: m.ArtifactType,
		Subject: m.Subject, Annotations: annotations, Size: int64(len(body)), CreatedAt: a.CreatedAt, CreatedBy: s.by}, nil
}

// GetOCIBlobLink implements meta.OCI.
func (s *CacheStore) GetOCIBlobLink(ctx context.Context, repo, name string, d blob.Digest) (meta.OCIBlobLink, error) {
	if !s.cached(repo, name) {
		return s.CacheSource.GetOCIBlobLink(ctx, repo, name, d)
	}
	a, err := s.entry(ctx, d, blobFile)
	if err == nil {
		// An entry whose bytes left the blob store is not a blob a
		// target can link.
		if _, serr := s.blobs.Stat(ctx, d); errors.Is(serr, blob.ErrNotFound) {
			err = fmt.Errorf("oci: cached blob %s of %s: %w", d, s.upstream, meta.ErrNotFound)
		} else if serr != nil {
			return meta.OCIBlobLink{}, serr
		}
	}
	if err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			s.miss("blob", d)
		}
		return meta.OCIBlobLink{}, err
	}
	return meta.OCIBlobLink{Repo: s.repo, Name: s.name, Digest: d, CreatedAt: a.CreatedAt, CreatedBy: s.by, Size: a.Size}, nil
}

// GetOCITag implements meta.OCI.
func (s *CacheStore) GetOCITag(ctx context.Context, repo, name, tag string) (blob.Digest, error) {
	if !s.cached(repo, name) {
		return s.CacheSource.GetOCITag(ctx, repo, name, tag)
	}
	key := tagRequest(s.upstream, tag).Key
	doc, err := s.GetDocument(ctx, s.repo, key)
	if err != nil {
		return blob.Digest{}, err
	}
	if doc.NotFound || doc.Digest.IsZero() {
		return blob.Digest{}, fmt.Errorf("oci: cached tag %s of %s: %w", tag, s.upstream, meta.ErrNotFound)
	}
	s.tagKeys[tag] = key
	return doc.Digest, nil
}

// ListOCIReferrers implements meta.OCI.
func (s *CacheStore) ListOCIReferrers(ctx context.Context, f meta.OCIReferrerFilter) ([]meta.OCIManifest, error) {
	if !s.cached(f.Repo, f.Name) {
		return s.CacheSource.ListOCIReferrers(ctx, f)
	}
	doc, err := s.GetDocument(ctx, s.repo, "referrers/"+s.upstream+"@"+f.Subject.String())
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return nil, nil
	case err != nil:
		return nil, err
	case doc.NotFound || doc.Digest.IsZero():
		return nil, nil
	}
	body, err := readBlob(ctx, s.blobs, doc.Digest, MaxManifestBytes)
	if errors.Is(err, blob.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	index, err := parseUpstreamManifest(body)
	if err != nil || !index.IsIndex() {
		// A listing the proxy would not serve lists nothing.
		return nil, nil //nolint:nilerr // See the comment.
	}
	var out []meta.OCIManifest
	seen := map[blob.Digest]bool{}
	for _, desc := range index.Manifests {
		if seen[desc.Digest] || !f.After.IsZero() && slices.Compare(desc.Digest[:], f.After[:]) <= 0 {
			continue
		}
		seen[desc.Digest] = true
		m, err := s.manifest(ctx, desc.Digest)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			continue
		case err != nil:
			return nil, err
		}
		// What the upstream lists is a hint; the manifest says whose
		// referrer it is.
		if m.Subject != f.Subject || f.ArtifactType != "" && m.ArtifactType != f.ArtifactType {
			continue
		}
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b meta.OCIManifest) int { return slices.Compare(a.Digest[:], b.Digest[:]) })
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}
