package meta

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// OCI repositories (ADR 0021) store images and other OCI artifacts. Every
// manifest and blob is a blob in the content-addressed store under its
// SHA-256 digest; this store records which of them each image name of a
// repository may serve, so that a digest stored for one image (or one
// repository) is invisible to every other, as the distribution spec
// requires:
//
//   - a blob link makes a blob (a config or a layer) readable under one
//     repository and image name;
//   - a manifest row makes a manifest readable under one repository and
//     image name, and records what it references (its blobs, and for an
//     index its child manifests) and its subject;
//   - a tag points one name of an image at one of its manifests.
//
// Deleting a repository's configuration leaves these rows, as for hosted
// content.

// OCI reference kinds: what a manifest references.
const (
	// OCIRefBlob is a blob a manifest references: its config or a layer.
	OCIRefBlob = "blob"
	// OCIRefManifest is a manifest an index references.
	OCIRefManifest = "manifest"
)

// ErrOCIRefUnknown is wrapped by the error from PutOCIManifest when the
// manifest references a blob that is not linked under its image name, or
// a manifest the image does not hold. The distribution spec answers it
// with MANIFEST_BLOB_UNKNOWN.
var ErrOCIRefUnknown = errors.New("manifest references unknown content")

// OCIRefUnknownError is the error, wrapping ErrOCIRefUnknown, naming the
// first reference of a manifest that the image does not hold.
type OCIRefUnknownError struct {
	Repo, Name string
	Ref        OCIRef
}

func (e *OCIRefUnknownError) Error() string {
	return fmt.Sprintf("oci repository %s: image %q holds no %s %s", e.Repo, e.Name, e.Ref.Kind, e.Ref.Digest)
}

// Unwrap makes the error match ErrOCIRefUnknown.
func (e *OCIRefUnknownError) Unwrap() error { return ErrOCIRefUnknown }

// OCITagExistsError is the error, wrapping ErrExists, from PutOCIManifest
// when the tag it would set points at another manifest and the put does
// not move tags (an immutable tag).
type OCITagExistsError struct {
	Repo, Name, Tag string
	// Digest is the manifest the tag points at.
	Digest blob.Digest
}

func (e *OCITagExistsError) Error() string {
	return fmt.Sprintf("oci repository %s: tag %s:%s already points at %s", e.Repo, e.Name, e.Tag, e.Digest)
}

// Unwrap makes the error match ErrExists (and so ErrConflict).
func (e *OCITagExistsError) Unwrap() error { return ErrExists }

// OCIRef is one reference of a manifest.
//
// Invariants: Kind is OCIRefBlob or OCIRefManifest; Digest is non-zero.
type OCIRef struct {
	Kind   string
	Digest blob.Digest
}

// OCIManifest is one manifest held under an image name of an oci
// repository. Its bytes are the blob of Digest.
//
// Invariants: Repo, Name, MediaType and CreatedBy are non-empty and
// storable; ArtifactType is storable; Digest is non-zero; Size is not
// negative; CreatedAt is non-zero.
type OCIManifest struct {
	Repo string
	// Name is the image name within the repository ("library/nginx").
	Name   string
	Digest blob.Digest
	// MediaType is the manifest's media type, served as its Content-Type.
	MediaType string
	// ArtifactType is the manifest's artifact type as the referrers API
	// reports it, or "".
	ArtifactType string
	// Subject is the digest of the manifest this one refers to (a
	// signature, an SBOM), or zero.
	Subject blob.Digest
	// Annotations are the manifest's annotations as a JSON object, or ""
	// for none, as the referrers API reports them.
	Annotations string
	Size        int64
	CreatedAt   time.Time
	CreatedBy   string
}

// OCITagPut is one more tag an OCIManifestPut points at its manifest.
//
// Invariants: Tag is non-empty and storable.
type OCITagPut struct {
	Tag string
	// Move allows the tag to move from another manifest, as
	// OCIManifestPut.MoveTag does for its Tag.
	Move bool
}

// OCITagMove is a tag a put moved, and the manifest it pointed at before.
type OCITagMove struct {
	Tag  string
	From blob.Digest
}

// OCIManifestPut stores one manifest, its references and optionally tags
// in one transaction.
//
// Invariants: Manifest passes OCIManifest's invariants once filled from
// the put; every ref passes OCIRef's and none appears twice; Tag is
// storable; every entry of Tags passes OCITagPut's and no tag appears
// twice, in Tags or as Tag; Actor is non-empty and storable; Time is
// non-zero.
type OCIManifestPut struct {
	// Manifest is stored unless the image holds it already, which keeps
	// the stored row (a manifest is content-addressed: the same digest is
	// the same manifest). Its CreatedAt and CreatedBy are set from the put.
	Manifest OCIManifest
	// Refs are what the manifest references. Each must be held by the
	// image (a blob linked under its name, or a manifest it holds), or the
	// put fails with an *OCIRefUnknownError and writes nothing.
	Refs []OCIRef
	// Tag, when set, is pointed at the manifest.
	Tag string
	// MoveTag allows Tag to move from another manifest to this one. Without
	// it, a tag pointing elsewhere fails the put with an
	// *OCITagExistsError and nothing is written.
	MoveTag bool
	// Tags are further tags pointed at the manifest in the same
	// transaction, each with its own permission to move (the tag query
	// parameters of a push by digest). One that points elsewhere and may
	// not move fails the put with an *OCITagExistsError and nothing is
	// written, whatever the other tags.
	Tags []OCITagPut
	// Actor is who stored the manifest: a token name or session subject.
	Actor string
	Time  time.Time
	// Pin is the writer's own pin of the manifest's blob (ADR 0038); zero
	// claims an existing reference.
	Pin blob.PinID
	// MaxBytes, when positive, is the repository's quota, as for
	// HostedPublish.MaxBytes.
	MaxBytes int64
	// NamespaceMaxBytes, when not empty, is the repository's limit per
	// namespace (quota.namespaces; ADR 0044, amendment), enforced like
	// MaxBytes on the namespace the write's name is in
	// (HostedNamespace, OCINamespace). It is not stored.
	NamespaceMaxBytes map[string]int64
}

// OCIPutResult is what PutOCIManifest did.
type OCIPutResult struct {
	// Created reports whether the manifest was new to the image.
	Created bool
	// Moved is the manifest Tag pointed at before the put when the put
	// moved it, or zero.
	Moved blob.Digest
	// MovedTags are the entries of OCIManifestPut.Tags the put moved, in
	// tag order.
	MovedTags []OCITagMove
}

// OCIBlobLink makes a blob readable under an image name of an oci
// repository.
//
// Invariants: Repo, Name and CreatedBy are non-empty and storable; Digest
// is non-zero; CreatedAt is non-zero.
type OCIBlobLink struct {
	Repo      string
	Name      string
	Digest    blob.Digest
	CreatedAt time.Time
	CreatedBy string
	// Size is the blob's size, which the repository's usage counts (ADR
	// 0044). Not negative. 0 is unknown: the link is stored unmeasured,
	// counts 0 bytes and reads 0 until the usage reconcile job measures
	// it, as do links written before sizes were recorded. While it is
	// unmeasured, writes that add bytes under a limit of its repository
	// or its namespace are refused (QuotaError.Unmeasured). The link of
	// the empty blob is always measured: its digest tells its size.
	Size int64
	// Pin is the writer's own pin of the blob (blob.Info.Pin, or
	// BlobGC.PinBlob's), which the store's blob guard checks (ADR 0038).
	// Zero claims an existing reference instead. It is not stored, and
	// reads leave it zero.
	Pin blob.PinID
	// MaxBytes, when positive, is the repository's quota, as for
	// HostedPublish.MaxBytes. It is not stored, and reads leave it zero.
	MaxBytes int64
	// NamespaceMaxBytes, when not empty, is the repository's limit per
	// namespace (quota.namespaces; ADR 0044, amendment), enforced like
	// MaxBytes on the namespace the write's name is in
	// (HostedNamespace, OCINamespace). It is not stored.
	NamespaceMaxBytes map[string]int64
}

// OCITagFilter selects the tags of one image for ListOCITags.
type OCITagFilter struct {
	// Repo and Name are required.
	Repo, Name string
	// After returns only tags that sort after it byte for byte: the cursor
	// of the next page is the last tag of the previous one.
	After string
	// Limit caps the number of tags returned. Zero or negative means
	// DefaultPackageLimit.
	Limit int
}

// OCICatalogFilter selects the image names of one repository for
// CatalogOCINames.
type OCICatalogFilter struct {
	// Repo is required.
	Repo string
	// Cached lists the images an oci proxy has in its cache, by their
	// upstream names, rather than those an oci hosted repository holds or
	// has claimed.
	Cached bool
	// Prefix returns only names that start with it.
	Prefix string
	// After returns only names that sort after it byte for byte: the
	// cursor of the next page is the last name of the previous one.
	After string
	// Limit caps the number of names returned. Zero or negative means
	// DefaultPackageLimit.
	Limit int
}

// OCICatalogName is an image name of a repository.
type OCICatalogName struct {
	Name string
	// Manifests reports whether the repository holds a manifest of the
	// image. A hosted repository without one has only claimed the name or
	// holds blobs pushed ahead of a manifest; a proxy has only blobs of it
	// left in its cache.
	Manifests bool
}

// OCI stores what oci repositories hold. Reads of a value that is not
// storable find nothing, as for the other read methods.
type OCI interface {
	OCIWrites
	// PutOCIManifest writes p in one transaction. The references it checks
	// are locked to the commit, so content a concurrent writer removes
	// cannot be referenced by a manifest that commits after it.
	PutOCIManifest(ctx context.Context, p OCIManifestPut) (OCIPutResult, error)
	// GetOCIManifest returns the manifest of digest d held by image name
	// of repo, or an error wrapping ErrNotFound.
	GetOCIManifest(ctx context.Context, repo, name string, d blob.Digest) (OCIManifest, error)
	// GetOCITag returns the digest of the manifest tag points at, or an
	// error wrapping ErrNotFound.
	GetOCITag(ctx context.Context, repo, name, tag string) (blob.Digest, error)
	// ListOCITags returns the tags of f.Name in byte order (keyset
	// pagination on f.After). An image with none returns an empty slice
	// and no error.
	ListOCITags(ctx context.Context, f OCITagFilter) ([]string, error)
	// HasOCIName reports whether image name of repo is the repository's:
	// it holds a manifest or a blob link, or is claimed (GetHostedClaim).
	// PutOCIManifest, LinkOCIBlob and CreateOCIUpload claim the name in
	// their transaction, so a name is claimed from its first upload
	// session and stays claimed when its content is deleted, until
	// DeleteHostedClaim releases it (ADR 0041, as amended). Each reports
	// the claim it inserts (ReportClaimInserted), as PromoteOCI and
	// ClaimOCIName do.
	HasOCIName(ctx context.Context, repo, name string) (bool, error)
	// CatalogOCINames returns the image names of f.Repo in byte order (keyset
	// pagination on f.After): the names HasOCIName reports, or with
	// f.Cached those a proxy caches something of. Its cost follows the
	// number of names returned, not what the repository holds. None is an
	// empty slice and no error.
	CatalogOCINames(ctx context.Context, f OCICatalogFilter) ([]OCICatalogName, error)
	// LinkOCIBlob records l, keeping the existing link (and its CreatedAt)
	// when the blob is linked under the name already.
	LinkOCIBlob(ctx context.Context, l OCIBlobLink) error
	// GetOCIBlobLink returns the link of digest d under image name of
	// repo, or an error wrapping ErrNotFound.
	GetOCIBlobLink(ctx context.Context, repo, name string, d blob.Digest) (OCIBlobLink, error)
	// ListOCIIndexes returns the digests of the indexes of image name of
	// repo that list manifest child, in byte order, at most limit (zero or
	// negative: DefaultPackageLimit). None is an empty slice and no error.
	ListOCIIndexes(ctx context.Context, repo, name string, child blob.Digest, limit int) ([]blob.Digest, error)
}

// Normalize fills p's manifest from the put (CreatedAt, CreatedBy), sorts
// the references and checks the invariants, so that every store writes the
// same thing. It returns an error wrapping ErrInvalid. Stores call it;
// callers need not.
func (p OCIManifestPut) Normalize() (OCIManifestPut, error) {
	m := p.Manifest
	switch {
	case p.Actor == "":
		return p, invalid("oci manifest put %s %q: actor is required", m.Repo, m.Name)
	case p.Time.IsZero():
		return p, invalid("oci manifest put %s %q: time is required", m.Repo, m.Name)
	}
	if err := checkStorable("oci manifest put", "actor", p.Actor, "tag", p.Tag); err != nil {
		return p, err
	}
	p.Time = toDB(p.Time)
	m.CreatedAt, m.CreatedBy = p.Time, p.Actor
	if err := m.validate(); err != nil {
		return p, err
	}
	p.Manifest = m
	refs := slices.Clone(p.Refs)
	// Sorted, so concurrent puts lock rows in one order.
	slices.SortFunc(refs, func(a, b OCIRef) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), slices.Compare(a.Digest[:], b.Digest[:]))
	})
	for i, r := range refs {
		switch {
		case r.Kind != OCIRefBlob && r.Kind != OCIRefManifest:
			return p, invalid("oci manifest %s %q %s: reference kind %q", m.Repo, m.Name, m.Digest, r.Kind)
		case r.Digest.IsZero():
			return p, invalid("oci manifest %s %q %s: reference without a digest", m.Repo, m.Name, m.Digest)
		case r.Kind == OCIRefManifest && r.Digest == m.Digest:
			return p, invalid("oci manifest %s %q %s: references itself", m.Repo, m.Name, m.Digest)
		case i > 0 && refs[i-1] == r:
			return p, invalid("oci manifest %s %q %s: reference %s %s twice", m.Repo, m.Name, m.Digest, r.Kind, r.Digest)
		}
	}
	p.Refs = refs
	// Sorted, so concurrent puts lock tag rows in one order.
	tags := slices.Clone(p.Tags)
	slices.SortFunc(tags, func(a, b OCITagPut) int { return cmp.Compare(a.Tag, b.Tag) })
	for i, t := range tags {
		switch {
		case t.Tag == "":
			return p, invalid("oci manifest put %s %q %s: empty tag", m.Repo, m.Name, m.Digest)
		case t.Tag == p.Tag || i > 0 && tags[i-1].Tag == t.Tag:
			return p, invalid("oci manifest put %s %q %s: tag %q twice", m.Repo, m.Name, m.Digest, t.Tag)
		}
		if err := checkStorable("oci manifest put", "tag", t.Tag); err != nil {
			return p, err
		}
	}
	p.Tags = tags
	return p, nil
}

func (m OCIManifest) validate() error {
	switch {
	case m.Repo == "" || m.Name == "":
		return invalid("oci manifest: repo and name are required")
	case m.Digest.IsZero():
		return invalid("oci manifest %s %q: digest is required", m.Repo, m.Name)
	case m.MediaType == "":
		return invalid("oci manifest %s %q %s: media type is required", m.Repo, m.Name, m.Digest)
	case m.Size < 0:
		return invalid("oci manifest %s %q %s: negative size %d", m.Repo, m.Name, m.Digest, m.Size)
	}
	return checkStorable("oci manifest", "repo", m.Repo, "name", m.Name, "media type", m.MediaType,
		"artifact type", m.ArtifactType, "annotations", m.Annotations, "creator", m.CreatedBy)
}

// Normalize truncates l's time as the stores keep it and checks the
// invariants. It returns an error wrapping ErrInvalid.
func (l OCIBlobLink) Normalize() (OCIBlobLink, error) {
	switch {
	case l.Repo == "" || l.Name == "" || l.CreatedBy == "":
		return l, invalid("oci blob link: repo, name and creator are required")
	case l.Digest.IsZero():
		return l, invalid("oci blob link %s %q: digest is required", l.Repo, l.Name)
	case l.CreatedAt.IsZero():
		return l, invalid("oci blob link %s %q %s: creation time is required", l.Repo, l.Name, l.Digest)
	case l.Size < 0:
		return l, invalid("oci blob link %s %q %s: negative size %d", l.Repo, l.Name, l.Digest, l.Size)
	}
	l.CreatedAt = toDB(l.CreatedAt)
	return l, checkStorable("oci blob link", "repo", l.Repo, "name", l.Name, "creator", l.CreatedBy)
}

// errOCINotFound returns the ErrNotFound error for an oci read of what.
func errOCINotFound(format string, args ...any) error {
	return fmt.Errorf("meta: %s: %w", fmt.Sprintf(format, args...), ErrNotFound)
}
