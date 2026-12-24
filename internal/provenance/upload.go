package provenance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/osv"
	"github.com/stowhouse/stowhouse/internal/sigstore"
)

// SourceUpload is the meta.Attestation.Source of an uploaded bundle.
const SourceUpload = "upload"

var (
	// ErrUnsupported is wrapped by Upload's error for a repository format
	// whose packages have no versions in the hosted store (generic files,
	// OCI images, whose signatures arrive as referrers), so an attestation
	// has nothing to be filed under.
	ErrUnsupported = errors.New("provenance: attestations are uploaded for npm and pypi versions")
	// ErrNotCovered is wrapped by Upload's error for a bundle that claims
	// to cover none of the version's files.
	ErrNotCovered = errors.New("provenance: the bundle covers no file of the version")
)

// UploadStore is the part of the metadata store Upload uses.
type UploadStore interface {
	GetHostedVersion(ctx context.Context, repo, name, version string) (meta.HostedVersion, error)
	ListHostedFiles(ctx context.Context, f meta.HostedFileFilter) ([]meta.HostedFile, error)
	ListAttestations(ctx context.Context, c coord.Coordinates) ([]meta.Attestation, error)
	PutAttestation(ctx context.Context, a meta.Attestation) (meta.Attestation, error)
}

// Uploader stores attestation bundles uploaded for versions of hosted
// repositories (PUT /api/v1/hosted/{repo}/attestations/{name}/{version}).
type Uploader struct {
	Store UploadStore
	Blobs blob.Store
	// Roots is the trusted root an uploaded bundle must chain to.
	Roots sigstore.RootSource
	// SBOMs takes the SBOMs that uploaded attestations carry; nil for none.
	SBOMs SBOMs
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Upload is one uploaded bundle.
type Upload struct {
	// Repo is the hosted repository and Ecosystem its format.
	Repo      string
	Ecosystem string
	// Name and Version name the version as clients spell them; a PyPI name
	// is normalized (PEP 503) and a PyPI version keyed by its release
	// (ReleaseCoordinates: "1.0.0" is release "1") as the repository
	// stores them.
	Name    string
	Version string
	// Bundle is the sigstore bundle JSON.
	Bundle []byte
	// Metadata, when set, returns what the format records in the
	// version's metadata for a stored attestation of predicateType (npm's
	// dist.attestations), written in the attestation's transaction; nil
	// writes nothing. It is asked only for an attestation with a predicate
	// type, not a bare signature.
	Metadata func(predicateType string) *meta.MetadataSet
}

// Uploaded is what Upload stored.
type Uploaded struct {
	Coordinates coord.Coordinates
	// Attestations are the rows stored, one per file of the version the
	// bundle covers.
	Attestations []meta.Attestation
	// Created reports that at least one row is new; false when the same
	// bundle was already stored for every file it covers.
	Created bool
}

// Upload checks and stores an uploaded bundle. The version must exist in
// the repository, and the bundle must parse and claim to cover at least
// one of the version's files by its digest in the ecosystem's algorithm
// (ArtifactDigest: sha512 for npm, sha256 for PyPI), and it must be a
// genuine keyless sigstore signature over that file under the trusted root
// (sigstore.Verifier.VerifyChain), by any signer. That keeps junk out of the
// version's shared meta.MaxAttestationsPerArtifact: what is stored was
// signed through the CA and logged. Who signed is not checked here: whether
// the bundle satisfies a rule depends on who that rule trusts, which the
// rules decide when they judge the version, so the bundle is stored in the
// blob store and recorded, unverified, as an attestation of each file it
// covers. A key-signed bundle has no trust anchor without a rule's key and
// is refused. The store enforces the per-version cap atomically with the
// insert (an advisory lock per version in Postgres).
//
// Errors wrap ErrUnsupported, coord.ErrInvalid (the name or version),
// sigstore.ErrInvalidBundle, meta.ErrNotFound (no such version),
// ErrNotCovered, sigstore.ErrUnverified (not a genuine keyless signature
// over the file), meta.ErrInvalid (the version already holds
// meta.MaxAttestationsPerArtifact attestations), or are the store's.
func (u *Uploader) Upload(ctx context.Context, up Upload) (Uploaded, error) {
	if !Uploads(up.Ecosystem) {
		return Uploaded{}, fmt.Errorf("%w, not format %s", ErrUnsupported, up.Ecosystem)
	}
	name := PackageName(up.Ecosystem, up.Name)
	c := ReleaseCoordinates(coord.Coordinates{Ecosystem: up.Ecosystem, Name: name, Version: up.Version})
	if err := c.Validate(); err != nil {
		return Uploaded{}, err
	}
	if c.Version == "" {
		return Uploaded{}, fmt.Errorf("%w: %s has no version", coord.ErrInvalid, c)
	}
	b, err := sigstore.ParseBundle(up.Bundle)
	if err != nil {
		return Uploaded{}, err
	}
	if _, err := u.Store.GetHostedVersion(ctx, up.Repo, name, c.Version); err != nil {
		return Uploaded{}, fmt.Errorf("provenance: %s in %s: %w", c, up.Repo, err)
	}
	files, err := u.covered(ctx, up.Repo, c, b)
	if err != nil {
		return Uploaded{}, err
	}
	// One check suffices: the signature covers the whole statement, whose
	// other subjects Covers has matched.
	first, _ := sigstore.ParseDigest(files[0].signed) // covered parsed it.
	if _, err := sigstore.NewVerifier(u.Roots).VerifyChain(up.Bundle, first); err != nil {
		return Uploaded{}, fmt.Errorf("provenance: the bundle is not a sigstore signature over %s under the trusted root: %w", files[0].signed, err)
	}
	existing, err := u.Store.ListAttestations(ctx, c)
	if err != nil {
		return Uploaded{}, fmt.Errorf("provenance: attestations of %s: %w", c, err)
	}
	sum := blob.Digest(sha256.Sum256(up.Bundle))
	info, err := u.Blobs.Put(ctx, bytes.NewReader(up.Bundle), sum)
	if err != nil {
		return Uploaded{}, fmt.Errorf("provenance: store bundle %s: %w", sum, err)
	}
	var predicate string
	var st *sigstore.Statement
	if b.Kind == sigstore.KindDSSE {
		st, _ = b.Statement() // Covers has parsed it, VerifyChain checked its signature.
		predicate = st.PredicateType
	}
	now := time.Now
	if u.Now != nil {
		now = u.Now
	}
	var set *meta.MetadataSet
	if predicate != "" && up.Metadata != nil {
		set = up.Metadata(predicate)
	}
	out := Uploaded{Coordinates: c}
	for _, f := range files {
		d := f.signed
		a, err := u.Store.PutAttestation(ctx, meta.Attestation{
			Coordinates: c, ArtifactDigest: d, PredicateType: predicate, BundleDigest: sum,
			BundleSize: int64(len(up.Bundle)), Source: SourceUpload, Result: json.RawMessage("{}"), CreatedAt: now(),
			Pin: info.Pin, Metadata: set,
		})
		if err != nil {
			return Uploaded{}, fmt.Errorf("provenance: %w", err)
		}
		out.Attestations = append(out.Attestations, a)
		known := false
		for _, e := range existing {
			known = known || (e.ArtifactDigest == d && e.BundleDigest == sum)
		}
		out.Created = out.Created || !known
		if u.SBOMs != nil && st != nil {
			u.SBOMs.AttachStatement(ctx, c, f.sha256, st, auth.Principal(ctx))
		}
	}
	return out, nil
}

// Uploads reports whether attestations can be uploaded for a hosted
// repository of format ecosystem: npm and pypi, whose packages have
// versions in the hosted store.
func Uploads(ecosystem string) bool {
	return ecosystem == config.FormatNPM || ecosystem == config.FormatPyPI
}

// PackageName is a package name as a hosted repository of format ecosystem
// stores it and as token path patterns match it: a PyPI name normalized
// (PEP 503), a NuGet package id in lower case, any other unchanged.
func PackageName(ecosystem, name string) string {
	switch ecosystem {
	case config.FormatPyPI:
		return osv.NormalizeName(osv.EcosystemPyPI, name)
	case config.FormatNuGet:
		return osv.NormalizeName(osv.EcosystemNuGet, name)
	}
	return name
}

// coveredFile is a file a bundle covers: its digest in the algorithm its
// ecosystem signs ("<algorithm>:<hex>"), and its sha256.
type coveredFile struct {
	signed string
	sha256 blob.Digest
}

// covered returns the files of version c in repo that the bundle claims to
// cover, in path order.
func (u *Uploader) covered(ctx context.Context, repo string, c coord.Coordinates, b *sigstore.Bundle) ([]coveredFile, error) {
	var (
		out   []coveredFile
		files int
		after string
	)
	for {
		page, err := u.Store.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: repo, Name: c.Name, After: after})
		if err != nil {
			return nil, fmt.Errorf("provenance: files of %s in %s: %w", c, repo, err)
		}
		for _, f := range page {
			if f.Version != c.Version {
				continue
			}
			files++
			d := ArtifactDigest(c.Ecosystem, f)
			if pd, err := sigstore.ParseDigest(d); err == nil && b.Covers(pd) {
				out = append(out, coveredFile{signed: d, sha256: f.Digest})
			}
		}
		if len(page) < meta.DefaultArtifactLimit {
			break
		}
		after = page[len(page)-1].Path
	}
	if len(out) == 0 {
		alg := DigestAlgorithm(c.Ecosystem)
		return nil, fmt.Errorf("%w: none of the %d files of %s has a %s digest the bundle names (%s attestations are over the file's %s)",
			ErrNotCovered, files, c, alg, c.Ecosystem, strings.ToUpper(alg[:3])+"-"+alg[3:])
	}
	return out, nil
}
