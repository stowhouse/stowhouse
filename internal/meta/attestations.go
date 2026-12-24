package meta

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/version"
)

// Attestation is a sigstore bundle stowhouse holds for one artifact of one
// package version (ADR 0025): a provenance attestation, a signature, from
// an npm publish, an upload, an upstream or an OCI referrer. The bundle
// bytes are a blob, so they can be exported and audited as received; this
// row records what they are about and the outcome of the last verification.
//
// Identity: (Coordinates, ArtifactDigest, BundleDigest); storing the same
// bundle for the same artifact again updates the row.
//
// Invariants: Coordinates pass Validate and have a Version; ArtifactDigest
// is "<algorithm>:<lowercase hex>" with algorithm sha256, sha384 or
// sha512 and a digest of that algorithm's size; BundleDigest is non-zero;
// BundleSize is positive and at most MaxAttestationBundleBytes;
// Source is non-empty; Result is a JSON object; VerifiedAt is zero exactly
// when TrustedRootID is empty (never verified), and Verified requires both;
// CreatedAt is non-zero; strings are storable.
type Attestation struct {
	// ID is assigned by PutAttestation.
	ID          int64
	Coordinates coord.Coordinates
	// ArtifactDigest is the digest of the artifact the bundle covers, in
	// the algorithm its ecosystem signs (sha512 for npm, sha256 for PyPI
	// and OCI).
	ArtifactDigest string
	// PredicateType is the in-toto predicate type of a DSSE attestation,
	// or "" for a plain signature.
	PredicateType string
	// BundleDigest is the blob holding the bundle JSON, and BundleSize its
	// length in bytes.
	BundleDigest blob.Digest
	BundleSize   int64
	// Pin is the writer's own pin of the bundle's blob (ADR 0038); zero
	// claims an existing reference. It is not stored, and reads leave it
	// zero.
	Pin blob.PinID
	// Source says where the bundle came from ("npm-publish", "upload",
	// "upstream", ...); the store does not interpret it.
	Source string
	// Verified records whether the last verification succeeded.
	Verified bool
	// Result is the last verification's outcome as a JSON object (the
	// sigstore package's result, or the failure); not interpreted here.
	Result json.RawMessage
	// TrustedRootID is the trusted root the last verification used, and
	// VerifiedAt when it ran; "" and zero if it never has. A result under
	// a root other than the current one is stale.
	TrustedRootID string
	VerifiedAt    time.Time
	// CreatedAt is when the bundle was first stored; an update keeps it.
	CreatedAt time.Time
	// Metadata, when set, is a value the put writes into the metadata of
	// a hosted version in the attestation's transaction (an npm
	// dist.attestations for a bundle uploaded through the API, SIG-6). It
	// is not stored with the attestation, and reads leave it nil.
	Metadata *MetadataSet
}

// MetadataSet sets Value at Path in the metadata of the version Repo
// holds at an attestation's coordinates (name and version), unless the
// metadata has a value there already or Path's parent is not an object.
// A version Repo does not hold is left alone. The store interprets only
// the JSON structure, never the format's meaning.
type MetadataSet struct {
	Repo  string
	Path  []string
	Value json.RawMessage
}

// Safety bounds on what an upload can make the store hold (ADR 0025). They
// protect shared infrastructure from a hostile or broken client; they are
// not product limits (ADR 0008): real bundles are a few kilobytes and a
// version carries a handful.
const (
	// MaxAttestationBundleBytes is the largest bundle an attestation may
	// reference; it equals sigstore.MaxBundleBytes, the largest bundle the
	// parser reads.
	MaxAttestationBundleBytes = 4 << 20
	// MaxAttestationsPerArtifact is how many attestations one artifact
	// (one artifact digest of one package version) may have, so that
	// bundles naming other bytes under the same coordinates cannot use
	// up the slots of the artifact a repository serves. Updating an
	// existing one is always allowed.
	MaxAttestationsPerArtifact = 64
)

// ActionHostedAttestation is the audit action of an attestation bundle
// uploaded for a version of a hosted repository. Its Coordinates are the
// version and Reason names the bundle and the files it covers.
const ActionHostedAttestation = "hosted_attestation"

// Attestations stores attestations.
type Attestations interface {
	// PutAttestation stores a, or updates the attestation with the same
	// coordinates, artifact digest and bundle digest (its predicate type,
	// source, verification fields; not its ID, BundleSize or CreatedAt),
	// and returns it as stored. Storing a new attestation for an artifact
	// of a version that already has MaxAttestationsPerArtifact fails with
	// ErrInvalid. Storing a new attestation also removes, in the same
	// transaction, the cached decisions of its version under every rule
	// set: they were made without it (a provenance rule's remembered
	// refusal, ADR 0034). For PyPI those are the decisions of the
	// spellings of the release (AttestedDecisionVersions): a hosted
	// file's attestations are filed under the release key ("1") and
	// judged at the version a download names ("1.0.0"). The decisions go
	// last, after any hosted_versions row Metadata changes, the order in
	// which a publish and a promotion take them. An update removes none.
	PutAttestation(ctx context.Context, a Attestation) (Attestation, error)
	// ListAttestations returns the attestations of one version, ordered by
	// ID; empty, not nil, when there are none.
	ListAttestations(ctx context.Context, c coord.Coordinates) ([]Attestation, error)
	// ListPackageAttestations returns the attestations of every version
	// of one package (ecosystem and name, as coord.Coordinates spells
	// them), ordered by ID; empty, not nil, when there are none: what a
	// package's index page marks as attested in one query. Only ID,
	// Coordinates, ArtifactDigest and PredicateType are set.
	ListPackageAttestations(ctx context.Context, ecosystem, name string) ([]Attestation, error)
	// ListAttestationsByDigest returns the attestations covering one
	// artifact digest across every package, ordered by ID: what promotion
	// copies and what a verifier checks for bytes it is about to serve.
	ListAttestationsByDigest(ctx context.Context, artifactDigest string) ([]Attestation, error)
}

// maxAttestedZeroSegments bounds AttestedDecisionVersions: how many
// trailing ".0" release segments beyond the release key it spells out.
const maxAttestedZeroSegments = 6

// AttestedDecisionVersions are the versions whose cached decisions are
// about the version an attestation filed under c describes: c's version
// itself and, for PyPI, the other spellings of its release. A PyPI
// attestation is filed under the release key ("1", version.PEP440Release)
// or the PEP 440 version, while policy judges a file, and caches the
// decision, at the normalised PEP 440 version its request names
// ("1.0.0"). Those differ from the release key only in trailing ".0"
// release segments, so they are enumerated, up to
// maxAttestedZeroSegments of them, rather than searched for: the store
// then deletes by key instead of reading every cached version of the
// project. A spelling with more zero segments than that is not listed;
// its decision lasts until it expires.
func AttestedDecisionVersions(c coord.Coordinates) []string {
	out := []string{c.Version}
	if c.Ecosystem != config.FormatPyPI {
		return out
	}
	key, ok := version.PEP440Release(c.Version)
	if !ok {
		return out
	}
	v, err := version.ParsePEP440(key)
	if err != nil {
		return out
	}
	v.Release = slices.Clone(v.Release)
	for range maxAttestedZeroSegments + 1 {
		if s := v.String(); s != c.Version {
			out = append(out, s)
		}
		v.Release = append(v.Release, "0")
	}
	return out
}

var attestationDigestHexLen = map[string]int{"sha256": 64, "sha384": 96, "sha512": 128}

// validArtifactDigest reports whether s is "<algorithm>:<lowercase hex>"
// of a supported algorithm and size.
func validArtifactDigest(s string) bool {
	alg, h, ok := strings.Cut(s, ":")
	if n, known := attestationDigestHexLen[alg]; !ok || !known || len(h) != n {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil && h == strings.ToLower(h)
}

// Validate checks a's invariants for PutAttestation (ID is ignored) and
// returns an error wrapping ErrInvalid. Stores call it; callers need not.
func (a Attestation) Validate() error {
	if err := validateVersioned(a.Coordinates); err != nil {
		return err
	}
	c := a.Coordinates
	switch {
	case !validArtifactDigest(a.ArtifactDigest):
		return invalid("attestation for %s: artifact digest %q is not <sha256|sha384|sha512>:<lowercase hex>", c, a.ArtifactDigest)
	case a.BundleDigest.IsZero():
		return invalid("attestation for %s: bundle digest is required", c)
	case a.BundleSize <= 0 || a.BundleSize > MaxAttestationBundleBytes:
		return invalid("attestation for %s: bundle of %d bytes, want 1 to %d", c, a.BundleSize, MaxAttestationBundleBytes)
	case a.Source == "":
		return invalid("attestation for %s: source is required", c)
	case a.CreatedAt.IsZero():
		return invalid("attestation for %s: creation time is required", c)
	case (a.TrustedRootID == "") != a.VerifiedAt.IsZero():
		return invalid("attestation for %s: trusted root and verification time go together", c)
	case a.Verified && a.TrustedRootID == "":
		return invalid("attestation for %s: verified without a trusted root", c)
	case !isJSONObject(a.Result):
		return invalid("attestation for %s: result is not a JSON object", c)
	case a.Metadata != nil && (a.Metadata.Repo == "" || len(a.Metadata.Path) == 0 || slices.Contains(a.Metadata.Path, "") ||
		!json.Valid(a.Metadata.Value) || !jsonbStorable(a.Metadata.Value)):
		return invalid("attestation for %s: a metadata value needs a repository, a path of non-empty keys and valid JSON", c)
	}
	return checkStorable("attestation", "coordinates", c.String(), "predicate type", a.PredicateType,
		"source", a.Source, "trusted root", a.TrustedRootID)
}

// errTooManyAttestations is the error for a new attestation beyond
// MaxAttestationsPerArtifact.
func errTooManyAttestations(c coord.Coordinates, digest string) error {
	return invalid("attestation for %s: artifact %s already has %d attestations", c, digest, MaxAttestationsPerArtifact)
}

// isJSONObject reports whether b is a JSON object jsonb can store.
func isJSONObject(b []byte) bool {
	t := bytes.TrimLeft(b, " \t\r\n")
	return len(t) > 0 && t[0] == '{' && json.Valid(b) && jsonbStorable(b)
}
