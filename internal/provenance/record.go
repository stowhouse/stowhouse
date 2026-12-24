package provenance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sigstore"
)

// Sources of attestations a format handler records (meta.Attestation.
// Source).
const (
	// SourcePublish is a bundle that arrived with a publish: the
	// "<pkg>-<version>.sigstore" attachment npm publish --provenance and
	// --provenance-file send.
	SourcePublish = "npm-publish"
	// SourcePyPIUpload is an attestation that arrived with a PyPI upload:
	// the "attestations" form field (PEP 740) twine and uv publish send.
	SourcePyPIUpload = "pypi-upload"
	// SourceUpstream is a bundle a proxy read from its upstream (npm's
	// attestations endpoint).
	SourceUpstream = "upstream"
)

// CheckResult is "chain", the check a Recorder ran: the bundle is a
// genuine keyless sigstore signature over the artifact under the trusted
// root, by any signer (sigstore.Verifier.VerifyChain). Whether the signer
// is one a rule trusts is the rules' decision, made when they judge the
// version.
const CheckResult = "chain"

// Signed is who a bundle that passed the chain check says built and
// signed the artifact: the certificate's OIDC issuer and subject (for a
// GitHub Actions or GitLab CI signer, the workflow identity URI), and,
// for a provenance attestation, the source repository, workflow path and
// builder its predicate names (for a PyPI publish attestation, whose
// predicate names none, the repository and workflow of the signer's
// certificate). It is recorded with the attestation
// (meta.Attestation.Result) for audit and display; the rules verify the
// bundle again against their own identities and claims.
type Signed struct {
	Issuer           string `json:"issuer,omitempty"`
	Subject          string `json:"subject,omitempty"`
	PredicateType    string `json:"predicate_type,omitempty"`
	SourceRepository string `json:"source_repository,omitempty"`
	Workflow         string `json:"workflow,omitempty"`
	BuilderID        string `json:"builder_id,omitempty"`
	// BuildConfig is the certificate's Fulcio Build Config URI: the
	// top-level workflow of the run that signed.
	BuildConfig string `json:"build_config,omitempty"`
}

// Checked is a bundle that passed Recorder.Check, ready to be stored with
// Recorder.Save.
type Checked struct {
	// Bundle is the bundle JSON, and Digest the artifact digest
	// ("<algorithm>:<hex>") it was checked against.
	Bundle []byte
	Digest string
	// Signed is what the bundle says about its signer and build.
	Signed Signed
	// Publisher is who the registry the bundle came from says published
	// it, as a JSON object in that registry's terms (a PyPI Trusted
	// Publisher: kind, repository, workflow, environment), or nil. The
	// format handler sets it before Save, which records it beside Signed;
	// nothing verifies it.
	Publisher json.RawMessage
	// Artifact is the artifact's sha256, for a Digest of another algorithm
	// (npm signs the sha512). The format handler that knows it sets it
	// before Save; without it an SBOM the bundle carries is not indexed.
	Artifact blob.Digest
	result   *sigstore.Result
}

// SBOMs stores the SBOM that a statement about an artifact, given by its
// version and sha256, carries as its predicate, and ignores a statement
// that carries none (*sbom.Attacher). It logs its failures: the
// attestation is stored either way.
type SBOMs interface {
	AttachStatement(ctx context.Context, c coord.Coordinates, artifact blob.Digest, st *sigstore.Statement, actor string)
}

// RecordStore is the part of the metadata store a Recorder uses.
type RecordStore interface {
	PutAttestation(ctx context.Context, a meta.Attestation) (meta.Attestation, error)
	ListAttestations(ctx context.Context, c coord.Coordinates) ([]meta.Attestation, error)
}

// Recorder checks and stores the attestation bundles format handlers
// receive (an npm publish's provenance attachment, the bundles a proxy
// reads upstream), and reads stored ones back. It is safe for concurrent
// use.
type Recorder struct {
	Store RecordStore
	Blobs blob.Store
	// Roots is the trusted root a bundle must chain to.
	Roots sigstore.RootSource
	// SBOMs takes the SBOMs that saved attestations carry; nil for none.
	SBOMs SBOMs
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Check checks that bundle is a genuine keyless sigstore signature over
// the artifact with digest ("<algorithm>:<hex>"), under the trusted root
// and by any signer (sigstore.Verifier.VerifyChain): its certificate
// chains to the root's CA at a verified time with the SCT and log entry
// the root calls for, and it signs the artifact or a statement with a
// subject of that digest. What is stored is then known to have gone
// through the CA and the log, so junk cannot fill a version's
// meta.MaxAttestationsPerArtifact. Errors wrap sigstore.ErrInvalidPolicy
// (digest is malformed), sigstore.ErrInvalidBundle (the bundle does not
// parse) or sigstore.ErrUnverified (not such a signature, or key-signed).
func (r *Recorder) Check(bundle []byte, digest string) (*Checked, error) {
	d, err := sigstore.ParseDigest(digest)
	if err != nil {
		return nil, err
	}
	res, err := sigstore.NewVerifier(r.Roots).VerifyChain(bundle, d)
	if err != nil {
		return nil, err
	}
	return &Checked{Bundle: bundle, Digest: digest, Signed: signedOf(res), result: res}, nil
}

// CheckFile is Check for the distribution file name with that digest: a
// PyPI publish attestation must also name the file (namesFile), or the
// check fails with sigstore.ErrUnverified. Other bundles are checked as
// Check checks them.
func (r *Recorder) CheckFile(bundle []byte, digest, name string) (*Checked, error) {
	chk, err := r.Check(bundle, digest)
	if err != nil {
		return nil, err
	}
	d, _ := sigstore.ParseDigest(digest) // Check has parsed it.
	if ok, why := boundToFile(chk.result.Statement, d, name); !ok {
		return nil, fmt.Errorf("%w: %s", sigstore.ErrUnverified, why)
	}
	return chk, nil
}

// Signer is the verified signer of a checked bundle.
func (c *Checked) Signer() sigstore.Signer { return c.result.Signer }

// signedOf is the Signed a verified result establishes: the source
// repository and workflow as the rules read them (statementBuildFacts),
// so for a keyless signer only what its certificate certifies, which a
// bare signature (no statement) has too.
func signedOf(res *sigstore.Result) Signed {
	id := Signed{Issuer: res.Signer.Issuer, Subject: res.Signer.Subject, BuildConfig: res.Signer.BuildConfig}
	var f buildFacts
	switch {
	case res.Statement != nil:
		id.PredicateType = res.Statement.PredicateType
		f = statementBuildFacts(res.Statement, res.Signer)
	case res.Signer.Kind == sigstore.SignerCertificate:
		f = signerBuildFacts(res.Signer)
	}
	id.SourceRepository, id.Workflow, id.BuilderID = f.source, f.workflow, f.builder
	return id
}

// recordResult is meta.Attestation.Result of a recorded bundle.
type recordResult struct {
	Check         string               `json:"check"`
	TrustedRootID string               `json:"trusted_root_id"`
	BundleVersion string               `json:"bundle_version"`
	Kind          string               `json:"kind"`
	Signed        Signed               `json:"signed"`
	Publisher     json.RawMessage      `json:"publisher,omitempty"`
	Timestamps    []sigstore.Timestamp `json:"timestamps"`
}

// Save stores a checked bundle as an attestation of version c from
// source: the bundle in the blob store, and a row, with the pin of that
// write (ADR 0038), recording the chain check (Verified, the trusted root
// and the time) and Signed and Publisher as its result. Storing the same bundle
// for the same artifact again updates the row. Errors wrap meta.ErrInvalid
// (c has no version, or the version already holds
// meta.MaxAttestationsPerArtifact attestations), meta.ErrBlobUnpinned
// (garbage collection is deleting the bundle's blob; a retry stores it
// again), or are the stores'. An SBOM the bundle carries is indexed too
// (SBOMs), when the artifact's sha256 is known.
func (r *Recorder) Save(ctx context.Context, c coord.Coordinates, chk *Checked, source string) (meta.Attestation, error) {
	res, err := json.Marshal(recordResult{
		Check: CheckResult, TrustedRootID: chk.result.TrustedRootID, BundleVersion: chk.result.BundleVersion,
		Kind: chk.result.Kind, Signed: chk.Signed, Publisher: chk.Publisher, Timestamps: chk.result.Timestamps,
	})
	if err != nil {
		// Only a Publisher that is not JSON fails.
		return meta.Attestation{}, fmt.Errorf("provenance: result: %w", err)
	}
	sum := blob.Digest(sha256.Sum256(chk.Bundle))
	info, err := r.Blobs.Put(ctx, bytes.NewReader(chk.Bundle), sum)
	if err != nil {
		return meta.Attestation{}, fmt.Errorf("provenance: store bundle %s: %w", sum, err)
	}
	now := r.now()
	a, err := r.Store.PutAttestation(ctx, meta.Attestation{
		Coordinates: c, ArtifactDigest: chk.Digest, PredicateType: chk.Signed.PredicateType, BundleDigest: sum,
		BundleSize: int64(len(chk.Bundle)), Source: source, Verified: true, Result: res,
		TrustedRootID: chk.result.TrustedRootID, VerifiedAt: now, CreatedAt: now, Pin: info.Pin,
	})
	if err != nil {
		return meta.Attestation{}, fmt.Errorf("provenance: %w", err)
	}
	r.saveSBOM(ctx, c, chk, source)
	return a, nil
}

// saveSBOM gives the statement of a saved bundle to r.SBOMs.
func (r *Recorder) saveSBOM(ctx context.Context, c coord.Coordinates, chk *Checked, source string) {
	artifact := chk.Artifact
	if artifact.IsZero() {
		artifact, _ = blob.ParseDigest(chk.Digest) // Zero for another algorithm.
	}
	if r.SBOMs == nil || chk.result.Statement == nil || artifact.IsZero() {
		return
	}
	actor := auth.Principal(ctx)
	if source == SourceUpstream {
		actor = SourceUpstream // Not whoever happened to ask for the version.
	}
	r.SBOMs.AttachStatement(ctx, c, artifact, chk.result.Statement, actor)
}

// packageLister is the store method PackageAttestations needs
// (meta.Attestations has it).
type packageLister interface {
	ListPackageAttestations(ctx context.Context, ecosystem, name string) ([]meta.Attestation, error)
}

// PackageAttestations returns the stored attestations of every version of
// the package ecosystem/name, ordered by ID, with only their coordinates,
// artifact digest and predicate type (meta.Attestations.
// ListPackageAttestations): what an index page marks as attested. A Store
// that cannot list them by package lists none.
func (r *Recorder) PackageAttestations(ctx context.Context, ecosystem, name string) ([]meta.Attestation, error) {
	l, ok := r.Store.(packageLister)
	if !ok {
		return nil, nil
	}
	rows, err := l.ListPackageAttestations(ctx, ecosystem, name)
	if err != nil {
		return nil, fmt.Errorf("provenance: attestations of %s:%s: %w", ecosystem, name, err)
	}
	return rows, nil
}

// Recorded returns the Signed and the Publisher (nil when none was
// given) a Recorder recorded with a (Save), and false when a's result is
// not a Recorder's (an attestation stored by another path, or one whose
// result does not decode).
func Recorded(a meta.Attestation) (Signed, json.RawMessage, bool) {
	var res recordResult
	if json.Unmarshal(a.Result, &res) != nil || res.Check != CheckResult {
		return Signed{}, nil, false
	}
	return res.Signed, res.Publisher, true
}

func (r *Recorder) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// StoredBundle is a stored attestation with its bundle.
type StoredBundle struct {
	Attestation meta.Attestation
	// Data is the bundle JSON.
	Data []byte
}

// Bundles returns the stored attestations of version c whose artifact
// digest is digest (every artifact of c when digest is ""), oldest first,
// each with its bundle read from the blob store and checked against the
// recorded size. A PyPI version's are read under its release key too
// (ReleaseCoordinates).
func (r *Recorder) Bundles(ctx context.Context, c coord.Coordinates, digest string) ([]StoredBundle, error) {
	rows, err := listAttestations(ctx, r.Store, c)
	if err != nil {
		return nil, fmt.Errorf("provenance: attestations of %s: %w", c, err)
	}
	var out []StoredBundle
	for _, a := range rows {
		if digest != "" && a.ArtifactDigest != digest {
			continue
		}
		data, err := readBundle(ctx, r.Blobs, a)
		if err != nil {
			return nil, err
		}
		out = append(out, StoredBundle{Attestation: a, Data: data})
	}
	return out, nil
}
