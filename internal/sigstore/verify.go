package sigstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// Verifier verifies bundles against the current trusted root of its
// source. It is safe for concurrent use.
type Verifier struct {
	roots RootSource
}

// NewVerifier returns a Verifier trusting roots.
func NewVerifier(roots RootSource) *Verifier { return &Verifier{roots: roots} }

// Signer kinds.
const (
	SignerCertificate = "certificate"
	SignerKey         = "key"
)

// Signer is who a verified bundle was signed by.
type Signer struct {
	// Kind is SignerCertificate (keyless) or SignerKey.
	Kind string `json:"kind"`
	// Issuer and Subject are the certificate's OIDC issuer and subject
	// alternative name (keyless only).
	Issuer  string `json:"issuer,omitempty"`
	Subject string `json:"subject,omitempty"`
	// KeyID is the PublicKey ID of the key that verified (key-based only).
	KeyID string `json:"key_id,omitempty"`
	// SourceRepository, SourceRef, BuildConfig and BuildSigner are the
	// verified certificate's Fulcio extensions of the same names (OIDs
	// 1.3.6.1.4.1.57264.1.12, .14, .18 and .9), which a CI issuer's token
	// fills: the repository and ref the run built, the top-level workflow
	// it ran, and the workflow that signed. Empty when the certificate has
	// none (an email signer) and for a key. Unlike Subject, which names the
	// signing workflow and so a reusable workflow's own repository when one
	// signs, SourceRepository is the repository whose run it was.
	SourceRepository string `json:"source_repository,omitempty"`
	SourceRef        string `json:"source_ref,omitempty"`
	BuildConfig      string `json:"build_config,omitempty"`
	BuildSigner      string `json:"build_signer,omitempty"`
}

// certificateSigner is the keyless Signer a certificate summary names.
func certificateSigner(c *certificate.Summary) Signer {
	return Signer{Kind: SignerCertificate, Issuer: c.Issuer, Subject: c.SubjectAlternativeName,
		SourceRepository: c.SourceRepositoryURI, SourceRef: c.SourceRepositoryRef,
		BuildConfig: c.BuildConfigURI, BuildSigner: c.BuildSignerURI}
}

// Timestamp is a verified time the signature is known to have existed at:
// a transparency log's integrated time or an RFC 3161 timestamp.
type Timestamp struct {
	// Type is "Tlog" or "TimestampAuthority", as sigstore-go names them.
	Type string    `json:"type"`
	URI  string    `json:"uri,omitempty"`
	Time time.Time `json:"time"`
}

// Result is what a verified bundle established. It is JSON-encodable as
// the result stored with an attestation.
type Result struct {
	// TrustedRootID is the ID of the trusted root the bundle verified
	// against.
	TrustedRootID string `json:"trusted_root_id"`
	BundleVersion string `json:"bundle_version"`
	// Kind is KindDSSE, KindMessageSignature or KindCosignSignature.
	Kind   string `json:"kind"`
	Signer Signer `json:"signer"`
	// Timestamps are the verified signing times; empty for a key-based
	// bundle verified without one.
	Timestamps []Timestamp `json:"timestamps"`
	// Statement is the verified in-toto statement (DSSE only).
	Statement *Statement `json:"statement,omitempty"`
}

// PredicateType is the statement's predicate type, or "" for a message
// signature.
func (r *Result) PredicateType() string {
	if r.Statement == nil {
		return ""
	}
	return r.Statement.PredicateType
}

// Verify verifies a bundle over the artifact whose digest is artifact: the
// message signature must be over that digest, or a subject of the DSSE
// statement must have it. The signer must be one the policy names. The
// error wraps ErrInvalidBundle, ErrInvalidPolicy or ErrUnverified.
func (v *Verifier) Verify(bundleJSON []byte, artifact Digest, p Policy) (*Result, error) {
	if err := artifact.validate(); err != nil {
		return nil, err
	}
	return v.verify(bundleJSON, &artifact, p)
}

// VerifyStatement verifies a DSSE bundle without binding it to an artifact
// and returns the statement, whose subjects the caller must then match
// against what it serves (Statement.HasSubject). A message signature cannot
// be verified without its artifact and is refused with ErrInvalidPolicy.
func (v *Verifier) VerifyStatement(bundleJSON []byte, p Policy) (*Result, error) {
	return v.verify(bundleJSON, nil, p)
}

func (v *Verifier) verify(data []byte, artifact *Digest, p Policy) (*Result, error) {
	pol, err := p.compile()
	if err != nil {
		return nil, err
	}
	return v.verifyCompiled(data, artifact, pol)
}

// VerifyChain verifies a keyless bundle over the artifact whose digest is
// artifact against the trusted root, accepting any signer identity: the
// certificate chains to a CA of the root at a verified time, carries the SCT
// and log entry the root calls for, and signs the artifact (or a statement
// with a subject having its digest). It establishes that the bundle is a
// genuine sigstore signature over the artifact, not that anyone in
// particular made it, so it must never stand in for Verify where a policy
// decides; it is for refusing junk before it is stored. A key-signed bundle
// has no trust anchor without a policy's key and is refused with
// ErrUnverified.
func (v *Verifier) VerifyChain(bundleJSON []byte, artifact Digest) (*Result, error) {
	if err := artifact.validate(); err != nil {
		return nil, err
	}
	return v.verifyCompiled(bundleJSON, &artifact, compiled{anyIdentity: true})
}

func (v *Verifier) verifyCompiled(data []byte, artifact *Digest, pol compiled) (*Result, error) {
	b, err := ParseBundle(data)
	if err != nil {
		return nil, err
	}
	if artifact == nil && b.Kind != KindDSSE {
		return nil, fmt.Errorf("%w: a message signature can only be verified with its artifact's digest", ErrInvalidPolicy)
	}
	var stmt *Statement
	switch {
	case b.Kind == KindDSSE:
		// Check the payload before trusting sigstore-go's summary of it:
		// a statement this package cannot read is not verified.
		if stmt, err = b.Statement(); err != nil {
			return nil, err
		}
	case b.Kind == KindCosignSignature:
		// The signature is over the payload; the payload names the
		// manifest it is about, which must be the artifact.
		if !b.Covers(*artifact) {
			return nil, fmt.Errorf("%w: cosign signature is of %s, not %s", ErrUnverified, b.image, artifact)
		}
	case artifact.Algorithm != "sha256":
		// sigstore-go compares only the digest bytes of a message
		// signature; the algorithms must agree too.
		if alg := b.b.GetMessageSignature().GetMessageDigest().GetAlgorithm().String(); alg != messageDigestName(artifact.Algorithm) {
			return nil, fmt.Errorf("%w: message signature is over a %s digest, not %s", ErrUnverified, alg, artifact.Algorithm)
		}
	}
	// A fresh option per verification: one reading the payload is used up
	// by the first key tried.
	artifactOpt := func() verify.ArtifactPolicyOption {
		switch {
		case b.Kind == KindCosignSignature:
			return verify.WithArtifact(bytes.NewReader(b.payload))
		case artifact != nil:
			return verify.WithArtifactDigest(artifact.Algorithm, artifact.Value)
		}
		return verify.WithoutArtifactUnsafe()
	}
	tr := v.roots.Current()
	vc, err := b.b.VerificationContent()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidBundle, err)
	}
	var res *verify.VerificationResult
	signer := Signer{Kind: SignerCertificate}
	switch {
	case vc.Certificate() != nil:
		res, err = verifyKeyless(b, tr, artifactOpt, pol)
	case pol.anyIdentity:
		return nil, fmt.Errorf("%w: a key-signed bundle can be verified only against a key a policy names", ErrUnverified)
	default:
		signer.Kind = SignerKey
		res, signer.KeyID, err = verifyKeyed(b, artifactOpt, pol.keys)
	}
	if err != nil {
		return nil, err
	}
	if c := res.Signature.Certificate; c != nil {
		signer = certificateSigner(c)
	}
	out := &Result{TrustedRootID: tr.ID, BundleVersion: b.Version, Kind: b.Kind, Signer: signer, Statement: stmt, Timestamps: []Timestamp{}}
	for _, ts := range res.VerifiedTimestamps {
		out.Timestamps = append(out.Timestamps, Timestamp{Type: ts.Type, URI: ts.URI, Time: ts.Timestamp.UTC()})
	}
	return out, nil
}

// messageDigestName maps a digest algorithm to its protobuf-specs name.
func messageDigestName(alg string) string {
	switch alg {
	case "sha384":
		return "SHA2_384"
	case "sha512":
		return "SHA2_512"
	}
	return "SHA2_256"
}

// verifyKeyless verifies a certificate-signed bundle under tr. The
// certificate must chain to a CA in tr at a verified time (a log entry's
// integrated time or an RFC 3161 timestamp, never the current time, so an
// expired certificate verifies only with proof it was used while valid),
// carry an SCT when tr names a CT log, and be logged when tr names a
// transparency log. Its identity must match one of pol's identities, or
// anything with pol.anyIdentity.
func verifyKeyless(b *Bundle, tr *TrustedRoot, artifactOpt func() verify.ArtifactPolicyOption, pol compiled) (*verify.VerificationResult, error) {
	ids := pol.identities
	if len(ids) == 0 && !pol.anyIdentity {
		return nil, fmt.Errorf("%w: bundle is signed with a certificate and the policy names no identity", ErrUnverified)
	}
	opts := []verify.VerifierOption{verify.WithObserverTimestamps(1)}
	if len(tr.material.CTLogs()) > 0 {
		opts = append(opts, verify.WithSignedCertificateTimestamps(1))
	}
	if len(tr.material.RekorLogs()) > 0 {
		opts = append(opts, verify.WithTransparencyLog(1))
	}
	sv, err := verify.NewVerifier(tr.material, opts...)
	if err != nil {
		return nil, fmt.Errorf("sigstore: verifier: %w", err)
	}
	popts := make([]verify.PolicyOption, len(ids))
	for i, id := range ids {
		popts[i] = verify.WithCertificateIdentity(id)
	}
	if pol.anyIdentity {
		popts = []verify.PolicyOption{verify.WithoutIdentitiesUnsafe()}
	}
	res, err := sv.Verify(b.b, verify.NewPolicy(artifactOpt(), popts...))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnverified, err)
	}
	return res, nil
}

// verifyKeyed verifies a key-signed bundle with each key in turn and
// returns the result and ID of the first that verifies. A long-lived key
// carries no validity period, so no timestamp is required; any log entries
// are checked only as far as the (empty) trusted material allows.
func verifyKeyed(b *Bundle, artifactOpt func() verify.ArtifactPolicyOption, keys []*PublicKey) (*verify.VerificationResult, string, error) {
	if len(keys) == 0 {
		return nil, "", fmt.Errorf("%w: bundle is signed with a key and the policy names no key", ErrUnverified)
	}
	var errs []error
	for _, k := range keys {
		material := root.NewTrustedPublicKeyMaterial(func(string) (root.TimeConstrainedVerifier, error) {
			return root.NewExpiringKey(k.verifier, time.Time{}, time.Time{}), nil
		})
		sv, err := verify.NewVerifier(material, verify.WithNoObserverTimestamps())
		if err != nil {
			return nil, "", fmt.Errorf("sigstore: verifier: %w", err)
		}
		res, err := sv.Verify(b.b, verify.NewPolicy(artifactOpt(), verify.WithKey()))
		if err == nil {
			return res, k.ID, nil
		}
		errs = append(errs, fmt.Errorf("key %s: %w", k.ID, err))
	}
	return nil, "", fmt.Errorf("%w: no policy key verifies the bundle: %w", ErrUnverified, errors.Join(errs...))
}

// MarshalResult returns r as the JSON object stored with an attestation.
func MarshalResult(r *Result) ([]byte, error) { return json.Marshal(r) }
