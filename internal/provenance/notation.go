package provenance

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/stowhouse/stowhouse/internal/notation"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/sigstore"
)

// Notary Project signatures (SIG-8, ADR 0056). `notation sign` attaches a
// signature to an OCI manifest as a referrer of artifact type
// application/vnd.cncf.notary.signature whose one layer is the signature
// envelope (JWS or COSE). It is not a sigstore bundle: the signer is an
// X.509 certificate chain, trusted through a trust store and a list of
// trusted identities, and nothing is logged in a transparency log. A
// signature rule accepts them through its notation block, beside or
// instead of identities and keys; a provenance rule does not, since a
// Notary Project signature is a statement about a manifest and no
// attestation of how it was built.

// SourceNotation is a Notary Project signature found as a referrer of the
// manifest. A Bundle or fact with this source carries a NotationSignature
// document, not a sigstore bundle.
const SourceNotation = "notation"

// NotationParams is the notation block of a signature rule: one Notary
// Project trust policy statement and its trust stores (notation.Policy).
// Signatures are verified at the specification's strict level; only the
// revocation check can be turned off.
type NotationParams struct {
	// CACertificates are the trust store of type "ca": PEM certificates,
	// of which one must be in a signature's certificate chain (a root CA,
	// or a self-signed signing certificate).
	CACertificates []string `yaml:"ca_certificates,omitempty"`
	// TSACertificates are the trust store of type "tsa": the PEM root
	// certificates of the timestamp authorities whose countersignatures
	// count. With any, every signature must carry a verifiable timestamp
	// unless VerifyTimestamp is after_cert_expiry; without any, a
	// signature is valid only while every certificate of its chain is.
	TSACertificates []string `yaml:"tsa_certificates,omitempty"`
	// TrustedIdentities are the signing certificate subjects the rule
	// accepts: "x509.subject: C=US, ST=WA, O=acme" (country, state and
	// organization at least; every attribute named must match), or the
	// single value "*" for any certificate the trust store vouches for.
	TrustedIdentities []string `yaml:"trusted_identities,omitempty"`
	// Revocation is enforce (the default: a revoked chain, or one whose
	// OCSP responder and CRL cannot be reached, is refused) or skip.
	Revocation string `yaml:"revocation,omitempty"`
	// VerifyTimestamp is always (the default) or after_cert_expiry.
	VerifyTimestamp string `yaml:"verify_timestamp,omitempty"`
}

func (p *NotationParams) policy() notation.Policy {
	return notation.Policy{
		CACertificates: p.CACertificates, TSACertificates: p.TSACertificates, TrustedIdentities: p.TrustedIdentities,
		Revocation: p.Revocation, VerifyTimestamp: p.VerifyTimestamp,
	}
}

// NotationSignature is the document of a Bundle whose Source is
// SourceNotation: one signature envelope and the manifest the Source
// found it attached to.
type NotationSignature struct {
	// MediaType is the envelope's format, the media type of the signature
	// manifest's layer.
	MediaType string `json:"mediaType"`
	// Envelope is the signature envelope.
	Envelope []byte `json:"envelope"`
	// Subject is the manifest the signature is attached to, as the
	// repository holds it: the digest the Source read evidence for, with
	// that manifest's media type and size. The signed payload must name
	// all three (the specification's "Verify signature payload" step).
	Subject notation.Descriptor `json:"subject"`
}

// notationDocument is the JSON form of a NotationSignature, marked so
// that it cannot be read as a sigstore bundle or the other way round.
type notationDocument struct {
	Notation *NotationSignature `json:"stowhouseNotationSignature"`
}

// Bundle returns s as a Source's Bundle.
func (s NotationSignature) Bundle() Bundle {
	data, err := json.Marshal(notationDocument{Notation: &s})
	if err != nil {
		// A struct of strings, bytes and an integer always marshals.
		panic("provenance: marshalling a notation signature: " + err.Error())
	}
	return Bundle{Data: data, Source: SourceNotation}
}

// ParseNotationSignature reads the document of a SourceNotation bundle.
func ParseNotationSignature(data []byte) (NotationSignature, error) {
	var doc notationDocument
	if err := json.Unmarshal(data, &doc); err != nil || doc.Notation == nil {
		return NotationSignature{}, errors.New("not a notation signature document")
	}
	return *doc.Notation, nil
}

// judgeFact reports whether fact f satisfies the rule for the artifact
// with digest d and file name name, and why or why not: a Notary Project
// signature against the rule's notation trust policy, anything else as a
// sigstore bundle (judge).
func (r *rule) judgeFact(ctx context.Context, f policy.Fact, d sigstore.Digest, name string) (bool, string) {
	if f.Source != SourceNotation {
		if len(r.signers.identities) == 0 && len(r.signers.keys) == 0 {
			return false, "a sigstore bundle, and the rule names no identities or keys (it accepts Notary Project signatures only)"
		}
		return r.judge(f.Data, d, name)
	}
	switch {
	case r.typ == RuleProvenance:
		return false, "a Notary Project signature, not a provenance attestation"
	case r.signers.notation == nil:
		return false, "a Notary Project signature, and the rule has no notation trust policy"
	}
	sig, err := ParseNotationSignature(f.Data)
	if err != nil {
		return false, err.Error()
	}
	if sig.Subject.Digest != d.String() {
		return false, fmt.Sprintf("a Notary Project signature read for %s, not %s", sig.Subject.Digest, shortDigest(d))
	}
	if r.signers.requirement() == RequirePresent {
		u, err := notation.Parse(sig.MediaType, sig.Envelope)
		if err != nil {
			return false, err.Error()
		}
		if u.Target.Digest != d.String() {
			return false, "the Notary Project signature does not cover " + shortDigest(d)
		}
		return true, "Notary Project signature present, not verified (require: present)"
	}
	res, err := r.notation.Verify(ctx, sig.MediaType, sig.Envelope, sig.Subject)
	if err != nil {
		return false, err.Error()
	}
	stamped := ""
	if res.Timestamped {
		stamped = ", timestamped"
	}
	return true, fmt.Sprintf("verified Notary Project signature (%s%s) signed by %q under notation trust policy %s", res.Format, stamped, res.Subject, r.notation.ID())
}
