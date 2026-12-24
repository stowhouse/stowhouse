package sigstore

import (
	"bytes"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
)

// Covers reports whether the bundle claims to be about the artifact with
// digest d: a subject of its DSSE statement has d, or its message signature
// is over d with d's algorithm, or its cosign signature payload names d. It
// verifies nothing, so it only answers
// "which artifact does this bundle say it covers", for filing an uploaded
// bundle under the right artifact before any policy has been applied; Verify
// checks the same binding cryptographically. A statement that does not parse
// covers nothing.
func (b *Bundle) Covers(d Digest) bool {
	if d.validate() != nil {
		return false
	}
	switch b.Kind {
	case KindDSSE:
		st, err := b.Statement()
		return err == nil && st.HasSubject(d)
	case KindCosignSignature:
		return b.image.Algorithm == d.Algorithm && bytes.Equal(b.image.Value, d.Value)
	}
	md := b.b.GetMessageSignature().GetMessageDigest()
	return md.GetAlgorithm().String() == messageDigestName(d.Algorithm) && bytes.Equal(md.GetDigest(), d.Value)
}

// Identity returns the keyless Signer the bundle's signing certificate
// names (its OIDC issuer and subject, and its Fulcio source repository and
// build config when it has them), and false for a key-signed bundle or a
// certificate that names no issuer and subject. Like Covers it verifies
// nothing: it says who the bundle claims signed it, for a check that does
// not verify (a rule's require: present, the publisher a stored bundle is
// listed under); Verify establishes the signer.
func (b *Bundle) Identity() (Signer, bool) {
	vc, err := b.b.VerificationContent()
	if err != nil || vc.Certificate() == nil {
		return Signer{}, false
	}
	s, err := certificate.SummarizeCertificate(vc.Certificate())
	if err != nil || s.Issuer == "" || s.SubjectAlternativeName == "" {
		return Signer{}, false
	}
	return certificateSigner(&s), true
}
