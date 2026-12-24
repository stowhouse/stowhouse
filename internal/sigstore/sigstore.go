// Package sigstore verifies sigstore bundles: keyless signatures (a Fulcio
// certificate, logged in Rekor) and key-based ones (a cosign key), over a
// DSSE envelope carrying an in-toto statement or over an artifact digest
// directly. It is a thin adapter over sigstore-go (ADR 0025): sigstore-go
// does the cryptography and the protocol checks, and this package fixes the
// choices stowhouse makes on top of them.
//
//   - Trust comes from a trusted root that is a file or the public-good
//     snapshot embedded in the binary; a TUF refresh is opt-in. Every result
//     records the ID of the root it was verified against, so a root change
//     can invalidate results reached under the old one.
//   - Identity is always explicit. A Policy names the OIDC issuers and
//     certificate subjects, or the public keys, that may sign; a valid
//     signature from anyone else is not verified. Regular expressions match
//     the whole value, never a substring.
//   - A signature binds an artifact. Verify takes the artifact's digest and
//     checks the message signature or the statement's subjects against it;
//     VerifyStatement, for callers that match subjects themselves, accepts
//     only DSSE bundles and returns the subjects for them to check.
//
// Parsing (ParseBundle, ParseStatement) reads untrusted input and is fuzzed.
// Nothing returned by a parse is trusted until a Verify method returns it.
package sigstore

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
)

var (
	// ErrInvalidBundle is wrapped by errors for input that is not a
	// well-formed sigstore bundle or in-toto statement.
	ErrInvalidBundle = errors.New("invalid sigstore bundle")
	// ErrUnverified is wrapped by errors for a well-formed bundle that does
	// not verify under the trusted root and policy: a bad signature,
	// certificate, log entry or timestamp, an identity or key the policy does
	// not name, or a digest that is not the artifact's.
	ErrUnverified = errors.New("sigstore bundle not verified")
	// ErrInvalidPolicy is wrapped by errors for a Policy, Identity, key or
	// digest that cannot be used: no identity and no key, a malformed
	// regular expression or PEM block, an unsupported algorithm.
	ErrInvalidPolicy = errors.New("invalid sigstore policy")
)

// Identity is a keyless signer a Policy accepts: the OIDC issuer that
// vouched for the signer, and the signer's identity as the certificate's
// subject alternative name (a workflow URI, an email address). Each is
// given exactly, or as a regular expression that must match the whole
// value; exactly one of each pair is set.
type Identity struct {
	Issuer       string `json:"issuer,omitempty"`
	IssuerRegex  string `json:"issuer_regex,omitempty"`
	Subject      string `json:"subject,omitempty"`
	SubjectRegex string `json:"subject_regex,omitempty"`
}

// Validate checks that exactly one of Issuer and IssuerRegex and exactly one
// of Subject and SubjectRegex is set, and that the expressions compile.
func (i Identity) Validate() error {
	_, err := i.certificateIdentity()
	return err
}

// anchored returns re made to match a whole value: sigstore-go and Go's
// regexp match a substring, so "acme/app" alone would also accept
// "evil/acme/app-fork". "" stays "".
func anchored(re string) string {
	if re == "" {
		return ""
	}
	return `^(?:` + re + `)$`
}

func (i Identity) certificateIdentity() (verify.CertificateIdentity, error) {
	for _, p := range []struct{ what, exact, re string }{
		{"issuer", i.Issuer, i.IssuerRegex}, {"subject", i.Subject, i.SubjectRegex},
	} {
		switch {
		case p.exact == "" && p.re == "":
			return verify.CertificateIdentity{}, fmt.Errorf("%w: identity needs an %s or an %s regex", ErrInvalidPolicy, p.what, p.what)
		case p.exact != "" && p.re != "":
			return verify.CertificateIdentity{}, fmt.Errorf("%w: identity sets both an %s and an %s regex", ErrInvalidPolicy, p.what, p.what)
		case p.re != "":
			if _, err := regexp.Compile(p.re); err != nil {
				return verify.CertificateIdentity{}, fmt.Errorf("%w: identity %s regex: %w", ErrInvalidPolicy, p.what, err)
			}
		}
	}
	ci, err := verify.NewShortCertificateIdentity(i.Issuer, anchored(i.IssuerRegex), i.Subject, anchored(i.SubjectRegex))
	if err != nil {
		return verify.CertificateIdentity{}, fmt.Errorf("%w: identity: %w", ErrInvalidPolicy, err)
	}
	return ci, nil
}

// String describes i for error messages and logs.
func (i Identity) String() string {
	issuer, subject := i.Issuer, i.Subject
	if i.IssuerRegex != "" {
		issuer = "/" + i.IssuerRegex + "/"
	}
	if i.SubjectRegex != "" {
		subject = "/" + i.SubjectRegex + "/"
	}
	return "issuer " + issuer + " subject " + subject
}

// PublicKey is a long-lived signing key a Policy accepts (a cosign.pub).
type PublicKey struct {
	// ID is the lowercase hex SHA-256 of the key's PKIX encoding.
	ID       string
	verifier signature.Verifier
}

// ParsePublicKey reads a PEM "PUBLIC KEY" block (PKIX) holding an ECDSA
// (P-256, P-384, P-521), Ed25519 or RSA (2048 bits or more) key.
func ParsePublicKey(pemBytes []byte) (*PublicKey, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("%w: key is not a PEM PUBLIC KEY block", ErrInvalidPolicy)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("%w: key PEM has trailing data", ErrInvalidPolicy)
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: key: %w", ErrInvalidPolicy, err)
	}
	switch k := key.(type) {
	case *ecdsa.PublicKey, ed25519.PublicKey:
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return nil, fmt.Errorf("%w: RSA key of %d bits, want 2048 or more", ErrInvalidPolicy, k.N.BitLen())
		}
	default:
		return nil, fmt.Errorf("%w: unsupported key type %T", ErrInvalidPolicy, key)
	}
	v, err := signature.LoadDefaultVerifier(key)
	if err != nil {
		return nil, fmt.Errorf("%w: key: %w", ErrInvalidPolicy, err)
	}
	sum := sha256.Sum256(block.Bytes)
	return &PublicKey{ID: hex.EncodeToString(sum[:]), verifier: v}, nil
}

// Policy is who may sign: any one of Identities (keyless) or Keys
// (key-based). A Policy naming neither verifies nothing.
type Policy struct {
	Identities []Identity
	Keys       []*PublicKey
}

// compiled is a Policy checked and turned into sigstore-go identities.
type compiled struct {
	identities []verify.CertificateIdentity
	keys       []*PublicKey
	// anyIdentity accepts every certificate identity (VerifyChain).
	anyIdentity bool
}

func (p Policy) compile() (compiled, error) {
	if len(p.Identities) == 0 && len(p.Keys) == 0 {
		return compiled{}, fmt.Errorf("%w: policy names no identity and no key", ErrInvalidPolicy)
	}
	c := compiled{keys: p.Keys}
	for _, id := range p.Identities {
		ci, err := id.certificateIdentity()
		if err != nil {
			return compiled{}, err
		}
		c.identities = append(c.identities, ci)
	}
	for _, k := range p.Keys {
		if k == nil || k.verifier == nil {
			return compiled{}, fmt.Errorf("%w: key not made by ParsePublicKey", ErrInvalidPolicy)
		}
	}
	return c, nil
}

// Digest is an artifact digest: an algorithm ("sha256", "sha384",
// "sha512") and its value.
type Digest struct {
	Algorithm string
	Value     []byte
}

var digestSizes = map[string]int{"sha256": sha256.Size, "sha384": 48, "sha512": 64}

// ParseDigest reads "<algorithm>:<lowercase hex>", the form attestations
// are stored under.
func ParseDigest(s string) (Digest, error) {
	alg, h, ok := strings.Cut(s, ":")
	if !ok {
		return Digest{}, fmt.Errorf("%w: digest %q is not <algorithm>:<hex>", ErrInvalidPolicy, s)
	}
	v, err := hex.DecodeString(h)
	if err != nil || h != strings.ToLower(h) {
		return Digest{}, fmt.Errorf("%w: digest %q is not lowercase hex", ErrInvalidPolicy, s)
	}
	d := Digest{Algorithm: alg, Value: v}
	return d, d.validate()
}

func (d Digest) validate() error {
	n, ok := digestSizes[d.Algorithm]
	if !ok {
		return fmt.Errorf("%w: unsupported digest algorithm %q", ErrInvalidPolicy, d.Algorithm)
	}
	if len(d.Value) != n {
		return fmt.Errorf("%w: %s digest of %d bytes, want %d", ErrInvalidPolicy, d.Algorithm, len(d.Value), n)
	}
	return nil
}

// String returns "<algorithm>:<lowercase hex>".
func (d Digest) String() string { return d.Algorithm + ":" + hex.EncodeToString(d.Value) }
