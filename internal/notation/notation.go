// Package notation verifies Notary Project signatures (ADR 0056): the
// signature envelopes `notation sign` attaches to an OCI manifest as
// referrers of artifact type application/vnd.cncf.notary.signature.
//
// Verification is the Notary Project's own, by its reference library
// (github.com/notaryproject/notation-go and notation-core-go): the JWS and
// COSE envelopes, the certificate chain requirements, the trust store and
// trusted identities, expiry, the RFC 3161 timestamp countersignature and
// revocation, in the order and with the outcomes of the specification's
// "Signature Verification" steps at the strict level. This package holds
// what is stowhouse's: a trust policy and trust store built from a rule's
// configuration instead of files, the bounds on what one verification may
// read from the network, and the check that the signed payload names the
// manifest being judged.
package notation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/notaryproject/notation-core-go/revocation"
	"github.com/notaryproject/notation-core-go/revocation/crl"
	"github.com/notaryproject/notation-core-go/revocation/purpose"
	"github.com/notaryproject/notation-core-go/signature"
	notationgo "github.com/notaryproject/notation-go"
	"github.com/notaryproject/notation-go/verifier"
	"github.com/notaryproject/notation-go/verifier/trustpolicy"
	"github.com/notaryproject/notation-go/verifier/truststore"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	// The envelope formats register themselves with signature.ParseEnvelope.
	_ "github.com/notaryproject/notation-core-go/signature/cose"
	_ "github.com/notaryproject/notation-core-go/signature/jws"
)

// Media types of the Notary Project signature specification ("OCI
// Signatures").
const (
	// ArtifactType is the artifact type of a signature manifest, and the
	// config media type of one written for a registry without OCI 1.1.
	ArtifactType = "application/vnd.cncf.notary.signature"
	// MediaTypeJWS and MediaTypeCOSE are the envelope formats, the media
	// type of a signature manifest's one layer.
	MediaTypeJWS  = "application/jose+json"
	MediaTypeCOSE = "application/cose"
	// payloadType is the one payload content type.
	payloadType = "application/vnd.cncf.notary.payload.v1+json"
)

// MaxEnvelopeBytes bounds a signature envelope. notation's are a few
// kilobytes: a payload of a few hundred bytes, a certificate chain and a
// timestamp token.
const MaxEnvelopeBytes = 1 << 20

// EnvelopeType reports whether mediaType is a signature envelope format.
func EnvelopeType(mediaType string) bool {
	return mediaType == MediaTypeJWS || mediaType == MediaTypeCOSE
}

// Descriptor names a manifest: what a signature's payload signs
// (targetArtifact) and what a verification is asked about.
type Descriptor struct {
	MediaType string `json:"mediaType"`
	// Digest is "<algorithm>:<hex>".
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

// Unverified is what an envelope says before anything is checked.
type Unverified struct {
	// Target is the manifest the payload names.
	Target Descriptor
	// Subject is the leaf certificate's subject, "" without a chain.
	Subject string
}

// Parse reads envelope, of media type mediaType, without verifying
// anything: that it is an envelope of that format whose payload is a
// Notary Project payload naming a target. It is what an evidence manifest
// is recognised by and what require: present judges.
func Parse(mediaType string, envelope []byte) (Unverified, error) {
	if !EnvelopeType(mediaType) {
		return Unverified{}, fmt.Errorf("notation: %q is not a signature envelope media type", mediaType)
	}
	if len(envelope) > MaxEnvelopeBytes {
		return Unverified{}, fmt.Errorf("notation: envelope of %d bytes, over the %d one may have", len(envelope), MaxEnvelopeBytes)
	}
	env, err := signature.ParseEnvelope(mediaType, envelope)
	if err != nil {
		return Unverified{}, fmt.Errorf("notation: %w", err)
	}
	content, err := env.Content()
	if err != nil {
		return Unverified{}, fmt.Errorf("notation: %w", err)
	}
	target, err := payloadTarget(content.Payload)
	if err != nil {
		return Unverified{}, err
	}
	u := Unverified{Target: target}
	if chain := content.SignerInfo.CertificateChain; len(chain) > 0 {
		u.Subject = chain[0].Subject.String()
	}
	return u, nil
}

// payloadTarget returns the target artifact of a Notary Project payload.
func payloadTarget(p signature.Payload) (Descriptor, error) {
	if p.ContentType != payloadType {
		return Descriptor{}, fmt.Errorf("notation: payload content type %q, not %s", p.ContentType, payloadType)
	}
	var doc struct {
		TargetArtifact *Descriptor `json:"targetArtifact"`
	}
	if err := json.Unmarshal(p.Content, &doc, json.RejectUnknownMembers(false)); err != nil || doc.TargetArtifact == nil {
		return Descriptor{}, errors.New("notation: the payload names no targetArtifact")
	}
	if _, err := digest.Parse(doc.TargetArtifact.Digest); err != nil {
		return Descriptor{}, fmt.Errorf("notation: the payload's target digest: %w", err)
	}
	return *doc.TargetArtifact, nil
}

// Revocation values: whether the revocation status of the signing and
// timestamping certificate chains is checked.
const (
	// RevocationEnforce checks it (OCSP, then CRL) and refuses a signature
	// whose chain is revoked or whose status cannot be determined, as the
	// specification's strict level does. The default.
	RevocationEnforce = "enforce"
	// RevocationSkip does not check it (the trust policy override
	// "revocation": "skip"), for a server that cannot reach the CA's OCSP
	// responder or CRL distribution point.
	RevocationSkip = "skip"
)

// VerifyTimestamp values, the specification's verifyTimestamp.
const (
	// TimestampAlways verifies the timestamp countersignature of every
	// signature when the policy has TSA certificates, so a signature
	// without one is refused. The specification's default.
	TimestampAlways = "always"
	// TimestampAfterCertExpiry verifies it only once a certificate of the
	// signing chain has expired.
	TimestampAfterCertExpiry = "after_cert_expiry"
)

// Policy is a trust policy and its trust stores, as a rule configures
// them: the specification's trust policy statement with global scope at
// the strict verification level.
type Policy struct {
	// CACertificates are the trust store of type "ca": PEM certificates,
	// of which one must be in a signature's certificate chain. A root CA
	// trusts every certificate it issued, so TrustedIdentities narrow it.
	CACertificates []string
	// TSACertificates are the trust store of type "tsa": the PEM root
	// certificates of the timestamp authorities whose countersignatures
	// count. Without any, a signature is valid only while every
	// certificate of its chain is.
	TSACertificates []string
	// TrustedIdentities are the trusted identities: "x509.subject: " followed by
	// the distinguished name attributes the signing certificate's subject
	// must have (country, state and organization at least), or the one
	// value "*" for any certificate the trust store vouches for.
	TrustedIdentities []string
	// Revocation is RevocationEnforce (the default) or RevocationSkip.
	Revocation string
	// VerifyTimestamp is TimestampAlways (the default) or
	// TimestampAfterCertExpiry.
	VerifyTimestamp string
}

// Names of the trust stores a Policy's certificates form.
const (
	storeName = "stowhouse"
	caStore   = "ca:" + storeName
	tsaStore  = "tsa:" + storeName
)

// Problem is one thing wrong with a Policy: the field it is in, as the
// configuration names it ("ca_certificates[0]", "trusted_identities"), and why.
type Problem struct {
	Field string
	Msg   string
}

// Validate reports what is wrong with p.
func (p Policy) Validate() []Problem {
	_, _, problems := p.build()
	return problems
}

// build parses p into the library's trust policy document and trust store.
func (p Policy) build() (*trustpolicy.Document, store, []Problem) {
	var problems []Problem
	add := func(field, msg string) { problems = append(problems, Problem{field, msg}) }
	st := store{}
	st[truststore.TypeCA] = parseCertificates("ca_certificates", p.CACertificates, add)
	st[truststore.TypeTSA] = parseCertificates("tsa_certificates", p.TSACertificates, add)
	if len(p.CACertificates) == 0 {
		add("ca_certificates", "needs at least one certificate: a trust policy without a trust store trusts no signer")
	}
	if len(p.TrustedIdentities) == 0 {
		add("trusted_identities", `needs at least one trusted identity ("x509.subject: C=…, ST=…, O=…"), or "*" for any certificate the trust store vouches for`)
	}
	sv := trustpolicy.SignatureVerification{VerificationLevel: trustpolicy.LevelStrict.Name}
	switch p.Revocation {
	case "", RevocationEnforce:
	case RevocationSkip:
		sv.Override = map[trustpolicy.ValidationType]trustpolicy.ValidationAction{trustpolicy.TypeRevocation: trustpolicy.ActionSkip}
	default:
		add("revocation", fmt.Sprintf("must be %s or %s, got %q", RevocationEnforce, RevocationSkip, p.Revocation))
	}
	switch p.VerifyTimestamp {
	case "", TimestampAlways:
		sv.VerifyTimestamp = trustpolicy.OptionAlways
	case TimestampAfterCertExpiry:
		sv.VerifyTimestamp = trustpolicy.OptionAfterCertExpiry
	default:
		add("verify_timestamp", fmt.Sprintf("must be %s or %s, got %q", TimestampAlways, TimestampAfterCertExpiry, p.VerifyTimestamp))
	}
	if p.VerifyTimestamp != "" && len(p.TSACertificates) == 0 {
		add("verify_timestamp", "needs tsa_certificates: without a timestamp authority's certificate no timestamp is verified")
	}
	for i, id := range p.TrustedIdentities {
		// The specification's only identity type; the library skips any
		// other prefix, which would leave a policy matching nothing.
		if id != "*" && !strings.HasPrefix(id, "x509.subject:") {
			add(fmt.Sprintf("trusted_identities[%d]", i), `must be "*" or start with "x509.subject:"`)
		}
	}
	doc := &trustpolicy.Document{Version: "1.0", TrustPolicies: []trustpolicy.TrustPolicy{{
		Name:                  storeName,
		RegistryScopes:        []string{"*"},
		SignatureVerification: sv,
		TrustStores:           []string{caStore},
		TrustedIdentities:     p.TrustedIdentities,
	}}}
	if len(p.TSACertificates) > 0 {
		doc.TrustPolicies[0].TrustStores = append(doc.TrustPolicies[0].TrustStores, tsaStore)
	}
	if len(problems) == 0 {
		if err := doc.Validate(); err != nil {
			add("trusted_identities", err.Error())
		}
	}
	return doc, st, problems
}

// parseCertificates parses the PEM certificates of a list at field: each
// entry one or more CERTIFICATE blocks and nothing else.
func parseCertificates(field string, list []string, add func(field, msg string)) []*x509.Certificate {
	var out []*x509.Certificate
	for i, s := range list {
		at := fmt.Sprintf("%s[%d]", field, i)
		rest := []byte(strings.TrimSpace(s))
		n := 0
		for len(rest) > 0 {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				add(at, "is not PEM: expected CERTIFICATE blocks only")
				n = -1
				break
			}
			if b.Type != "CERTIFICATE" {
				add(at, fmt.Sprintf("holds a PEM %q block, not a CERTIFICATE", b.Type))
				n = -1
				break
			}
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				add(at, "holds a certificate that does not parse: "+err.Error())
				n = -1
				break
			}
			out = append(out, c)
			n++
			rest = bytes.TrimSpace(rest)
		}
		if n == 0 {
			add(at, "holds no certificate")
		}
	}
	return out
}

// store is a trust store held in memory: the certificates of each type's
// one named store.
type store map[truststore.Type][]*x509.Certificate

// GetCertificates implements truststore.X509TrustStore.
func (s store) GetCertificates(_ context.Context, storeType truststore.Type, namedStore string) ([]*x509.Certificate, error) {
	if namedStore != storeName {
		return nil, truststore.TrustStoreError{Msg: fmt.Sprintf("no trust store named %q", namedStore)}
	}
	return s[storeType], nil
}

// Timeouts of the revocation checks, the specification's defaults
// ("Certificate Revocation Evaluation": 2 seconds for an OCSP response, 5
// for a CRL download).
const (
	ocspTimeout = 2 * time.Second
	crlTimeout  = 5 * time.Second
	// maxCachedCRLs bounds the CRLs a Verifier keeps until their
	// nextUpdate.
	maxCachedCRLs = 16
)

// Options are a Verifier's dependencies.
type Options struct {
	// HTTPClient makes the revocation requests (OCSP, CRL download), each
	// under the specification's timeout. Nil means http.DefaultTransport.
	// The URLs come from certificates whose chain the trust store already
	// vouched for, never from an unauthenticated signature.
	HTTPClient *http.Client
}

// Verifier verifies signatures against one Policy. It is safe for
// concurrent use.
type Verifier struct {
	v notationgo.Verifier
	// id identifies the policy's content.
	id string
}

// NewVerifier builds the verifier of p.
func NewVerifier(p Policy, o Options) (*Verifier, error) {
	doc, st, problems := p.build()
	if len(problems) > 0 {
		return nil, fmt.Errorf("notation: %s: %s", problems[0].Field, problems[0].Msg)
	}
	client := func(timeout time.Duration) *http.Client {
		c := http.Client{Timeout: timeout}
		if o.HTTPClient != nil {
			c.Transport, c.CheckRedirect, c.Jar = o.HTTPClient.Transport, o.HTTPClient.CheckRedirect, o.HTTPClient.Jar
		}
		return &c
	}
	validator := func(pp purpose.Purpose) (revocation.Validator, error) {
		fetcher, err := crl.NewHTTPFetcher(client(crlTimeout))
		if err != nil {
			return nil, err
		}
		fetcher.Cache, fetcher.DiscardCacheError = &crlCache{m: map[string]*crl.Bundle{}}, true
		return revocation.NewWithOptions(revocation.Options{OCSPHTTPClient: client(ocspTimeout), CRLFetcher: fetcher, CertChainPurpose: pp})
	}
	code, err := validator(purpose.CodeSigning)
	if err != nil {
		return nil, fmt.Errorf("notation: %w", err)
	}
	tsa, err := validator(purpose.Timestamping)
	if err != nil {
		return nil, fmt.Errorf("notation: %w", err)
	}
	// No plugin manager: a signature that asks for a verification plugin
	// (the io.cncf.notary.verificationPlugin critical attribute) is
	// refused, as the specification has a verifier without the plugin do.
	v, err := verifier.NewWithOptions(doc, st, nil, verifier.VerifierOptions{
		RevocationCodeSigningValidator:  code,
		RevocationTimestampingValidator: tsa,
	})
	if err != nil {
		return nil, fmt.Errorf("notation: %w", err)
	}
	return &Verifier{v: v, id: p.id(st)}, nil
}

// id is a digest of everything of p that decides a verification.
func (p Policy) id(st store) string {
	h := sha256.New()
	for _, t := range []truststore.Type{truststore.TypeCA, truststore.TypeTSA} {
		fmt.Fprintf(h, "%s:%d\n", t, len(st[t]))
		for _, c := range st[t] {
			h.Write(c.Raw)
		}
	}
	ids := slices.Clone(p.TrustedIdentities)
	slices.Sort(ids)
	fmt.Fprintf(h, "%q\n%s\n%s\n", ids, p.Revocation, p.VerifyTimestamp)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// ID identifies the verifier's policy: it changes when the trust store,
// the identities or a setting does.
func (v *Verifier) ID() string { return v.id }

// Result is a verified signature.
type Result struct {
	// Subject is the signing certificate's subject.
	Subject string
	// Format is the envelope format, "JWS" or "COSE".
	Format string
	// Timestamped reports whether the envelope carries a timestamp
	// countersignature. It was verified when the policy has TSA
	// certificates and asks for it.
	Timestamped bool
}

// Verify verifies envelope, of media type mediaType, as a signature of the
// manifest target: every validation of the specification's "Signature
// Verification" steps is enforced (integrity, authenticity against the
// trust store and trusted identities, expiry, authentic timestamp, and
// revocation unless the policy skips it), and the signed payload must
// name target's digest, media type and size. The current time is the
// system clock's, as the library reads it.
func (v *Verifier) Verify(ctx context.Context, mediaType string, envelope []byte, target Descriptor) (Result, error) {
	if !EnvelopeType(mediaType) {
		return Result{}, fmt.Errorf("notation: %q is not a signature envelope media type", mediaType)
	}
	if len(envelope) > MaxEnvelopeBytes {
		return Result{}, fmt.Errorf("notation: envelope of %d bytes, over the %d one may have", len(envelope), MaxEnvelopeBytes)
	}
	d, err := digest.Parse(target.Digest)
	if err != nil {
		return Result{}, fmt.Errorf("notation: target digest: %w", err)
	}
	desc := ocispec.Descriptor{MediaType: target.MediaType, Digest: d, Size: target.Size}
	out, err := v.v.Verify(ctx, desc, envelope, notationgo.VerifierVerifyOptions{
		// The reference only selects the trust policy statement, and this
		// policy's one statement has the global scope.
		ArtifactReference:  "stowhouse.invalid/artifact@" + d.String(),
		SignatureMediaType: mediaType,
	})
	if err != nil {
		return Result{}, fmt.Errorf("notation: %w", describe(err, out, target))
	}
	if out == nil || out.EnvelopeContent == nil || len(out.EnvelopeContent.SignerInfo.CertificateChain) == 0 {
		return Result{}, errors.New("notation: the verifier returned no signer")
	}
	// The library compared the payload's target with desc; checked again
	// here so that the binding to the digest does not rest on a library
	// detail alone.
	signed, err := payloadTarget(out.EnvelopeContent.Payload)
	if err != nil {
		return Result{}, err
	}
	if signed != target {
		return Result{}, mismatch(signed, target)
	}
	si := out.EnvelopeContent.SignerInfo
	// "Unknown critical attributes MUST cause signature verification to
	// fail" (signature specification, "Extended attributes"). The library
	// leaves extended critical attributes to a verification plugin and
	// passes them over when the signature names none; stowhouse runs no
	// plugin and processes no extended attribute.
	for _, a := range si.SignedAttributes.ExtendedAttributes {
		if a.Critical {
			return Result{}, fmt.Errorf("notation: the signature has the critical attribute %q, which stowhouse does not process", fmt.Sprint(a.Key))
		}
	}
	res := Result{Subject: si.CertificateChain[0].Subject.String(), Format: "JWS", Timestamped: len(si.UnsignedAttributes.TimestampSignature) > 0}
	if mediaType == MediaTypeCOSE {
		res.Format = "COSE"
	}
	return res, nil
}

// describe makes the library's "content descriptor mismatch" say what
// differs; other errors pass through.
func describe(err error, out *notationgo.VerificationOutcome, target Descriptor) error {
	if out == nil || out.EnvelopeContent == nil {
		return err
	}
	if signed, perr := payloadTarget(out.EnvelopeContent.Payload); perr == nil && signed != target {
		return mismatch(signed, target)
	}
	return err
}

func mismatch(signed, target Descriptor) error {
	return fmt.Errorf("the signature is of %s (%s, %d bytes), not %s (%s, %d bytes)",
		signed.Digest, signed.MediaType, signed.Size, target.Digest, target.MediaType, target.Size)
}

// crlCache keeps downloaded CRLs in memory; the fetcher checks a cached
// CRL's nextUpdate itself and downloads again past it.
type crlCache struct {
	mu sync.Mutex
	m  map[string]*crl.Bundle
}

func (c *crlCache) Get(_ context.Context, url string) (*crl.Bundle, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if b, ok := c.m[url]; ok {
		return b, nil
	}
	return nil, crl.ErrCacheMiss
}

func (c *crlCache) Set(_ context.Context, url string, b *crl.Bundle) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.m[url]; !ok && len(c.m) >= maxCachedCRLs {
		clear(c.m)
	}
	c.m[url] = b
	return nil
}
