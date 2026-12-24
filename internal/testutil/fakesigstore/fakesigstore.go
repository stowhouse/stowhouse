// Package fakesigstore is an offline sigstore for tests: a Fulcio-like
// certificate authority, a Rekor log key, a certificate transparency log key
// and a timestamp authority, all generated in memory, that sign sigstore
// bundles a real verifier accepts when it trusts the fake's trusted root.
//
// The bundles are the serialized protobuf-specs JSON clients send (npm
// --provenance-file, cosign --bundle, PEP 740), not in-memory test entities,
// so the same bytes can be stored, uploaded and verified end to end. Leaf
// certificates carry the signer's identity as a URI or email SAN and the
// OIDC issuer in the Fulcio issuer extension, with an embedded SCT from the
// fake CT log; transparency log entries carry a signed entry timestamp and an
// inclusion proof with a signed checkpoint.
//
// Everything a test needs to vary is an Options field: the bundle version,
// the signing time (to sign with a certificate that has since expired), and
// whether to log, timestamp or embed an SCT.
package fakesigstore

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"github.com/digitorus/timestamp"
	"github.com/go-openapi/runtime"
	ct "github.com/google/certificate-transparency-go"
	cttls "github.com/google/certificate-transparency-go/tls"
	ctx509 "github.com/google/certificate-transparency-go/x509"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/rekor/pkg/generated/models"
	"github.com/sigstore/rekor/pkg/pki"
	"github.com/sigstore/rekor/pkg/types"
	dsseentry "github.com/sigstore/rekor/pkg/types/dsse"
	"github.com/sigstore/rekor/pkg/types/hashedrekord"
	rekorutil "github.com/sigstore/rekor/pkg/util"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tlog"
	sigsig "github.com/sigstore/sigstore/pkg/signature"
	"google.golang.org/protobuf/encoding/protojson"

	// The rekor entry types register themselves on import; the dsse and
	// hashedrekord packages above are the two the fake logs.
	_ "github.com/sigstore/rekor/pkg/types/dsse/v0.0.1"
	_ "github.com/sigstore/rekor/pkg/types/hashedrekord/v0.0.1"
)

// InTotoPayloadType is the DSSE payload type of an in-toto statement.
const InTotoPayloadType = "application/vnd.in-toto+json"

// Bundle versions Options.Version accepts.
const (
	V01 = "v0.1"
	V02 = "v0.2"
	V03 = "v0.3"
)

// Validity of the fake's CAs and log keys, from New's time: long enough that
// no test run outlives them, and starting a day back so a test can sign "in
// the past".
const (
	validFrom = -24 * time.Hour
	validFor  = 10 * 365 * 24 * time.Hour
	// LeafValidity is how long a leaf certificate is valid from its signing
	// time, as Fulcio's are.
	LeafValidity = 10 * time.Minute
)

// Fulcio certificate extensions (each a DER UTF8String): the OIDC issuer,
// and what a CI issuer's token says about the run (Identity's fields).
var (
	fulcioIssuerV2         = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	fulcioBuildSigner      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 9}
	fulcioSourceRepository = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}
	fulcioSourceRef        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 14}
	fulcioBuildConfig      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 18}
)

// rekorOrigin is the checkpoint origin the fake log signs, in the Rekor v1
// "<host> - <tree id>" form verifiers recognise.
const (
	rekorHost   = "rekor.fakesigstore.test"
	rekorTreeID = 1
)

// Sigstore is one fake sigstore instance. Its methods are safe for
// concurrent use.
type Sigstore struct {
	created time.Time

	rootCert  *x509.Certificate
	interCert *x509.Certificate
	interKey  *ecdsa.PrivateKey

	tsaChain []*x509.Certificate // leaf, intermediate, root
	tsaKey   *ecdsa.PrivateKey

	rekorKey *ecdsa.PrivateKey
	ctKey    *ecdsa.PrivateKey

	mu     sync.Mutex
	serial int64
}

// Identity is a keyless signer's identity as Fulcio certifies it.
type Identity struct {
	// Issuer is the OIDC issuer that vouched for Subject.
	Issuer string
	// Subject is the certificate's SAN: a URI SAN when it parses as an
	// absolute URI (a workflow identity), otherwise an email SAN.
	Subject string
	// SourceRepository, SourceRef, BuildConfig and BuildSigner, when set,
	// are certified in Fulcio's extensions of the same names: the
	// repository and ref the run built, the top-level workflow it ran and
	// the workflow that signed (Subject, or a reusable workflow it called).
	SourceRepository string
	SourceRef        string
	BuildConfig      string
	BuildSigner      string
}

// GitHubRun returns the identity Fulcio certifies for a GitHub Actions run
// of the workflow file in repo "owner/name" on ref that signs itself: its
// SAN and, as Fulcio adds them, the source repository, ref, build config
// and build signer extensions.
func GitHubRun(repo, workflow, ref string) Identity {
	id := GitHubWorkflow(repo, workflow, ref)
	id.SourceRepository, id.SourceRef = "https://github.com/"+repo, ref
	id.BuildConfig, id.BuildSigner = id.Subject, id.Subject
	return id
}

// GitHubReusable returns the identity Fulcio certifies when a run of
// caller (as GitHubRun gives it) calls the reusable workflow file of repo
// "owner/name" at ref, which signs: the SAN and build signer name the
// reusable workflow, while the source repository, ref and build config are
// the caller's. The SAN alone cannot tell whose run it was.
func GitHubReusable(caller Identity, repo, workflow, ref string) Identity {
	id := GitHubWorkflow(repo, workflow, ref)
	id.SourceRepository, id.SourceRef, id.BuildConfig = caller.SourceRepository, caller.SourceRef, caller.BuildConfig
	id.BuildSigner = id.Subject
	return id
}

// extensions are the Fulcio extensions certifying id, the issuer first.
func (id Identity) extensions() ([]pkix.Extension, error) {
	var out []pkix.Extension
	for _, e := range []struct {
		oid asn1.ObjectIdentifier
		v   string
	}{
		{fulcioIssuerV2, id.Issuer}, {fulcioBuildSigner, id.BuildSigner}, {fulcioSourceRepository, id.SourceRepository},
		{fulcioSourceRef, id.SourceRef}, {fulcioBuildConfig, id.BuildConfig},
	} {
		if e.v == "" {
			continue
		}
		val, err := asn1.MarshalWithParams(e.v, "utf8")
		if err != nil {
			return nil, err
		}
		out = append(out, pkix.Extension{Id: e.oid, Value: val})
	}
	return out, nil
}

// GitHubIssuer is the GitHub Actions OIDC issuer.
const GitHubIssuer = "https://token.actions.githubusercontent.com"

// GitHubWorkflow returns the identity Fulcio certifies for a GitHub
// Actions workflow: repo "owner/name", the workflow file path in it and the
// ref it ran on.
func GitHubWorkflow(repo, workflow, ref string) Identity {
	uri := "https://github.com/" + repo + "/" + workflow + "@" + ref
	return Identity{Issuer: GitHubIssuer, Subject: uri, SourceRepository: "https://github.com/" + repo, BuildConfig: uri}
}

// GitHubReusableWorkflow returns the identity Fulcio certifies for a run of
// repository caller's workflow callerWorkflow that calls the reusable
// workflow calledWorkflow of repository called, all at ref: the subject is
// the called workflow (GitHub's job_workflow_ref), the source repository
// and build config the caller's.
func GitHubReusableWorkflow(caller, callerWorkflow, called, calledWorkflow, ref string) Identity {
	return Identity{
		Issuer: GitHubIssuer, Subject: "https://github.com/" + called + "/" + calledWorkflow + "@" + ref,
		SourceRepository: "https://github.com/" + caller, BuildConfig: "https://github.com/" + caller + "/" + callerWorkflow + "@" + ref,
	}
}

// Options vary how a bundle is produced. The zero value is a v0.3 bundle
// signed now, logged with an inclusion proof and an SCT in the certificate,
// without an RFC 3161 timestamp.
type Options struct {
	// Version is V01, V02 or V03 (default V03). v0.1 and v0.2 bundles carry
	// the certificate as a one-element chain, as clients of their time did.
	Version string
	// SignedAt is the signing time: the leaf certificate is valid from it
	// for LeafValidity, and the log entry and timestamp record it. Default:
	// now.
	SignedAt time.Time
	// NoTlog leaves the transparency log entry out.
	NoTlog bool
	// Timestamp adds an RFC 3161 timestamp from the fake TSA.
	Timestamp bool
	// NoSCT leaves the embedded SCT out of the leaf certificate.
	NoSCT bool
	// PayloadType overrides the DSSE payload type (default
	// InTotoPayloadType).
	PayloadType string
}

func (o Options) version() string {
	if o.Version == "" {
		return V03
	}
	return o.Version
}

func (o Options) signedAt() time.Time {
	if o.SignedAt.IsZero() {
		return time.Now()
	}
	return o.SignedAt
}

func (o Options) payloadType() string {
	if o.PayloadType == "" {
		return InTotoPayloadType
	}
	return o.PayloadType
}

// New generates a fake sigstore: fresh keys for every component, valid from
// a day before now for ten years.
func New() (*Sigstore, error) {
	now := time.Now().Truncate(time.Second)
	s := &Sigstore{created: now}
	from, to := now.Add(validFrom), now.Add(validFor)
	rootKey, err := newKey()
	if err != nil {
		return nil, err
	}
	if s.rootCert, err = s.issue(&x509.Certificate{
		Subject:   pkix.Name{CommonName: "fakesigstore root", Organization: []string{"fakesigstore"}},
		NotBefore: from, NotAfter: to,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
	}, nil, &rootKey.PublicKey, rootKey); err != nil {
		return nil, err
	}
	if s.interKey, err = newKey(); err != nil {
		return nil, err
	}
	if s.interCert, err = s.issue(&x509.Certificate{
		Subject:   pkix.Name{CommonName: "fakesigstore intermediate", Organization: []string{"fakesigstore"}},
		NotBefore: from, NotAfter: to,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true, IsCA: true,
	}, s.rootCert, &s.interKey.PublicKey, rootKey); err != nil {
		return nil, err
	}
	tsaInterKey, err := newKey()
	if err != nil {
		return nil, err
	}
	tsaInter, err := s.issue(&x509.Certificate{
		Subject:   pkix.Name{CommonName: "fakesigstore tsa intermediate", Organization: []string{"fakesigstore"}},
		NotBefore: from, NotAfter: to,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		BasicConstraintsValid: true, IsCA: true,
	}, s.rootCert, &tsaInterKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	if s.tsaKey, err = newKey(); err != nil {
		return nil, err
	}
	eku, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	if err != nil {
		return nil, err
	}
	tsaLeaf, err := s.issue(&x509.Certificate{
		Subject:   pkix.Name{CommonName: "fakesigstore tsa", Organization: []string{"fakesigstore"}},
		NotBefore: from, NotAfter: to,
		KeyUsage: x509.KeyUsageDigitalSignature,
		// RFC 3161 requires the timestamping EKU, critical and alone.
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: eku}},
	}, tsaInter, &s.tsaKey.PublicKey, tsaInterKey)
	if err != nil {
		return nil, err
	}
	s.tsaChain = []*x509.Certificate{tsaLeaf, tsaInter, s.rootCert}
	if s.rekorKey, err = newKey(); err != nil {
		return nil, err
	}
	if s.ctKey, err = newKey(); err != nil {
		return nil, err
	}
	return s, nil
}

func newKey() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }

// issue signs tmpl with signer under parent (self-signed when parent is
// nil), giving it the next serial number.
func (s *Sigstore) issue(tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) (*x509.Certificate, error) {
	if tmpl.SerialNumber == nil {
		s.mu.Lock()
		s.serial++
		tmpl.SerialNumber = big.NewInt(s.serial)
		s.mu.Unlock()
	}
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		return nil, fmt.Errorf("fakesigstore: issue %s: %w", tmpl.Subject.CommonName, err)
	}
	return x509.ParseCertificate(der)
}

// TrustedRoot returns the fake's trusted root: its CA, Rekor log, CT log and
// TSA, each valid for the fake's lifetime.
func (s *Sigstore) TrustedRoot() (*root.TrustedRoot, error) {
	from, to := s.created.Add(validFrom), s.created.Add(validFor)
	logs := func(key *ecdsa.PrivateKey, url string) (map[string]*root.TransparencyLog, error) {
		id, err := logID(&key.PublicKey)
		if err != nil {
			return nil, err
		}
		return map[string]*root.TransparencyLog{hex.EncodeToString(id): {
			BaseURL: url, ID: id, ValidityPeriodStart: from, ValidityPeriodEnd: to,
			HashFunc: crypto.SHA256, PublicKey: &key.PublicKey, SignatureHashFunc: crypto.SHA256,
		}}, nil
	}
	rekor, err := logs(s.rekorKey, "https://"+rekorHost)
	if err != nil {
		return nil, err
	}
	ctlogs, err := logs(s.ctKey, "https://ct.fakesigstore.test")
	if err != nil {
		return nil, err
	}
	return root.NewTrustedRoot(root.TrustedRootMediaType01,
		[]root.CertificateAuthority{&root.FulcioCertificateAuthority{
			Root: s.rootCert, Intermediates: []*x509.Certificate{s.interCert},
			ValidityPeriodStart: from, ValidityPeriodEnd: to, URI: "https://fulcio.fakesigstore.test",
		}},
		ctlogs,
		[]root.TimestampingAuthority{&root.SigstoreTimestampingAuthority{
			Root: s.rootCert, Intermediates: []*x509.Certificate{s.tsaChain[1]}, Leaf: s.tsaChain[0],
			ValidityPeriodStart: from, ValidityPeriodEnd: to, URI: "https://tsa.fakesigstore.test",
		}},
		rekor)
}

// TrustedRootJSON returns TrustedRoot as the trusted_root.json a verifier
// loads from a file.
func (s *Sigstore) TrustedRootJSON() ([]byte, error) {
	tr, err := s.TrustedRoot()
	if err != nil {
		return nil, err
	}
	return tr.MarshalJSON()
}

func logID(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	return sum[:], nil
}

// leaf issues a code-signing certificate for id valid from at for
// LeafValidity, with an embedded SCT unless noSCT, and returns it with its
// private key.
func (s *Sigstore) leaf(id Identity, at time.Time, noSCT bool) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	if id.Issuer == "" || id.Subject == "" {
		return nil, nil, errors.New("fakesigstore: identity needs an issuer and a subject")
	}
	key, err := newKey()
	if err != nil {
		return nil, nil, err
	}
	exts, err := id.extensions()
	if err != nil {
		return nil, nil, err
	}
	s.mu.Lock()
	s.serial++
	serial := big.NewInt(s.serial)
	s.mu.Unlock()
	at = at.Truncate(time.Second)
	tmpl := func(extra ...pkix.Extension) *x509.Certificate {
		c := &x509.Certificate{
			SerialNumber: serial,
			NotBefore:    at, NotAfter: at.Add(LeafValidity),
			KeyUsage:        x509.KeyUsageDigitalSignature,
			ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			ExtraExtensions: append(slices.Clone(exts), extra...),
		}
		if u, err := url.Parse(id.Subject); err == nil && u.Scheme != "" && u.Host != "" {
			c.URIs = []*url.URL{u}
		} else {
			c.EmailAddresses = []string{id.Subject}
		}
		return c
	}
	if noSCT {
		cert, err := s.issue(tmpl(), s.interCert, &key.PublicKey, s.interKey)
		return cert, key, err
	}
	// Issue the precertificate (the poison extension marks it), have the CT
	// log sign its TBS without the poison, then issue the final certificate
	// with the SCT in place of the poison: the TBS a verifier rebuilds by
	// removing the SCT is the one the log signed.
	poison := pkix.Extension{Id: asn1.ObjectIdentifier(ctx509.OIDExtensionCTPoison), Critical: true, Value: asn1.NullBytes}
	pre, err := s.issue(tmpl(poison), s.interCert, &key.PublicKey, s.interKey)
	if err != nil {
		return nil, nil, err
	}
	tbs, err := ctx509.RemoveCTPoison(pre.RawTBSCertificate)
	if err != nil {
		return nil, nil, fmt.Errorf("fakesigstore: precertificate: %w", err)
	}
	sctExt, err := s.sct(tbs, at)
	if err != nil {
		return nil, nil, err
	}
	cert, err := s.issue(tmpl(sctExt), s.interCert, &key.PublicKey, s.interKey)
	return cert, key, err
}

// sct returns the SCT list extension for a precertificate TBS logged at at.
func (s *Sigstore) sct(tbs []byte, at time.Time) (pkix.Extension, error) {
	id, err := logID(&s.ctKey.PublicKey)
	if err != nil {
		return pkix.Extension{}, err
	}
	sct := ct.SignedCertificateTimestamp{
		SCTVersion: ct.V1,
		LogID:      ct.LogID{KeyID: [32]byte(id)},
		Timestamp:  uint64(at.UnixMilli()), //nolint:gosec // A test time, after 1970.
	}
	entry := ct.LogEntry{Leaf: ct.MerkleTreeLeaf{
		Version:  ct.V1,
		LeafType: ct.TimestampedEntryLeafType,
		TimestampedEntry: &ct.TimestampedEntry{
			Timestamp: sct.Timestamp,
			EntryType: ct.PrecertLogEntryType,
			PrecertEntry: &ct.PreCert{
				IssuerKeyHash:  sha256.Sum256(s.interCert.RawSubjectPublicKeyInfo),
				TBSCertificate: tbs,
			},
		},
	}}
	input, err := ct.SerializeSCTSignatureInput(sct, entry)
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("fakesigstore: sct input: %w", err)
	}
	sig, err := signDigest(s.ctKey, input)
	if err != nil {
		return pkix.Extension{}, err
	}
	sct.Signature = ct.DigitallySigned{
		Algorithm: cttls.SignatureAndHashAlgorithm{Hash: cttls.SHA256, Signature: cttls.ECDSA},
		Signature: sig,
	}
	raw, err := cttls.Marshal(sct)
	if err != nil {
		return pkix.Extension{}, err
	}
	list, err := cttls.Marshal(ctx509.SignedCertificateTimestampList{SCTList: []ctx509.SerializedSCT{{Val: raw}}})
	if err != nil {
		return pkix.Extension{}, err
	}
	val, err := asn1.Marshal(list)
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{Id: asn1.ObjectIdentifier(ctx509.OIDExtensionCTSCT), Value: val}, nil
}

// signDigest returns an ECDSA ASN.1 signature over SHA-256(msg).
func signDigest(key *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	sum := sha256.Sum256(msg)
	return ecdsa.SignASN1(rand.Reader, key, sum[:])
}

// pae is the DSSE pre-authentication encoding of a payload.
func pae(payloadType string, payload []byte) []byte {
	return fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload)
}

// envelope is the DSSE envelope JSON Rekor's dsse type logs.
type envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []signature `json:"signatures"`
}

//nolint:tagliatelle // The DSSE field names.
type signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// Attest signs statement (an in-toto statement, see Statement) as id and
// returns the bundle JSON, with a DSSE envelope as its content.
func (s *Sigstore) Attest(id Identity, statement []byte, o Options) ([]byte, error) {
	at := o.signedAt()
	cert, key, err := s.leaf(id, at, o.NoSCT)
	if err != nil {
		return nil, err
	}
	sig, err := signDigest(key, pae(o.payloadType(), statement))
	if err != nil {
		return nil, err
	}
	content := &protobundle.Bundle_DsseEnvelope{DsseEnvelope: &protodsse.Envelope{
		Payload: statement, PayloadType: o.payloadType(),
		Signatures: []*protodsse.Signature{{Sig: sig}},
	}}
	var entry *protorekor.TransparencyLogEntry
	if !o.NoTlog {
		env, err := json.Marshal(envelope{
			PayloadType: o.payloadType(), Payload: base64.StdEncoding.EncodeToString(statement),
			Signatures: []signature{{Sig: base64.StdEncoding.EncodeToString(sig)}},
		})
		if err != nil {
			return nil, err
		}
		if entry, err = s.logEntry(dsseentry.KIND, types.ArtifactProperties{ArtifactBytes: env, SignatureBytes: sig}, cert, at); err != nil {
			return nil, err
		}
	}
	return s.bundle(o, cert, sig, entry, func(b *protobundle.Bundle) { b.Content = content })
}

// SignBlob signs artifact as id and returns the bundle JSON, with a message
// signature over the artifact's SHA-256 as its content.
func (s *Sigstore) SignBlob(id Identity, artifact []byte, o Options) ([]byte, error) {
	at := o.signedAt()
	cert, key, err := s.leaf(id, at, o.NoSCT)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(artifact)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	var entry *protorekor.TransparencyLogEntry
	if !o.NoTlog {
		props := types.ArtifactProperties{ArtifactHash: hex.EncodeToString(digest[:]), SignatureBytes: sig}
		if entry, err = s.logEntry(hashedrekord.KIND, props, cert, at); err != nil {
			return nil, err
		}
	}
	return s.bundle(o, cert, sig, entry, func(b *protobundle.Bundle) { b.Content = messageSignature(digest[:], sig) })
}

func messageSignature(digest, sig []byte) *protobundle.Bundle_MessageSignature {
	return &protobundle.Bundle_MessageSignature{MessageSignature: &protocommon.MessageSignature{
		MessageDigest: &protocommon.HashOutput{Algorithm: protocommon.HashAlgorithm_SHA2_256, Digest: digest},
		Signature:     sig,
	}}
}

// logEntry makes the Rekor v1 entry of kind for props signed by cert at at:
// its body as Rekor canonicalizes it, a signed entry timestamp and an
// inclusion proof in a one-entry tree with a signed checkpoint.
func (s *Sigstore) logEntry(kind string, props types.ArtifactProperties, cert *x509.Certificate, at time.Time) (*protorekor.TransparencyLogEntry, error) {
	ctx := context.Background()
	props.PublicKeyBytes = [][]byte{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})}
	props.PKIFormat = string(pki.X509)
	proposed, err := types.NewProposedEntry(ctx, kind, "0.0.1", props)
	if err != nil {
		return nil, fmt.Errorf("fakesigstore: rekor %s entry: %w", kind, err)
	}
	impl, err := types.CreateVersionedEntry(proposed)
	if err != nil {
		return nil, fmt.Errorf("fakesigstore: rekor %s entry: %w", kind, err)
	}
	canon, err := types.CanonicalizeEntry(ctx, impl)
	if err != nil {
		return nil, fmt.Errorf("fakesigstore: rekor %s entry: %w", kind, err)
	}
	// Rekor stores the entry as it reads it back from its canonical form.
	reread, err := models.UnmarshalProposedEntry(bytes.NewReader(canon), runtime.JSONConsumer())
	if err != nil {
		return nil, err
	}
	stored, err := types.UnmarshalEntry(reread)
	if err != nil {
		return nil, err
	}
	body, err := stored.Canonicalize(ctx)
	if err != nil {
		return nil, err
	}
	id, err := logID(&s.rekorKey.PublicKey)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(tlog.RekorPayload{
		Body: base64.StdEncoding.EncodeToString(body), IntegratedTime: at.Unix(),
		LogIndex: 0, LogID: hex.EncodeToString(id),
	})
	if err != nil {
		return nil, err
	}
	canonical, err := jsoncanonicalizer.Transform(payload)
	if err != nil {
		return nil, err
	}
	set, err := signDigest(s.rekorKey, canonical)
	if err != nil {
		return nil, err
	}
	leafHash := sha256.Sum256(append([]byte{0}, body...))
	signer, err := sigsig.LoadECDSASignerVerifier(s.rekorKey, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	checkpoint, err := rekorutil.CreateAndSignCheckpoint(ctx, rekorHost, rekorTreeID, 1, leafHash[:], signer)
	if err != nil {
		return nil, fmt.Errorf("fakesigstore: checkpoint: %w", err)
	}
	return &protorekor.TransparencyLogEntry{
		LogIndex:          0,
		LogId:             &protocommon.LogId{KeyId: id},
		KindVersion:       &protorekor.KindVersion{Kind: kind, Version: "0.0.1"},
		IntegratedTime:    at.Unix(),
		InclusionPromise:  &protorekor.InclusionPromise{SignedEntryTimestamp: set},
		CanonicalizedBody: body,
		InclusionProof: &protorekor.InclusionProof{
			LogIndex: 0, RootHash: leafHash[:], TreeSize: 1, Hashes: [][]byte{},
			Checkpoint: &protorekor.Checkpoint{Envelope: string(checkpoint)},
		},
	}, nil
}

// bundle assembles the bundle JSON: verification material for cert (and
// entry and a timestamp over sig, as o asks), with content set by fill.
func (s *Sigstore) bundle(o Options, cert *x509.Certificate, sig []byte, entry *protorekor.TransparencyLogEntry, fill func(*protobundle.Bundle)) ([]byte, error) {
	vm := &protobundle.VerificationMaterial{}
	if o.version() == V03 {
		vm.Content = &protobundle.VerificationMaterial_Certificate{Certificate: &protocommon.X509Certificate{RawBytes: cert.Raw}}
	} else {
		vm.Content = &protobundle.VerificationMaterial_X509CertificateChain{X509CertificateChain: &protocommon.X509CertificateChain{
			Certificates: []*protocommon.X509Certificate{{RawBytes: cert.Raw}},
		}}
	}
	if entry != nil {
		vm.TlogEntries = append(vm.TlogEntries, entry)
	}
	if o.Timestamp {
		tsr, err := s.timestamp(sig, o.signedAt())
		if err != nil {
			return nil, err
		}
		vm.TimestampVerificationData = &protobundle.TimestampVerificationData{
			Rfc3161Timestamps: []*protocommon.RFC3161SignedTimestamp{{SignedTimestamp: tsr}},
		}
	}
	return marshal(o.version(), vm, fill)
}

func marshal(version string, vm *protobundle.VerificationMaterial, fill func(*protobundle.Bundle)) ([]byte, error) {
	mediaType, err := mediaType(version)
	if err != nil {
		return nil, err
	}
	b := &protobundle.Bundle{MediaType: mediaType, VerificationMaterial: vm}
	fill(b)
	return protojson.Marshal(b)
}

func mediaType(version string) (string, error) {
	switch version {
	case V01, V02:
		return "application/vnd.dev.sigstore.bundle+json;version=" + version[1:], nil
	case V03:
		return "application/vnd.dev.sigstore.bundle.v0.3+json", nil
	}
	return "", fmt.Errorf("fakesigstore: unknown bundle version %q", version)
}

// timestamp returns an RFC 3161 timestamp response over sig at at, signed by
// the fake TSA.
func (s *Sigstore) timestamp(sig []byte, at time.Time) ([]byte, error) {
	sum := sha256.Sum256(sig)
	ts := timestamp.Timestamp{
		HashAlgorithm: crypto.SHA256,
		HashedMessage: sum[:],
		Time:          at,
		Policy:        asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2},
		SerialNumber:  big.NewInt(at.UnixNano()),
	}
	return ts.CreateResponseWithOpts(s.tsaChain[0], s.tsaKey, crypto.SHA256)
}

// Key is a long-lived signing key, as `cosign generate-key-pair` makes, for
// key-based (not keyless) bundles. Its bundles carry no certificate and no
// log entry.
type Key struct {
	signer crypto.Signer
	// Hint is the public key hint written into bundles.
	Hint string
}

// NewKey returns a new ECDSA P-256 key.
func NewKey() (*Key, error) {
	k, err := newKey()
	if err != nil {
		return nil, err
	}
	return &Key{signer: k, Hint: "fakesigstore-ecdsa"}, nil
}

// NewEd25519Key returns a new Ed25519 key. Ed25519 cannot sign a digest, so
// only Attest is supported.
func NewEd25519Key() (*Key, error) {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Key{signer: k, Hint: "fakesigstore-ed25519"}, nil
}

// PublicKeyPEM returns the public key as a PKIX "PUBLIC KEY" PEM block, the
// form cosign.pub has.
func (k *Key) PublicKeyPEM() []byte {
	der, err := x509.MarshalPKIXPublicKey(k.signer.Public())
	if err != nil {
		panic(err) // ECDSA and Ed25519 keys always marshal.
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func (k *Key) sign(msg []byte) ([]byte, error) {
	switch key := k.signer.(type) {
	case *ecdsa.PrivateKey:
		return signDigest(key, msg)
	case ed25519.PrivateKey:
		return ed25519.Sign(key, msg), nil
	}
	return nil, fmt.Errorf("fakesigstore: unsupported key %T", k.signer)
}

func (k *Key) material() *protobundle.VerificationMaterial {
	return &protobundle.VerificationMaterial{Content: &protobundle.VerificationMaterial_PublicKey{
		PublicKey: &protocommon.PublicKeyIdentifier{Hint: k.Hint},
	}}
}

// Attest signs statement with the key and returns a v0.3 bundle (o.Version
// may choose another) with a DSSE envelope.
func (k *Key) Attest(statement []byte, o Options) ([]byte, error) {
	sig, err := k.sign(pae(o.payloadType(), statement))
	if err != nil {
		return nil, err
	}
	return marshal(o.version(), k.material(), func(b *protobundle.Bundle) {
		b.Content = &protobundle.Bundle_DsseEnvelope{DsseEnvelope: &protodsse.Envelope{
			Payload: statement, PayloadType: o.payloadType(),
			// No keyid: DSSE verifiers skip a signature whose keyid is
			// not the key's own SHA-256 ID, and cosign leaves it empty.
			Signatures: []*protodsse.Signature{{Sig: sig}},
		}}
	})
}

// SignBlob signs the artifact's SHA-256 with the (ECDSA) key and returns a
// bundle with a message signature.
func (k *Key) SignBlob(artifact []byte, o Options) ([]byte, error) {
	key, ok := k.signer.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("fakesigstore: only an ECDSA key signs a digest")
	}
	digest := sha256.Sum256(artifact)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	return marshal(o.version(), k.material(), func(b *protobundle.Bundle) { b.Content = messageSignature(digest[:], sig) })
}

// Subject is one subject of an in-toto statement: an artifact name and its
// digests by algorithm ("sha256", "sha512") in lowercase hex.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// SHA256Subject returns the subject for content named name.
func SHA256Subject(name string, content []byte) Subject {
	sum := sha256.Sum256(content)
	return Subject{Name: name, Digest: map[string]string{"sha256": hex.EncodeToString(sum[:])}}
}

// SLSAProvenanceV1 is the SLSA v1 provenance predicate type.
const SLSAProvenanceV1 = "https://slsa.dev/provenance/v1"

// Statement returns an in-toto v1 statement JSON with the subjects and
// predicate (nil for an empty object).
func Statement(predicateType string, predicate any, subjects ...Subject) []byte {
	if predicate == nil {
		predicate = map[string]any{}
	}
	b, err := json.Marshal(struct {
		Type          string    `json:"_type"` //nolint:tagliatelle // The in-toto field name.
		Subject       []Subject `json:"subject"`
		PredicateType string    `json:"predicateType"`
		Predicate     any       `json:"predicate"`
	}{"https://in-toto.io/Statement/v1", subjects, predicateType, predicate})
	if err != nil {
		panic(err) // Test predicates always marshal.
	}
	return b
}
