// Package fakenotation makes Notary Project signatures for tests: a
// certificate authority, signing certificates that meet the signature
// specification's certificate requirements, signature envelopes (JWS and
// COSE) written by the Notary Project's own library as `notation sign`
// writes them, and an RFC 3161 timestamp authority.
package fakenotation

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"time"

	"github.com/digitorus/timestamp"
	"github.com/notaryproject/notation-core-go/signature"
	"github.com/notaryproject/tspclient-go"

	"github.com/stowhouse/stowhouse/internal/notation"

	// The envelope formats register themselves.
	_ "github.com/notaryproject/notation-core-go/signature/cose"
	_ "github.com/notaryproject/notation-core-go/signature/jws"
)

// CA is a root certificate authority.
type CA struct {
	Cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// Signer is a signing certificate, its chain up to the root and its key.
type Signer struct {
	// Chain is the certificate chain, the signing certificate first.
	Chain []*x509.Certificate
	key   *ecdsa.PrivateKey
}

// Cert describes a certificate to issue. The zero value is a code
// signing certificate valid from an hour ago for a day.
type Cert struct {
	// CommonName is the subject's CN; the rest of the subject is
	// C=US, ST=WA, O=acme.
	CommonName string
	// NotBefore and NotAfter bound its validity.
	NotBefore, NotAfter time.Time
	// KeyUsage and ExtKeyUsage replace the code signing usages
	// (digitalSignature; codeSigning) when set.
	KeyUsage    x509.KeyUsage
	ExtKeyUsage []x509.ExtKeyUsage
	// CRL and OCSP are the certificate's revocation endpoints.
	CRL, OCSP []string
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if err != nil {
		panic(err)
	}
	return n
}

func subject(cn string) pkix.Name {
	return pkix.Name{Country: []string{"US"}, Province: []string{"WA"}, Organization: []string{"acme"}, CommonName: cn}
}

// NewCA returns a root CA with common name cn, valid for a day around
// now.
func NewCA(cn string) (*CA, error) {
	return NewCAValid(cn, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
}

// NewCAValid is NewCA with a validity period.
func NewCAValid(cn string, notBefore, notAfter time.Time) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: subject(cn), NotBefore: notBefore, NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, key: key}, nil
}

// PEM is the root certificate, as a trust store holds it.
func (ca *CA) PEM() string { return CertPEM(ca.Cert) }

// CertPEM encodes c.
func CertPEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// Issue issues the certificate c describes.
func (ca *CA) Issue(c Cert) (*Signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if c.NotBefore.IsZero() {
		c.NotBefore = time.Now().Add(-time.Hour)
	}
	if c.NotAfter.IsZero() {
		c.NotAfter = time.Now().Add(23 * time.Hour)
	}
	if c.KeyUsage == 0 {
		c.KeyUsage = x509.KeyUsageDigitalSignature
	}
	if c.ExtKeyUsage == nil {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: subject(c.CommonName), NotBefore: c.NotBefore, NotAfter: c.NotAfter,
		KeyUsage: c.KeyUsage, ExtKeyUsage: c.ExtKeyUsage, CRLDistributionPoints: c.CRL, OCSPServer: c.OCSP,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Signer{Chain: []*x509.Certificate{cert, ca.Cert}, key: key}, nil
}

// CRL returns a CRL of ca, valid for an hour, revoking the given
// certificates.
func (ca *CA) CRL(revoked ...*x509.Certificate) ([]byte, error) {
	tmpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour)}
	for _, c := range revoked {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries,
			x509.RevocationListEntry{SerialNumber: c.SerialNumber, RevocationTime: time.Now().Add(-time.Minute)})
	}
	return x509.CreateRevocationList(rand.Reader, tmpl, ca.Cert, ca.key)
}

// Subject is the signing certificate's subject as a trusted identity
// names it.
func (s *Signer) Subject() string {
	return "x509.subject: C=US, ST=WA, O=acme, CN=" + s.Chain[0].Subject.CommonName
}

// SignOptions vary a signature.
type SignOptions struct {
	// SigningTime is the signing time claim; zero means now.
	SigningTime time.Time
	// Expiry is the expiry claim; zero means none.
	Expiry time.Time
	// TSA, when set, countersigns the signature with a timestamp.
	TSA *TSA
	// Extended are extended signed attributes.
	Extended []signature.Attribute
	// SigningAuthority signs under the notary.x509.signingAuthority
	// scheme instead of notary.x509.
	SigningAuthority bool
}

// Sign returns a signature envelope of media type mediaType
// (notation.MediaTypeJWS or MediaTypeCOSE) over target.
func (s *Signer) Sign(mediaType string, target notation.Descriptor, o SignOptions) ([]byte, error) {
	payload, err := json.Marshal(map[string]any{"targetArtifact": target})
	if err != nil {
		return nil, err
	}
	signer, err := signature.NewLocalSigner(s.Chain, s.key)
	if err != nil {
		return nil, err
	}
	env, err := signature.NewEnvelope(mediaType)
	if err != nil {
		return nil, err
	}
	if o.SigningTime.IsZero() {
		o.SigningTime = time.Now()
	}
	req := &signature.SignRequest{
		Payload:                  signature.Payload{ContentType: "application/vnd.cncf.notary.payload.v1+json", Content: payload},
		Signer:                   signer,
		SigningTime:              o.SigningTime.Truncate(time.Second),
		Expiry:                   o.Expiry,
		ExtendedSignedAttributes: o.Extended,
		SigningAgent:             "stowhouse-fakenotation/1",
		SigningScheme:            signature.SigningSchemeX509,
	}
	if o.SigningAuthority {
		req.SigningScheme = signature.SigningSchemeX509SigningAuthority
	}
	if o.TSA != nil {
		req.Timestamper = o.TSA
		req.TSARootCAs = x509.NewCertPool()
		req.TSARootCAs.AddCert(o.TSA.Root.Cert)
	}
	return env.Sign(req)
}

// TSA is an RFC 3161 timestamp authority: a root and a timestamping
// certificate it issued. It stamps with the time Now returns.
type TSA struct {
	Root *CA
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	// Now is the time of the next timestamp; nil means time.Now.
	Now func() time.Time
}

// NewTSA returns a timestamp authority valid for a day around now.
func NewTSA() (*TSA, error) {
	root, err := NewCA("fake TSA root")
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	// RFC 3161 2.3: the extended key usage is critical and timeStamping
	// only, which crypto/x509 cannot mark critical through ExtKeyUsage.
	eku, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: subject("fake TSA"), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(23 * time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: eku}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root.Cert, &key.PublicKey, root.key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &TSA{Root: root, cert: cert, key: key}, nil
}

// Timestamp implements tspclient.Timestamper.
func (t *TSA) Timestamp(_ context.Context, req *tspclient.Request) (*tspclient.Response, error) {
	der, err := req.MarshalBinary()
	if err != nil {
		return nil, err
	}
	out, err := t.stamp(der)
	if err != nil {
		return nil, err
	}
	var resp tspclient.Response
	if err := resp.UnmarshalBinary(out); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ServeHTTP serves the timestamp protocol over HTTP (RFC 3161 3.4), as
// `notation sign --timestamp-url` speaks it.
func (t *TSA) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	der, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	out, err := t.stamp(der)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/timestamp-reply")
	_, _ = w.Write(out)
}

// stamp answers the DER timestamp request der with a DER response.
func (t *TSA) stamp(der []byte) ([]byte, error) {
	parsed, err := timestamp.ParseRequest(der)
	if err != nil {
		return nil, fmt.Errorf("fakenotation: timestamp request: %w", err)
	}
	now := time.Now()
	if t.Now != nil {
		now = t.Now()
	}
	ts := timestamp.Timestamp{
		HashAlgorithm:     parsed.HashAlgorithm,
		HashedMessage:     parsed.HashedMessage,
		Time:              now,
		Nonce:             parsed.Nonce,
		Policy:            asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2},
		SerialNumber:      serial(),
		AddTSACertificate: true,
		Certificates:      []*x509.Certificate{t.Root.Cert},
	}
	return ts.CreateResponseWithOpts(t.cert, t.key, crypto.SHA256)
}
