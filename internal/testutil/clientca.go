package testutil

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

// ClientCA is a certificate authority that issues TLS client certificates
// (ADR 0142): a root, or an intermediate another ClientCA signed.
type ClientCA struct {
	Cert *x509.Certificate
	key  *ecdsa.PrivateKey
	// above are the authorities over this one, the nearest first; empty
	// for a root.
	above  []*x509.Certificate
	serial *atomic.Int64
}

// NewClientCA makes a root named cn.
func NewClientCA(t testing.TB, cn string) *ClientCA {
	t.Helper()
	ca := &ClientCA{key: newECKey(t), serial: &atomic.Int64{}}
	ca.serial.Store(1000)
	tmpl := caTemplate(1, cn)
	_, ca.Cert = sign(t, tmpl, tmpl, &ca.key.PublicKey, ca.key)
	return ca
}

func caTemplate(serial int64, cn string) *x509.Certificate {
	return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn, Organization: []string{"Example"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
}

// Intermediate makes an authority named cn that ca signed.
func (ca *ClientCA) Intermediate(t testing.TB, cn string) *ClientCA {
	t.Helper()
	sub := &ClientCA{key: newECKey(t), serial: ca.serial, above: append([]*x509.Certificate{ca.Cert}, ca.above...)}
	_, sub.Cert = sign(t, caTemplate(ca.serial.Add(1), cn), ca.Cert, &sub.key.PublicKey, ca.key)
	return sub
}

// PEM is the authority's certificate.
func (ca *ClientCA) PEM() []byte { return certBlock(ca.Cert.Raw) }

// Signer is the authority's key, for a test that signs something unusual.
func (ca *ClientCA) Signer() *ecdsa.PrivateKey { return ca.key }

// SPKISHA256 is the SHA-256 of its public key, as
// match.issuer_spki_sha256 takes it.
func (ca *ClientCA) SPKISHA256() string { return SPKISHA256(ca.Cert) }

// SPKISHA256 is the SHA-256 of c's public key in hex.
func SPKISHA256(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// ClientCert describes a certificate for ClientCA.Issue. The zero value is
// valid now for an hour, for client authentication.
type ClientCert struct {
	CommonName          string
	Organization, Units []string
	DNS, URIs, Emails   []string
	NotBefore, NotAfter time.Time
	// ExtKeyUsage is clientAuth when nil; an empty slice issues a
	// certificate without the extension.
	ExtKeyUsage []x509.ExtKeyUsage
	// CA issues a certificate authority's certificate instead.
	CA bool
}

// Issue returns a certificate of c with its key, followed by the
// intermediates between it and the root, as a client presents it.
func (ca *ClientCA) Issue(t testing.TB, c ClientCert) tls.Certificate {
	t.Helper()
	key := newECKey(t)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(ca.serial.Add(1)),
		Subject:   pkix.Name{CommonName: c.CommonName, Organization: c.Organization, OrganizationalUnit: c.Units},
		NotBefore: c.NotBefore, NotAfter: c.NotAfter, DNSNames: c.DNS, EmailAddresses: c.Emails,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: c.ExtKeyUsage}
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = time.Now().Add(-time.Minute)
	}
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = time.Now().Add(time.Hour)
	}
	if c.ExtKeyUsage == nil {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	if c.CA {
		tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.KeyUsage = true, true, x509.KeyUsageCertSign|x509.KeyUsageDigitalSignature
	}
	for _, s := range c.URIs {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.URIs = append(tmpl.URIs, u)
	}
	der, leaf := sign(t, tmpl, ca.Cert, &key.PublicKey, ca.key)
	out := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	if len(ca.above) > 0 {
		out.Certificate = append(out.Certificate, ca.Cert.Raw)
		for _, c := range ca.above[:len(ca.above)-1] {
			out.Certificate = append(out.Certificate, c.Raw)
		}
	}
	return out
}

// CRL returns a revocation list of ca, in PEM, that revokes the
// certificates with serials.
func (ca *ClientCA) CRL(t testing.TB, thisUpdate, nextUpdate time.Time, serials ...*big.Int) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{Number: big.NewInt(ca.serial.Add(1)), ThisUpdate: thisUpdate, NextUpdate: nextUpdate}
	for _, s := range serials {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: s, RevocationTime: thisUpdate})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca.Cert, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}
