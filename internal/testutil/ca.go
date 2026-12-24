package testutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// CA is a private certificate authority with one intermediate, which issues
// server certificates.
type CA struct {
	root, sub       *x509.Certificate
	rootDER, subDER []byte
	subKey          *ecdsa.PrivateKey
	serial          atomic.Int64
}

// NewCA makes a CA.
func NewCA(t testing.TB) *CA {
	t.Helper()
	ca := &CA{}
	ca.serial.Store(100)
	rootKey := newECKey(t)
	template := func(serial int64, cn string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	}
	root := template(1, "stowhouse test root")
	ca.rootDER, ca.root = sign(t, root, root, &rootKey.PublicKey, rootKey)
	ca.subKey = newECKey(t)
	ca.subDER, ca.sub = sign(t, template(2, "stowhouse test intermediate"), ca.root, &ca.subKey.PublicKey, rootKey)
	return ca
}

// Issue returns a certificate for 127.0.0.1, localhost and names that
// expires at notAfter, followed by the intermediate, and its key, in PEM.
func (ca *CA) Issue(t testing.TB, notAfter time.Time, names ...string) (certPEM, keyPEM []byte) {
	t.Helper()
	return ca.IssueFrom(t, time.Now().Add(-48*time.Hour), notAfter, names...)
}

// IssueFrom is Issue for a certificate that is valid from notBefore.
func (ca *CA) IssueFrom(t testing.TB, notBefore, notAfter time.Time, names ...string) (certPEM, keyPEM []byte) {
	t.Helper()
	key := newECKey(t)
	der, _ := sign(t, &x509.Certificate{SerialNumber: big.NewInt(ca.serial.Add(1)), Subject: pkix.Name{CommonName: "stowhouse"},
		NotBefore: notBefore, NotAfter: notAfter,
		DNSNames: append([]string{"localhost"}, names...), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		ca.sub, &key.PublicKey, ca.subKey)
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return append(certBlock(der), certBlock(ca.subDER)...), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})
}

// Pool returns the pool that trusts the CA's root alone.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.root)
	return p
}

// File writes the CA's root to a PEM file and returns its path.
func (ca *CA) File(t testing.TB) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, certBlock(ca.rootDER), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// SecretVolume replaces the content of dir as the kubelet does a Secret
// volume's: a new directory, and ..data renamed onto a link to it. version
// must grow by one with each call for a directory.
func SecretVolume(t testing.TB, dir string, version int, files map[string][]byte) {
	t.Helper()
	fail := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	name := fmt.Sprintf("..v%d", version)
	fail(os.Mkdir(filepath.Join(dir, name), 0o700))
	for f, content := range files {
		fail(os.WriteFile(filepath.Join(dir, name, f), content, 0o600))
		if _, err := os.Lstat(filepath.Join(dir, f)); err != nil {
			fail(os.Symlink(filepath.Join("..data", f), filepath.Join(dir, f)))
		}
	}
	tmp := filepath.Join(dir, "..data_tmp")
	fail(os.Symlink(name, tmp))
	fail(os.Rename(tmp, filepath.Join(dir, "..data")))
	fail(os.RemoveAll(filepath.Join(dir, fmt.Sprintf("..v%d", version-1))))
}

func newECKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func sign(t testing.TB, c, parent *x509.Certificate, pub *ecdsa.PublicKey, key *ecdsa.PrivateKey) ([]byte, *x509.Certificate) {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, c, parent, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	out, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, out
}

func certBlock(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
