package sigstore_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

func sha512Of(b []byte) sigstore.Digest {
	s := sha512.Sum512(b)
	return sigstore.Digest{Algorithm: "sha512", Value: s[:]}
}

func TestBundleCovers(t *testing.T) {
	fs, _ := testSigstore(t)
	other := []byte("other bytes")
	both := fakesigstore.Subject{Name: "app.tgz", Digest: map[string]string{
		"sha256": hexOf(sha256Of(artifact).Value), "sha512": hex.EncodeToString(sha512Of(artifact).Value),
	}}
	parse := func(b []byte, err error) *sigstore.Bundle {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		p, err := sigstore.ParseBundle(b)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	dsse := parse(fs.Attest(release, provenance(both), fakesigstore.Options{}))
	blob := parse(fs.SignBlob(release, artifact, fakesigstore.Options{}))
	for name, tc := range map[string]struct {
		b    *sigstore.Bundle
		d    sigstore.Digest
		want bool
	}{
		"statement sha256":          {dsse, sha256Of(artifact), true},
		"statement sha512":          {dsse, sha512Of(artifact), true},
		"statement other bytes":     {dsse, sha256Of(other), false},
		"message signature":         {blob, sha256Of(artifact), true},
		"message signature other":   {blob, sha256Of(other), false},
		"message signature sha512":  {blob, sha512Of(artifact), false},
		"same bytes, wrong algo":    {blob, sigstore.Digest{Algorithm: "sha512", Value: append(sha256Of(artifact).Value, make([]byte, 32)...)}, false},
		"invalid digest":            {dsse, sigstore.Digest{Algorithm: "md5", Value: make([]byte, 16)}, false},
		"digest of the wrong width": {blob, sigstore.Digest{Algorithm: "sha256", Value: make([]byte, 31)}, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := tc.b.Covers(tc.d); got != tc.want {
				t.Errorf("Covers(%s) = %v, want %v", tc.d, got, tc.want)
			}
		})
	}
}

// FuzzBundleCovers checks Covers on whatever ParseBundle accepts: it never
// panics, and a bundle covers a digest only when Verify would be checking
// that very binding (a statement subject or the message digest).
func FuzzBundleCovers(f *testing.F) {
	fs, err := fakesigstore.New()
	if err != nil {
		f.Fatal(err)
	}
	stmt := fakesigstore.Statement(fakesigstore.SLSAProvenanceV1, nil, fakesigstore.SHA256Subject("a", []byte("a")))
	b, err := fs.Attest(fakesigstore.GitHubWorkflow("a/b", "w.yml", "refs/heads/main"), stmt, fakesigstore.Options{})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b, []byte("a"))
	if b, err = fs.SignBlob(fakesigstore.Identity{Issuer: "i", Subject: "a@example.com"}, []byte("a"), fakesigstore.Options{}); err != nil {
		f.Fatal(err)
	}
	f.Add(b, []byte("a"))
	f.Fuzz(func(t *testing.T, data, content []byte) {
		bundle, err := sigstore.ParseBundle(data)
		if err != nil {
			return
		}
		for _, d := range []sigstore.Digest{sha256Of(content), sha512Of(content), {Algorithm: "sha256"}} {
			if !bundle.Covers(d) {
				continue
			}
			if len(d.Value) == 0 {
				t.Fatal("covers an empty digest")
			}
			if bundle.Kind == sigstore.KindDSSE {
				if st, err := bundle.Statement(); err != nil || !st.HasSubject(d) {
					t.Fatalf("covers %s without a subject having it (statement %v, %v)", d, st, err)
				}
			}
		}
	})
}

func TestBundleIdentity(t *testing.T) {
	fs, _ := testSigstore(t)
	key, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		bundle func() ([]byte, error)
		ok     bool
	}{
		"v0.3 certificate": {func() ([]byte, error) { return fs.SignBlob(release, artifact, fakesigstore.Options{}) }, true},
		"v0.1 chain": {func() ([]byte, error) {
			return fs.SignBlob(release, artifact, fakesigstore.Options{Version: fakesigstore.V01})
		}, true},
		"key-signed": {func() ([]byte, error) { return key.SignBlob(artifact, fakesigstore.Options{}) }, false},
		"certificate names no one": {func() ([]byte, error) {
			b, err := fs.SignBlob(release, artifact, fakesigstore.Options{})
			if err != nil {
				return nil, err
			}
			return withCertificate(t, b, anonymousCert(t)), nil
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := tc.bundle()
			if err != nil {
				t.Fatal(err)
			}
			b, err := sigstore.ParseBundle(data)
			if err != nil {
				t.Fatal(err)
			}
			signer, ok := b.Identity()
			want := sigstore.Signer{Kind: sigstore.SignerCertificate, Issuer: release.Issuer, Subject: release.Subject,
				SourceRepository: release.SourceRepository, BuildConfig: release.BuildConfig}
			if ok != tc.ok || (ok && signer != want) {
				t.Errorf("Identity() = %+v, %v; want %+v, %v", signer, ok, want, tc.ok)
			}
		})
	}
}

// anonymousCert is a self-signed certificate without a SAN or the Fulcio
// issuer extension.
func anonymousCert(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// withCertificate is a v0.3 bundle with its certificate replaced by der.
func withCertificate(t *testing.T, bundle, der []byte) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(bundle, &m); err != nil {
		t.Fatal(err)
	}
	vm := m["verificationMaterial"].(map[string]any)
	vm["certificate"] = map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(der)}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
