package sigstore_test

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

var (
	fakeOnce sync.Once
	fake     *fakesigstore.Sigstore
	fakeRoot *sigstore.TrustedRoot
	fakeErr  error
)

// testSigstore returns one fake sigstore and its trusted root per test
// binary: generating keys and certificates is the slow part.
func testSigstore(t *testing.T) (*fakesigstore.Sigstore, *sigstore.TrustedRoot) {
	t.Helper()
	fakeOnce.Do(func() {
		if fake, fakeErr = fakesigstore.New(); fakeErr != nil {
			return
		}
		var b []byte
		if b, fakeErr = fake.TrustedRootJSON(); fakeErr != nil {
			return
		}
		fakeRoot, fakeErr = sigstore.ParseTrustedRoot(b)
	})
	if fakeErr != nil {
		t.Fatal(fakeErr)
	}
	return fake, fakeRoot
}

var (
	release  = fakesigstore.GitHubWorkflow("acme/app", ".github/workflows/release.yml", "refs/heads/main")
	attacker = fakesigstore.GitHubWorkflow("evil/app", ".github/workflows/release.yml", "refs/heads/main")
	artifact = []byte("the artifact bytes")
)

func releasePolicy() sigstore.Policy {
	return sigstore.Policy{Identities: []sigstore.Identity{{Issuer: release.Issuer, Subject: release.Subject}}}
}

func sha256Of(b []byte) sigstore.Digest {
	s := sha256.Sum256(b)
	return sigstore.Digest{Algorithm: "sha256", Value: s[:]}
}

func provenance(subjects ...fakesigstore.Subject) []byte {
	if len(subjects) == 0 {
		subjects = []fakesigstore.Subject{fakesigstore.SHA256Subject("app.tgz", artifact)}
	}
	return fakesigstore.Statement(fakesigstore.SLSAProvenanceV1, map[string]any{"buildDefinition": map[string]any{"buildType": "test"}}, subjects...)
}

func mustAttest(t *testing.T, id fakesigstore.Identity, stmt []byte, o fakesigstore.Options) []byte {
	t.Helper()
	fs, _ := testSigstore(t)
	b, err := fs.Attest(id, stmt, o)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyKeylessAttestation(t *testing.T) {
	_, tr := testSigstore(t)
	v := sigstore.NewVerifier(tr)
	for _, version := range []string{fakesigstore.V01, fakesigstore.V02, fakesigstore.V03} {
		t.Run(version, func(t *testing.T) {
			b := mustAttest(t, release, provenance(), fakesigstore.Options{Version: version})
			res, err := v.Verify(b, sha256Of(artifact), releasePolicy())
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if res.TrustedRootID != tr.ID || res.BundleVersion != version || res.Kind != sigstore.KindDSSE {
				t.Errorf("result = %+v", res)
			}
			if res.Signer != (sigstore.Signer{Kind: sigstore.SignerCertificate, Issuer: release.Issuer, Subject: release.Subject,
				SourceRepository: release.SourceRepository, BuildConfig: release.BuildConfig}) {
				t.Errorf("signer = %+v", res.Signer)
			}
			if res.PredicateType() != fakesigstore.SLSAProvenanceV1 || len(res.Statement.Subjects) != 1 || res.Statement.Subjects[0].Name != "app.tgz" {
				t.Errorf("statement = %+v", res.Statement)
			}
			if len(res.Timestamps) != 1 || res.Timestamps[0].Type != "Tlog" {
				t.Errorf("timestamps = %+v", res.Timestamps)
			}
			if _, err := json.Marshal(res); err != nil {
				t.Errorf("result does not marshal: %v", err)
			}
		})
	}
}

func TestVerifyKeylessMessageSignature(t *testing.T) {
	fs, tr := testSigstore(t)
	v := sigstore.NewVerifier(tr)
	b, err := fs.SignBlob(release, artifact, fakesigstore.Options{Timestamp: true})
	if err != nil {
		t.Fatal(err)
	}
	res, err := v.Verify(b, sha256Of(artifact), releasePolicy())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Kind != sigstore.KindMessageSignature || res.Statement != nil || res.PredicateType() != "" || len(res.Timestamps) != 2 {
		t.Errorf("result = %+v", res)
	}
	if _, err := v.Verify(b, sha256Of([]byte("other bytes")), releasePolicy()); !errors.Is(err, sigstore.ErrUnverified) {
		t.Errorf("other artifact: err = %v, want ErrUnverified", err)
	}
	s512 := sha512.Sum512(artifact)
	if _, err := v.Verify(b, sigstore.Digest{Algorithm: "sha512", Value: s512[:]}, releasePolicy()); !errors.Is(err, sigstore.ErrUnverified) {
		t.Errorf("sha512 digest of a sha256 signature: err = %v, want ErrUnverified", err)
	}
	if _, err := v.VerifyStatement(b, releasePolicy()); !errors.Is(err, sigstore.ErrInvalidPolicy) {
		t.Errorf("VerifyStatement of a message signature: err = %v, want ErrInvalidPolicy", err)
	}
}

func TestVerifyStatement(t *testing.T) {
	_, tr := testSigstore(t)
	v := sigstore.NewVerifier(tr)
	s512 := sha512.Sum512(artifact)
	sub := fakesigstore.Subject{Name: "pkg:npm/app@1.0.0", Digest: map[string]string{"sha512": hexOf(s512[:])}}
	b := mustAttest(t, release, provenance(sub), fakesigstore.Options{})
	res, err := v.VerifyStatement(b, releasePolicy())
	if err != nil {
		t.Fatalf("VerifyStatement: %v", err)
	}
	if !res.Statement.HasSubject(sigstore.Digest{Algorithm: "sha512", Value: s512[:]}) {
		t.Error("HasSubject(sha512) = false")
	}
	if res.Statement.HasSubject(sha256Of(artifact)) {
		t.Error("HasSubject(sha256) = true for a statement with only sha512")
	}
	// The same bundle through Verify with the sha512 digest binds it.
	if _, err := v.Verify(b, sigstore.Digest{Algorithm: "sha512", Value: s512[:]}, releasePolicy()); err != nil {
		t.Errorf("Verify(sha512): %v", err)
	}
}

func TestVerifyRefuses(t *testing.T) {
	fs, tr := testSigstore(t)
	v := sigstore.NewVerifier(tr)
	other, err := fakesigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := other.Attest(release, provenance(), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	expired, err := fs.Attest(release, provenance(), fakesigstore.Options{SignedAt: time.Now().Add(-time.Hour), NoTlog: true})
	if err != nil {
		t.Fatal(err)
	}
	good := mustAttest(t, release, provenance(), fakesigstore.Options{})
	tests := []struct {
		name   string
		bundle []byte
		digest sigstore.Digest
		policy sigstore.Policy
		want   error
	}{
		{"wrong identity", mustAttest(t, attacker, provenance(), fakesigstore.Options{}), sha256Of(artifact), releasePolicy(), sigstore.ErrUnverified},
		{"wrong issuer", good, sha256Of(artifact), sigstore.Policy{Identities: []sigstore.Identity{{Issuer: "https://accounts.example", Subject: release.Subject}}}, sigstore.ErrUnverified},
		{"subject regex is anchored", good, sha256Of(artifact), sigstore.Policy{Identities: []sigstore.Identity{{Issuer: release.Issuer, SubjectRegex: `acme/app`}}}, sigstore.ErrUnverified},
		{"other CA", foreign, sha256Of(artifact), releasePolicy(), sigstore.ErrUnverified},
		{"expired certificate without a log entry", expired, sha256Of(artifact), releasePolicy(), sigstore.ErrUnverified},
		{"not logged", mustAttest(t, release, provenance(), fakesigstore.Options{NoTlog: true, Timestamp: true}), sha256Of(artifact), releasePolicy(), sigstore.ErrUnverified},
		{"no SCT", mustAttest(t, release, provenance(), fakesigstore.Options{NoSCT: true}), sha256Of(artifact), releasePolicy(), sigstore.ErrUnverified},
		{"subject digest mismatch", good, sha256Of([]byte("other")), releasePolicy(), sigstore.ErrUnverified},
		{"certificate bundle, key-only policy", good, sha256Of(artifact), sigstore.Policy{Keys: []*sigstore.PublicKey{mustKey(t)}}, sigstore.ErrUnverified},
		{"no identity and no key", good, sha256Of(artifact), sigstore.Policy{}, sigstore.ErrInvalidPolicy},
		{"bad regex", good, sha256Of(artifact), sigstore.Policy{Identities: []sigstore.Identity{{Issuer: release.Issuer, SubjectRegex: `(`}}}, sigstore.ErrInvalidPolicy},
		{"bad digest", good, sigstore.Digest{Algorithm: "md5", Value: make([]byte, 16)}, releasePolicy(), sigstore.ErrInvalidPolicy},
		{"not a bundle", []byte(`{"mediaType":"x"}`), sha256Of(artifact), releasePolicy(), sigstore.ErrInvalidBundle},
		{"tampered payload", tamper(t, good), sha256Of(artifact), releasePolicy(), sigstore.ErrUnverified},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := v.Verify(tt.bundle, tt.digest, tt.policy)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Verify = %+v, %v; want %v", res, err, tt.want)
			}
			t.Log(err)
		})
	}
}

// The subject regex matches the whole SAN, and an issuer regex works too.
func TestVerifyRegexIdentity(t *testing.T) {
	_, tr := testSigstore(t)
	v := sigstore.NewVerifier(tr)
	b := mustAttest(t, release, provenance(), fakesigstore.Options{})
	p := sigstore.Policy{Identities: []sigstore.Identity{
		{Issuer: release.Issuer, Subject: attacker.Subject},
		{IssuerRegex: `https://token\.actions\.githubusercontent\.com`, SubjectRegex: `https://github\.com/acme/app/\.github/workflows/[^/]+@refs/heads/main`},
	}}
	res, err := v.Verify(b, sha256Of(artifact), p)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Signer.Subject != release.Subject {
		t.Errorf("signer = %+v", res.Signer)
	}
}

// An expired certificate verifies when a log entry or timestamp proves it
// was used while valid.
func TestVerifyExpiredCertificateWithProof(t *testing.T) {
	_, tr := testSigstore(t)
	v := sigstore.NewVerifier(tr)
	b := mustAttest(t, release, provenance(), fakesigstore.Options{SignedAt: time.Now().Add(-time.Hour)})
	if _, err := v.Verify(b, sha256Of(artifact), releasePolicy()); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// A root without CT or transparency logs (a private sigstore with a TSA)
// accepts a bundle with only an RFC 3161 timestamp and no SCT.
func TestVerifyTimestampOnlyRoot(t *testing.T) {
	fs, _ := testSigstore(t)
	raw, err := fs.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, "tlogs")
	delete(m, "ctlogs")
	stripped, _ := json.Marshal(m)
	tr, err := sigstore.ParseTrustedRoot(stripped)
	if err != nil {
		t.Fatal(err)
	}
	b := mustAttest(t, release, provenance(), fakesigstore.Options{NoTlog: true, NoSCT: true, Timestamp: true})
	if _, err := sigstore.NewVerifier(tr).Verify(b, sha256Of(artifact), releasePolicy()); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	// Without the timestamp there is no verified time at all.
	b = mustAttest(t, release, provenance(), fakesigstore.Options{NoTlog: true, NoSCT: true})
	if _, err := sigstore.NewVerifier(tr).Verify(b, sha256Of(artifact), releasePolicy()); !errors.Is(err, sigstore.ErrUnverified) {
		t.Fatalf("no timestamp: err = %v, want ErrUnverified", err)
	}
}

func mustKey(t *testing.T) *sigstore.PublicKey {
	t.Helper()
	k, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	pk, err := sigstore.ParsePublicKey(k.PublicKeyPEM())
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func TestVerifyKeyBased(t *testing.T) {
	_, tr := testSigstore(t)
	v := sigstore.NewVerifier(tr)
	ec, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	ed, err := fakesigstore.NewEd25519Key()
	if err != nil {
		t.Fatal(err)
	}
	ecPub, err := sigstore.ParsePublicKey(ec.PublicKeyPEM())
	if err != nil {
		t.Fatal(err)
	}
	edPub, err := sigstore.ParsePublicKey(ed.PublicKeyPEM())
	if err != nil {
		t.Fatal(err)
	}
	other := mustKey(t)
	t.Run("ecdsa attestation", func(t *testing.T) {
		b, err := ec.Attest(provenance(), fakesigstore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		res, err := v.Verify(b, sha256Of(artifact), sigstore.Policy{Keys: []*sigstore.PublicKey{other, ecPub}})
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if res.Signer != (sigstore.Signer{Kind: sigstore.SignerKey, KeyID: ecPub.ID}) || len(res.Timestamps) != 0 {
			t.Errorf("result = %+v", res)
		}
		if _, err := v.Verify(b, sha256Of(artifact), sigstore.Policy{Keys: []*sigstore.PublicKey{other}}); !errors.Is(err, sigstore.ErrUnverified) {
			t.Errorf("other key: err = %v", err)
		}
		if _, err := v.Verify(b, sha256Of(artifact), releasePolicy()); !errors.Is(err, sigstore.ErrUnverified) {
			t.Errorf("identity-only policy: err = %v", err)
		}
	})
	t.Run("ecdsa message signature", func(t *testing.T) {
		b, err := ec.SignBlob(artifact, fakesigstore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.Verify(b, sha256Of(artifact), sigstore.Policy{Keys: []*sigstore.PublicKey{ecPub}}); err != nil {
			t.Fatalf("Verify: %v", err)
		}
	})
	t.Run("ed25519 attestation", func(t *testing.T) {
		b, err := ed.Attest(provenance(), fakesigstore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.Verify(b, sha256Of(artifact), sigstore.Policy{Keys: []*sigstore.PublicKey{edPub}}); err != nil {
			t.Fatalf("Verify: %v", err)
		}
	})
}

// tamper changes the statement inside a bundle's DSSE envelope without
// re-signing it.
func tamper(t *testing.T, bundle []byte) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(bundle, &m); err != nil {
		t.Fatal(err)
	}
	env := m["dsseEnvelope"].(map[string]any)
	other := provenance(fakesigstore.SHA256Subject("app.tgz", artifact), fakesigstore.SHA256Subject("extra", []byte("x")))
	env["payload"] = encodeB64(other)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"payload":"`+encodeB64(provenance())) {
		t.Fatal("tamper did not change the payload")
	}
	return b
}
