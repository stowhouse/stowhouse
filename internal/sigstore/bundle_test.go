package sigstore_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

func TestParseBundle(t *testing.T) {
	fs, _ := testSigstore(t)
	dsse := mustAttest(t, release, provenance(), fakesigstore.Options{Version: fakesigstore.V02})
	b, err := sigstore.ParseBundle(dsse)
	if err != nil {
		t.Fatal(err)
	}
	if b.Kind != sigstore.KindDSSE || b.Version != "v0.2" || !strings.Contains(b.MediaType, "version=0.2") {
		t.Errorf("bundle = %+v", b)
	}
	st, err := b.Statement()
	if err != nil || st.PredicateType != fakesigstore.SLSAProvenanceV1 {
		t.Errorf("Statement = %+v, %v", st, err)
	}
	blob, err := fs.SignBlob(release, artifact, fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	b, err = sigstore.ParseBundle(blob)
	if err != nil {
		t.Fatal(err)
	}
	if b.Kind != sigstore.KindMessageSignature {
		t.Errorf("kind = %s", b.Kind)
	}
	if _, err := b.Statement(); !errors.Is(err, sigstore.ErrInvalidBundle) {
		t.Errorf("Statement of a message signature: err = %v", err)
	}
}

func TestParseBundleInvalid(t *testing.T) {
	good := mustAttest(t, release, provenance(), fakesigstore.Options{})
	otherType := mustAttest(t, release, []byte(`{"x":1}`), fakesigstore.Options{PayloadType: "text/plain"})
	edit := func(f func(m map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		f(m)
		b, _ := json.Marshal(m)
		return b
	}
	tests := map[string][]byte{
		"empty":           nil,
		"not json":        []byte("{"),
		"too large":       make([]byte, sigstore.MaxBundleBytes+1),
		"unknown version": edit(func(m map[string]any) { m["mediaType"] = "application/vnd.dev.sigstore.bundle.v0.9+json" }),
		"no content":      edit(func(m map[string]any) { delete(m, "dsseEnvelope") }),
		"no material":     edit(func(m map[string]any) { delete(m, "verificationMaterial") }),
		"two signatures": edit(func(m map[string]any) {
			env := m["dsseEnvelope"].(map[string]any)
			sigs := env["signatures"].([]any)
			env["signatures"] = append(sigs, sigs[0])
		}),
		"no signatures": edit(func(m map[string]any) { m["dsseEnvelope"].(map[string]any)["signatures"] = []any{} }),
		"non in-toto":   otherType,
		"message no digest": edit(func(m map[string]any) {
			delete(m, "dsseEnvelope")
			m["messageSignature"] = map[string]any{"signature": "AA=="}
		}),
		"no inclusion proof": edit(func(m map[string]any) {
			e := m["verificationMaterial"].(map[string]any)["tlogEntries"].([]any)[0].(map[string]any)
			delete(e, "inclusionProof")
		}),
	}
	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			if b, err := sigstore.ParseBundle(in); !errors.Is(err, sigstore.ErrInvalidBundle) {
				t.Errorf("ParseBundle = %+v, %v; want ErrInvalidBundle", b, err)
			}
		})
	}
}

func TestParseStatement(t *testing.T) {
	st, err := sigstore.ParseStatement(provenance())
	if err != nil {
		t.Fatal(err)
	}
	if st.Type != sigstore.StatementTypeV1 || len(st.Subjects) != 1 || !st.HasSubject(sha256Of(artifact)) || len(st.Predicate) == 0 {
		t.Errorf("statement = %+v", st)
	}
	v01 := `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"a","digest":{"sha256":"ab"}}],"predicateType":"p"}`
	if _, err := sigstore.ParseStatement([]byte(v01)); err != nil {
		t.Errorf("v0.1: %v", err)
	}
	for name, in := range map[string]string{
		"not json":     `{`,
		"not utf-8":    "\xff",
		"wrong type":   `{"_type":"x","subject":[{"name":"a","digest":{"sha256":"ab"}}],"predicateType":"p"}`,
		"no subject":   `{"_type":"https://in-toto.io/Statement/v1","subject":[],"predicateType":"p"}`,
		"no predicate": `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"a","digest":{"sha256":"ab"}}]}`,
		"no digest":    `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"a","digest":{}}],"predicateType":"p"}`,
		"upper hex":    `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"a","digest":{"sha256":"AB"}}],"predicateType":"p"}`,
		"not hex":      `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"a","digest":{"sha256":"zz"}}],"predicateType":"p"}`,
		"empty alg":    `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"a","digest":{"":"ab"}}],"predicateType":"p"}`,
	} {
		if _, err := sigstore.ParseStatement([]byte(in)); !errors.Is(err, sigstore.ErrInvalidBundle) {
			t.Errorf("%s: err = %v, want ErrInvalidBundle", name, err)
		}
	}
}

// A DSSE bundle whose (validly signed) payload is not a readable statement
// is refused before verification.
func TestVerifyUnreadableStatement(t *testing.T) {
	_, tr := testSigstore(t)
	b := mustAttest(t, release, []byte(`{"_type":"https://in-toto.io/Statement/v1"}`), fakesigstore.Options{})
	if _, err := sigstore.NewVerifier(tr).VerifyStatement(b, releasePolicy()); !errors.Is(err, sigstore.ErrInvalidBundle) {
		t.Errorf("err = %v, want ErrInvalidBundle", err)
	}
}

func TestIdentityValidate(t *testing.T) {
	good := []sigstore.Identity{
		{Issuer: "i", Subject: "s"},
		{IssuerRegex: "i.*", SubjectRegex: "s.*"},
	}
	for _, id := range good {
		if err := id.Validate(); err != nil {
			t.Errorf("%v: %v", id, err)
		}
	}
	bad := []sigstore.Identity{
		{Subject: "s"},
		{Issuer: "i"},
		{Issuer: "i", IssuerRegex: "i", Subject: "s"},
		{Issuer: "i", Subject: "s", SubjectRegex: "s"},
		{IssuerRegex: "(", Subject: "s"},
	}
	for _, id := range bad {
		if err := id.Validate(); !errors.Is(err, sigstore.ErrInvalidPolicy) {
			t.Errorf("%+v: err = %v, want ErrInvalidPolicy", id, err)
		}
	}
	if got := (sigstore.Identity{IssuerRegex: "i.*", Subject: "s"}).String(); got != "issuer /i.*/ subject s" {
		t.Errorf("String = %q", got)
	}
	if got := (sigstore.Identity{Issuer: "i", SubjectRegex: "s.*"}).String(); got != "issuer i subject /s.*/" {
		t.Errorf("String = %q", got)
	}
}

func pemKey(t *testing.T, typ string, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func TestParsePublicKey(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	k, err := sigstore.ParsePublicKey(pemKey(t, "PUBLIC KEY", &ec.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if len(k.ID) != 64 {
		t.Errorf("ID = %q", k.ID)
	}
	rsaGood, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := sigstore.ParsePublicKey(pemKey(t, "PUBLIC KEY", &rsaGood.PublicKey)); err != nil {
		t.Errorf("RSA 2048: %v", err)
	}
	rsaWeak, _ := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // Testing that it is refused.
	for name, in := range map[string][]byte{
		"not pem":       []byte("hello"),
		"wrong type":    pemKey(t, "CERTIFICATE", &ec.PublicKey),
		"trailing data": append(pemKey(t, "PUBLIC KEY", &ec.PublicKey), "junk"...),
		"bad der":       pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1, 2, 3}}),
		"weak rsa":      pemKey(t, "PUBLIC KEY", &rsaWeak.PublicKey),
	} {
		if _, err := sigstore.ParsePublicKey(in); !errors.Is(err, sigstore.ErrInvalidPolicy) {
			t.Errorf("%s: err = %v, want ErrInvalidPolicy", name, err)
		}
	}
	if _, err := sigstore.NewVerifier(nil).Verify(nil, sha256Of(artifact), sigstore.Policy{Keys: []*sigstore.PublicKey{{ID: "x"}}}); !errors.Is(err, sigstore.ErrInvalidPolicy) {
		t.Errorf("hand-made key: err = %v, want ErrInvalidPolicy", err)
	}
}

func TestParseDigest(t *testing.T) {
	d := sha256Of(artifact)
	got, err := sigstore.ParseDigest(d.String())
	if err != nil || got.String() != d.String() {
		t.Fatalf("ParseDigest(%s) = %v, %v", d, got, err)
	}
	for _, in := range []string{"", "sha256", "sha256:zz", "sha256:AB" + strings.Repeat("0", 62), "md5:00", "sha256:00", "sha512:" + strings.Repeat("0", 64)} {
		if _, err := sigstore.ParseDigest(in); !errors.Is(err, sigstore.ErrInvalidPolicy) {
			t.Errorf("ParseDigest(%q): err = %v", in, err)
		}
	}
	for _, alg := range []string{"sha384", "sha512"} {
		n := map[string]int{"sha384": 96, "sha512": 128}[alg]
		if _, err := sigstore.ParseDigest(alg + ":" + strings.Repeat("a", n)); err != nil {
			t.Errorf("%s: %v", alg, err)
		}
	}
}

// The store refuses a bundle the parser would refuse, and no more.
func TestBundleBoundMatchesStore(t *testing.T) {
	if sigstore.MaxBundleBytes != meta.MaxAttestationBundleBytes {
		t.Errorf("MaxBundleBytes = %d, meta.MaxAttestationBundleBytes = %d", sigstore.MaxBundleBytes, meta.MaxAttestationBundleBytes)
	}
}

func TestMarshalResult(t *testing.T) {
	b, err := sigstore.MarshalResult(&sigstore.Result{TrustedRootID: "sha256:x", Timestamps: []sigstore.Timestamp{}})
	if err != nil || !strings.Contains(string(b), `"trusted_root_id":"sha256:x"`) {
		t.Errorf("MarshalResult = %s, %v", b, err)
	}
}
