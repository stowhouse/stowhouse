package notation_test

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/notaryproject/notation-core-go/signature"

	"github.com/stowhouse/stowhouse/internal/notation"
	"github.com/stowhouse/stowhouse/internal/testutil/fakenotation"
)

var target = notation.Descriptor{
	MediaType: "application/vnd.oci.image.manifest.v1+json",
	Digest:    "sha256:" + strings.Repeat("ab", 32),
	Size:      528,
}

func must[T any](t testing.TB) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func newVerifier(t testing.TB, p notation.Policy) *notation.Verifier {
	t.Helper()
	return must[*notation.Verifier](t)(notation.NewVerifier(p, notation.Options{}))
}

// refused asserts that err is a refusal whose text contains want.
func refused(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("verified; want a refusal containing %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("refused with %q; want it to contain %q", err, want)
	}
}

func TestVerify(t *testing.T) {
	ctx := context.Background()
	ca := must[*fakenotation.CA](t)(fakenotation.NewCA("acme root"))
	other := must[*fakenotation.CA](t)(fakenotation.NewCA("other root"))
	signer := must[*fakenotation.Signer](t)(ca.Issue(fakenotation.Cert{CommonName: "release"}))
	policy := notation.Policy{CACertificates: []string{ca.PEM()}, TrustedIdentities: []string{signer.Subject()}}

	for _, mt := range []string{notation.MediaTypeJWS, notation.MediaTypeCOSE} {
		t.Run(mt, func(t *testing.T) {
			env := must[[]byte](t)(signer.Sign(mt, target, fakenotation.SignOptions{}))
			v := newVerifier(t, policy)

			res, err := v.Verify(ctx, mt, env, target)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(res.Subject, "CN=release") || res.Timestamped {
				t.Fatalf("result %+v", res)
			}
			u := must[notation.Unverified](t)(notation.Parse(mt, env))
			if u.Target != target || !strings.Contains(u.Subject, "CN=release") {
				t.Fatalf("parsed %+v", u)
			}

			// The payload must name the manifest judged: its digest, and
			// the media type and size beside it.
			for name, tgt := range map[string]notation.Descriptor{
				"digest":     {MediaType: target.MediaType, Digest: "sha256:" + strings.Repeat("cd", 32), Size: target.Size},
				"size":       {MediaType: target.MediaType, Digest: target.Digest, Size: target.Size + 1},
				"media type": {MediaType: "application/vnd.oci.image.index.v1+json", Digest: target.Digest, Size: target.Size},
			} {
				_, err := v.Verify(ctx, mt, env, tgt)
				if err == nil {
					t.Fatalf("verified for another %s", name)
				}
				refused(t, err, "the signature is of "+target.Digest)
			}

			// Authenticity: the trust store.
			_, err = newVerifier(t, notation.Policy{CACertificates: []string{other.PEM()}, TrustedIdentities: []string{"*"}}).Verify(ctx, mt, env, target)
			refused(t, err, "does not contain any trusted certificate")

			// Authenticity: the trusted identities.
			_, err = newVerifier(t, notation.Policy{CACertificates: []string{ca.PEM()},
				TrustedIdentities: []string{"x509.subject: C=US, ST=WA, O=acme, CN=someone-else"}}).Verify(ctx, mt, env, target)
			refused(t, err, "does not match the X.509 trusted identities")
			if _, err := newVerifier(t, notation.Policy{CACertificates: []string{ca.PEM()},
				TrustedIdentities: []string{"x509.subject: C=US, ST=WA, O=acme"}}).Verify(ctx, mt, env, target); err != nil {
				t.Fatalf("a partial distinguished name: %v", err)
			}
			if _, err := newVerifier(t, notation.Policy{CACertificates: []string{ca.PEM()}, TrustedIdentities: []string{"*"}}).Verify(ctx, mt, env, target); err != nil {
				t.Fatalf("the wildcard identity: %v", err)
			}

			// The other format's parser does not read it.
			wrong := notation.MediaTypeCOSE
			if mt == wrong {
				wrong = notation.MediaTypeJWS
			}
			if _, err := v.Verify(ctx, wrong, env, target); err == nil {
				t.Fatal("verified under the other envelope media type")
			}
			if _, err := notation.Parse(wrong, env); err == nil {
				t.Fatal("parsed under the other envelope media type")
			}

			// Expiry.
			expired := must[[]byte](t)(signer.Sign(mt, target, fakenotation.SignOptions{
				SigningTime: time.Now().Add(-time.Hour), Expiry: time.Now().Add(-time.Minute)}))
			_, err = v.Verify(ctx, mt, expired, target)
			refused(t, err, "digital signature has expired")

			// The signing authority scheme needs a trust store of its own
			// type, which a policy does not have.
			authority := must[[]byte](t)(signer.Sign(mt, target, fakenotation.SignOptions{SigningAuthority: true}))
			_, err = v.Verify(ctx, mt, authority, target)
			refused(t, err, "no trusted certificates are found")

			// A critical attribute nothing here processes, and a signature
			// that asks for a verification plugin.
			for _, key := range []string{"com.example.unknown", "io.cncf.notary.verificationPlugin"} {
				ext := must[[]byte](t)(signer.Sign(mt, target, fakenotation.SignOptions{
					Extended: []signature.Attribute{{Key: key, Critical: true, Value: "x"}}}))
				if _, err := v.Verify(ctx, mt, ext, target); err == nil {
					t.Fatalf("verified with the critical attribute %s", key)
				}
				// An attribute that is not critical is informational.
				info := must[[]byte](t)(signer.Sign(mt, target, fakenotation.SignOptions{
					Extended: []signature.Attribute{{Key: "com.example.note", Value: "x"}}}))
				if _, err := v.Verify(ctx, mt, info, target); err != nil {
					t.Fatalf("an attribute that is not critical: %v", err)
				}
			}
		})
	}
}

// A tampered JWS: the payload swapped for one naming another digest.
func TestVerifyIntegrity(t *testing.T) {
	ca := must[*fakenotation.CA](t)(fakenotation.NewCA("acme root"))
	signer := must[*fakenotation.Signer](t)(ca.Issue(fakenotation.Cert{CommonName: "release"}))
	v := newVerifier(t, notation.Policy{CACertificates: []string{ca.PEM()}, TrustedIdentities: []string{"*"}})
	env := must[[]byte](t)(signer.Sign(notation.MediaTypeJWS, target, fakenotation.SignOptions{}))

	evil := target
	evil.Digest = "sha256:" + strings.Repeat("ee", 32)
	var doc map[string]any
	if err := json.Unmarshal(env, &doc); err != nil {
		t.Fatal(err)
	}
	payload := must[[]byte](t)(json.Marshal(map[string]any{"targetArtifact": evil}))
	doc["payload"] = base64.RawURLEncoding.EncodeToString(payload)
	forged := must[[]byte](t)(json.Marshal(doc))

	_, err := v.Verify(context.Background(), notation.MediaTypeJWS, forged, evil)
	refused(t, err, "signature is invalid")

	// A signature made with another key than the certificate's.
	impostor := must[*fakenotation.Signer](t)(ca.Issue(fakenotation.Cert{CommonName: "release"}))
	theirs := must[[]byte](t)(impostor.Sign(notation.MediaTypeJWS, target, fakenotation.SignOptions{}))
	var a, b map[string]any
	_ = json.Unmarshal(env, &a)
	_ = json.Unmarshal(theirs, &b)
	a["signature"] = b["signature"]
	_, err = v.Verify(context.Background(), notation.MediaTypeJWS, must[[]byte](t)(json.Marshal(a)), target)
	refused(t, err, "signature is invalid")
}

// The certificate requirements of the signature specification.
func TestVerifyCertificateRequirements(t *testing.T) {
	ca := must[*fakenotation.CA](t)(fakenotation.NewCA("acme root"))
	v := newVerifier(t, notation.Policy{CACertificates: []string{ca.PEM()}, TrustedIdentities: []string{"*"}})
	for name, c := range map[string]fakenotation.Cert{
		"a TLS server certificate":     {CommonName: "tls", ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		"a key encipherment key usage": {CommonName: "enc", KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment},
	} {
		signer := must[*fakenotation.Signer](t)(ca.Issue(c))
		// The library refuses to sign with such a certificate too, so the
		// envelope is made with a good one and its chain replaced.
		good := must[*fakenotation.Signer](t)(ca.Issue(fakenotation.Cert{CommonName: "good"}))
		env := must[[]byte](t)(good.Sign(notation.MediaTypeJWS, target, fakenotation.SignOptions{}))
		var doc map[string]any
		_ = json.Unmarshal(env, &doc)
		doc["header"].(map[string]any)["x5c"] = []string{
			base64.StdEncoding.EncodeToString(signer.Chain[0].Raw), base64.StdEncoding.EncodeToString(ca.Cert.Raw)}
		if _, err := v.Verify(context.Background(), notation.MediaTypeJWS, must[[]byte](t)(json.Marshal(doc)), target); err == nil {
			t.Fatalf("verified a signature by %s", name)
		}
	}
}

// Authentic timestamp: without a timestamp authority a signature is valid
// only while its chain is; with one, a countersigned signature outlives
// its certificate and a signature without a timestamp is refused.
func TestVerifyTimestamp(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	ca := must[*fakenotation.CA](t)(fakenotation.NewCAValid("acme root", now.Add(-48*time.Hour), now.Add(48*time.Hour)))
	tsa := must[*fakenotation.TSA](t)(fakenotation.NewTSA())
	// A certificate that expired a minute ago, and a timestamp from when
	// it was valid.
	short := must[*fakenotation.Signer](t)(ca.Issue(fakenotation.Cert{CommonName: "short", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(-time.Minute)}))
	tsa.Now = func() time.Time { return now.Add(-10 * time.Minute) }
	stamped := must[[]byte](t)(short.Sign(notation.MediaTypeJWS, target, fakenotation.SignOptions{SigningTime: now.Add(-10 * time.Minute), TSA: tsa}))

	noTSA := notation.Policy{CACertificates: []string{ca.PEM()}, TrustedIdentities: []string{"*"}}
	_, err := newVerifier(t, noTSA).Verify(ctx, notation.MediaTypeJWS, stamped, target)
	refused(t, err, "validity period")

	withTSA := noTSA
	withTSA.TSACertificates = []string{tsa.Root.PEM()}
	res, err := newVerifier(t, withTSA).Verify(ctx, notation.MediaTypeJWS, stamped, target)
	if err != nil {
		t.Fatalf("a timestamped signature of an expired certificate: %v", err)
	}
	if !res.Timestamped {
		t.Fatal("result does not say the signature is timestamped")
	}

	// Another authority's timestamp does not count.
	otherTSA := must[*fakenotation.TSA](t)(fakenotation.NewTSA())
	wrong := noTSA
	wrong.TSACertificates = []string{otherTSA.Root.PEM()}
	_, err = newVerifier(t, wrong).Verify(ctx, notation.MediaTypeJWS, stamped, target)
	refused(t, err, "timestamp")

	// A timestamp from after the certificate expired does not help.
	tsa.Now = time.Now
	late := must[[]byte](t)(short.Sign(notation.MediaTypeJWS, target, fakenotation.SignOptions{SigningTime: now.Add(-10 * time.Minute), TSA: tsa}))
	_, err = newVerifier(t, withTSA).Verify(ctx, notation.MediaTypeJWS, late, target)
	refused(t, err, "timestamp can be after certificate")

	// With a timestamp authority configured, a signature without a
	// timestamp is refused (verifyTimestamp: always), unless the policy
	// asks for the timestamp only after the certificate expired.
	live := must[*fakenotation.Signer](t)(ca.Issue(fakenotation.Cert{CommonName: "live"}))
	bare := must[[]byte](t)(live.Sign(notation.MediaTypeJWS, target, fakenotation.SignOptions{}))
	_, err = newVerifier(t, withTSA).Verify(ctx, notation.MediaTypeJWS, bare, target)
	refused(t, err, "no timestamp countersignature")
	after := withTSA
	after.VerifyTimestamp = notation.TimestampAfterCertExpiry
	if _, err := newVerifier(t, after).Verify(ctx, notation.MediaTypeJWS, bare, target); err != nil {
		t.Fatalf("after_cert_expiry, certificate valid: %v", err)
	}
	if _, err := newVerifier(t, after).Verify(ctx, notation.MediaTypeJWS, stamped, target); err != nil {
		t.Fatalf("after_cert_expiry, certificate expired and timestamped: %v", err)
	}
}

// Revocation: a certificate that names a CRL is checked against it, an
// unreachable CRL is a refusal, and revocation: skip asks nobody.
func TestVerifyRevocation(t *testing.T) {
	ctx := context.Background()
	ca := must[*fakenotation.CA](t)(fakenotation.NewCA("acme root"))
	var crl atomic.Pointer[[]byte]
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		b := crl.Load()
		if b == nil {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(*b)
	}))
	defer srv.Close()
	signer := must[*fakenotation.Signer](t)(ca.Issue(fakenotation.Cert{CommonName: "release", CRL: []string{srv.URL + "/ca.crl"}}))
	env := must[[]byte](t)(signer.Sign(notation.MediaTypeJWS, target, fakenotation.SignOptions{}))
	policy := notation.Policy{CACertificates: []string{ca.PEM()}, TrustedIdentities: []string{"*"}}

	// The CRL cannot be had: the status is unknown, which strict refuses.
	_, err := newVerifier(t, policy).Verify(ctx, notation.MediaTypeJWS, env, target)
	refused(t, err, "revocation status is unknown")

	clean := must[[]byte](t)(ca.CRL())
	crl.Store(&clean)
	v := newVerifier(t, policy)
	if _, err := v.Verify(ctx, notation.MediaTypeJWS, env, target); err != nil {
		t.Fatalf("not revoked: %v", err)
	}
	// The CRL is kept until its nextUpdate.
	n := hits.Load()
	if _, err := v.Verify(ctx, notation.MediaTypeJWS, env, target); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != n {
		t.Fatalf("the CRL was downloaded again (%d requests, then %d)", n, hits.Load())
	}

	revoked := must[[]byte](t)(ca.CRL(signer.Chain[0]))
	crl.Store(&revoked)
	_, err = newVerifier(t, policy).Verify(ctx, notation.MediaTypeJWS, env, target)
	refused(t, err, "is revoked")

	// A signature the trust store does not vouch for sends no request:
	// the URL is the signer's until then.
	stranger := must[*fakenotation.CA](t)(fakenotation.NewCA("stranger"))
	theirs := must[*fakenotation.Signer](t)(stranger.Issue(fakenotation.Cert{CommonName: "x", CRL: []string{srv.URL + "/probe"}}))
	probe := must[[]byte](t)(theirs.Sign(notation.MediaTypeJWS, target, fakenotation.SignOptions{}))
	n = hits.Load()
	if _, err := newVerifier(t, policy).Verify(ctx, notation.MediaTypeJWS, probe, target); err == nil {
		t.Fatal("verified a stranger's signature")
	}
	if hits.Load() != n {
		t.Fatal("a signature outside the trust store had its CRL URL fetched")
	}

	skip := policy
	skip.Revocation = notation.RevocationSkip
	n = hits.Load()
	if _, err := newVerifier(t, skip).Verify(ctx, notation.MediaTypeJWS, env, target); err != nil {
		t.Fatalf("revocation: skip: %v", err)
	}
	if hits.Load() != n {
		t.Fatal("revocation: skip fetched the CRL")
	}
}

func TestPolicyValidate(t *testing.T) {
	ca := must[*fakenotation.CA](t)(fakenotation.NewCA("acme root"))
	ok := notation.Policy{CACertificates: []string{ca.PEM()}, TrustedIdentities: []string{"x509.subject: C=US, ST=WA, O=acme"}}
	if p := ok.Validate(); len(p) != 0 {
		t.Fatalf("a valid policy: %+v", p)
	}
	two := notation.Policy{CACertificates: []string{ca.PEM() + ca.PEM()}, TrustedIdentities: []string{"*"}}
	if p := two.Validate(); len(p) != 0 {
		t.Fatalf("two certificates in one entry: %+v", p)
	}
	for name, tc := range map[string]struct {
		mod   func(*notation.Policy)
		field string
	}{
		"no trust store": {func(p *notation.Policy) { p.CACertificates = nil }, "ca_certificates"},
		"not PEM":        {func(p *notation.Policy) { p.CACertificates = []string{"hello"} }, "ca_certificates[0]"},
		"an empty entry": {func(p *notation.Policy) { p.CACertificates = []string{" "} }, "ca_certificates[0]"},
		"a key, not a cert": {func(p *notation.Policy) {
			p.CACertificates = []string{"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"}
		}, "ca_certificates[0]"},
		"a bad TSA cert":          {func(p *notation.Policy) { p.TSACertificates = []string{"x"} }, "tsa_certificates[0]"},
		"no identity":             {func(p *notation.Policy) { p.TrustedIdentities = nil }, "trusted_identities"},
		"an unknown identity":     {func(p *notation.Policy) { p.TrustedIdentities = []string{"email: a@b"} }, "trusted_identities[0]"},
		"no state in the subject": {func(p *notation.Policy) { p.TrustedIdentities = []string{"x509.subject: C=US, O=acme"} }, "trusted_identities"},
		"wildcard with others":    {func(p *notation.Policy) { p.TrustedIdentities = []string{"*", "x509.subject: C=US, ST=WA, O=acme"} }, "trusted_identities"},
		"overlapping identities": {func(p *notation.Policy) {
			p.TrustedIdentities = []string{"x509.subject: C=US, ST=WA, O=acme", "x509.subject: C=US, ST=WA, O=acme, CN=a"}
		}, "trusted_identities"},
		"a bad revocation":         {func(p *notation.Policy) { p.Revocation = "log" }, "revocation"},
		"a bad verify_timestamp":   {func(p *notation.Policy) { p.VerifyTimestamp = "never" }, "verify_timestamp"},
		"verify_timestamp, no TSA": {func(p *notation.Policy) { p.VerifyTimestamp = notation.TimestampAlways }, "verify_timestamp"},
	} {
		p := ok
		tc.mod(&p)
		problems := p.Validate()
		if len(problems) == 0 || problems[0].Field != tc.field {
			t.Errorf("%s: problems %+v, want one at %s", name, problems, tc.field)
		}
		if _, err := notation.NewVerifier(p, notation.Options{}); err == nil {
			t.Errorf("%s: NewVerifier built it", name)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	for name, tc := range map[string]struct{ mt, data string }{
		"not an envelope type": {"application/json", "{}"},
		"not JSON":             {notation.MediaTypeJWS, "\x1f\x8b\x08 a gzip layer"},
		"an empty JWS":         {notation.MediaTypeJWS, "{}"},
		"not CBOR":             {notation.MediaTypeCOSE, "hello"},
		"too large":            {notation.MediaTypeJWS, strings.Repeat(" ", notation.MaxEnvelopeBytes+1)},
	} {
		if _, err := notation.Parse(tc.mt, []byte(tc.data)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func FuzzParse(f *testing.F) {
	ca, err := fakenotation.NewCA("acme root")
	if err != nil {
		f.Fatal(err)
	}
	signer, err := ca.Issue(fakenotation.Cert{CommonName: "release"})
	if err != nil {
		f.Fatal(err)
	}
	for _, mt := range []string{notation.MediaTypeJWS, notation.MediaTypeCOSE} {
		env, err := signer.Sign(mt, target, fakenotation.SignOptions{})
		if err != nil {
			f.Fatal(err)
		}
		f.Add(mt == notation.MediaTypeCOSE, env)
	}
	f.Add(false, []byte(`{"payload":"e30","protected":"e30","header":{"x5c":["AA=="]},"signature":"AA"}`))
	f.Add(true, []byte{0xd2, 0x84, 0x40, 0xa0, 0x40, 0x40})
	v, err := notation.NewVerifier(notation.Policy{CACertificates: []string{ca.PEM()}, TrustedIdentities: []string{"*"}, Revocation: notation.RevocationSkip}, notation.Options{})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, cose bool, data []byte) {
		mt := notation.MediaTypeJWS
		if cose {
			mt = notation.MediaTypeCOSE
		}
		u, perr := notation.Parse(mt, data)
		res, verr := v.Verify(context.Background(), mt, data, target)
		if verr == nil {
			// Whatever verifies was parsed, and is a signature of target.
			if perr != nil || u.Target != target || res.Subject == "" {
				t.Fatalf("verified, but Parse: %v, %+v", perr, u)
			}
		}
	})
}
