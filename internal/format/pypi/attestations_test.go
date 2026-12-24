package pypi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

var (
	sigOnce sync.Once
	sigFake *fakesigstore.Sigstore
	sigRoot *sigstore.TrustedRoot
	sigErr  error

	releaseID  = fakesigstore.GitHubWorkflow("acme/app", ".github/workflows/release.yml", "refs/tags/v1")
	attackerID = fakesigstore.GitHubWorkflow("evil/app", ".github/workflows/release.yml", "refs/tags/v1")
)

// testSigstore is one fake sigstore and its trusted root per test binary.
func testSigstore(t testing.TB) (*fakesigstore.Sigstore, *sigstore.TrustedRoot) {
	t.Helper()
	sigOnce.Do(func() {
		if sigFake, sigErr = fakesigstore.New(); sigErr != nil {
			return
		}
		var b []byte
		if b, sigErr = sigFake.TrustedRootJSON(); sigErr != nil {
			return
		}
		sigRoot, sigErr = sigstore.ParseTrustedRoot(b)
	})
	if sigErr != nil {
		t.Fatal(sigErr)
	}
	return sigFake, sigRoot
}

// signedBundle is a sigstore bundle of a PyPI publish attestation signed
// by id over file with content, as a Trusted Publisher's workflow writes
// it.
func signedBundle(t testing.TB, id fakesigstore.Identity, file string, content []byte) []byte {
	t.Helper()
	fs, _ := testSigstore(t)
	sum := sha256.Sum256(content)
	st := fakesigstore.Statement(provenance.PredicatePyPIPublish, nil,
		fakesigstore.Subject{Name: file, Digest: map[string]string{"sha256": hex.EncodeToString(sum[:])}})
	b, err := fs.Attest(id, st, fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pep740 is that attestation as a PEP 740 attestation object.
func pep740(t testing.TB, id fakesigstore.Identity, file string, content []byte) []byte {
	t.Helper()
	a, ok := attestationOf(signedBundle(t, id, file, content))
	if !ok {
		t.Fatal("a fake sigstore bundle is not expressible as an attestation")
	}
	b, err := json.Marshal(a.json())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// acmePublisher is the publisher PyPI names for the release workflow.
const acmePublisher = `{"kind":"GitHub","repository":"acme/app","workflow":"release.yml","environment":"pypi"}`

// provenanceDoc is a provenance object with one bundle by publisher.
func provenanceDoc(publisher string, atts ...[]byte) []byte {
	raws := make([]json.RawMessage, len(atts))
	for i, a := range atts {
		raws[i] = a
	}
	b, _ := json.Marshal(map[string]any{"version": 1, "attestation_bundles": []any{
		map[string]any{"publisher": json.RawMessage(publisher), "attestations": raws},
	}})
	return b
}

// touchLog is a format.Toucher that records "repo coords".
type touchLog struct {
	mu  sync.Mutex
	got []string
}

func (l *touchLog) Touch(repo string, c coord.Coordinates) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.got = append(l.got, repo+" "+c.String())
}

func (l *touchLog) Download(repo string, c coord.Coordinates) { l.Touch(repo, c) }

func (l *touchLog) list() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.got)
}

// provRule is a provenance rule trusting the release workflow, with extra
// lines in its provenance block.
func provRule(t testing.TB, extra string) config.Rule {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: x, format: pypi, type: hosted}
policy:
  rules:
    - name: prod-provenance
      type: provenance
      on_error: fail-closed
      provenance:
        identities: [{issuer: "` + releaseID.Issuer + `", subject: "` + releaseID.Subject + `"}]
` + extra))
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Policy.Rules[0]
}

func TestParseAttestation(t *testing.T) {
	good := pep740(t, releaseID, "a-1.0.tar.gz", []byte("a"))
	a, err := parseAttestation(good)
	if err != nil || len(a.certificate) == 0 || len(a.entries) != 1 || len(a.statement) == 0 || len(a.signature) == 0 {
		t.Fatalf("parseAttestation = %+v, %v", a, err)
	}
	var m map[string]any
	if err := json.Unmarshal(good, &m); err != nil {
		t.Fatal(err)
	}
	edit := func(f func(m map[string]any)) string {
		var c map[string]any
		_ = json.Unmarshal(good, &c)
		f(c)
		b, _ := json.Marshal(c)
		return string(b)
	}
	vm := func(c map[string]any) map[string]any { return c["verification_material"].(map[string]any) }
	env := func(c map[string]any) map[string]any { return c["envelope"].(map[string]any) }
	entries := func(n int) []any {
		e := vm(m)["transparency_entries"].([]any)[0]
		out := make([]any, n)
		for i := range out {
			out[i] = e
		}
		return out
	}
	for name, in := range map[string]string{
		"not JSON":         `{`,
		"not an object":    `[]`,
		"duplicate member": `{"version":1,"version":1}`,
		"no version":       edit(func(c map[string]any) { delete(c, "version") }),
		"version 2":        edit(func(c map[string]any) { c["version"] = 2 }),
		"no material":      edit(func(c map[string]any) { delete(c, "verification_material") }),
		"no envelope":      edit(func(c map[string]any) { delete(c, "envelope") }),
		"certificate":      edit(func(c map[string]any) { vm(c)["certificate"] = "!!" }),
		"empty cert":       edit(func(c map[string]any) { vm(c)["certificate"] = "" }),
		"statement":        edit(func(c map[string]any) { env(c)["statement"] = "%%" }),
		"signature":        edit(func(c map[string]any) { env(c)["signature"] = 7 }),
		"no entries":       edit(func(c map[string]any) { vm(c)["transparency_entries"] = []any{} }),
		"too many entries": edit(func(c map[string]any) { vm(c)["transparency_entries"] = entries(maxTransparencyEntries + 1) }),
		"entry not object": edit(func(c map[string]any) { vm(c)["transparency_entries"] = []any{"x"} }),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseAttestation([]byte(in)); !errors.Is(err, errBadAttestation) {
				t.Errorf("parseAttestation: %v, want errBadAttestation", err)
			}
		})
	}
	// Line breaks in base64 (some encoders wrap at 76 columns) are read.
	wrapped := edit(func(c map[string]any) {
		s := vm(c)["certificate"].(string)
		vm(c)["certificate"] = s[:10] + "\n" + s[10:]
	})
	if b, err := parseAttestation([]byte(wrapped)); err != nil || !bytes.Equal(b.certificate, a.certificate) {
		t.Errorf("wrapped base64: %v", err)
	}
}

// An attestation is a sigstore bundle in another shape: converting it to
// a bundle gives one that verifies, and converting that back gives the
// same attestation.
func TestAttestationBundleRoundTrip(t *testing.T) {
	content := []byte("the wheel")
	orig := signedBundle(t, releaseID, "a-1.0-py3-none-any.whl", content)
	a, ok := attestationOf(orig)
	if !ok {
		t.Fatal("attestationOf refused a fake sigstore bundle")
	}
	b, err := a.bundle()
	if err != nil {
		t.Fatal(err)
	}
	_, root := testSigstore(t)
	sum := sha256.Sum256(content)
	d := sigstore.Digest{Algorithm: "sha256", Value: sum[:]}
	if _, err := sigstore.NewVerifier(root).VerifyChain(b, d); err != nil {
		t.Errorf("converted bundle does not verify: %v", err)
	}
	again, ok := attestationOf(b)
	if !ok || !equalAttestations(a, again) {
		t.Error("round trip changed the attestation")
	}
	if b2, _ := again.bundle(); !bytes.Equal(b, b2) {
		t.Error("equal attestations gave different bundles")
	}
}

func equalAttestations(a, b attestation) bool {
	if !bytes.Equal(a.certificate, b.certificate) || !bytes.Equal(a.statement, b.statement) ||
		!bytes.Equal(a.signature, b.signature) || len(a.entries) != len(b.entries) {
		return false
	}
	for i := range a.entries {
		if !bytes.Equal(a.entries[i], b.entries[i]) {
			return false
		}
	}
	return true
}

func TestAttestationOf(t *testing.T) {
	fs, _ := testSigstore(t)
	content := []byte("x")
	mk := func(f func() ([]byte, error)) []byte {
		b, err := f()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	key, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	st := fakesigstore.Statement(provenance.PredicatePyPIPublish, nil, fakesigstore.SHA256Subject("x", content))
	good := signedBundle(t, releaseID, "x", content)
	edit := func(f func(m map[string]any)) []byte {
		var m map[string]any
		_ = json.Unmarshal(good, &m)
		f(m)
		b, _ := json.Marshal(m)
		return b
	}
	env := func(m map[string]any) map[string]any { return m["dsseEnvelope"].(map[string]any) }
	for name, tc := range map[string]struct {
		bundle []byte
		ok     bool
	}{
		"v0.3": {good, true},
		"v0.1 chain": {mk(func() ([]byte, error) {
			return fs.Attest(releaseID, st, fakesigstore.Options{Version: fakesigstore.V01})
		}), true},
		"message signature": {mk(func() ([]byte, error) { return fs.SignBlob(releaseID, content, fakesigstore.Options{}) }), false},
		"key-signed":        {mk(func() ([]byte, error) { return key.Attest(st, fakesigstore.Options{}) }), false},
		"no log entry":      {mk(func() ([]byte, error) { return fs.Attest(releaseID, st, fakesigstore.Options{NoTlog: true}) }), false},
		"not JSON":          {[]byte(`{`), false},
		"payload type":      {edit(func(m map[string]any) { env(m)["payloadType"] = "text/plain" }), false},
		"two signatures": {edit(func(m map[string]any) {
			sigs := env(m)["signatures"].([]any)
			env(m)["signatures"] = append(sigs, sigs[0])
		}), false},
		"bad payload": {edit(func(m map[string]any) { env(m)["payload"] = "!!" }), false},
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := attestationOf(tc.bundle); ok != tc.ok {
				t.Errorf("attestationOf = %v, want %v", ok, tc.ok)
			}
		})
	}
}

func TestParseUploadAttestations(t *testing.T) {
	one := string(pep740(t, releaseID, "a-1.0.tar.gz", []byte("a")))
	if as, err := parseUploadAttestations("[" + one + "," + one + "]"); err != nil || len(as) != 2 {
		t.Errorf("two attestations = %d, %v", len(as), err)
	}
	if as, err := parseUploadAttestations("[]"); err != nil || len(as) != 0 {
		t.Errorf("none = %d, %v", len(as), err)
	}
	many := "[" + strings.TrimSuffix(strings.Repeat(one+",", maxUploadAttestations+1), ",") + "]"
	for name, in := range map[string]string{
		"not JSON":      "[",
		"an object":     one,
		"too many":      many,
		"bad entry":     `[{"version":2}]`,
		"trailing data": "[] []",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseUploadAttestations(in); !errors.Is(err, errBadAttestation) {
				t.Errorf("parseUploadAttestations: %v, want errBadAttestation", err)
			}
		})
	}
}

func TestParseProvenance(t *testing.T) {
	att := pep740(t, releaseID, "a-1.0.tar.gz", []byte("a"))
	bs, err := parseProvenance(bytes.NewReader(provenanceDoc(acmePublisher, att, att)))
	if err != nil || len(bs) != 1 || len(bs[0].attestations) != 2 || string(bs[0].publisher) != acmePublisher {
		t.Fatalf("parseProvenance = %+v, %v", bs, err)
	}
	var out bytes.Buffer
	if err := writeProvenance(&out, bs); err != nil {
		t.Fatal(err)
	}
	again, err := parseProvenance(&out)
	if err != nil || len(again) != 1 || !equalAttestations(again[0].attestations[1], bs[0].attestations[1]) || string(again[0].publisher) != acmePublisher {
		t.Errorf("round trip = %+v, %v", again, err)
	}
	if bs, err := parseProvenance(strings.NewReader(`{"version":1,"attestation_bundles":[]}`)); err != nil || len(bs) != 0 {
		t.Errorf("empty = %+v, %v", bs, err)
	}
	many := make([][]byte, meta.MaxAttestationsPerArtifact+1)
	for i := range many {
		many[i] = att
	}
	bigPub := `{"kind":"` + strings.Repeat("x", maxPublisherBytes) + `"}`
	for name, in := range map[string]string{
		"not JSON":           `{`,
		"no version":         `{"attestation_bundles":[]}`,
		"no bundles":         `{"version":1}`,
		"bundles null":       `{"version":1,"attestation_bundles":null}`,
		"publisher not obj":  `{"version":1,"attestation_bundles":[{"publisher":"x","attestations":[]}]}`,
		"no publisher":       `{"version":1,"attestation_bundles":[{"attestations":[]}]}`,
		"publisher too big":  string(provenanceDoc(bigPub)),
		"bad attestation":    `{"version":1,"attestation_bundles":[{"publisher":{},"attestations":[{"version":3}]}]}`,
		"too many":           string(provenanceDoc(acmePublisher, many...)),
		"duplicate member":   `{"version":1,"version":1,"attestation_bundles":[]}`,
		"attestations not [": `{"version":1,"attestation_bundles":[{"publisher":{},"attestations":{}}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseProvenance(strings.NewReader(in)); !errors.Is(err, errBadAttestation) {
				t.Errorf("parseProvenance: %v, want errBadAttestation", err)
			}
		})
	}
	if _, err := parseProvenance(failingReader{}); err == nil || errors.Is(err, errBadAttestation) {
		t.Errorf("read error: %v, want it passed through", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("disk on fire") }

func TestPublisherOf(t *testing.T) {
	signer := func(id fakesigstore.Identity) sigstore.Signer {
		return sigstore.Signer{Issuer: id.Issuer, Subject: id.Subject, SourceRepository: id.SourceRepository, BuildConfig: id.BuildConfig}
	}
	for name, tc := range map[string]struct {
		signer sigstore.Signer
		want   string
	}{
		"github": {signer(releaseID), `{"kind":"GitHub","repository":"acme/app","workflow":"release.yml"}`},
		// The subject names the called workflow's repository; the
		// publisher is the caller.
		"github reusable": {signer(fakesigstore.GitHubReusableWorkflow("acme/app", ".github/workflows/release.yml",
			"shared/workflows", ".github/workflows/pypi.yml", "refs/tags/v1")), `{"kind":"GitHub","repository":"acme/app","workflow":"release.yml"}`},
		"gitlab": {sigstore.Signer{Issuer: "https://gitlab.com", Subject: "https://gitlab.com/acme/app//.gitlab-ci.yml@refs/heads/main",
			SourceRepository: "https://gitlab.com/acme/app", BuildConfig: "https://gitlab.com/acme/app//.gitlab-ci.yml@refs/heads/main"},
			`{"kind":"GitLab","repository":"acme/app","workflow_filepath":".gitlab-ci.yml"}`},
		"github without extensions": {sigstore.Signer{Issuer: releaseID.Issuer, Subject: releaseID.Subject},
			`{"kind":"Unknown","claims":{"issuer":"` + releaseID.Issuer + `","subject":"` + releaseID.Subject + `"}}`},
		"google":  {sigstore.Signer{Issuer: issuerGoogle, Subject: "ci@acme.iam.gserviceaccount.com"}, `{"kind":"Google","email":"ci@acme.iam.gserviceaccount.com"}`},
		"other":   {sigstore.Signer{Issuer: "https://issuer.example", Subject: "me@example.com"}, `{"kind":"Unknown","claims":{"issuer":"https://issuer.example","subject":"me@example.com"}}`},
		"no UTF8": {sigstore.Signer{Issuer: "https://issuer.example", Subject: "\xff"}, `{"kind":"Unknown"}`},
	} {
		t.Run(name, func(t *testing.T) {
			if got := string(publisherOf(tc.signer)); got != tc.want {
				t.Errorf("publisherOf = %s, want %s", got, tc.want)
			}
		})
	}
}

// Stored bundles group by publisher: the one recorded with a bundle
// (upstream's), else its certificate's; a bundle PEP 740 cannot express
// is left out.
func TestProvenanceOf(t *testing.T) {
	fs, _ := testSigstore(t)
	content := []byte("x")
	recorded := func(pub string) meta.Attestation {
		res, _ := json.Marshal(map[string]any{"check": provenance.CheckResult, "publisher": json.RawMessage(pub)})
		return meta.Attestation{Result: res}
	}
	sig, err := fs.SignBlob(releaseID, content, fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	a1, a2 := signedBundle(t, releaseID, "x", content), signedBundle(t, releaseID, "x", content)
	evil := signedBundle(t, attackerID, "x", content)
	got := provenanceOf([]provenance.StoredBundle{
		{Attestation: recorded(acmePublisher), Data: a1},
		{Attestation: meta.Attestation{Result: json.RawMessage(`{}`)}, Data: evil},
		{Attestation: recorded(`"not an object"`), Data: a2},
		{Attestation: meta.Attestation{Result: json.RawMessage(`{}`)}, Data: sig},
		{Attestation: recorded(acmePublisher), Data: a2},
	})
	var pubs []string
	var counts []int
	for _, b := range got {
		pubs, counts = append(pubs, string(b.publisher)), append(counts, len(b.attestations))
	}
	want := []string{acmePublisher, `{"kind":"GitHub","repository":"evil/app","workflow":"release.yml"}`,
		`{"kind":"GitHub","repository":"acme/app","workflow":"release.yml"}`}
	if !slices.Equal(pubs, want) || !slices.Equal(counts, []int{2, 1, 1}) {
		t.Errorf("provenanceOf publishers %v counts %v", pubs, counts)
	}
}

func TestDecodeProvenance(t *testing.T) {
	for in, want := range map[string]struct {
		url  string
		hint policy.AttestationHint
	}{
		``:                 {"", policy.AttestationUnknown},
		`null`:             {"", policy.AttestationNone},
		`""`:               {"", policy.AttestationUnknown},
		`7`:                {"", policy.AttestationUnknown},
		`"https://x/prov"`: {"https://x/prov", policy.AttestationPresent},
	} {
		if u, h := decodeProvenance(json.RawMessage(in)); u != want.url || h != want.hint {
			t.Errorf("decodeProvenance(%q) = %q, %q", in, u, h)
		}
	}
}

func TestReleaseAttestationHint(t *testing.T) {
	for _, tc := range []struct {
		files []policy.AttestationHint
		want  policy.AttestationHint
	}{
		{[]policy.AttestationHint{policy.AttestationNone, policy.AttestationPresent}, policy.AttestationPresent},
		{[]policy.AttestationHint{policy.AttestationUnknown, policy.AttestationPresent}, policy.AttestationPresent},
		{[]policy.AttestationHint{policy.AttestationNone, policy.AttestationNone}, policy.AttestationNone},
		{[]policy.AttestationHint{policy.AttestationNone, policy.AttestationUnknown}, policy.AttestationUnknown},
	} {
		s := &summary{releases: map[string]*release{}}
		for i, h := range tc.files {
			s.addFile("1", &fileEntry{filename: fmt.Sprint(i), attested: h})
		}
		if got := s.releases["1"].attestationHint(); got != tc.want {
			t.Errorf("hint of %v = %s, want %s", tc.files, got, tc.want)
		}
	}
}

func TestSHA256Digest(t *testing.T) {
	h := strings.Repeat("ab", 32)
	if got := sha256Digest(map[string]string{"sha256": h}); got != "sha256:"+h {
		t.Errorf("sha256Digest = %q", got)
	}
	for _, hashes := range []map[string]string{nil, {"sha512": h + h}, {"sha256": "abcd"}} {
		if got := sha256Digest(hashes); got != "" {
			t.Errorf("sha256Digest(%v) = %q, want none", hashes, got)
		}
	}
}

// FuzzParseAttestation checks the attestation parser never panics,
// refuses with errBadAttestation, and that what it accepts survives
// writing, a second parse and the conversion to a bundle and back
// unchanged.
func FuzzParseAttestation(f *testing.F) {
	f.Add(pep740(f, releaseID, "a-1.0.tar.gz", []byte("a")))
	for _, s := range []string{
		`{"version":1,"verification_material":{"certificate":"AA==","transparency_entries":[{}]},"envelope":{"statement":"AA==","signature":"AA=="}}`,
		`{"version":1,"verification_material":{"certificate":"AA==","transparency_entries":[{"a":[1,{"b":null}]}]},"envelope":{"statement":"AA==","signature":"AA=="},"x":1}`,
		`{"version":1,"verification_material":null,"envelope":{}}`,
		`[]`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		a, err := parseAttestation(in)
		if err != nil {
			if !errors.Is(err, errBadAttestation) {
				t.Fatalf("parseAttestation(%q): %v is not errBadAttestation", in, err)
			}
			return
		}
		out, err := json.Marshal(a.json())
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		again, err := parseAttestation(out)
		if err != nil || !equalAttestations(a, again) {
			t.Fatalf("re-parse of %s: %v", out, err)
		}
		b, err := a.bundle()
		if err != nil {
			t.Fatalf("bundle: %v", err)
		}
		back, ok := attestationOf(b)
		if !ok || !equalAttestations(a, back) {
			t.Fatalf("bundle %s does not convert back", b)
		}
	})
}

// FuzzParseProvenance checks the provenance object parser never panics,
// refuses with errBadAttestation, and that what it accepts survives
// writeProvenance and a second parse.
func FuzzParseProvenance(f *testing.F) {
	att := pep740(f, releaseID, "a-1.0.tar.gz", []byte("a"))
	f.Add(provenanceDoc(acmePublisher, att))
	for _, s := range []string{
		`{"version":1,"attestation_bundles":[]}`,
		`{"version":1,"attestation_bundles":[{"publisher":{"kind":"x","claims":null},"attestations":[]}]}`,
		`{"version":1,"attestation_bundles":[{"publisher":{},"publisher":{},"attestations":[]}]}`,
		`{"version":1}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		bs, err := parseProvenance(bytes.NewReader(in))
		if err != nil {
			if !errors.Is(err, errBadAttestation) {
				t.Fatalf("parseProvenance(%q): %v is not errBadAttestation", in, err)
			}
			return
		}
		var out bytes.Buffer
		if err := writeProvenance(&out, bs); err != nil {
			t.Fatalf("writeProvenance: %v", err)
		}
		again, err := parseProvenance(&out)
		if err != nil || len(again) != len(bs) {
			t.Fatalf("re-parse of %s: %d bundles, %v; want %d", out.Bytes(), len(again), err, len(bs))
		}
		for i := range bs {
			if !bytes.Equal(again[i].publisher, bs[i].publisher) || len(again[i].attestations) != len(bs[i].attestations) {
				t.Fatalf("bundle %d changed", i)
			}
		}
	})
}

// FuzzAttestationOf checks the bundle to attestation conversion never
// panics and that what it accepts converts to a bundle that converts back
// to the same attestation.
func FuzzAttestationOf(f *testing.F) {
	f.Add(signedBundle(f, releaseID, "x", []byte("x")))
	f.Add([]byte(`{"verificationMaterial":{"x509CertificateChain":{"certificates":[{"rawBytes":"AA=="}]},"tlogEntries":[{}]},"dsseEnvelope":{"payload":"AA==","payloadType":"application/vnd.in-toto+json","signatures":[{"sig":"AA=="}]}}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		a, ok := attestationOf(in)
		if !ok {
			return
		}
		b, err := a.bundle()
		if err != nil {
			t.Fatalf("bundle: %v", err)
		}
		back, ok := attestationOf(b)
		if !ok || !equalAttestations(a, back) {
			t.Fatalf("bundle %s does not convert back", b)
		}
	})
}

// The proxied project "attested": three wheels, 1.0.0 listing provenance,
// 2.0.0 listing none (null), 3.0.0 saying nothing (no member).
const attProject = "attested"

var attFiles = []struct {
	file, version string
	content       []byte
}{
	{"attested-1.0.0-py3-none-any.whl", "1.0.0", []byte("attested 1.0.0 wheel")},
	{"attested-2.0.0-py3-none-any.whl", "2.0.0", []byte("attested 2.0.0 wheel")},
	{"attested-3.0.0-py3-none-any.whl", "3.0.0", []byte("attested 3.0.0 wheel")},
}

// attIntegrity is the Integrity API path of file i of attFiles.
func attIntegrity(i int) string {
	return integrityPath(attProject, attFiles[i].version, attFiles[i].file)
}

// pageOptions vary the "attested" page.
type pageOptions struct {
	// provenance is the first file's provenance URL; "" means the
	// fixture's own Integrity API URL.
	provenance string
	// noHash leaves the first file's hashes out.
	noHash bool
	// name is the page's project name; "" means attProject.
	name string
	// sha512Only gives the third file (no provenance member) a SHA-512
	// and no SHA-256.
	sha512Only bool
}

// setAttested serves the "attested" project from e's fixture index with
// doc as the first file's provenance object (none when nil).
func setAttested(t *testing.T, e *env, o pageOptions, doc []byte) {
	t.Helper()
	files := make([]map[string]any, len(attFiles))
	for i, f := range attFiles {
		sum := sha256.Sum256(f.content)
		files[i] = map[string]any{
			"filename": f.file, "url": "../../packages/" + f.file, "upload-time": "2024-01-02T03:04:05.000000Z",
			"hashes": map[string]string{"sha256": hex.EncodeToString(sum[:])},
		}
		e.idx.set("/packages/"+f.file, f.content)
	}
	files[0]["provenance"] = e.idx.srv.URL + attIntegrity(0)
	if o.provenance != "" {
		files[0]["provenance"] = o.provenance
	}
	if o.noHash {
		files[0]["hashes"] = map[string]string{}
	}
	files[1]["provenance"] = nil
	if o.sha512Only {
		sum := sha512.Sum512(attFiles[2].content)
		files[2]["hashes"] = map[string]string{"sha512": hex.EncodeToString(sum[:])}
	}
	name := attProject
	if o.name != "" {
		name = o.name
	}
	page, err := json.Marshal(map[string]any{"meta": map[string]any{"api-version": "1.3"}, "name": name, "files": files})
	if err != nil {
		t.Fatal(err)
	}
	e.idx.set("/simple/"+attProject+"/", page)
	if doc != nil {
		e.idx.set(attIntegrity(0), doc)
	}
}

// releaseDoc is upstream's provenance object for the first file, signed
// by id.
func releaseDoc(t *testing.T, id fakesigstore.Identity) []byte {
	t.Helper()
	return provenanceDoc(acmePublisher, pep740(t, id, attFiles[0].file, attFiles[0].content))
}

func TestProxyProvenancePage(t *testing.T) {
	e := newEnv(t, envOptions{})
	setAttested(t, e, pageOptions{}, releaseDoc(t, releaseID))
	resp, body := e.get(t, "/simple/attested/", acceptJSON)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("page = %d %s", resp.StatusCode, body)
	}
	p := decodePage(t, body)
	if got := p.Files[0]["provenance"]; got != e.repoURL+attIntegrity(0) {
		t.Errorf("first file's provenance = %v", got)
	}
	if got, ok := p.Files[1]["provenance"]; !ok || got != nil {
		t.Errorf("second file's provenance = %v, %v; want null", got, ok)
	}
	if got, ok := p.Files[2]["provenance"]; ok {
		t.Errorf("third file's provenance = %v; want none", got)
	}
	_, html := e.get(t, "/simple/attested/", http.Header{"Accept": {mediaHTML}})
	if n := strings.Count(string(html), `data-provenance="`+e.repoURL+attIntegrity(0)+`"`); n != 1 || strings.Count(string(html), "data-provenance") != 1 {
		t.Errorf("HTML page lists provenance %d times:\n%s", n, html)
	}
}

func TestProxyIntegrity(t *testing.T) {
	e := newEnv(t, envOptions{})
	doc := releaseDoc(t, releaseID)
	setAttested(t, e, pageOptions{}, doc)
	resp, body := e.get(t, attIntegrity(0), nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != mediaIntegrity {
		t.Fatalf("integrity = %d %s %s", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	want, _ := parseProvenance(bytes.NewReader(doc))
	got, err := parseProvenance(bytes.NewReader(body))
	if err != nil || len(got) != 1 || string(got[0].publisher) != acmePublisher || !equalAttestations(got[0].attestations[0], want[0].attestations[0]) {
		t.Errorf("served provenance = %s, %v", body, err)
	}
	if got := e.touches.list(); !slices.Equal(got, []string{testRepo + " pypi:attested@1.0.0"}) {
		t.Errorf("touches = %v", got)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodHead, e.repoURL+attIntegrity(0), nil)
	if r, err := http.DefaultClient.Do(req); err != nil || r.StatusCode != http.StatusOK {
		t.Errorf("HEAD = %v, %v", r, err)
	} else {
		_ = r.Body.Close()
	}
	e.inflight.Wait()
	if got := e.touches.list(); len(got) != 1 {
		t.Errorf("HEAD touched: %v", got)
	}
	for name, p := range map[string]string{
		"listed none":     attIntegrity(1),
		"says nothing":    attIntegrity(2),
		"not on the page": integrityPath(attProject, "9.0.0", "attested-9.0.0-py3-none-any.whl"),
	} {
		if resp, body := e.get(t, p, nil); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s = %d %s", name, resp.StatusCode, body)
		}
	}
}

func TestProxyIntegrityUpstream(t *testing.T) {
	for name, tc := range map[string]struct {
		doc    []byte
		status int
	}{
		"not upstream": {nil, http.StatusNotFound},
		"malformed":    {[]byte(`{"version":2}`), http.StatusBadGateway},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, envOptions{})
			setAttested(t, e, pageOptions{}, tc.doc)
			if resp, body := e.get(t, attIntegrity(0), nil); resp.StatusCode != tc.status {
				t.Errorf("integrity = %d %s, want %d", resp.StatusCode, body, tc.status)
			}
			if got := e.touches.list(); len(got) != 0 {
				t.Errorf("touched without serving: %v", got)
			}
		})
	}
	t.Run("upstream down", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		setAttested(t, e, pageOptions{}, releaseDoc(t, releaseID))
		if resp, _ := e.get(t, "/simple/attested/", acceptJSON); resp.StatusCode != http.StatusOK {
			t.Fatalf("page = %d", resp.StatusCode)
		}
		e.idx.setStatus(http.StatusInternalServerError)
		if resp, body := e.get(t, attIntegrity(0), nil); resp.StatusCode < 500 {
			t.Errorf("integrity with upstream down = %d %s", resp.StatusCode, body)
		}
	})
	t.Run("index down", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.idx.setStatus(http.StatusInternalServerError)
		if resp, body := e.get(t, attIntegrity(0), nil); resp.StatusCode < 500 {
			t.Errorf("integrity with upstream down = %d %s", resp.StatusCode, body)
		}
	})
	t.Run("page names another project", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		setAttested(t, e, pageOptions{name: "other"}, releaseDoc(t, releaseID))
		if resp, body := e.get(t, attIntegrity(0), nil); resp.StatusCode != http.StatusBadGateway {
			t.Errorf("integrity = %d %s", resp.StatusCode, body)
		}
	})
	t.Run("malformed page", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.idx.set("/simple/attested/", []byte(`{"meta":{"api-version":"1.0"}}`))
		if resp, body := e.get(t, attIntegrity(0), nil); resp.StatusCode != http.StatusBadGateway {
			t.Errorf("integrity = %d %s", resp.StatusCode, body)
		}
	})
}

// The provenance URL is followed only on the upstream's origin; another
// is read at the Integrity API path under the upstream base URL instead.
func TestProxyIntegrityOrigin(t *testing.T) {
	for name, prov := range map[string]string{
		"other origin": "https://elsewhere.example" + attIntegrity(0) + "?x=1",
		"relative":     "../.." + attIntegrity(0),
		"unparsable":   "http://[::1",
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, envOptions{})
			setAttested(t, e, pageOptions{provenance: prov}, releaseDoc(t, releaseID))
			if resp, body := e.get(t, attIntegrity(0), nil); resp.StatusCode != http.StatusOK {
				t.Fatalf("integrity = %d %s", resp.StatusCode, body)
			}
			for _, r := range e.idx.requested() {
				if strings.Contains(r, "elsewhere") {
					t.Errorf("requested %s", r)
				}
			}
			if !slices.ContainsFunc(e.idx.requested(), func(r string) bool { return strings.HasSuffix(r, " "+attIntegrity(0)) }) {
				t.Errorf("requests %v lack the Integrity API path", e.idx.requested())
			}
		})
	}
}

// A file policy refuses has its provenance refused too, before upstream
// is asked for it.
func TestProxyIntegrityRefused(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{osvRule()}, malicious: []meta.MaliciousRecord{malVersions(attProject, "MAL-1", "1.0.0")}})
	setAttested(t, e, pageOptions{}, releaseDoc(t, releaseID))
	if resp, body := e.get(t, attIntegrity(0), nil); resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "osv") {
		t.Errorf("integrity of a refused version = %d %s", resp.StatusCode, body)
	}
	for _, r := range e.idx.requested() {
		if strings.Contains(r, "/integrity/") {
			t.Errorf("upstream asked for a refused file's provenance: %s", r)
		}
	}
	if got := e.touches.list(); len(got) != 0 {
		t.Errorf("touched: %v", got)
	}
}

// With a provenance rule, the page leaves out the versions upstream lists
// no attestation for, and a download is allowed only with an attestation
// by the trusted workflow, which is recorded with upstream's publisher.
func TestProxyProvenanceRule(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{provRule(t, "")}, provenance: true})
	setAttested(t, e, pageOptions{}, releaseDoc(t, releaseID))
	resp, body := e.get(t, "/simple/attested/", acceptJSON)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("page = %d %s", resp.StatusCode, body)
	}
	if got := decodePage(t, body).filenames(); !slices.Equal(got, []string{attFiles[0].file, attFiles[2].file}) {
		t.Errorf("page files %v; want the version listing none left out", got)
	}
	resp, body = e.get(t, "/files/attested/1.0.0/"+attFiles[0].file, nil)
	if resp.StatusCode != http.StatusOK || string(body) != string(attFiles[0].content) {
		t.Fatalf("attested download = %d %s", resp.StatusCode, body)
	}
	c := coord.Coordinates{Ecosystem: config.FormatPyPI, Name: attProject, Version: "1.0.0"}
	rows, err := e.attest.ListAttestations(t.Context(), c)
	if err != nil || len(rows) != 1 || rows[0].Source != provenance.SourceUpstream || rows[0].PredicateType != provenance.PredicatePyPIPublish {
		t.Fatalf("recorded = %+v, %v", rows, err)
	}
	if _, pub, ok := provenance.Recorded(rows[0]); !ok || string(pub) != acmePublisher {
		t.Errorf("recorded publisher = %s, %v", pub, ok)
	}
	for i, want := range map[int]string{1: "no provenance attestation covers", 2: "no provenance attestation covers"} {
		resp, body := e.get(t, "/files/attested/"+attFiles[i].version+"/"+attFiles[i].file, nil)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), want) {
			t.Errorf("download of %s = %d %s", attFiles[i].file, resp.StatusCode, body)
		}
	}
}

func TestProxyProvenanceRuleRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		o      pageOptions
		doc    func(t *testing.T) []byte
		reason string
	}{
		"attacker's attestation": {pageOptions{}, func(t *testing.T) []byte { return releaseDoc(t, attackerID) }, "no provenance attestation of sha256:"},
		"no digest": {pageOptions{noHash: true}, func(t *testing.T) []byte { return releaseDoc(t, releaseID) },
			"lists attestations but no digest to check them against"},
		// A hostile upstream lists the bytes of a release it has an
		// attestation for as another release's file: the attestation
		// names the other file.
		"another file's attestation": {pageOptions{}, func(t *testing.T) []byte {
			return provenanceDoc(acmePublisher, pep740(t, releaseID, "attested-0.9.0-py3-none-any.whl", attFiles[0].content))
		}, `does not name "attested-1.0.0-py3-none-any.whl"`},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, envOptions{rules: []config.Rule{provRule(t, "")}, provenance: true})
			setAttested(t, e, tc.o, tc.doc(t))
			resp, body := e.get(t, "/files/attested/1.0.0/"+attFiles[0].file, nil)
			if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), tc.reason) {
				t.Errorf("download = %d %s", resp.StatusCode, body)
			}
			// An attestation for another file is not even recorded.
			c := coord.Coordinates{Ecosystem: config.FormatPyPI, Name: attProject, Version: "1.0.0"}
			if rows, err := e.attest.ListAttestations(t.Context(), c); err != nil || (name == "another file's attestation" && len(rows) != 0) {
				t.Errorf("recorded %d attestations (%v)", len(rows), err)
			}
		})
	}
}

// A file upstream gives no SHA-256 for has no attestation that could be
// checked, as PyPI binds them to the SHA-256: the rule refuses it, which
// on_error: fail-open cannot turn into an allow.
func TestProxyProvenanceNoSHA256(t *testing.T) {
	r := provRule(t, "")
	r.OnError = config.FailOpen
	e := newEnv(t, envOptions{rules: []config.Rule{r}, provenance: true})
	setAttested(t, e, pageOptions{sha512Only: true}, releaseDoc(t, releaseID))
	resp, body := e.get(t, "/files/attested/3.0.0/"+attFiles[2].file, nil)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "no digest to check one against") {
		t.Errorf("download of a file with only a SHA-512 = %d %s; want refused", resp.StatusCode, body)
	}
}

// An upstream cannot use up a file's attestation slots: at most
// maxRecordedUpstream of its attestations are recorded, however many it
// lists and however often it is asked.
func TestProxyRecordCap(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{provRule(t, "")}, provenance: true})
	atts := make([][]byte, maxRecordedUpstream+3)
	for i := range atts {
		atts[i] = pep740(t, releaseID, attFiles[0].file, attFiles[0].content)
	}
	setAttested(t, e, pageOptions{}, provenanceDoc(acmePublisher, atts...))
	c := coord.Coordinates{Ecosystem: config.FormatPyPI, Name: attProject, Version: "1.0.0"}
	src, err := Format{}.AttestationSource(config.Repository{Name: testRepo}, format.Deps{Upstream: e.handler.deps.Upstream, Provenance: e.recorder})
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + hex.EncodeToString(sha256Sum(attFiles[0].content))
	for range 2 {
		bs, err := src.Fetch(t.Context(), c, digest)
		if err != nil || len(bs) != len(atts) {
			t.Fatalf("Fetch = %d bundles, %v", len(bs), err)
		}
	}
	if rows, _ := e.attest.ListAttestations(t.Context(), c); len(rows) != maxRecordedUpstream {
		t.Errorf("recorded %d attestations, want %d", len(rows), maxRecordedUpstream)
	}
}

func sha256Sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

// listFails is a record store whose listing fails, and saveFails one
// whose stores fail.
type (
	listFails struct{ *testutil.Store }
	saveFails struct{ *testutil.Store }
)

func (listFails) ListAttestations(context.Context, coord.Coordinates) ([]meta.Attestation, error) {
	return nil, errors.New("store down")
}

func (saveFails) PutAttestation(context.Context, meta.Attestation) (meta.Attestation, error) {
	return meta.Attestation{}, errors.New("store down")
}

// With max_stale, a source that answers from documents kept past their
// TTL because upstream is down still returns their attestations, and says
// so (provenance.ErrEvidenceStale), so that a refusal built on them is
// not remembered for refusal_ttl.
func TestAttestationSourceStale(t *testing.T) {
	ctx := t.Context()
	e := newEnv(t, envOptions{provenance: true})
	setAttested(t, e, pageOptions{}, releaseDoc(t, releaseID))
	c := coord.Coordinates{Ecosystem: config.FormatPyPI, Name: attProject, Version: "1.0.0"}
	digest := "sha256:" + hex.EncodeToString(sha256Sum(attFiles[0].content))
	none := coord.Coordinates{Ecosystem: config.FormatPyPI, Name: attProject, Version: "2.0.0"}
	noneDigest := "sha256:" + hex.EncodeToString(sha256Sum(attFiles[1].content))
	fresh := &attestationSource{up: e.handler.deps.Upstream, log: slog.New(slog.DiscardHandler)}
	want, err := fresh.Fetch(ctx, c, digest)
	if err != nil || len(want) == 0 {
		t.Fatalf("fresh Fetch = %d, %v", len(want), err)
	}
	if got, err := fresh.Fetch(ctx, none, noneDigest); err != nil || len(got) != 0 {
		t.Fatalf("fresh Fetch of a file listing none = %d, %v", len(got), err)
	}
	// The same cache two hours later, upstream down: the page and the
	// provenance object are past metadata_ttl and within max_stale.
	later := time.Now().Add(2 * time.Hour)
	up, err := upstream.New(upstream.Options{
		Repo: testRepo,
		Config: config.Upstream{
			URL: e.idx.srv.URL, Timeout: config.Duration(10 * time.Second), MetadataTTL: config.Duration(time.Hour),
			MaxStale: config.Duration(24 * time.Hour), NegativeTTL: config.Duration(time.Minute),
			Breaker: config.Breaker{FailureThreshold: 100, OpenFor: config.Duration(time.Second)},
		},
		Blobs: e.handler.deps.Blobs, Meta: e.store, Now: func() time.Time { return later },
	})
	if err != nil {
		t.Fatal(err)
	}
	e.idx.setStatus(http.StatusInternalServerError)
	stale := &attestationSource{up: up, log: slog.New(slog.DiscardHandler)}
	got, err := stale.Fetch(ctx, c, digest)
	if !errors.Is(err, provenance.ErrEvidenceStale) || len(got) != len(want) {
		t.Errorf("stale Fetch = %d attestations, %v; want %d and ErrEvidenceStale", len(got), err, len(want))
	}
	got, err = stale.Fetch(ctx, none, noneDigest)
	if !errors.Is(err, provenance.ErrEvidenceStale) || len(got) != 0 {
		t.Errorf("stale Fetch of a file listing none = %d, %v; want ErrEvidenceStale", len(got), err)
	}
}

func TestAttestationSource(t *testing.T) {
	if _, err := (Format{}).AttestationSource(config.Repository{Name: "x"}, format.Deps{}); err == nil {
		t.Error("AttestationSource without an upstream succeeded")
	}
	c := coord.Coordinates{Ecosystem: config.FormatPyPI, Name: attProject, Version: "1.0.0"}
	digest := "sha256:" + hex.EncodeToString(sha256Sum(attFiles[0].content))
	source := func(e *env, rec *provenance.Recorder) provenance.Source {
		src, err := Format{}.AttestationSource(config.Repository{Name: testRepo}, format.Deps{Upstream: e.handler.deps.Upstream, Provenance: rec})
		if err != nil {
			t.Fatal(err)
		}
		return src
	}
	t.Run("nothing to fetch", func(t *testing.T) {
		e := newEnv(t, envOptions{provenance: true})
		setAttested(t, e, pageOptions{}, nil)
		src := source(e, e.recorder)
		for name, tc := range map[string]struct {
			c      coord.Coordinates
			digest string
		}{
			"other ecosystem":  {coord.Coordinates{Ecosystem: config.FormatNPM, Name: "x", Version: "1"}, digest},
			"no version":       {coord.Coordinates{Ecosystem: config.FormatPyPI, Name: attProject}, digest},
			"no such file":     {c, "sha256:" + strings.Repeat("0", 64)},
			"lists none":       {coord.Coordinates{Ecosystem: config.FormatPyPI, Name: attProject, Version: "2.0.0"}, "sha256:" + hex.EncodeToString(sha256Sum(attFiles[1].content))},
			"not on upstream":  {c, digest},
			"other version":    {coord.Coordinates{Ecosystem: config.FormatPyPI, Name: attProject, Version: "3.0.0"}, digest},
			"says nothing":     {coord.Coordinates{Ecosystem: config.FormatPyPI, Name: attProject, Version: "3.0.0"}, "sha256:" + hex.EncodeToString(sha256Sum(attFiles[2].content))},
			"digest of a name": {c, "sha256:" + attFiles[0].file},
		} {
			if bs, err := src.Fetch(t.Context(), tc.c, tc.digest); err != nil || len(bs) != 0 {
				t.Errorf("%s: Fetch = %d, %v", name, len(bs), err)
			}
		}
	})
	t.Run("failures", func(t *testing.T) {
		for name, tc := range map[string]struct {
			o      pageOptions
			doc    []byte
			status int
		}{
			"upstream down":      {pageOptions{}, nil, http.StatusInternalServerError},
			"other project":      {pageOptions{name: "other"}, releaseDoc(t, releaseID), 0},
			"malformed document": {pageOptions{}, []byte(`[]`), 0},
		} {
			t.Run(name, func(t *testing.T) {
				e := newEnv(t, envOptions{provenance: true})
				setAttested(t, e, tc.o, tc.doc)
				if tc.status != 0 {
					e.idx.setStatus(tc.status)
				}
				if _, err := source(e, e.recorder).Fetch(t.Context(), c, digest); err == nil {
					t.Error("Fetch succeeded")
				}
			})
		}
		e := newEnv(t, envOptions{provenance: true})
		e.idx.set("/simple/attested/", []byte(`{`))
		if _, err := source(e, e.recorder).Fetch(t.Context(), c, digest); err == nil {
			t.Error("Fetch of a malformed page succeeded")
		}
	})
	// Recording is best effort: without a recorder, or when the store
	// cannot list or save, the bundles still reach the rules.
	for name, rec := range map[string]func(e *env) *provenance.Recorder{
		"no recorder": func(*env) *provenance.Recorder { return nil },
		"list fails": func(e *env) *provenance.Recorder {
			r := *e.recorder
			r.Store = listFails{e.attest}
			return &r
		},
		"save fails": func(e *env) *provenance.Recorder {
			r := *e.recorder
			r.Store = saveFails{e.attest}
			return &r
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, envOptions{provenance: true})
			setAttested(t, e, pageOptions{}, releaseDoc(t, releaseID))
			bs, err := source(e, rec(e)).Fetch(t.Context(), c, digest)
			if err != nil || len(bs) != 1 {
				t.Fatalf("Fetch = %d, %v", len(bs), err)
			}
			if rows, _ := e.attest.ListAttestations(t.Context(), c); len(rows) != 0 {
				t.Errorf("recorded %d", len(rows))
			}
		})
	}
	t.Run("not a signature over the file", func(t *testing.T) {
		e := newEnv(t, envOptions{provenance: true})
		setAttested(t, e, pageOptions{}, provenanceDoc(acmePublisher, pep740(t, releaseID, attFiles[0].file, []byte("other bytes"))))
		bs, err := source(e, e.recorder).Fetch(t.Context(), c, digest)
		if err != nil || len(bs) != 1 {
			t.Fatalf("Fetch = %d, %v", len(bs), err)
		}
		if rows, _ := e.attest.ListAttestations(t.Context(), c); len(rows) != 0 {
			t.Errorf("recorded %d", len(rows))
		}
	})
}

// withProvenance rebuilds repo's handler with a recorder over store
// trusting the test sigstore, the attestation evidence its rules need,
// and a touch log, which it returns.
func (e *hostedEnv) withProvenance(repo string, store provenance.RecordStore, rules ...config.Rule) *touchLog {
	e.t.Helper()
	r, ok := e.cfg.Repository(repo)
	if !ok {
		e.t.Fatalf("no repository %s", repo)
	}
	_, root := testSigstore(e.t)
	rec := &provenance.Recorder{Store: store, Blobs: e.blobs, Roots: root}
	eng, err := policy.New(policy.Options{Repo: repo, Rules: rules, Store: e.store, Facts: provenance.NewFacts(store, e.blobs, root)})
	if err != nil {
		e.t.Fatal(err)
	}
	aud, err := audit.New(audit.Options{Output: e.audit, Store: e.store})
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = aud.Close(context.Background()) })
	touches := &touchLog{}
	h, err := Format{}.NewHostedHandler(r, format.Deps{Hosted: e.store, Blobs: e.blobs, Policy: eng, Audit: aud, Auth: e.authn,
		Provenance: rec, Access: touches})
	if err != nil {
		e.t.Fatal(err)
	}
	e.handlers[repo] = e.authn.WritableMiddleware(repo, h)
	return touches
}

// attestationsPart is an upload's attestations field of atts.
func attestationsPart(atts ...[]byte) formPart {
	raws := make([]json.RawMessage, len(atts))
	for i, a := range atts {
		raws[i] = a
	}
	b, _ := json.Marshal(raws)
	return formPart{name: fieldAttestations, value: string(b)}
}

// withAttestations is d's upload as uv publish sends it with attestations:
// the field after the file.
func (d dist) withAttestations(parts ...formPart) []formPart {
	return append(d.form(), parts...)
}

func TestHostedUploadAttestations(t *testing.T) {
	e := newHostedEnv(t)
	touches := e.withProvenance(repoPkgs, e.store, provRule(t, ""))
	whl := wheel("acme-signed", "1.0")
	// Stored under the release key, as the release is.
	c := coord.Coordinates{Ecosystem: config.FormatPyPI, Name: "acme-signed", Version: "1"}

	rec := e.upload(repoPkgs, tokWriter, whl.form())
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "no provenance attestation covers") {
		t.Fatalf("upload without attestations = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.upload(repoPkgs, tokWriter, whl.withAttestations(attestationsPart(pep740(t, attackerID, whl.file, whl.content))))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("upload with the attacker's attestation = %d %s", rec.Code, rec.Body.String())
	}
	if rows, _ := e.store.ListAttestations(t.Context(), c); len(rows) != 0 {
		t.Fatalf("a refused upload stored %d attestations", len(rows))
	}

	att := pep740(t, releaseID, whl.file, whl.content)
	expect(t, "upload with attestations", e.upload(repoPkgs, tokWriter, whl.withAttestations(attestationsPart(att))), http.StatusOK)
	rows, err := e.store.ListAttestations(t.Context(), c)
	if err != nil || len(rows) != 1 || rows[0].Source != provenance.SourcePyPIUpload || rows[0].ArtifactDigest != "sha256:"+whl.sha256() {
		t.Fatalf("stored = %+v, %v", rows, err)
	}
	const publisher = `{"kind":"GitHub","repository":"acme/app","workflow":"release.yml"}`
	if _, pub, ok := provenance.Recorded(rows[0]); !ok || string(pub) != publisher {
		t.Errorf("publisher = %s, %v", pub, ok)
	}

	integrity := integrityPath("acme-signed", "1.0", whl.file)
	page := e.page(repoPkgs, "acme-signed", tokReader)
	if got := page.Files[0]["provenance"]; got != "http://example.com/repository/pkgs"+integrity {
		t.Errorf("page provenance = %v", got)
	}
	rec = e.get(repoPkgs, integrity, tokReader)
	expect(t, "GET provenance", rec, http.StatusOK)
	bs, err := parseProvenance(rec.Body)
	want, _ := parseAttestation(att)
	if err != nil || len(bs) != 1 || string(bs[0].publisher) != publisher || len(bs[0].attestations) != 1 || !equalAttestations(bs[0].attestations[0], want) {
		t.Errorf("provenance = %+v, %v", bs, err)
	}
	if got := touches.list(); !slices.Equal(got, []string{"pkgs pypi:acme-signed@1"}) {
		t.Errorf("touches = %v", got)
	}
	expect(t, "HEAD provenance", e.do(http.MethodHead, repoPkgs, integrity, tokReader, nil), http.StatusOK)
	if got := touches.list(); len(got) != 1 {
		t.Errorf("HEAD touched: %v", got)
	}
	rec = e.get(repoPkgs, "/files/acme-signed/1.0/"+whl.file, tokReader)
	expect(t, "download", rec, http.StatusOK)

	// A second file of the release is judged by its own attestations.
	sd := sdist("acme-signed", "1.0")
	if rec := e.upload(repoPkgs, tokWriter, sd.withAttestations(attestationsPart(att))); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("sdist with the wheel's attestation = %d %s", rec.Code, rec.Body.String())
	}
}

func TestHostedAttestationErrors(t *testing.T) {
	e := newHostedEnv(t)
	e.withProvenance(repoRedeploy, e.store)
	n := 0
	next := func() dist { n++; return wheel("acme-errs", fmt.Sprintf("1.%d", n)) }
	good := func(d dist) []byte { return pep740(t, releaseID, d.file, d.content) }
	statementless := func(d dist) []byte {
		var m map[string]any
		_ = json.Unmarshal(good(d), &m)
		m["envelope"].(map[string]any)["statement"] = base64.StdEncoding.EncodeToString([]byte("not a statement"))
		b, _ := json.Marshal(m)
		return b
	}
	for name, tc := range map[string]struct {
		parts  func(d dist) []formPart
		status int
	}{
		"none":     {func(d dist) []formPart { return d.withAttestations(formPart{name: fieldAttestations, value: "[]"}) }, http.StatusOK},
		"not JSON": {func(d dist) []formPart { return d.withAttestations(formPart{name: fieldAttestations, value: "["}) }, http.StatusBadRequest},
		"not an array": {func(d dist) []formPart {
			return d.withAttestations(formPart{name: fieldAttestations, value: string(good(d))})
		}, http.StatusBadRequest},
		"given twice": {func(d dist) []formPart {
			return d.withAttestations(attestationsPart(good(d)), attestationsPart(good(d)))
		}, http.StatusBadRequest},
		"malformed bundle": {func(d dist) []formPart { return d.withAttestations(attestationsPart(statementless(d))) }, http.StatusBadRequest},
		"over other bytes": {func(d dist) []formPart {
			return d.withAttestations(attestationsPart(pep740(t, releaseID, d.file, []byte("x"))))
		}, http.StatusUnprocessableEntity},
		// The same bytes re-uploaded under another name: the
		// attestation names the file it was made for.
		"for another file": {func(d dist) []formPart {
			return d.withAttestations(attestationsPart(pep740(t, releaseID, "acme_errs-0.9-py3-none-any.whl", d.content)))
		}, http.StatusUnprocessableEntity},
		"before the content": {func(d dist) []formPart { return d.form(attestationsPart(good(d))) }, http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			d := next()
			if rec := e.upload(repoRedeploy, tokWriter, tc.parts(d)); rec.Code != tc.status {
				t.Errorf("upload = %d %s, want %d", rec.Code, rec.Body.String(), tc.status)
			}
		})
	}

	// A server that stores no attestations refuses an upload carrying
	// some, rather than drop them.
	d := next()
	if rec := e.upload(repoPkgs, tokWriter, d.withAttestations(attestationsPart(good(d)))); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("upload with attestations to a server without a recorder = %d %s", rec.Code, rec.Body.String())
	}
	d = next()
	expect(t, "empty attestations without a recorder", e.upload(repoPkgs, tokWriter, d.withAttestations(formPart{name: fieldAttestations, value: "[]"})), http.StatusOK)
}

// A malformed attestation is the client's 400, one that does not verify
// its 422, and any other failure the server's own.
func TestAttestationError(t *testing.T) {
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"malformed":  {fmt.Errorf("x: %w", sigstore.ErrInvalidBundle), http.StatusBadRequest},
		"unverified": {fmt.Errorf("x: %w", sigstore.ErrUnverified), http.StatusUnprocessableEntity},
		"server":     {errors.New("trusted root unavailable"), 0},
		"policy":     {fmt.Errorf("x: %w", sigstore.ErrInvalidPolicy), 0},
	} {
		t.Run(name, func(t *testing.T) {
			err := attestationError(2, tc.err)
			var herr *hosted.Error
			switch {
			case tc.status != http.StatusBadRequest && !errors.Is(err, tc.err):
				t.Errorf("attestationError = %v, does not wrap %v", err, tc.err)
			case tc.status == 0 && errors.As(err, &herr):
				t.Errorf("attestationError = %d %s; want the server's error", herr.Status, herr.Msg)
			case tc.status != 0 && (!errors.As(err, &herr) || herr.Status != tc.status):
				t.Errorf("attestationError = %v; want a %d", err, tc.status)
			}
		})
	}
}

// An attestation the store will not take refuses the upload before the
// file is published.
func TestHostedAttestationStoreFails(t *testing.T) {
	for name, tc := range map[string]struct {
		store  provenance.RecordStore
		status int
	}{
		"store down": {saveFails{}, http.StatusInternalServerError},
		"cap":        {capReached{}, http.StatusUnprocessableEntity},
	} {
		t.Run(name, func(t *testing.T) {
			e := newHostedEnv(t)
			switch s := tc.store.(type) {
			case saveFails:
				s.Store = e.store.Store
				tc.store = s
			case capReached:
				s.Store = e.store.Store
				tc.store = s
			}
			e.withProvenance(repoPkgs, tc.store)
			whl := wheel("acme-full", "1.0")
			if rec := e.upload(repoPkgs, tokWriter, whl.withAttestations(attestationsPart(pep740(t, releaseID, whl.file, whl.content)))); rec.Code != tc.status {
				t.Errorf("upload = %d %s, want %d", rec.Code, rec.Body.String(), tc.status)
			}
			if rec := e.get(repoPkgs, "/files/acme-full/1.0/"+whl.file, tokReader); rec.Code != http.StatusNotFound {
				t.Errorf("file after a failed attestation store = %d", rec.Code)
			}
		})
	}
}

// capReached is a record store whose stores fail as a full artifact's do.
type capReached struct{ *testutil.Store }

func (capReached) PutAttestation(context.Context, meta.Attestation) (meta.Attestation, error) {
	return meta.Attestation{}, fmt.Errorf("artifact full: %w", meta.ErrInvalid)
}

// packageListFails is a record store that cannot list a package's
// attestations.
type packageListFails struct{ *testutil.Store }

func (packageListFails) ListPackageAttestations(context.Context, string, string) ([]meta.Attestation, error) {
	return nil, errors.New("store down")
}

func TestHostedIntegrity(t *testing.T) {
	e := newHostedEnv(t)
	whl := wheel("acme-plain", "1.0")
	expect(t, "upload", e.upload(repoPkgs, tokWriter, whl.form()), http.StatusOK)
	integrity := integrityPath("acme-plain", "1.0", whl.file)

	// No recorder: nothing to list, and no provenance on the page.
	expect(t, "provenance without a recorder", e.get(repoPkgs, integrity, tokReader), http.StatusNotFound)
	if _, ok := e.page(repoPkgs, "acme-plain", tokReader).Files[0]["provenance"]; ok {
		t.Error("page lists provenance without a recorder")
	}

	e.withProvenance(repoPkgs, e.store)
	expect(t, "provenance of a file without attestations", e.get(repoPkgs, integrity, tokReader), http.StatusNotFound)
	if p, ok := e.page(repoPkgs, "acme-plain", tokReader).Files[0]["provenance"]; ok {
		t.Errorf("page lists provenance %v for a file without attestations", p)
	}
	expect(t, "provenance of no file", e.get(repoPkgs, integrityPath("acme-plain", "2.0", "acme_plain-2.0-py3-none-any.whl"), tokReader), http.StatusNotFound)
	expect(t, "provenance without a token", e.get(repoPkgs, integrity, ""), http.StatusUnauthorized)
	expect(t, "POST provenance", e.do(http.MethodPost, repoPkgs, integrity, tokWriter, nil), http.StatusMethodNotAllowed)

	// Policy judges the file first: a rule trusting no one refuses it.
	signed := wheel("acme-plain", "1.1")
	expect(t, "upload signed", e.upload(repoPkgs, tokWriter, signed.withAttestations(attestationsPart(pep740(t, releaseID, signed.file, signed.content)))), http.StatusOK)
	signedIntegrity := integrityPath("acme-plain", "1.1", signed.file)
	expect(t, "provenance", e.get(repoPkgs, signedIntegrity, tokReader), http.StatusOK)
	e.withProvenance(repoPkgs, e.store, provRule(t, "        source_repositories: [\"https://github.com/other/repo\"]\n"))
	if rec := e.get(repoPkgs, signedIntegrity, tokReader); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "prod-provenance") {
		t.Errorf("provenance of a refused file = %d %s", rec.Code, rec.Body.String())
	}

	// Store failures.
	e.withProvenance(repoPkgs, listFails{e.store.Store})
	expect(t, "provenance with the store down", e.get(repoPkgs, signedIntegrity, tokReader), http.StatusInternalServerError)
	e.withProvenance(repoPkgs, packageListFails{e.store.Store})
	// The project page's provenance links are a hint: a store that
	// cannot list attestations leaves them out, the page is served.
	page := e.get(repoPkgs, "/simple/acme-plain/", tokReader, "Accept", mediaJSON)
	if page.Code != http.StatusOK || strings.Contains(page.Body.String(), `"provenance"`) || !strings.Contains(page.Body.String(), signed.file) {
		t.Errorf("page with the store down = %d %s; want 200 without provenance links", page.Code, page.Body.String())
	}
	e.store.err, e.store.failFor = errors.New("store down"), "GetHostedFile"
	expect(t, "provenance with the file store down", e.get(repoPkgs, signedIntegrity, tokReader), http.StatusInternalServerError)
}

// A group points provenance URLs at itself and answers them from the
// member that has the file: a hosted member's attestations, or its empty
// answer, never another member's.
func TestGroupProvenance(t *testing.T) {
	e := newGroupEnv(t)
	signed, plain := wheel("acme-att", "1.0"), wheel("acme-att", "2.0")
	body, ct := encodeForm(t, signed.withAttestations(attestationsPart(pep740(t, releaseID, signed.file, signed.content))))
	expect(t, "upload signed", e.do(http.MethodPost, "internal", "/legacy/", tokAdmin, body, "Content-Type", ct), http.StatusOK)
	expect(t, "upload plain", e.upload("internal", tokAdmin, plain), http.StatusOK)

	p := e.page("all", "acme-att")
	integrity := integrityPath("acme-att", "1.0", signed.file)
	if got := p.Files[0]["provenance"]; got != "http://example.com/repository/all"+integrity {
		t.Errorf("group page provenance = %v", got)
	}
	if _, ok := p.Files[1]["provenance"]; ok {
		t.Error("group page lists provenance for a file without attestations")
	}
	rec := e.do(http.MethodGet, "all", integrity, tokGroupReader, nil)
	expect(t, "group provenance", rec, http.StatusOK)
	if bs, err := parseProvenance(rec.Body); err != nil || len(bs) != 1 || len(bs[0].attestations) != 1 {
		t.Errorf("group provenance = %+v, %v", bs, err)
	}
	rec = e.do(http.MethodGet, "all", integrityPath("acme-att", "2.0", plain.file), tokGroupReader, nil)
	expect(t, "group provenance of a file without attestations", rec, http.StatusOK)
	if bs, err := parseProvenance(rec.Body); err != nil || len(bs) != 0 {
		t.Errorf("group provenance of a file without attestations = %+v, %v; want the member's empty answer", bs, err)
	}
	// Outside a group the member says it has none.
	expect(t, "member provenance of a file without attestations",
		e.do(http.MethodGet, "internal", integrityPath("acme-att", "2.0", plain.file), tokAdmin, nil), http.StatusNotFound)
	expect(t, "group provenance of no file",
		e.do(http.MethodGet, "all", integrityPath("acme-att", "3.0", "acme_att-3.0-py3-none-any.whl"), tokGroupReader, nil), http.StatusNotFound)
	expect(t, "proxy-only group provenance of a file listing none",
		e.do(http.MethodGet, "ro", "/integrity/six/1.17.0/six-1.17.0-py2.py3-none-any.whl/provenance", tokGroupReader, nil), http.StatusNotFound)
	expect(t, "group provenance without read", e.do(http.MethodGet, "all", integrity, "", nil), http.StatusUnauthorized)
}
