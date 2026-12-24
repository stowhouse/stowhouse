package provenance_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

var (
	fakeOnce sync.Once
	fake     *fakesigstore.Sigstore
	fakeRoot *sigstore.TrustedRoot
	fakeErr  error
)

// testSigstore returns one fake sigstore and its trusted root per test
// binary: generating its keys is the slow part.
func testSigstore(t testing.TB) (*fakesigstore.Sigstore, *sigstore.TrustedRoot) {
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
	tarball  = []byte("the npm tarball bytes")
	wheel    = []byte("the wheel bytes")
	npmLib   = coord.Coordinates{Ecosystem: config.FormatNPM, Name: "@acme/lib", Version: "1.0.0"}
	pypiLib  = coord.Coordinates{Ecosystem: config.FormatPyPI, Name: "acme-lib", Version: "1.0.0"}
)

func sha256Hex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func sha512Hex(b []byte) string { s := sha512.Sum512(b); return hex.EncodeToString(s[:]) }

// npmDigest and pypiDigest are an artifact's digest in its ecosystem's
// algorithm, as format handlers pass it.
func npmDigest(b []byte) string  { return "sha512:" + sha512Hex(b) }
func pypiDigest(b []byte) string { return "sha256:" + sha256Hex(b) }

// npmSubject is a statement subject as npm provenance writes it: the
// tarball's SHA-512.
func npmSubject(b []byte) fakesigstore.Subject {
	return fakesigstore.Subject{Name: "pkg:npm/%40acme/lib@1.0.0", Digest: map[string]string{"sha512": sha512Hex(b)}}
}

// slsaV1 is a SLSA v1 predicate naming acmeRepo and githubBuilder.
func slsaV1() map[string]any {
	return map[string]any{
		"buildDefinition": map[string]any{
			"buildType":          "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
			"externalParameters": map[string]any{"workflow": map[string]any{"repository": acmeRepo, "path": ".github/workflows/release.yml"}},
		},
		"runDetails": map[string]any{"builder": map[string]any{"id": githubBuilder}},
	}
}

const (
	acmeRepo      = "https://github.com/acme/app"
	githubBuilder = "https://github.com/actions/runner/github-hosted"
)

// attest signs a SLSA v1 provenance statement over subjects as id.
func attest(t testing.TB, id fakesigstore.Identity, subjects ...fakesigstore.Subject) []byte {
	t.Helper()
	fs, _ := testSigstore(t)
	b, err := fs.Attest(id, fakesigstore.Statement(provenance.PredicateSLSAProvenanceV1, slsaV1(), subjects...), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// world is a store, a blob store and evidence over them.
type world struct {
	store *testutil.Store
	blobs blob.Store
	facts *provenance.Facts
}

func newWorld(t testing.TB, sources ...provenance.Source) *world {
	t.Helper()
	_, tr := testSigstore(t)
	bs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w := &world{store: testutil.NewStore(), blobs: bs}
	testutil.Pin(bs, w.store)
	w.facts = provenance.NewFacts(w.store, bs, tr, sources...)
	return w
}

// put records bundle as an attestation of c's artifact with digest.
func (w *world) put(t testing.TB, c coord.Coordinates, digest string, bundle []byte) meta.Attestation {
	t.Helper()
	sum := blob.Digest(sha256.Sum256(bundle))
	info, err := w.blobs.Put(t.Context(), bytes.NewReader(bundle), sum)
	if err != nil {
		t.Fatal(err)
	}
	a, err := w.store.PutAttestation(t.Context(), meta.Attestation{
		Coordinates: c, ArtifactDigest: digest, BundleDigest: sum, BundleSize: int64(len(bundle)),
		Source: "upload", Result: json.RawMessage("{}"), CreatedAt: time.Now(), Pin: info.Pin,
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// rule parses one rule from YAML (a list item's body) and validates it in
// a minimal configuration.
func rule(t testing.TB, body string) config.Rule {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(minimalConfig + "policy:\n  rules:\n    - " + strings.ReplaceAll(strings.TrimSpace(body), "\n", "\n      ") + "\n"))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	return cfg.Policy.Rules[0]
}

const minimalConfig = `
version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - name: npm
    format: npm
    type: proxy
    upstream: {url: "https://registry.npmjs.org"}
`

// releaseRule is a provenance rule trusting only the release workflow.
func releaseRule(t testing.TB, extra string) config.Rule {
	t.Helper()
	return rule(t, `name: prod-provenance
type: provenance
on_error: fail-closed
provenance:
  identities:
    - {issuer: "`+release.Issuer+`", subject: "`+release.Subject+`"}
`+extra)
}

// engine builds a policy engine of rules over facts.
func engine(t testing.TB, facts policy.Facts, ttl time.Duration, rules ...config.Rule) *policy.Engine {
	t.Helper()
	store := testutil.NewStore()
	e, err := policy.New(policy.Options{Repo: "prod", Rules: rules, DecisionCacheTTL: ttl, Store: store, Facts: facts})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// info is a Provider answering with the artifact digest and hint.
func info(digest string, hint policy.AttestationHint) policy.Provider {
	return policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, ArtifactDigest: digest, AttestationHint: hint}, nil
	})
}

// tamper replaces a DSSE bundle's payload with another statement over the
// same subjects plus one, keeping the signature.
func tamper(t testing.TB, bundle []byte, subjects ...fakesigstore.Subject) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(bundle, &m); err != nil {
		t.Fatal(err)
	}
	env := m["dsseEnvelope"].(map[string]any)
	subjects = append(subjects, fakesigstore.SHA256Subject("extra", []byte("x")))
	env["payload"] = base64.StdEncoding.EncodeToString(fakesigstore.Statement(provenance.PredicateSLSAProvenanceV1, slsaV1(), subjects...))
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// roots is the fake sigstore's trusted root.
func (w *world) roots() sigstore.RootSource { return w.facts.TrustedRoots() }
