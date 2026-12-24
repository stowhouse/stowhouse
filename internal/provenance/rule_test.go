package provenance_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

func TestRegistered(t *testing.T) {
	for _, typ := range []string{provenance.RuleProvenance, provenance.RuleSignature} {
		if !slices.Contains(config.RuleTypes(), typ) || !slices.Contains(policy.RuleTypeNames(), typ) {
			t.Errorf("%s: config %v, policy %v", typ, config.RuleTypes(), policy.RuleTypeNames())
		}
	}
}

// TestRuleHintWithoutDigest: a version whose metadata lists attestations
// but that comes without a digest to bind them to is refused, even by a
// fail-open rule; without the hint the missing digest is an error for
// on_error.
func TestRuleHintWithoutDigest(t *testing.T) {
	w := newWorld(t)
	e := engine(t, w.facts, time.Hour, releaseRule(t, ""))
	res, err := e.Evaluate(t.Context(), npmLib, info("", policy.AttestationPresent))
	if err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, res, policy.Deny, "lists attestations but no digest")
	open := releaseRule(t, "")
	open.OnError = config.FailOpen
	e = engine(t, w.facts, time.Hour, open)
	res, err = e.Evaluate(t.Context(), npmLib, info("", policy.AttestationPresent))
	if err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, res, policy.Deny, "lists attestations but no digest")
	res, err = e.Evaluate(t.Context(), npmLib, info("", policy.AttestationNone))
	if err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, res, policy.Deny, "lists no attestation and no digest")
	for _, hint := range []policy.AttestationHint{"", policy.AttestationUnknown} {
		res, err = e.Evaluate(t.Context(), pypiLib, info("", hint))
		if err != nil || res.Verdict != policy.Allow {
			t.Errorf("hint %q, no digest, fail-open = %+v, %v; want allow through on_error", hint, res, err)
		}
	}
}

// evaluate judges c at the artifact stage with digest as its artifact.
func evaluate(t *testing.T, e *policy.Engine, c coord.Coordinates, digest string) policy.Result {
	t.Helper()
	res, err := e.Evaluate(t.Context(), c, info(digest, ""))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func wantVerdict(t *testing.T, res policy.Result, v policy.Verdict, reason string) {
	t.Helper()
	if res.Verdict != v || !strings.Contains(res.Reason, reason) {
		t.Errorf("verdict %s, reason %q; want %s with %q", res.Verdict, res.Reason, v, reason)
	}
}

// The provenance rule allows an artifact only with a bundle that verifies
// under the trusted root, is signed by an identity the rule names, has an
// allowed predicate type and covers the artifact's own digest.
func TestProvenanceArtifact(t *testing.T) {
	fs, tr := testSigstore(t)
	good := attest(t, release, npmSubject(tarball))
	signature, err := fs.SignBlob(release, wheel, fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	other, err := fs.Attest(release, fakesigstore.Statement("https://example.com/other", nil, npmSubject(tarball)), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	tampered := tamper(t, good, npmSubject(tarball))
	for name, tc := range map[string]struct {
		c       coord.Coordinates
		digest  string
		bundles [][]byte
		verdict policy.Verdict
		reason  string
	}{
		"verified":          {npmLib, npmDigest(tarball), [][]byte{good}, policy.Allow, "verified " + provenance.PredicateSLSAProvenanceV1 + " attestation signed by issuer " + release.Issuer + " subject " + release.Subject + " under trusted root " + tr.ID},
		"none stored":       {npmLib, npmDigest(tarball), nil, policy.Deny, "no provenance attestation covers sha512:"},
		"other bytes":       {npmLib, npmDigest([]byte("other")), nil, policy.Deny, "no provenance attestation covers"},
		"attacker":          {npmLib, npmDigest(tarball), [][]byte{attest(t, attacker, npmSubject(tarball))}, policy.Deny, "no provenance attestation of sha512:"},
		"tampered":          {npmLib, npmDigest(tarball), [][]byte{tampered}, policy.Deny, "[upload]"},
		"subject elsewhere": {npmLib, npmDigest(tarball), [][]byte{attest(t, release, npmSubject([]byte("other")))}, policy.Deny, "not verified"},
		"bare signature":    {pypiLib, pypiDigest(wheel), [][]byte{signature}, policy.Deny, "a message signature, not a provenance attestation"},
		"predicate type":    {npmLib, npmDigest(tarball), [][]byte{other}, policy.Deny, `predicate type "https://example.com/other" is not one the rule allows`},
		"second one counts": {npmLib, npmDigest(tarball), [][]byte{attest(t, attacker, npmSubject(tarball)), good}, policy.Allow, "verified"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			for _, b := range tc.bundles {
				w.put(t, tc.c, tc.digest, b)
			}
			e := engine(t, w.facts, time.Hour, releaseRule(t, ""))
			res := evaluate(t, e, tc.c, tc.digest)
			wantVerdict(t, res, tc.verdict, tc.reason)
			if res.Rule != "" && res.Rule != "prod-provenance" {
				t.Errorf("rule = %q", res.Rule)
			}
		})
	}
}

// Source repositories and builder IDs, when a rule names them, must match
// what the signing certificate certifies (for a keyless signer; a key's
// predicate is trusted): builder_ids the Build Signer URI, never the
// predicate's builder.id (SIG-6).
func TestProvenanceBuildClaims(t *testing.T) {
	fs, _ := testSigstore(t)
	signAs := func(id fakesigstore.Identity, predicateType string, predicate any) []byte {
		b, err := fs.Attest(id, fakesigstore.Statement(predicateType, predicate, npmSubject(tarball)), fakesigstore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sign := func(predicateType string, predicate any) []byte { return signAs(release, predicateType, predicate) }
	// noExtensions is release without Fulcio's source repository and
	// build config extensions, which can satisfy no source_repositories.
	noExtensions := fakesigstore.Identity{Issuer: release.Issuer, Subject: release.Subject}
	v02 := map[string]any{"builder": map[string]any{"id": "https://builder.example/v1"},
		"invocation": map[string]any{"configSource": map[string]any{"uri": "git+https://github.com/acme/app@refs/heads/main"}}}
	// signed is release with Fulcio's Build Signer URI extension, and
	// workflow that URI without its ref.
	signed := release
	signed.BuildSigner = release.Subject
	workflow := "https://github.com/acme/app/.github/workflows/release.yml"
	signSigned := func(predicateType string, predicate any) []byte { return signAs(signed, predicateType, predicate) }
	for name, tc := range map[string]struct {
		extra   string
		bundle  []byte
		verdict policy.Verdict
		reason  string
	}{
		"source matches":          {"  source_repositories: [\"https://github.com/Acme/App.git\"]\n", sign(provenance.PredicateSLSAProvenanceV1, slsaV1()), policy.Allow, "verified"},
		"source differs":          {"  source_repositories: [\"https://github.com/acme/other\"]\n", sign(provenance.PredicateSLSAProvenanceV1, slsaV1()), policy.Deny, `source repository "https://github.com/acme/app" is not one the rule allows`},
		"no source named":         {"  source_repositories: [\"https://github.com/acme/app\"]\n", signAs(noExtensions, provenance.PredicateSLSAProvenanceV1, nil), policy.Deny, "names no source repository"},
		"build signer workflow":   {"  builder_ids: [\"" + workflow + "\"]\n", signSigned(provenance.PredicateSLSAProvenanceV1, slsaV1()), policy.Allow, "verified"},
		"build signer at its ref": {"  builder_ids: [\"" + release.Subject + "\"]\n", signSigned(provenance.PredicateSLSAProvenanceV1, slsaV1()), policy.Allow, "verified"},
		"build signer differs": {"  builder_ids: [\"https://builder.example/v1\"]\n", signSigned(provenance.PredicateSLSAProvenanceV1, slsaV1()), policy.Deny,
			`build signer "` + release.Subject + `" (named by the signing certificate) is not one`},
		"predicate builder only": {"  builder_ids: [\"" + githubBuilder + "\"]\n", signSigned(provenance.PredicateSLSAProvenanceV1, slsaV1()), policy.Deny,
			"; builder_ids are matched against it, not the provenance's builder"},
		"no build signer":      {"  builder_ids: [\"" + workflow + "\"]\n", sign(provenance.PredicateSLSAProvenanceV1, slsaV1()), policy.Deny, "names no build signer"},
		"not from predicate":   {"  source_repositories: [\"https://github.com/acme/app\"]\n", signAs(noExtensions, provenance.PredicateSLSAProvenanceV1, slsaV1()), policy.Deny, "cannot satisfy source_repositories"},
		"v0.2 source, builder": {"  source_repositories: [\"https://github.com/acme/app\"]\n  builder_ids: [\"" + workflow + "\"]\n", signSigned(provenance.PredicateSLSAProvenanceV02, v02), policy.Allow, "verified"},
		"type outside a list":  {"  predicate_types: [\"" + provenance.PredicateSLSAProvenanceV02 + "\"]\n", sign(provenance.PredicateSLSAProvenanceV1, nil), policy.Deny, "is not one the rule allows"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.put(t, npmLib, npmDigest(tarball), tc.bundle)
			e := engine(t, w.facts, 0, releaseRule(t, tc.extra))
			wantVerdict(t, evaluate(t, e, npmLib, npmDigest(tarball)), tc.verdict, tc.reason)
		})
	}
}

// A signature rule accepts any verified bundle by a signer it names: a
// message signature, an attestation, keyless or by key.
func TestSignature(t *testing.T) {
	fs, _ := testSigstore(t)
	key, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	keyless, err := fs.SignBlob(release, wheel, fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	keyed, err := key.SignBlob(wheel, fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	byOther, err := other.SignBlob(wheel, fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	keyedAttestation, err := key.Attest(fakesigstore.Statement(provenance.PredicateSLSAProvenanceV1, nil, fakesigstore.SHA256Subject("w", wheel)), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := rule(t, `name: signed
type: signature
signature:
  identities: [{issuer: "`+release.Issuer+`", subject_regex: "https://github.com/acme/.*"}]
  keys:
    - |
      `+strings.ReplaceAll(strings.TrimSpace(string(key.PublicKeyPEM())), "\n", "\n      "))
	for name, tc := range map[string]struct {
		bundle  []byte
		verdict policy.Verdict
		reason  string
	}{
		"keyless signature":   {keyless, policy.Allow, "verified signature signed by issuer " + release.Issuer},
		"key signature":       {keyed, policy.Allow, "verified signature signed by key "},
		"key attestation":     {keyedAttestation, policy.Allow, "verified " + provenance.PredicateSLSAProvenanceV1 + " attestation signed by key"},
		"another key":         {byOther, policy.Deny, "no signature of sha256:"},
		"attacker's identity": {attest(t, attacker, fakesigstore.SHA256Subject("w", wheel)), policy.Deny, "not verified"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.put(t, pypiLib, pypiDigest(wheel), tc.bundle)
			e := engine(t, w.facts, 0, r)
			wantVerdict(t, evaluate(t, e, pypiLib, pypiDigest(wheel)), tc.verdict, tc.reason)
		})
	}
	// A provenance rule takes keys too: cosign attest --key.
	w := newWorld(t)
	w.put(t, pypiLib, pypiDigest(wheel), keyedAttestation)
	pr := rule(t, `name: keyed
type: provenance
provenance:
  keys:
    - |
      `+strings.ReplaceAll(strings.TrimSpace(string(key.PublicKeyPEM())), "\n", "\n      "))
	e := engine(t, w.facts, 0, pr)
	wantVerdict(t, evaluate(t, e, pypiLib, pypiDigest(wheel)), policy.Allow, "signed by key")
}

// require: present asks only that a bundle claim to cover the artifact
// with an allowed predicate type, whoever signed it, for trials.
func TestRequirePresent(t *testing.T) {
	fs, _ := testSigstore(t)
	signature, err := fs.SignBlob(release, wheel, fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := releaseRule(t, "  require: present\n")
	for name, tc := range map[string]struct {
		c       coord.Coordinates
		digest  string
		bundle  []byte
		verdict policy.Verdict
		reason  string
	}{
		"attacker's bundle":  {npmLib, npmDigest(tarball), attest(t, attacker, npmSubject(tarball)), policy.Allow, "bundle present, not verified (require: present)"},
		"covers other bytes": {npmLib, npmDigest(tarball), attest(t, release, npmSubject([]byte("x"))), policy.Deny, "bundle does not cover sha512:"},
		"not a bundle":       {npmLib, npmDigest(tarball), []byte(`{"x":1}`), policy.Deny, "invalid sigstore bundle"},
		"bare signature":     {pypiLib, pypiDigest(wheel), signature, policy.Deny, "not a provenance attestation"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.put(t, tc.c, tc.digest, tc.bundle)
			e := engine(t, w.facts, 0, r)
			wantVerdict(t, evaluate(t, e, tc.c, tc.digest), tc.verdict, tc.reason)
		})
	}
	w := newWorld(t)
	w.put(t, pypiLib, pypiDigest(wheel), signature)
	sig := rule(t, `name: s
type: signature
signature:
  identities: [{issuer: i, subject: s}]
  require: present`)
	e := engine(t, w.facts, 0, sig)
	wantVerdict(t, evaluate(t, e, pypiLib, pypiDigest(wheel)), policy.Allow, "not verified")
}

// At the metadata stage only the document's hint counts: a version the
// registry lists no attestation for is refused, any other allowed, with
// no bundle read.
func TestMetadataStage(t *testing.T) {
	w := newWorld(t)
	e := engine(t, w.facts, time.Hour, releaseRule(t, ""))
	cs := []coord.Coordinates{npmLib, {Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.1"}, {Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.2"}}
	hints := map[string]policy.AttestationHint{"1.0.0": policy.AttestationPresent, "1.0.1": policy.AttestationNone}
	res, err := e.EvaluateMany(t.Context(), cs, policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, AttestationHint: hints[c.Version]}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, res[0], policy.Allow, "attestation present in metadata; verified when downloaded")
	wantVerdict(t, res[1], policy.Deny, "the registry lists no attestation for this version")
	wantVerdict(t, res[2], policy.Allow, "attestation unknown in metadata")
	if res[1].ExpiresAt.IsZero() {
		t.Error("a hint refusal is a fact of the document and should be cached")
	}
	// The metadata allow does not answer the download: no bundle, deny.
	wantVerdict(t, evaluate(t, e, npmLib, npmDigest(tarball)), policy.Deny, "no provenance attestation")

	failing := policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{}, errors.New("upstream down")
	})
	res, err = e.EvaluateMany(t.Context(), []coord.Coordinates{{Ecosystem: "npm", Name: "x", Version: "1"}}, failing)
	if err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, res[0], policy.Deny, "could not decide, denied (fail-closed): version facts: upstream down")
}

// The rule judges a publish and a promotion as it judges a download, and
// a publish of a version-less (generic) file is refused: nothing can be
// attested for it.
func TestPublishAndPromote(t *testing.T) {
	w := newWorld(t)
	w.put(t, npmLib, npmDigest(tarball), attest(t, release, npmSubject(tarball)))
	e := engine(t, w.facts, time.Hour, releaseRule(t, ""))
	res, err := e.EvaluatePublish(t.Context(), policy.VersionInfo{Coordinates: npmLib, ArtifactDigest: npmDigest(tarball)})
	if err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, res, policy.Allow, "verified")
	res, err = e.EvaluatePublish(t.Context(), policy.VersionInfo{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.1"}, ArtifactDigest: npmDigest([]byte("1.0.1"))})
	if err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, res, policy.Deny, "no provenance attestation covers")
	res, err = e.EvaluatePublish(t.Context(), policy.VersionInfo{Coordinates: coord.Coordinates{Ecosystem: "generic", Name: "dist/app.tgz"}, ArtifactDigest: pypiDigest(wheel)})
	if err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, res, policy.Deny, "generic:dist/app.tgz has no version, so no attestation can be stored for it")
	res, err = e.EvaluatePromote(t.Context(), npmLib, info(npmDigest(tarball), ""))
	if err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, res, policy.Allow, "verified")
}

// Without the artifact's digest, or with facts that cannot be read, the
// rule cannot decide and on_error does; a source that fails does not
// stop a stored bundle that verifies from allowing.
func TestCannotDecide(t *testing.T) {
	t.Run("no digest", func(t *testing.T) {
		w := newWorld(t)
		e := engine(t, w.facts, 0, releaseRule(t, ""))
		res := evaluate(t, e, npmLib, "")
		wantVerdict(t, res, policy.Deny, "denied (fail-closed): provenance: artifact digest unknown for npm:@acme/lib@1.0.0")
		if !errors.Is(res.Rules[0].Err, provenance.ErrNoDigest) {
			t.Errorf("err = %v", res.Rules[0].Err)
		}
	})
	t.Run("bad digest", func(t *testing.T) {
		w := newWorld(t)
		e := engine(t, w.facts, 0, releaseRule(t, ""))
		wantVerdict(t, evaluate(t, e, npmLib, "md5:00"), policy.Deny, "artifact digest of npm:@acme/lib@1.0.0")
	})
	t.Run("provider fails", func(t *testing.T) {
		w := newWorld(t)
		e := engine(t, w.facts, 0, releaseRule(t, ""))
		res, err := e.Evaluate(t.Context(), npmLib, nil)
		if err != nil {
			t.Fatal(err)
		}
		wantVerdict(t, res, policy.Deny, "version facts")
	})
	t.Run("fail-open", func(t *testing.T) {
		w := newWorld(t)
		r := releaseRule(t, "")
		r.OnError = config.FailOpen
		e := engine(t, w.facts, 0, r)
		wantVerdict(t, evaluate(t, e, npmLib, ""), policy.Allow, "allowed (fail-open)")
	})
	t.Run("store fails", func(t *testing.T) {
		e := engine(t, failingFacts{newWorld(t).facts}, 0, releaseRule(t, ""))
		wantVerdict(t, evaluate(t, e, npmLib, npmDigest(tarball)), policy.Deny, "could not decide, denied (fail-closed): store down")
	})
	t.Run("source fails, stored bundle verifies", func(t *testing.T) {
		w := newWorld(t, sourceFunc(func(context.Context, coord.Coordinates, string) ([]provenance.Bundle, error) {
			return nil, errors.New("upstream down")
		}))
		w.put(t, npmLib, npmDigest(tarball), attest(t, release, npmSubject(tarball)))
		e := engine(t, w.facts, 0, releaseRule(t, ""))
		wantVerdict(t, evaluate(t, e, npmLib, npmDigest(tarball)), policy.Allow, "verified")
	})
	t.Run("source fails, stored bundle refused", func(t *testing.T) {
		w := newWorld(t, sourceFunc(func(context.Context, coord.Coordinates, string) ([]provenance.Bundle, error) {
			return nil, errors.New("upstream down")
		}))
		w.put(t, npmLib, npmDigest(tarball), attest(t, attacker, npmSubject(tarball)))
		// A refusal on the merits is a decision: fail-open does not turn it
		// into an allow.
		r := releaseRule(t, "")
		r.OnError = config.FailOpen
		e := engine(t, w.facts, 0, r)
		res := evaluate(t, e, npmLib, npmDigest(tarball))
		wantVerdict(t, res, policy.Deny, "no provenance attestation of sha512:")
		if !strings.Contains(res.Reason, "[upload]") || !strings.Contains(res.Reason, "upstream down") || res.Rules[0].Err != nil {
			t.Errorf("reason %q, err %v", res.Reason, res.Rules[0].Err)
		}
	})
	t.Run("source fails, nothing stored", func(t *testing.T) {
		w := newWorld(t, sourceFunc(func(context.Context, coord.Coordinates, string) ([]provenance.Bundle, error) {
			return nil, errors.New("upstream down")
		}))
		e := engine(t, w.facts, 0, releaseRule(t, ""))
		wantVerdict(t, evaluate(t, e, npmLib, npmDigest(tarball)), policy.Deny, "fetching attestations of npm:@acme/lib@1.0.0: upstream down")
	})
}

// A source's bundles count like stored ones.
func TestSourceBundle(t *testing.T) {
	w := newWorld(t, sourceFunc(func(_ context.Context, c coord.Coordinates, digest string) ([]provenance.Bundle, error) {
		if c != npmLib || digest != npmDigest(tarball) {
			t.Errorf("Fetch(%s, %s)", c, digest)
		}
		return []provenance.Bundle{{Data: attest(t, release, npmSubject(tarball)), Source: "upstream"}}, nil
	}))
	e := engine(t, w.facts, 0, releaseRule(t, ""))
	wantVerdict(t, evaluate(t, e, npmLib, npmDigest(tarball)), policy.Allow, "(upstream)")
}

// An allow is cached until the trusted root changes; a refusal is not
// cached at all, so a bundle stored after it counts at once.
func TestCaching(t *testing.T) {
	_, tr := testSigstore(t)
	roots := &swapRoots{}
	roots.cur.Store(tr)
	bs := newWorld(t)
	facts := provenance.NewFacts(bs.store, bs.blobs, roots)
	e := engine(t, facts, time.Hour, releaseRule(t, ""))

	res := evaluate(t, e, npmLib, npmDigest(tarball))
	wantVerdict(t, res, policy.Deny, "no provenance attestation")
	if !res.ExpiresAt.IsZero() {
		t.Errorf("refusal cached until %s", res.ExpiresAt)
	}
	bs.put(t, npmLib, npmDigest(tarball), attest(t, release, npmSubject(tarball)))
	res = evaluate(t, e, npmLib, npmDigest(tarball))
	wantVerdict(t, res, policy.Allow, "verified")
	if res.FromCache || res.ExpiresAt.IsZero() {
		t.Errorf("allow: from cache %v, expires %s", res.FromCache, res.ExpiresAt)
	}
	if res = evaluate(t, e, npmLib, npmDigest(tarball)); !res.FromCache {
		t.Error("second download not served from the cache")
	}
	// Other bytes under the same coordinates (another file of the
	// version) are judged on their own, not by the cached allow.
	res = evaluate(t, e, npmLib, npmDigest([]byte("unattested file")))
	if res.FromCache {
		t.Fatal("the attested file's cached allow answered for another file of the version")
	}
	wantVerdict(t, res, policy.Deny, "no provenance attestation covers")

	// Rotation: a root without the fake CA invalidates the cached allow,
	// and the bundle no longer verifies.
	other, err := fakesigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := other.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := sigstore.ParseTrustedRoot(raw)
	if err != nil {
		t.Fatal(err)
	}
	roots.cur.Store(rotated)
	res = evaluate(t, e, npmLib, npmDigest(tarball))
	if res.FromCache {
		t.Fatal("cached allow served after the trusted root changed")
	}
	wantVerdict(t, res, policy.Deny, "not verified")
}

// With refusal_ttl a refused download is remembered: the next ones are
// answered from the decision cache, per artifact, without asking the
// sources again, and a bundle an upstream publishes meanwhile counts once
// the refusal expires. A publish and a promotion are judged afresh all
// the same.
func TestRefusalTTL(t *testing.T) {
	for name, r := range map[string]func(t *testing.T) config.Rule{
		"provenance": func(t *testing.T) config.Rule { return releaseRule(t, "  refusal_ttl: 30s\n") },
		"signature": func(t *testing.T) config.Rule {
			return rule(t, `name: signed
type: signature
signature:
  identities: [{issuer: "`+release.Issuer+`", subject: "`+release.Subject+`"}]
  refusal_ttl: 30s`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			var upstream []provenance.Bundle
			fetches := 0
			w := newWorld(t, sourceFunc(func(_ context.Context, _ coord.Coordinates, digest string) ([]provenance.Bundle, error) {
				fetches++
				if digest != npmDigest(tarball) {
					return nil, nil
				}
				return upstream, nil
			}))
			now := time.Now()
			e, err := policy.New(policy.Options{
				Repo: "prod", Rules: []config.Rule{r(t)}, DecisionCacheTTL: time.Hour,
				Store: w.store, Facts: w.facts, Now: func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			res := evaluate(t, e, npmLib, npmDigest(tarball))
			wantVerdict(t, res, policy.Deny, "covers")
			if want := now.Add(30 * time.Second); res.FromCache || !res.ExpiresAt.Equal(want) {
				t.Fatalf("refusal: from cache %v, expires %s, want %s", res.FromCache, res.ExpiresAt, want)
			}
			upstream = []provenance.Bundle{{Data: attest(t, release, npmSubject(tarball)), Source: "upstream"}}
			now = now.Add(29 * time.Second)
			fetches = 0
			res = evaluate(t, e, npmLib, npmDigest(tarball))
			wantVerdict(t, res, policy.Deny, "covers")
			if !res.FromCache || fetches != 0 {
				t.Errorf("repeated download of a refused artifact: from cache %v, %d fetches", res.FromCache, fetches)
			}
			// The remembered refusal is the download's alone: another
			// file of the version, a publish and a promotion are judged
			// on the evidence there is now.
			if res = evaluate(t, e, npmLib, npmDigest([]byte("another file"))); res.FromCache {
				t.Error("a refusal answered for another file of the version")
			}
			res, err = e.EvaluatePromote(t.Context(), npmLib, info(npmDigest(tarball), ""))
			if err != nil {
				t.Fatal(err)
			}
			wantVerdict(t, res, policy.Allow, "verified")
			res, err = e.EvaluatePublish(t.Context(), policy.VersionInfo{Coordinates: npmLib, ArtifactDigest: npmDigest(tarball)})
			if err != nil {
				t.Fatal(err)
			}
			wantVerdict(t, res, policy.Allow, "verified")

			now = now.Add(2 * time.Second)
			res = evaluate(t, e, npmLib, npmDigest(tarball))
			wantVerdict(t, res, policy.Allow, "verified")
			if res.FromCache {
				t.Error("allow served from the cache right after the refusal expired")
			}
		})
	}
}

// A bundle stored after a remembered refusal (an upload, a publish with
// provenance) counts at once: storing it forgets the version's cached
// decisions.
func TestRefusalTTLStoredBundle(t *testing.T) {
	w := newWorld(t)
	e, err := policy.New(policy.Options{
		Repo: "prod", Rules: []config.Rule{releaseRule(t, "  refusal_ttl: 5m\n")}, DecisionCacheTTL: time.Hour,
		Store: w.store, Facts: w.facts,
	})
	if err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, evaluate(t, e, npmLib, npmDigest(tarball)), policy.Deny, "covers")
	if res := evaluate(t, e, npmLib, npmDigest(tarball)); !res.FromCache {
		t.Fatal("refusal not remembered")
	}
	w.put(t, npmLib, npmDigest(tarball), attest(t, release, npmSubject(tarball)))
	res := evaluate(t, e, npmLib, npmDigest(tarball))
	wantVerdict(t, res, policy.Allow, "verified")
	if res.FromCache {
		t.Error("allow from the cache right after the bundle was stored")
	}

	// PyPI: a hosted upload files the bundle under the release key ("1")
	// while the download is judged, and its refusal cached, at the
	// version it names ("1.0.0").
	if rel := provenance.ReleaseCoordinates(pypiLib); rel == pypiLib {
		t.Fatalf("%s is its own release key", pypiLib)
	}
	wantVerdict(t, evaluateFile(t, e, pypiLib, pypiDigest(wheel), pypiFile), policy.Deny, "covers")
	if res := evaluateFile(t, e, pypiLib, pypiDigest(wheel), pypiFile); !res.FromCache {
		t.Fatal("PyPI refusal not remembered")
	}
	w.put(t, provenance.ReleaseCoordinates(pypiLib), pypiDigest(wheel), pypiPublish(t, release))
	res = evaluateFile(t, e, pypiLib, pypiDigest(wheel), pypiFile)
	wantVerdict(t, res, policy.Allow, "verified")
	if res.FromCache {
		t.Error("PyPI refusal outlived the bundle stored under the release key")
	}
}

// A bundle that was read and not accepted is remembered like a missing
// one; a refusal that evidence not read might have changed, or one of a
// publish or promotion, never is. The decision cache TTL bounds
// refusal_ttl.
func TestRefusalTTLScope(t *testing.T) {
	r := releaseRule(t, "  refusal_ttl: 5m\n")
	t.Run("none accepted", func(t *testing.T) {
		w := newWorld(t)
		w.put(t, npmLib, npmDigest(tarball), attest(t, attacker, npmSubject(tarball)))
		e := engine(t, w.facts, time.Hour, r)
		wantVerdict(t, evaluate(t, e, npmLib, npmDigest(tarball)), policy.Deny, "accepted")
		if res := evaluate(t, e, npmLib, npmDigest(tarball)); !res.FromCache {
			t.Error("refused bundle verified again within refusal_ttl")
		}
	})
	t.Run("source failed", func(t *testing.T) {
		w := newWorld(t, sourceFunc(func(context.Context, coord.Coordinates, string) ([]provenance.Bundle, error) {
			return nil, errors.New("upstream down")
		}))
		w.put(t, npmLib, npmDigest(tarball), attest(t, attacker, npmSubject(tarball)))
		e := engine(t, w.facts, time.Hour, r)
		res := evaluate(t, e, npmLib, npmDigest(tarball))
		wantVerdict(t, res, policy.Deny, "accepted")
		if !res.ExpiresAt.IsZero() {
			t.Errorf("refusal with an unread source cached until %s", res.ExpiresAt)
		}
	})
	// A source that answered from a stale document (max_stale) is not a
	// failure: the verdict is as for a fresh answer, here a refusal even
	// under fail-open, but it is not remembered.
	t.Run("stale source", func(t *testing.T) {
		for name, stored := range map[string]bool{"no bundle": false, "none accepted": true} {
			t.Run(name, func(t *testing.T) {
				stale := false
				w := newWorld(t, sourceFunc(func(context.Context, coord.Coordinates, string) ([]provenance.Bundle, error) {
					if stale {
						return nil, fmt.Errorf("upstream: %w", provenance.ErrEvidenceStale)
					}
					return nil, nil
				}))
				want := "covers"
				if stored {
					w.put(t, npmLib, npmDigest(tarball), attest(t, attacker, npmSubject(tarball)))
					want = "accepted"
				}
				open := r
				open.OnError = config.FailOpen
				stale = true
				e := engine(t, w.facts, time.Hour, open)
				res := evaluate(t, e, npmLib, npmDigest(tarball))
				wantVerdict(t, res, policy.Deny, want)
				if !res.ExpiresAt.IsZero() || res.Rules[0].Err != nil {
					t.Errorf("refusal on stale evidence: cached until %s, err %v", res.ExpiresAt, res.Rules[0].Err)
				}
				if res = evaluate(t, e, npmLib, npmDigest(tarball)); res.FromCache {
					t.Error("refusal on stale evidence served from the cache")
				}
				// Upstream answers again: the same refusal is remembered.
				stale = false
				res = evaluate(t, e, npmLib, npmDigest(tarball))
				wantVerdict(t, res, policy.Deny, want)
				if res.ExpiresAt.IsZero() {
					t.Error("refusal on fresh evidence not remembered")
				}
			})
		}
	})
	t.Run("no digest", func(t *testing.T) {
		e := engine(t, newWorld(t).facts, time.Hour, r)
		res, err := e.Evaluate(t.Context(), npmLib, info("", policy.AttestationNone))
		if err != nil {
			t.Fatal(err)
		}
		wantVerdict(t, res, policy.Deny, "no digest")
		if !res.ExpiresAt.IsZero() {
			t.Errorf("refusal without a digest cached until %s", res.ExpiresAt)
		}
	})
	t.Run("decision cache ttl", func(t *testing.T) {
		e := engine(t, newWorld(t).facts, time.Minute, r)
		start := time.Now()
		res := evaluate(t, e, npmLib, npmDigest(tarball))
		if res.ExpiresAt.IsZero() || res.ExpiresAt.After(start.Add(2*time.Minute)) {
			t.Errorf("refusal expires %s, want within decision_cache_ttl", res.ExpiresAt)
		}
		off := engine(t, newWorld(t).facts, 0, r)
		evaluate(t, off, npmLib, npmDigest(tarball))
		if res = evaluate(t, off, npmLib, npmDigest(tarball)); res.FromCache {
			t.Error("refusal cached with the decision cache off")
		}
	})
}

// In dry-run the rule reports what it would refuse and allows.
func TestDryRun(t *testing.T) {
	w := newWorld(t)
	r := releaseRule(t, "")
	r.DryRun = true
	e := engine(t, w.facts, 0, r)
	res := evaluate(t, e, npmLib, npmDigest(tarball))
	if res.Verdict != policy.Allow || !slices.Equal(res.DryRunFindings, []string{"prod-provenance"}) {
		t.Errorf("result = %+v", res)
	}
}

// A refusal quotes at most a few bundles' failures, each clipped.
func TestRefusalSummary(t *testing.T) {
	w := newWorld(t)
	for i := range 5 {
		w.put(t, npmLib, npmDigest(tarball), attest(t, fakesigstore.GitHubWorkflow("evil/app"+strings.Repeat("x", i), "w.yml", "refs/heads/main"), npmSubject(tarball)))
	}
	e := engine(t, w.facts, 0, releaseRule(t, ""))
	res := evaluate(t, e, npmLib, npmDigest(tarball))
	wantVerdict(t, res, policy.Deny, "; and 2 more")
	if n := strings.Count(res.Reason, "[upload]"); n != 3 {
		t.Errorf("%d bundles quoted: %s", n, res.Reason)
	}
}

// The rule is built only on evidence with a trusted root, and only from a
// rule with its parameter block.
func TestNewRule(t *testing.T) {
	store := newWorld(t).store
	for name, tc := range map[string]struct {
		facts policy.Facts
		rule  config.Rule
		want  string
	}{
		"facts without a root": {plainFacts{}, releaseRule(t, ""), "needs attestation evidence with a trusted root"},
		"nil root":             {provenance.NewFacts(store, nil, nil), releaseRule(t, ""), "needs attestation evidence"},
		"no block":             {newWorld(t).facts, config.Rule{Name: "p", Type: provenance.RuleProvenance, OnError: config.FailClosed}, "has no parameter block"},
		"bad key":              {newWorld(t).facts, config.Rule{Name: "p", Type: provenance.RuleSignature, OnError: config.FailClosed, Params: &provenance.SignatureParams{Keys: []string{"nope"}}}, "keys[0]"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := policy.New(policy.Options{Repo: "r", Rules: []config.Rule{tc.rule}, Store: store, Facts: tc.facts})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
	if _, err := policy.New(policy.Options{Repo: "r", Rules: []config.Rule{releaseRule(t, "")}, Store: store}); err == nil || !strings.Contains(err.Error(), "needs stored facts") {
		t.Errorf("no facts: err = %v", err)
	}
}

type sourceFunc func(ctx context.Context, c coord.Coordinates, digest string) ([]provenance.Bundle, error)

func (f sourceFunc) Fetch(ctx context.Context, c coord.Coordinates, digest string) ([]provenance.Bundle, error) {
	return f(ctx, c, digest)
}

// failingFacts is evidence whose store fails.
type failingFacts struct{ *provenance.Facts }

func (failingFacts) StoredFacts(context.Context, policy.FactKind, coord.Coordinates, string) ([]policy.Fact, error) {
	return nil, errors.New("store down")
}

// plainFacts is a facts source that is no Evidence.
type plainFacts struct{}

func (plainFacts) StoredFacts(context.Context, policy.FactKind, coord.Coordinates, string) ([]policy.Fact, error) {
	return nil, nil
}

// swapRoots is a trusted root a test replaces.
type swapRoots struct {
	cur atomic.Pointer[sigstore.TrustedRoot]
}

func (r *swapRoots) Current() *sigstore.TrustedRoot { return r.cur.Load() }

// TestBuilderClaimedUnderAnotherWorkflow (SIG-6): a rule that admits any
// of an organization's workflows and narrows them with builder_ids refuses
// a bundle whose predicate claims the allowed builder under another
// workflow's certificate, since the predicate is the signer's own claim.
func TestBuilderClaimedUnderAnotherWorkflow(t *testing.T) {
	fs, _ := testSigstore(t)
	workflow := "https://github.com/acme/app/.github/workflows/release.yml"
	deploy := fakesigstore.GitHubRun("acme/app", ".github/workflows/deploy.yml", "refs/heads/main")
	claim := map[string]any{"runDetails": map[string]any{"builder": map[string]any{"id": workflow}}}
	b, err := fs.Attest(deploy, fakesigstore.Statement(provenance.PredicateSLSAProvenanceV1, claim, npmSubject(tarball)), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := rule(t, `name: prod-provenance
type: provenance
on_error: fail-closed
provenance:
  identities:
    - {issuer: "`+deploy.Issuer+`", subject_regex: "^https://github.com/acme/.*"}
  builder_ids: ["`+workflow+`"]
`)
	w := newWorld(t)
	w.put(t, npmLib, npmDigest(tarball), b)
	wantVerdict(t, evaluate(t, engine(t, w.facts, 0, r), npmLib, npmDigest(tarball)), policy.Deny,
		`build signer "`+deploy.BuildSigner+`" (named by the signing certificate) is not one`)
}

// countRoots counts how often a verification asks for the trusted root.
type countRoots struct {
	root *sigstore.TrustedRoot
	n    atomic.Int64
}

func (r *countRoots) Current() *sigstore.TrustedRoot {
	r.n.Add(1)
	return r.root
}

// TestVerifiedOncePerPromotion: a promotion judges a file at the promote
// and at the publish stage; under policy.WithMemo the second takes the
// first's verification, and a refusal is memoized as an allow is.
func TestVerifiedOncePerPromotion(t *testing.T) {
	_, tr := testSigstore(t)
	roots := &countRoots{root: tr}
	bs := newWorld(t)
	bs.put(t, npmLib, npmDigest(tarball), attest(t, release, npmSubject(tarball)))
	e := engine(t, provenance.NewFacts(bs.store, bs.blobs, roots), 0, releaseRule(t, ""))
	stages := func(ctx context.Context, digest string) (policy.Result, policy.Result) {
		t.Helper()
		a, err := e.EvaluatePromote(ctx, npmLib, info(digest, ""))
		if err != nil {
			t.Fatal(err)
		}
		b, err := e.EvaluatePublish(ctx, policy.VersionInfo{Coordinates: npmLib, ArtifactDigest: digest})
		if err != nil {
			t.Fatal(err)
		}
		return a, b
	}

	a, b := stages(t.Context(), npmDigest(tarball))
	wantVerdict(t, a, policy.Allow, "verified")
	wantVerdict(t, b, policy.Allow, "verified")
	twice := roots.n.Load()
	if twice < 2 {
		t.Fatalf("without a memo the bundle was verified %d times, want one per stage", twice)
	}

	roots.n.Store(0)
	a, b = stages(policy.WithMemo(t.Context()), npmDigest(tarball))
	wantVerdict(t, a, policy.Allow, "verified")
	wantVerdict(t, b, policy.Allow, "verified")
	if got := roots.n.Load(); got != twice/2 {
		t.Errorf("under a memo the bundle was verified %d times, want %d (once)", got, twice/2)
	}

	// Another file is judged on its own, under the same memo.
	ctx := policy.WithMemo(t.Context())
	stages(ctx, npmDigest(tarball))
	a, _ = stages(ctx, npmDigest([]byte("unattested file")))
	wantVerdict(t, a, policy.Deny, "no provenance attestation covers")
}
