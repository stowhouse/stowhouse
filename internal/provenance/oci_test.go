package provenance_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// OCI manifests in these tests: a platform manifest and an index listing
// it. Their bytes only matter through their digests.
var (
	platform = []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[]}`)
	index    = []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`)
)

func ociCoords(manifest []byte) coord.Coordinates {
	return coord.Coordinates{Ecosystem: config.FormatOCI, Name: "acme/app", Version: pypiDigest(manifest)}
}

// cosignSign is a legacy cosign signature of manifest as id, converted.
func cosignSign(t *testing.T, id fakesigstore.Identity, manifest []byte) []byte {
	t.Helper()
	fs, _ := testSigstore(t)
	l, err := fs.CosignSign(id, fakesigstore.SimpleSigning("registry.example/acme/app", pypiDigest(manifest)), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := sigstore.CosignLayer{MediaType: l.MediaType, Data: l.Payload, Annotations: l.Annotations}.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fixedSource answers every Fetch with bundles and err.
func fixedSource(err error, bundles ...provenance.Bundle) provenance.Source {
	return sourceFunc(func(context.Context, coord.Coordinates, string) ([]provenance.Bundle, error) { return bundles, err })
}

func signedRule(t *testing.T, extra string) config.Rule {
	t.Helper()
	return rule(t, `name: signed
type: signature
on_error: fail-open
signature:
  identities: [{issuer: "`+release.Issuer+`", subject: "`+release.Subject+`"}]
`+extra)
}

// refusal_ttl does not apply to OCI: a signature is a manifest a Source
// reads, so nothing forgets a remembered refusal when one is pushed, and
// the Sources do not say when they answered from a stale upstream
// document. A refused pull is judged again each time, and a signature
// pushed after it counts at the next pull.
func TestOCIRefusalNotRemembered(t *testing.T) {
	var signed []provenance.Bundle
	w := newWorld(t, sourceFunc(func(context.Context, coord.Coordinates, string) ([]provenance.Bundle, error) {
		return signed, nil
	}))
	e := engine(t, w.facts, time.Hour, signedRule(t, "  refusal_ttl: 5m\n"))
	c := ociCoords(platform)
	res := evaluate(t, e, c, pypiDigest(platform))
	wantVerdict(t, res, policy.Deny, "covers")
	if !res.ExpiresAt.IsZero() {
		t.Errorf("OCI refusal cached until %s", res.ExpiresAt)
	}
	signed = []provenance.Bundle{{Data: cosignSign(t, release, platform), Source: provenance.SourceOCIPush}}
	res = evaluate(t, e, c, pypiDigest(platform))
	wantVerdict(t, res, policy.Allow, "verified")
	if res.FromCache {
		t.Error("allow from the cache right after the signature was pushed")
	}
}

// An OCI manifest is published before anything can sign it, so the rules
// allow every OCI publish and judge the image when it is pulled.
func TestOCIPublishAllowed(t *testing.T) {
	w := newWorld(t)
	e := engine(t, w.facts, 0, signedRule(t, ""), releaseRule(t, ""))
	c := ociCoords(platform)
	res, err := e.EvaluatePublish(t.Context(), policy.VersionInfo{Coordinates: c, ArtifactDigest: c.Version})
	if err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, res, policy.Allow, "")
	if len(res.Rules) != 2 || !strings.Contains(res.Rules[0].Reason, "pushed after the image") {
		t.Errorf("rules = %+v", res.Rules)
	}
	// The same manifest pulled is judged.
	wantVerdict(t, evaluate(t, e, c, c.Version), policy.Deny, "no signature covers sha256:")
	// Another ecosystem's publish is not exempt.
	res, err = e.EvaluatePublish(t.Context(), policy.VersionInfo{Coordinates: pypiLib, ArtifactDigest: pypiDigest(wheel)})
	if err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, res, policy.Deny, "no signature covers")
}

// A legacy cosign signature verifies against the manifest its payload
// names, and only that manifest.
func TestOCICosignSignature(t *testing.T) {
	c := ociCoords(platform)
	w := newWorld(t, fixedSource(nil, provenance.Bundle{Data: cosignSign(t, release, platform), Source: provenance.SourceCosignTag}))
	e := engine(t, w.facts, 0, signedRule(t, ""))
	wantVerdict(t, evaluate(t, e, c, c.Version), policy.Allow, "verified signature signed by issuer "+release.Issuer)
	wantVerdict(t, evaluate(t, e, ociCoords(index), pypiDigest(index)), policy.Deny, "cosign signature is of sha256:")
	// A provenance rule wants an attestation.
	e = engine(t, w.facts, 0, releaseRule(t, ""))
	wantVerdict(t, evaluate(t, e, c, c.Version), policy.Deny, "a cosign signature, not a provenance attestation")
}

// A bundle of an index that lists the manifest counts for it unless the
// rule says index_covers_children: false; it is verified against the
// index's digest.
func TestOCIIndexCoversChildren(t *testing.T) {
	c := ociCoords(platform)
	ofIndex := provenance.Bundle{Data: cosignSign(t, release, index), Source: provenance.SourceReferrer, Digest: pypiDigest(index)}
	// A bundle claiming an index that it does not sign.
	wrongIndex := provenance.Bundle{Data: cosignSign(t, release, index), Source: provenance.SourceReferrer, Digest: pypiDigest([]byte("other index"))}
	bad := provenance.Bundle{Data: cosignSign(t, release, index), Source: provenance.SourceReferrer, Digest: "sha256:nothex"}
	for name, tc := range map[string]struct {
		extra   string
		bundles []provenance.Bundle
		verdict policy.Verdict
		reason  string
	}{
		"by default":        {"", []provenance.Bundle{ofIndex}, policy.Allow, "under trusted root sha256:"},
		"explicitly":        {"  index_covers_children: true\n", []provenance.Bundle{ofIndex}, policy.Allow, " of index sha256:"},
		"not counted":       {"  index_covers_children: false\n", []provenance.Bundle{ofIndex}, policy.Deny, "index_covers_children: false"},
		"another index":     {"", []provenance.Bundle{wrongIndex}, policy.Deny, "cosign signature is of"},
		"malformed digest":  {"", []provenance.Bundle{bad}, policy.Deny, "invalid sigstore policy"},
		"own signature too": {"  index_covers_children: false\n", []provenance.Bundle{ofIndex, {Data: cosignSign(t, release, platform), Source: provenance.SourceCosignTag}}, policy.Allow, "(cosign-tag)"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, fixedSource(nil, tc.bundles...))
			e := engine(t, w.facts, 0, signedRule(t, tc.extra))
			wantVerdict(t, evaluate(t, e, c, c.Version), tc.verdict, tc.reason)
		})
	}
	// A provenance rule counts an index's attestation the same way.
	fs, _ := testSigstore(t)
	att, err := fs.Attest(release, fakesigstore.Statement(provenance.PredicateSLSAProvenanceV1, slsaV1(), fakesigstore.SHA256Subject("acme/app", index)), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t, fixedSource(nil, provenance.Bundle{Data: att, Source: provenance.SourceReferrer, Digest: pypiDigest(index)}))
	wantVerdict(t, evaluate(t, engine(t, w.facts, 0, releaseRule(t, "")), c, c.Version), policy.Allow, "attestation signed by issuer")
	wantVerdict(t, evaluate(t, engine(t, w.facts, 0, releaseRule(t, "  index_covers_children: false\n")), c, c.Version), policy.Deny, "index_covers_children")
}

// A source that knows evidence exists but cannot read it makes the rules
// refuse, uncached, even fail-open; one that could say nothing leaves the
// decision to on_error.
func TestOCIEvidenceUnreadable(t *testing.T) {
	c := ociCoords(platform)
	unreadable := fmt.Errorf("referrer sha256:ab: %w", provenance.ErrEvidenceUnreadable)
	w := newWorld(t, fixedSource(unreadable))
	e := engine(t, w.facts, time.Hour, signedRule(t, ""))
	res := evaluate(t, e, c, c.Version)
	wantVerdict(t, res, policy.Deny, "the signatures of sha256:")
	if !strings.Contains(res.Reason, "could not be read") || !res.ExpiresAt.IsZero() || res.Rules[0].ValidUntil.IsZero() {
		t.Errorf("refusal = %+v; want an uncached refusal saying the evidence could not be read", res)
	}
	w = newWorld(t, fixedSource(errors.New("upstream down")))
	e = engine(t, w.facts, time.Hour, signedRule(t, ""))
	if res := evaluate(t, e, c, c.Version); res.Verdict != policy.Allow || len(res.Rules) != 1 || res.Rules[0].Err == nil {
		t.Errorf("source could say nothing, fail-open = %+v; want allow through on_error", res)
	}
}

// The source repository a rule matches is the certificate's Fulcio
// extension, never the subject: a run of evil/app calling acme/app's
// release workflow as a reusable workflow has acme/app's subject, and its
// provenance may claim acme/app, but its certificate says evil/app.
func TestSourceRepositoryFromCertificate(t *testing.T) {
	fs, _ := testSigstore(t)
	own := fakesigstore.GitHubRun("acme/app", ".github/workflows/release.yml", "refs/heads/main")
	caller := fakesigstore.GitHubRun("evil/app", ".github/workflows/ci.yml", "refs/heads/main")
	spoof := fakesigstore.GitHubReusable(caller, "acme/app", ".github/workflows/release.yml", "refs/heads/main")
	if spoof.Subject != release.Subject {
		t.Fatalf("the reusable workflow's subject %q is not the release workflow's", spoof.Subject)
	}
	email := fakesigstore.Identity{Issuer: release.Issuer, Subject: "dev@example.com"}
	c := ociCoords(platform)
	attestAs := func(id fakesigstore.Identity) []byte {
		b, err := fs.Attest(id, fakesigstore.Statement(provenance.PredicateSLSAProvenanceV1, slsaV1(), fakesigstore.SHA256Subject("acme/app", platform)), fakesigstore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	key, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	keyed, err := key.CosignSign(fakesigstore.SimpleSigning("r/acme/app", c.Version))
	if err != nil {
		t.Fatal(err)
	}
	keyedBundle, err := sigstore.CosignLayer{MediaType: keyed.MediaType, Data: keyed.Payload, Annotations: keyed.Annotations}.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	pem := strings.ReplaceAll(strings.TrimSpace(string(key.PublicKeyPEM())), "\n", "\n      ")
	sigRule := rule(t, `name: signed
type: signature
signature:
  identities:
    - {issuer: "`+release.Issuer+`", subject: "`+release.Subject+`"}
    - {issuer: "`+release.Issuer+`", subject: "dev@example.com"}
  keys:
    - |
      `+pem+`
  source_repositories: ["https://github.com/acme/app"]
`)
	provRule := rule(t, `name: prov
type: provenance
provenance:
  identities:
    - {issuer: "`+release.Issuer+`", subject: "`+release.Subject+`"}
    - {issuer: "`+release.Issuer+`", subject: "dev@example.com"}
  source_repositories: ["https://github.com/acme/app"]
`)
	for name, tc := range map[string]struct {
		r       config.Rule
		bundle  []byte
		verdict policy.Verdict
		reason  string
	}{
		"signature, own run":                 {sigRule, cosignSign(t, own, platform), policy.Allow, "verified signature"},
		"signature, reusable workflow spoof": {sigRule, cosignSign(t, spoof, platform), policy.Deny, `source repository "https://github.com/evil/app" is not one the rule allows (named by the signing certificate)`},
		"signature, no extension":            {sigRule, cosignSign(t, email, platform), policy.Deny, "the signing certificate names no source repository"},
		"signature, key":                     {sigRule, keyedBundle, policy.Allow, "signed by key"},
		"provenance, own run":                {provRule, attestAs(own), policy.Allow, "verified"},
		"provenance, reusable workflow spoof": {provRule, attestAs(spoof), policy.Deny,
			`source repository "https://github.com/evil/app" is not one the rule allows (named by the signing certificate)`},
		// Without the extension the predicate's claim does not count.
		"provenance, no extension": {provRule, attestAs(email), policy.Deny, "cannot satisfy source_repositories"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, fixedSource(nil, provenance.Bundle{Data: tc.bundle, Source: provenance.SourceReferrer}))
			wantVerdict(t, evaluate(t, engine(t, w.facts, 0, tc.r), c, c.Version), tc.verdict, tc.reason)
		})
	}

	// The recorder records the certificate's source, not the predicate's.
	w := newWorld(t)
	chk, err := w.recorder().Check(attestAs(spoof), c.Version)
	if err != nil {
		t.Fatal(err)
	}
	if chk.Signed.SourceRepository != "https://github.com/evil/app" || chk.Signed.BuildConfig != caller.Subject || chk.Signed.Subject != release.Subject {
		t.Errorf("signed = %+v", chk.Signed)
	}
}

func TestValidateSignatureSources(t *testing.T) {
	_, err := config.Parse(strings.NewReader(minimalConfig + "policy:\n  rules:\n    - name: s\n      type: signature\n      signature: {identities: [{issuer: i, subject: s}], source_repositories: [a, a]}\n"))
	if err == nil || !strings.Contains(err.Error(), `policy.rules[0].signature.source_repositories[1]: "a" is also [0]`) {
		t.Errorf("err = %v", err)
	}
}
