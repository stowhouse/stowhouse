package provenance_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/notation"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/testutil/fakenotation"
)

// notary is a CA, a release certificate it issued and the notation block
// of a rule trusting them.
type notary struct {
	ca      *fakenotation.CA
	release *fakenotation.Signer
}

func newNotary(t testing.TB) notary {
	t.Helper()
	ca, err := fakenotation.NewCA("acme root")
	if err != nil {
		t.Fatal(err)
	}
	s, err := ca.Issue(fakenotation.Cert{CommonName: "release"})
	if err != nil {
		t.Fatal(err)
	}
	return notary{ca: ca, release: s}
}

// block is the notation block, indented under signature:.
func (n notary) block(extra string) string {
	pem := strings.ReplaceAll(strings.TrimSpace(n.ca.PEM()), "\n", "\n        ")
	return "  notation:\n    ca_certificates:\n      - |\n        " + pem + "\n    trusted_identities: [\"" + n.release.Subject() + "\"]\n" + extra
}

func (n notary) rule(t testing.TB, extra string) config.Rule {
	t.Helper()
	return rule(t, "name: notary\ntype: signature\non_error: fail-closed\nsignature:\n"+n.block("")+extra)
}

// sign is a Notary Project signature of manifest by s, as an OCI Source
// hands it to the rules.
func notationBundle(t testing.TB, s *fakenotation.Signer, mediaType string, manifest []byte) provenance.Bundle {
	t.Helper()
	subject := notation.Descriptor{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: pypiDigest(manifest), Size: int64(len(manifest))}
	env, err := s.Sign(mediaType, subject, fakenotation.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return provenance.NotationSignature{MediaType: mediaType, Envelope: env, Subject: subject}.Bundle()
}

// A signature rule with a notation block allows a manifest on a Notary
// Project signature by a trusted identity, in either envelope format, and
// refuses it on anyone else's.
func TestNotationRule(t *testing.T) {
	n := newNotary(t)
	rogue, err := n.ca.Issue(fakenotation.Cert{CommonName: "rogue"})
	if err != nil {
		t.Fatal(err)
	}
	c := ociCoords(platform)
	for _, mt := range []string{notation.MediaTypeJWS, notation.MediaTypeCOSE} {
		w := newWorld(t, fixedSource(nil, notationBundle(t, n.release, mt, platform)))
		res := evaluate(t, engine(t, w.facts, 0, n.rule(t, "")), c, c.Version)
		wantVerdict(t, res, policy.Allow, "verified Notary Project signature")
		if !strings.Contains(res.Rules[0].Reason, "CN=release") || !strings.Contains(res.Rules[0].Reason, "(notation)") {
			t.Errorf("reason = %s", res.Rules[0].Reason)
		}
	}
	w := newWorld(t, fixedSource(nil, notationBundle(t, rogue, notation.MediaTypeJWS, platform)))
	wantVerdict(t, evaluate(t, engine(t, w.facts, 0, n.rule(t, "")), c, c.Version), policy.Deny, "does not match the X.509 trusted identities")

	// A signature of another manifest, handed over for this one.
	w = newWorld(t, fixedSource(nil, notationBundle(t, n.release, notation.MediaTypeJWS, index)))
	wantVerdict(t, evaluate(t, engine(t, w.facts, 0, n.rule(t, "")), c, c.Version), policy.Deny, "a Notary Project signature read for")

	// A document that is no signature, and none at all.
	w = newWorld(t, fixedSource(nil, provenance.Bundle{Data: []byte(`{"mediaType":"application/jose+json"}`), Source: provenance.SourceNotation}))
	wantVerdict(t, evaluate(t, engine(t, w.facts, 0, n.rule(t, "")), c, c.Version), policy.Deny, "not a notation signature document")
	w = newWorld(t)
	wantVerdict(t, evaluate(t, engine(t, w.facts, 0, n.rule(t, "")), c, c.Version), policy.Deny, "no signature covers")
}

// An index's Notary Project signature covers the manifests it lists, as a
// sigstore one does, unless the rule says otherwise.
func TestNotationIndexCoversChildren(t *testing.T) {
	n := newNotary(t)
	b := notationBundle(t, n.release, notation.MediaTypeJWS, index)
	sig, err := provenance.ParseNotationSignature(b.Data)
	if err != nil {
		t.Fatal(err)
	}
	sig.Subject.MediaType = "application/vnd.oci.image.index.v1+json"
	env, err := n.release.Sign(notation.MediaTypeJWS, sig.Subject, fakenotation.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sig.Envelope = env
	b = sig.Bundle()
	b.Digest = pypiDigest(index)
	c := ociCoords(platform)
	w := newWorld(t, fixedSource(nil, b))
	wantVerdict(t, evaluate(t, engine(t, w.facts, 0, n.rule(t, "")), c, c.Version), policy.Allow, "of index sha256:")
	wantVerdict(t, evaluate(t, engine(t, w.facts, 0, n.rule(t, "  index_covers_children: false\n")), c, c.Version), policy.Deny, "index_covers_children: false")
}

// Each kind of evidence counts only for the signers of its kind: a rule
// without a notation block refuses a Notary Project signature, a rule
// with nothing else refuses a sigstore bundle, a rule with both takes
// either, and a provenance rule takes no Notary Project signature.
func TestNotationAndSigstoreSigners(t *testing.T) {
	n := newNotary(t)
	c := ociCoords(platform)
	nb := notationBundle(t, n.release, notation.MediaTypeJWS, platform)
	sb := provenance.Bundle{Data: cosignSign(t, release, platform), Source: provenance.SourceOCIPush}
	both := rule(t, "name: both\ntype: signature\nsignature:\n  identities: [{issuer: \""+release.Issuer+"\", subject: \""+release.Subject+"\"}]\n"+n.block(""))

	for name, tc := range map[string]struct {
		rule   config.Rule
		bundle provenance.Bundle
		want   policy.Verdict
		reason string
	}{
		"notation signature, sigstore rule": {signedRule(t, ""), nb, policy.Deny, "the rule has no notation trust policy"},
		"sigstore bundle, notation rule":    {n.rule(t, ""), sb, policy.Deny, "accepts Notary Project signatures only"},
		"notation signature, both":          {both, nb, policy.Allow, "verified Notary Project signature"},
		"sigstore bundle, both":             {both, sb, policy.Allow, "verified"},
		"notation signature, provenance":    {releaseRule(t, ""), nb, policy.Deny, "a Notary Project signature, not a provenance attestation"},
	} {
		w := newWorld(t, fixedSource(nil, tc.bundle))
		res := evaluate(t, engine(t, w.facts, 0, tc.rule), c, c.Version)
		if res.Verdict != tc.want || !strings.Contains(res.Rules[0].Reason, tc.reason) {
			t.Errorf("%s: %s, %q; want %s with %q", name, res.Verdict, res.Rules[0].Reason, tc.want, tc.reason)
		}
	}
}

// require: present asks only that a signature naming the manifest exists.
func TestNotationRequirePresent(t *testing.T) {
	n := newNotary(t)
	stranger := newNotary(t)
	c := ociCoords(platform)
	r := n.rule(t, "  require: present\n")
	w := newWorld(t, fixedSource(nil, notationBundle(t, stranger.release, notation.MediaTypeJWS, platform)))
	wantVerdict(t, evaluate(t, engine(t, w.facts, 0, r), c, c.Version), policy.Allow, "present, not verified")

	// The envelope names another manifest than the one it is attached to.
	b := notationBundle(t, n.release, notation.MediaTypeJWS, index)
	sig, _ := provenance.ParseNotationSignature(b.Data)
	sig.Subject.Digest = c.Version
	w = newWorld(t, fixedSource(nil, sig.Bundle()))
	wantVerdict(t, evaluate(t, engine(t, w.facts, 0, r), c, c.Version), policy.Deny, "does not cover")
	sig.Envelope = []byte("{}")
	w = newWorld(t, fixedSource(nil, sig.Bundle()))
	wantVerdict(t, evaluate(t, engine(t, w.facts, 0, r), c, c.Version), policy.Deny, "notation:")
}

func TestNotationParams(t *testing.T) {
	n := newNotary(t)
	r := rule(t, "name: notary\ntype: signature\nsignature:\n"+n.block("    revocation: skip\n"))
	p := r.Params.(*provenance.SignatureParams)
	want := &provenance.NotationParams{CACertificates: []string{n.ca.PEM()}, TrustedIdentities: []string{n.release.Subject()}, Revocation: "skip"}
	if !reflect.DeepEqual(p.Notation, want) {
		t.Errorf("notation = %+v, want %+v", p.Notation, want)
	}
	// The block travels in a runtime rule's JSON.
	b, err := config.MarshalRuleJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	back, err := config.ParseRuleJSON(b)
	if err != nil || !reflect.DeepEqual(back.Params, r.Params) {
		t.Errorf("round trip = %+v, %v", back.Params, err)
	}

	for name, tc := range map[string]struct{ body, want string }{
		"empty block":           {"name: s\ntype: signature\nsignature: {notation: {}}", "policy.rules[0].signature.notation.ca_certificates: needs at least one certificate"},
		"no identity":           {"name: s\ntype: signature\nsignature: {notation: {ca_certificates: [x]}}", "policy.rules[0].signature.notation.trusted_identities: needs at least one trusted identity"},
		"bad certificate":       {"name: s\ntype: signature\nsignature: {notation: {ca_certificates: [x], trusted_identities: ['*']}}", "policy.rules[0].signature.notation.ca_certificates[0]: is not PEM"},
		"bad revocation":        {"name: s\ntype: signature\nsignature: {notation: {revocation: log}}", `policy.rules[0].signature.notation.revocation: must be enforce or skip, got "log"`},
		"unknown field":         {"name: s\ntype: signature\nsignature: {notation: {trust_stores: [x]}}", "field trust_stores not found"},
		"not for provenance":    {"name: p\ntype: provenance\nprovenance: {notation: {}}", "field notation not found"},
		"provenance still asks": {"name: p\ntype: provenance\nprovenance: {require: verified}", "policy.rules[0].provenance: needs identities or keys:"},
	} {
		body := strings.ReplaceAll(tc.body, "\n", "\n      ")
		_, err := config.Parse(strings.NewReader(minimalConfig + "policy:\n  rules:\n    - " + body + "\n"))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}
