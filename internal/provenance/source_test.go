package provenance_test

import (
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// source_repositories is matched against what the signer can vouch for,
// the same way for npm tarballs, PyPI files and OCI manifests: for a
// keyless signer, its certificate's Fulcio source repository extension
// (never the predicate it wrote, so a certificate without the extension,
// an email identity's or an older one, cannot satisfy it); for a key
// signer, the predicate, which the trusted key signed.
func TestSourceRepositoriesBySigner(t *testing.T) {
	fs, _ := testSigstore(t)
	key, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	// noExtension is the release workflow's SAN from a certificate without
	// Fulcio's CI extensions; email an email identity.
	noExtension := fakesigstore.Identity{Issuer: release.Issuer, Subject: release.Subject}
	email := fakesigstore.Identity{Issuer: release.Issuer, Subject: "dev@example.com"}
	// spoof is the release workflow called as a reusable workflow from
	// evil/app: its certificate names evil/app.
	spoof := fakesigstore.GitHubReusable(fakesigstore.GitHubRun("evil/app", ".github/workflows/ci.yml", "refs/heads/main"),
		"acme/app", ".github/workflows/release.yml", "refs/heads/main")
	evilPredicate := slsaV1()
	evilPredicate["buildDefinition"].(map[string]any)["externalParameters"] = map[string]any{
		"workflow": map[string]any{"repository": "https://github.com/evil/app", "path": ".github/workflows/release.yml"}}
	pem := strings.ReplaceAll(strings.TrimSpace(string(key.PublicKeyPEM())), "\n", "\n      ")
	r := rule(t, `name: prov
type: provenance
on_error: fail-closed
provenance:
  identities:
    - {issuer: "`+release.Issuer+`", subject: "`+release.Subject+`"}
    - {issuer: "`+release.Issuer+`", subject: "dev@example.com"}
  keys:
    - |
      `+pem+`
  source_repositories: ["https://github.com/acme/app"]
`)
	const noSource = "the signing certificate names no source repository (no Fulcio source repository extension"
	for _, eco := range []struct {
		name    string
		c       coord.Coordinates
		digest  string
		subject fakesigstore.Subject
		file    string
	}{
		{"npm", npmLib, npmDigest(tarball), npmSubject(tarball), ""},
		{"pypi", pypiLib, pypiDigest(wheel), fakesigstore.SHA256Subject(pypiFile, wheel), pypiFile},
		{"oci", ociCoords(platform), ociCoords(platform).Version, fakesigstore.SHA256Subject("acme/app", platform), ""},
	} {
		keyless := func(id fakesigstore.Identity, predicate map[string]any) []byte {
			b, err := fs.Attest(id, fakesigstore.Statement(provenance.PredicateSLSAProvenanceV1, predicate, eco.subject), fakesigstore.Options{})
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		keyed := func(predicate map[string]any) []byte {
			b, err := key.Attest(fakesigstore.Statement(provenance.PredicateSLSAProvenanceV1, predicate, eco.subject), fakesigstore.Options{})
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		for name, tc := range map[string]struct {
			bundle  []byte
			verdict policy.Verdict
			reason  string
		}{
			"keyless, certificate names it":    {keyless(release, slsaV1()), policy.Allow, "verified"},
			"keyless, certificate over claim":  {keyless(release, evilPredicate), policy.Allow, "verified"},
			"keyless, certificate names other": {keyless(spoof, slsaV1()), policy.Deny, `source repository "https://github.com/evil/app" is not one the rule allows (named by the signing certificate)`},
			"keyless, no extension":            {keyless(noExtension, slsaV1()), policy.Deny, noSource},
			"keyless, email identity":          {keyless(email, slsaV1()), policy.Deny, noSource},
			"key, predicate names it":          {keyed(slsaV1()), policy.Allow, "signed by key"},
			"key, predicate names other":       {keyed(evilPredicate), policy.Deny, `source repository "https://github.com/evil/app" is not one the rule allows (named by the provenance)`},
			"key, predicate names none":        {keyed(nil), policy.Deny, "the provenance names no source repository"},
		} {
			t.Run(eco.name+"/"+name, func(t *testing.T) {
				w := newWorld(t)
				w.put(t, eco.c, eco.digest, tc.bundle)
				e := engine(t, w.facts, 0, r)
				res := evaluate(t, e, eco.c, eco.digest)
				if eco.file != "" {
					res = evaluateFile(t, e, eco.c, eco.digest, eco.file)
				}
				wantVerdict(t, res, tc.verdict, tc.reason)
			})
		}
	}

	// The recorder records the same: no source for a keyless signer without
	// the extension, whatever its predicate claims.
	w := newWorld(t)
	att, err := fs.Attest(noExtension, fakesigstore.Statement(provenance.PredicateSLSAProvenanceV1, slsaV1(), npmSubject(tarball)), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	chk, err := w.recorder().Check(att, npmDigest(tarball))
	if err != nil {
		t.Fatal(err)
	}
	if chk.Signed.SourceRepository != "" || chk.Signed.Workflow != "" || chk.Signed.BuilderID != githubBuilder {
		t.Errorf("signed = %+v; want no source or workflow, the predicate's builder", chk.Signed)
	}
}
