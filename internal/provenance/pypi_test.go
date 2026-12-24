package provenance_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// pypiFile is the wheel's file name.
const pypiFile = "acme_lib-1.0.0-py3-none-any.whl"

// evaluateFile judges c at the artifact stage with the file named name
// and with digest as its artifact.
func evaluateFile(t *testing.T, e *policy.Engine, c coord.Coordinates, digest, name string) policy.Result {
	t.Helper()
	res, err := e.Evaluate(t.Context(), c, policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, ArtifactDigest: digest, ArtifactName: name}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// pypiSubject is a statement subject as PEP 740 writes it: the
// distribution file by name and SHA-256.
func pypiSubject(b []byte) fakesigstore.Subject {
	return fakesigstore.Subject{Name: pypiFile, Digest: map[string]string{"sha256": sha256Hex(b)}}
}

// pypiPublish signs a PyPI publish attestation (empty predicate) over the
// wheel as id.
func pypiPublish(t testing.TB, id fakesigstore.Identity) []byte {
	t.Helper()
	fs, _ := testSigstore(t)
	b, err := fs.Attest(id, fakesigstore.Statement(provenance.PredicatePyPIPublish, nil, pypiSubject(wheel)), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// SignerBuild reads the certificate's Fulcio source repository and build
// config extensions, never its subject.
func TestSignerBuild(t *testing.T) {
	reusable := fakesigstore.GitHubReusableWorkflow("acme/app", ".github/workflows/release.yml",
		"shared/workflows", ".github/workflows/pypi.yml", "refs/tags/v1")
	for name, tc := range map[string]struct {
		signer           sigstore.Signer
		source, workflow string
	}{
		"github": {sigstore.Signer{Issuer: release.Issuer, Subject: release.Subject, SourceRepository: release.SourceRepository, BuildConfig: release.BuildConfig},
			acmeRepo, ".github/workflows/release.yml"},
		"reusable workflow": {sigstore.Signer{Issuer: reusable.Issuer, Subject: reusable.Subject, SourceRepository: reusable.SourceRepository, BuildConfig: reusable.BuildConfig},
			acmeRepo, ".github/workflows/release.yml"},
		"gitlab": {sigstore.Signer{SourceRepository: "https://gitlab.com/group/sub/project", BuildConfig: "https://gitlab.com/group/sub/project//.gitlab-ci.yml@refs/heads/main"},
			"https://gitlab.com/group/sub/project", ".gitlab-ci.yml"},
		"build config elsewhere": {sigstore.Signer{SourceRepository: acmeRepo, BuildConfig: "https://github.com/evil/app/.github/workflows/x.yml@r"}, acmeRepo, ""},
		"build config no ref":    {sigstore.Signer{SourceRepository: acmeRepo, BuildConfig: acmeRepo + "/.github/workflows/x.yml"}, acmeRepo, ".github/workflows/x.yml"},
		"no extensions":          {sigstore.Signer{Issuer: release.Issuer, Subject: release.Subject}, "", ""},
		"build config only":      {sigstore.Signer{BuildConfig: release.BuildConfig}, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			source, workflow := provenance.SignerBuild(tc.signer)
			if source != tc.source || workflow != tc.workflow {
				t.Errorf("SignerBuild = %q, %q; want %q, %q", source, workflow, tc.source, tc.workflow)
			}
		})
	}
}

// A run of acme/app's workflow that calls a reusable workflow in another
// repository is acme/app's: the certificate's subject names the called
// workflow's repository, its source repository extension the caller's,
// and the rule matches the latter. A repository that calls acme/app's
// reusable workflow is not acme/app, though the subject names acme/app.
func TestPyPIPublishReusableWorkflow(t *testing.T) {
	for name, tc := range map[string]struct {
		signer  fakesigstore.Identity
		verdict policy.Verdict
		reason  string
	}{
		"acme through a shared workflow": {fakesigstore.GitHubReusableWorkflow("acme/app", ".github/workflows/release.yml",
			"shared/workflows", ".github/workflows/pypi.yml", "refs/tags/v1"), policy.Allow, "verified"},
		"evil calling acme's workflow": {fakesigstore.GitHubReusableWorkflow("evil/app", ".github/workflows/release.yml",
			"acme/app", ".github/workflows/release.yml", "refs/tags/v1"), policy.Deny, `source repository "https://github.com/evil/app" is not one`},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.put(t, pypiLib, pypiDigest(wheel), pypiPublish(t, tc.signer))
			r := rule(t, `name: prod-provenance
type: provenance
on_error: fail-closed
provenance:
  identities:
    - {issuer: "`+tc.signer.Issuer+`", subject_regex: "https://github\\.com/.*"}
  source_repositories: ["`+acmeRepo+`"]
`)
			wantVerdict(t, evaluateFile(t, engine(t, w.facts, 0, r), pypiLib, pypiDigest(wheel), pypiFile), tc.verdict, tc.reason)
		})
	}
}

// A SLSA predicate is whatever its signer wrote: from a CI signer whose
// certificate names its source repository, the rule matches that, not
// the repository the predicate claims.
func TestSLSAPredicateSourceFromCertificate(t *testing.T) {
	w := newWorld(t)
	// attacker's run writes acme/app into the predicate (slsaV1 does).
	w.put(t, npmLib, npmDigest(tarball), attest(t, attacker, npmSubject(tarball)))
	r := rule(t, `name: prod-provenance
type: provenance
on_error: fail-closed
provenance:
  identities:
    - {issuer: "`+attacker.Issuer+`", subject_regex: "https://github\\.com/.*"}
  source_repositories: ["`+acmeRepo+`"]
`)
	wantVerdict(t, evaluate(t, engine(t, w.facts, 0, r), npmLib, npmDigest(tarball)), policy.Deny, `source repository "https://github.com/evil/app" is not one`)
}

// A PyPI publish attestation binds the file's name as well as its bytes:
// the same bytes offered under another release's file name are refused,
// on the verifying path and under require: present.
func TestPyPIPublishFileName(t *testing.T) {
	for name, tc := range map[string]struct {
		file    string
		extra   string
		verdict policy.Verdict
		reason  string
	}{
		"its own name":             {pypiFile, "", policy.Allow, "verified"},
		"spelt otherwise":          {"Acme.Lib-1.0.0-PY3-none-any.whl", "", policy.Allow, "verified"},
		"version spelt otherwise":  {"acme_lib-1.0-py3-none-any.whl", "", policy.Deny, "does not name"},
		"another release":          {"acme_lib-2.0.0-py3-none-any.whl", "", policy.Deny, `does not name "acme_lib-2.0.0-py3-none-any.whl"`},
		"another project":          {"evil_lib-1.0.0-py3-none-any.whl", "", policy.Deny, "does not name"},
		"no name":                  {"", "", policy.Deny, "no file name"},
		"present, another release": {"acme_lib-2.0.0-py3-none-any.whl", "  require: present\n", policy.Deny, "does not name"},
		"present, its own name":    {pypiFile, "  require: present\n", policy.Allow, "not verified"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.put(t, pypiLib, pypiDigest(wheel), pypiPublish(t, release))
			e := engine(t, w.facts, 0, releaseRule(t, tc.extra))
			wantVerdict(t, evaluateFile(t, e, pypiLib, pypiDigest(wheel), tc.file), tc.verdict, tc.reason)
		})
	}
}

// Other attestations are bound to the digest alone.
func TestSLSAIgnoresFileName(t *testing.T) {
	w := newWorld(t)
	w.put(t, pypiLib, pypiDigest(wheel), attest(t, release, pypiSubject(wheel)))
	e := engine(t, w.facts, 0, releaseRule(t, ""))
	wantVerdict(t, evaluateFile(t, e, pypiLib, pypiDigest(wheel), "acme_lib-2.0.0-py3-none-any.whl"), policy.Allow, "verified")
}

// One decision is cached per file: two names for the same bytes in one
// version are judged apart.
func TestFileNameDecisionCache(t *testing.T) {
	w := newWorld(t)
	w.put(t, pypiLib, pypiDigest(wheel), pypiPublish(t, release))
	e := engine(t, w.facts, time.Hour, releaseRule(t, ""))
	wantVerdict(t, evaluateFile(t, e, pypiLib, pypiDigest(wheel), pypiFile), policy.Allow, "verified")
	wantVerdict(t, evaluateFile(t, e, pypiLib, pypiDigest(wheel), "acme_lib-1.0.0.tar.gz"), policy.Deny, "does not name")
}

// CheckFile refuses a PyPI publish attestation for another file name as
// unverified; other bundles it checks as Check does.
func TestCheckFile(t *testing.T) {
	rec := newWorld(t).recorder()
	if _, err := rec.CheckFile(pypiPublish(t, release), pypiDigest(wheel), pypiFile); err != nil {
		t.Errorf("CheckFile(its own name): %v", err)
	}
	if _, err := rec.CheckFile(pypiPublish(t, release), pypiDigest(wheel), "acme_lib-2.0.0-py3-none-any.whl"); !errors.Is(err, sigstore.ErrUnverified) {
		t.Errorf("CheckFile(another name) = %v, want ErrUnverified", err)
	}
	if _, err := rec.CheckFile(attest(t, release, pypiSubject(wheel)), pypiDigest(wheel), "other.whl"); err != nil {
		t.Errorf("CheckFile(an SLSA attestation): %v", err)
	}
	if _, err := rec.CheckFile([]byte("{}"), pypiDigest(wheel), pypiFile); !errors.Is(err, sigstore.ErrInvalidBundle) {
		t.Errorf("CheckFile(junk) = %v, want ErrInvalidBundle", err)
	}
}

// A PyPI publish attestation says nothing about the build itself; the
// rule matches its source repository from the signing certificate.
func TestPyPIPublishClaims(t *testing.T) {
	for name, tc := range map[string]struct {
		extra   string
		signer  fakesigstore.Identity
		verdict policy.Verdict
		reason  string
	}{
		"default predicate types": {"", release, policy.Allow, "verified " + provenance.PredicatePyPIPublish},
		"source matches":          {"  source_repositories: [\"https://github.com/acme/app\"]\n", release, policy.Allow, "verified"},
		"source differs":          {"  source_repositories: [\"https://github.com/acme/other\"]\n", release, policy.Deny, `source repository "https://github.com/acme/app" is not one`},
		"names no build signer":   {"  builder_ids: [\"" + githubBuilder + "\"]\n", release, policy.Deny, "names no build signer"},
		"not a CI signer": {"  source_repositories: [\"https://github.com/acme/app\"]\n",
			fakesigstore.Identity{Issuer: release.Issuer, Subject: "someone@example.com"}, policy.Deny, "names no source repository"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.put(t, pypiLib, pypiDigest(wheel), pypiPublish(t, tc.signer))
			r := rule(t, `name: prod-provenance
type: provenance
on_error: fail-closed
provenance:
  identities:
    - {issuer: "`+tc.signer.Issuer+`", subject: "`+tc.signer.Subject+`"}
`+tc.extra)
			e := engine(t, w.facts, 0, r)
			wantVerdict(t, evaluateFile(t, e, pypiLib, pypiDigest(wheel), pypiFile), tc.verdict, tc.reason)
		})
	}
}

// require: present reads the signer from the certificate without
// verifying it, so a trial rule matches PyPI attestations as the
// enforcing one would.
func TestRequirePresentPyPIPublish(t *testing.T) {
	for name, tc := range map[string]struct {
		source  string
		verdict policy.Verdict
	}{
		"attacker's source allowed":  {"https://github.com/evil/app", policy.Allow},
		"only the release's allowed": {"https://github.com/acme/app", policy.Deny},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.put(t, pypiLib, pypiDigest(wheel), pypiPublish(t, attacker))
			e := engine(t, w.facts, 0, releaseRule(t, "  require: present\n  source_repositories: [\""+tc.source+"\"]\n"))
			wantVerdict(t, evaluateFile(t, e, pypiLib, pypiDigest(wheel), pypiFile), tc.verdict, "")
		})
	}
}

// Check records a PyPI publish attestation's signer repository and
// workflow, and Save its publisher beside them, which Recorded reads
// back.
func TestRecordPublisher(t *testing.T) {
	w := newWorld(t)
	rec := w.recorder()
	chk, err := rec.Check(pypiPublish(t, release), pypiDigest(wheel))
	if err != nil {
		t.Fatal(err)
	}
	want := provenance.Signed{Issuer: release.Issuer, Subject: release.Subject, PredicateType: provenance.PredicatePyPIPublish,
		SourceRepository: acmeRepo, Workflow: ".github/workflows/release.yml", BuildConfig: release.BuildConfig}
	if chk.Signed != want {
		t.Errorf("Signed = %+v, want %+v", chk.Signed, want)
	}
	chk.Publisher = json.RawMessage(`{"kind":"GitHub","environment":"pypi"}`)
	a, err := rec.Save(t.Context(), pypiLib, chk, provenance.SourceUpstream)
	if err != nil {
		t.Fatal(err)
	}
	signed, pub, ok := provenance.Recorded(a)
	if !ok || signed != want || string(pub) != `{"kind":"GitHub","environment":"pypi"}` {
		t.Errorf("Recorded = %+v, %s, %v", signed, pub, ok)
	}
	if _, pub, ok := provenance.Recorded(w.put(t, pypiLib, pypiDigest(wheel), attest(t, release, pypiSubject(wheel)))); ok || pub != nil {
		t.Errorf("Recorded(an uploaded row) = %s, %v; want not a Recorder's", pub, ok)
	}

	chk.Publisher = json.RawMessage(`{not json`)
	if _, err := rec.Save(t.Context(), pypiLib, chk, provenance.SourceUpstream); err == nil {
		t.Error("Save with a publisher that is not JSON succeeded")
	}
}

// Bundles pending in a request accumulate: each is evidence for its own
// artifact, beside the others.
func TestWithPendingSeveral(t *testing.T) {
	w := newWorld(t)
	rec := w.recorder()
	first, err := rec.Check(pypiPublish(t, release), pypiDigest(wheel))
	if err != nil {
		t.Fatal(err)
	}
	second, err := rec.Check(attest(t, release, pypiSubject(wheel)), pypiDigest(wheel))
	if err != nil {
		t.Fatal(err)
	}
	other, err := rec.Check(attest(t, release, npmSubject(tarball)), npmDigest(tarball))
	if err != nil {
		t.Fatal(err)
	}
	ctx := provenance.WithPending(t.Context(), pypiLib, first, provenance.SourcePyPIUpload)
	ctx = provenance.WithPending(ctx, npmLib, other, provenance.SourcePublish)
	ctx = provenance.WithPending(ctx, pypiLib, second, provenance.SourcePyPIUpload)
	facts, err := w.facts.StoredFacts(ctx, policy.FactAttestation, pypiLib, pypiDigest(wheel))
	if err != nil || len(facts) != 2 || string(facts[0].Data) != string(second.Bundle) || string(facts[1].Data) != string(first.Bundle) {
		t.Errorf("facts = %d, %v; want both PyPI bundles, newest first", len(facts), err)
	}
}

// packageStore lists a package's attestations, or fails.
type packageStore struct {
	provenance.RecordStore
	err error
}

func (s packageStore) ListPackageAttestations(ctx context.Context, ecosystem, name string) ([]meta.Attestation, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.RecordStore.(interface {
		ListPackageAttestations(context.Context, string, string) ([]meta.Attestation, error)
	}).ListPackageAttestations(ctx, ecosystem, name)
}

// recordOnly hides every store method but the Recorder's own.
type recordOnly struct{ provenance.RecordStore }

func TestPackageAttestations(t *testing.T) {
	w := newWorld(t)
	a := w.put(t, pypiLib, pypiDigest(wheel), pypiPublish(t, release))
	w.put(t, npmLib, npmDigest(tarball), attest(t, release, npmSubject(tarball)))
	rec := w.recorder()
	rows, err := rec.PackageAttestations(t.Context(), pypiLib.Ecosystem, pypiLib.Name)
	if err != nil || len(rows) != 1 || rows[0].ID != a.ID {
		t.Errorf("PackageAttestations = %+v, %v", rows, err)
	}
	other := coord.Coordinates{Ecosystem: pypiLib.Ecosystem, Name: "other"}
	if rows, err := rec.PackageAttestations(t.Context(), other.Ecosystem, other.Name); err != nil || len(rows) != 0 {
		t.Errorf("PackageAttestations(other) = %+v, %v", rows, err)
	}
	rec.Store = recordOnly{w.store}
	if rows, err := rec.PackageAttestations(t.Context(), pypiLib.Ecosystem, pypiLib.Name); err != nil || rows != nil {
		t.Errorf("PackageAttestations on a store that cannot list = %+v, %v; want none", rows, err)
	}
	broken := errors.New("store down")
	rec.Store = packageStore{RecordStore: w.store, err: broken}
	if _, err := rec.PackageAttestations(t.Context(), pypiLib.Ecosystem, pypiLib.Name); !errors.Is(err, broken) {
		t.Errorf("PackageAttestations on a failing store: %v", err)
	}
}
