package oci

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// One fake sigstore and signing key per test binary.
var (
	sigOnce sync.Once
	sigFake *fakesigstore.Sigstore
	sigRoot *sigstore.TrustedRoot
	sigKey  *fakesigstore.Key
	sigErr  error
)

func testSigstore(t testing.TB) (*fakesigstore.Sigstore, *sigstore.TrustedRoot, *fakesigstore.Key) {
	t.Helper()
	sigOnce.Do(func() {
		if sigFake, sigErr = fakesigstore.New(); sigErr != nil {
			return
		}
		var b []byte
		if b, sigErr = sigFake.TrustedRootJSON(); sigErr != nil {
			return
		}
		if sigRoot, sigErr = sigstore.ParseTrustedRoot(b); sigErr != nil {
			return
		}
		sigKey, sigErr = fakesigstore.NewKey()
	})
	if sigErr != nil {
		t.Fatal(sigErr)
	}
	return sigFake, sigRoot, sigKey
}

var releaseID = fakesigstore.GitHubRun("acme/app", ".github/workflows/release.yml", "refs/heads/main")

// cosignSignPredicate is the predicate type cosign v3 signs an image
// with, a DSSE statement whose subject is the manifest.
const cosignSignPredicate = "https://sigstore.dev/cosign/sign/v1"

func manifestSubject(d blob.Digest) fakesigstore.Subject {
	return fakesigstore.Subject{Name: "registry.example/acme/app", Digest: map[string]string{"sha256": d.Hex()}}
}

// keyBundle is a cosign v3 signature of d with the test key: a sigstore
// bundle of a DSSE statement of predicate type predicate.
func keyBundle(t testing.TB, d blob.Digest, predicate string) string {
	t.Helper()
	_, _, k := testSigstore(t)
	b, err := k.Attest(fakesigstore.Statement(predicate, nil, manifestSubject(d)), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// evLayer is a layer of an evidence manifest.
type evLayer struct {
	mediaType   string
	data        string
	annotations map[string]string
}

func bundleLayer(b string) evLayer {
	return evLayer{mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json", data: b}
}

func cosignLayer(l fakesigstore.CosignLayer, err error) evLayer {
	if err != nil {
		panic(err)
	}
	return evLayer{mediaType: l.MediaType, data: string(l.Payload), annotations: l.Annotations}
}

// evidenceBody is the manifest of a signature artifact of artifactType
// whose layers are layers, about subject (none when zero), with put
// storing each blob and returning its digest.
func evidenceBody(put func(string) blob.Digest, artifactType string, subject blob.Digest, layers ...evLayer) string {
	return evidenceBodyConfig(put, evLayer{mediaType: mediaTypeEmpty, data: "{}"}, artifactType, subject, layers...)
}

// evidenceBodyConfig is evidenceBody with config cfg.
func evidenceBodyConfig(put func(string) blob.Digest, cfg evLayer, artifactType string, subject blob.Digest, layers ...evLayer) string {
	m := map[string]any{
		"schemaVersion": 2, "mediaType": MediaTypeImageManifest,
		"config": map[string]any{"mediaType": cfg.mediaType, "digest": put(cfg.data).String(), "size": len(cfg.data)},
	}
	if artifactType != "" {
		m["artifactType"] = artifactType
	}
	var ls []map[string]any
	for _, l := range layers {
		d := map[string]any{"mediaType": l.mediaType, "digest": put(l.data).String(), "size": len(l.data)}
		if len(l.annotations) > 0 {
			d["annotations"] = l.annotations
		}
		ls = append(ls, d)
	}
	m["layers"] = ls
	if !subject.IsZero() {
		m["subject"] = map[string]any{"mediaType": MediaTypeImageManifest, "digest": subject.String(), "size": 1}
	}
	b, err := json.Marshal(m, json.Deterministic(true))
	if err != nil {
		panic(err)
	}
	return string(b)
}

// ruleOf parses one rule from YAML (a list item's body).
func ruleOf(t testing.TB, body string) config.Rule {
	t.Helper()
	src := "version: 1\nfile_definitions_enabled: true\nauth: {anonymous_read: true}\nstorage:\n  blob: {type: fs, fs: {path: /data/blobs}}\nrepositories:\n  - {name: r, format: oci, type: hosted}\npolicy:\n  rules:\n    - " +
		strings.ReplaceAll(strings.TrimSpace(body), "\n", "\n      ") + "\n"
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatalf("rule: %v", err)
	}
	return cfg.Policy.Rules[0]
}

// keyRule is a rule of typ (signature or provenance) trusting the test
// key, with extra lines in its block.
func keyRule(t testing.TB, typ, onError, extra string) config.Rule {
	t.Helper()
	_, _, k := testSigstore(t)
	pem := strings.ReplaceAll(strings.TrimSpace(string(k.PublicKeyPEM())), "\n", "\n      ")
	return ruleOf(t, "name: "+typ+"\ntype: "+typ+"\non_error: "+onError+"\n"+typ+":\n  identities: [{issuer: \""+releaseID.Issuer+"\", subject: \""+releaseID.Subject+"\"}]\n  keys:\n    - |\n      "+pem+"\n"+extra)
}

// touches records the units a handler touches.
type touches struct {
	mu   sync.Mutex
	seen []string
}

func (l *touches) Touch(repo string, c coord.Coordinates) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen = append(l.seen, repo+" "+c.String())
}

func (l *touches) Download(repo string, c coord.Coordinates) { l.Touch(repo, c) }

func (l *touches) has(s string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Contains(l.seen, s)
}

// sign mounts repoImages with rules judged on evidence: a provenance.Facts over
// the env's store with the repository's hosted attestation Source, and a
// recorder, as the server wires them. It returns the touch log.
func (e *env) sign(rules ...config.Rule) *touches {
	e.t.Helper()
	repo := repoImages
	_, tr, _ := testSigstore(e.t)
	r, _ := e.cfg.Repository(repo)
	rec := &provenance.Recorder{Store: e.store, Blobs: e.blobs, Roots: tr, SBOMs: e.deps.SBOMs}
	src, err := Format{}.HostedAttestationSource(r, format.Deps{OCI: e.store, Blobs: e.blobs, Provenance: rec})
	if err != nil {
		e.t.Fatal(err)
	}
	eng, err := policy.New(policy.Options{Repo: repo, Rules: rules, Store: e.store, Facts: provenance.NewFacts(e.store, e.blobs, tr, src)})
	if err != nil {
		e.t.Fatal(err)
	}
	log := &touches{}
	deps := e.deps
	deps.Policy, deps.Provenance, deps.Access = eng, rec, log
	h, err := Format{}.NewHostedHandler(r, deps)
	if err != nil {
		e.t.Fatal(err)
	}
	e.handlers[repo] = TranslateErrors(deps.Auth.WritableMiddleware(repo, h))
	return log
}

// pushEvidence pushes to repoImages an evidence manifest about subject (by tag when tag
// is set, else by digest) through the API and returns its digest.
func (e *env) pushEvidence(name, tag, artifactType string, subject blob.Digest, layers ...evLayer) blob.Digest {
	e.t.Helper()
	repo := repoImages
	body := evidenceBody(func(s string) blob.Digest { return e.uploadBlob(repo, name, tokAdmin, s) }, artifactType, subject, layers...)
	d := blob.Sum([]byte(body))
	ref := tag
	if ref == "" {
		ref = d.String()
	}
	want(e.t, "push evidence", e.pushManifest(repo, name, ref, tokAdmin, MediaTypeImageManifest, body), http.StatusCreated)
	return d
}

func cosignTag(d blob.Digest, suffix string) string { return "sha256-" + d.Hex() + suffix }

// A signature rule on a hosted repository: an image is pushed freely and
// refused at pull until a signature by the rule's key is pushed after it,
// through the referrers API or cosign's legacy tag; the signature
// manifests are judged by their subject.
func TestHostedSignatureRule(t *testing.T) {
	e := newEnv(t, false)
	touched := e.sign(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
	img, _ := e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "signed layer")
	other, _ := e.pushImageHTTP(repoImages, "acme/app", "2.0", tokAdmin, "unsigned layer")

	pull := func(ref string) int { return e.get(repoImages, "acme/app/manifests/"+ref, tokReader).Code }
	rec := e.get(repoImages, "acme/app/manifests/"+img.String(), tokReader)
	wantError(t, "unsigned pull", rec, http.StatusForbidden, CodeDenied)
	if !strings.Contains(rec.Body.String(), "refused by stowhouse policy rule signature: no signature covers sha256:") {
		t.Errorf("refusal = %s", rec.Body.String())
	}
	if touched.has(repoImages + " oci:acme/app@" + img.String()) {
		t.Error("a refused pull touched the image")
	}
	wantError(t, "referrers of a refused subject", e.get(repoImages, "acme/app/referrers/"+img.String(), tokReader), http.StatusForbidden, CodeDenied)

	// cosign v3: a sigstore bundle as a referrer.
	ref := e.pushEvidence("acme/app", "", "application/vnd.dev.sigstore.bundle.v0.3+json", img, bundleLayer(keyBundle(t, img, cosignSignPredicate)))
	if got := pull(img.String()); got != http.StatusOK {
		t.Fatalf("signed pull = %d", got)
	}
	if got := pull("1.0"); got != http.StatusOK {
		t.Errorf("signed pull by tag = %d", got)
	}
	if !touched.has(repoImages + " oci:acme/app@" + img.String()) {
		t.Error("a served pull did not touch the image")
	}
	rec = e.get(repoImages, "acme/app/referrers/"+img.String(), tokReader)
	want(t, "referrers", rec, http.StatusOK)
	if !strings.Contains(rec.Body.String(), ref.String()) || rec.Header().Get(format.HeaderOCISubjectHeld) != "" {
		t.Errorf("referrers = %s %v", rec.Body.String(), rec.Header())
	}
	// The signature manifest is judged by its subject: served.
	if got := pull(ref.String()); got != http.StatusOK {
		t.Errorf("pull of the signature = %d", got)
	}
	// A signature of the other image by another key is refused with it.
	otherKey, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	foreign := e.pushEvidence("acme/app", cosignTag(other, ".sig"), "", blob.Digest{},
		cosignLayer(otherKey.CosignSign(fakesigstore.SimpleSigning("r/acme/app", other.String()))))
	for _, r := range []string{other.String(), "2.0", cosignTag(other, ".sig")} {
		if got := pull(r); got != http.StatusForbidden {
			t.Errorf("pull of %s = %d, want 403", r, got)
		}
	}
	// Fetched by digest without a subject field, a legacy signature is
	// judged as itself: nothing signs it.
	if got := pull(foreign.String()); got != http.StatusForbidden {
		t.Errorf("legacy signature by digest = %d, want 403", got)
	}

	// cosign v2: a legacy signature under sha256-<hex>.sig.
	_, _, k := testSigstore(t)
	e.pushEvidence("acme/app", cosignTag(other, ".sig"), "", blob.Digest{},
		cosignLayer(k.CosignSign(fakesigstore.SimpleSigning("r/acme/app", other.String()))))
	if got := pull(other.String()); got != http.StatusOK {
		t.Errorf("pull after a legacy signature = %d", got)
	}
	if got := pull(cosignTag(other, ".sig")); got != http.StatusOK {
		t.Errorf("pull of the legacy signature by its tag = %d", got)
	}
}

// Two signers of one image sign the same simple signing payload, so their
// legacy layers share a blob and differ only in their annotations: each
// is its own signature. A signature the rule trusts counts after one it
// does not, and a junk layer reusing the payload's digest, read first,
// does not hide it.
func TestSharedPayloadSignatures(t *testing.T) {
	_, _, k := testSigstore(t)
	ci, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	for name, first := range map[string]func(blob.Digest) evLayer{
		"another signer": func(img blob.Digest) evLayer {
			return cosignLayer(ci.CosignSign(fakesigstore.SimpleSigning("r/acme/app", img.String())))
		},
		"junk annotations": func(img blob.Digest) evLayer {
			l := cosignLayer(k.CosignSign(fakesigstore.SimpleSigning("r/acme/app", img.String())))
			l.annotations = map[string]string{fakesigstore.AnnotationSignature: "AAAA"}
			return l
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, false)
			e.sign(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
			img, _ := e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "layer")
			trusted := cosignLayer(k.CosignSign(fakesigstore.SimpleSigning("r/acme/app", img.String())))
			junk := first(img)
			if blob.Sum([]byte(junk.data)) != blob.Sum([]byte(trusted.data)) {
				t.Fatal("the layers do not share a payload")
			}
			// In one manifest, and as a referrer read before the tag.
			e.pushEvidence("acme/app", cosignTag(img, ".sig"), "", blob.Digest{}, junk, trusted)
			want(t, "one manifest", e.get(repoImages, "acme/app/manifests/"+img.String(), tokReader), http.StatusOK)

			e = newEnv(t, false)
			e.sign(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
			img, _ = e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "layer")
			trusted = cosignLayer(k.CosignSign(fakesigstore.SimpleSigning("r/acme/app", img.String())))
			e.pushEvidence("acme/app", "", "application/vnd.dev.cosign.artifact.sig.v1+json", img, first(img))
			e.pushEvidence("acme/app", cosignTag(img, ".sig"), "", blob.Digest{}, trusted)
			want(t, "referrer first", e.get(repoImages, "acme/app/manifests/"+img.String(), tokReader), http.StatusOK)
		})
	}
}

// A provenance rule asks for an attestation: a SLSA provenance statement
// as a referrer bundle or a legacy .att, not a signature.
func TestHostedProvenanceRule(t *testing.T) {
	e := newEnv(t, false)
	e.sign(keyRule(t, provenance.RuleProvenance, "fail-closed", ""))
	_, _, k := testSigstore(t)
	signed, _ := e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "signed")
	e.pushEvidence("acme/app", "", "application/vnd.dev.sigstore.bundle.v0.3+json", signed, bundleLayer(keyBundle(t, signed, cosignSignPredicate)))
	rec := e.get(repoImages, "acme/app/manifests/"+signed.String(), tokReader)
	wantError(t, "signed, not attested", rec, http.StatusForbidden, CodeDenied)
	if !strings.Contains(rec.Body.String(), `predicate type \"`+cosignSignPredicate+`\" is not one the rule allows`) {
		t.Errorf("refusal = %s", rec.Body.String())
	}

	attested, _ := e.pushImageHTTP(repoImages, "acme/app", "2.0", tokAdmin, "attested")
	e.pushEvidence("acme/app", "", "application/vnd.dev.sigstore.bundle.v0.3+json", attested, bundleLayer(keyBundle(t, attested, provenance.PredicateSLSAProvenanceV1)))
	want(t, "attested by a referrer", e.get(repoImages, "acme/app/manifests/"+attested.String(), tokReader), http.StatusOK)

	legacy, _ := e.pushImageHTTP(repoImages, "acme/app", "3.0", tokAdmin, "legacy")
	e.pushEvidence("acme/app", cosignTag(legacy, ".att"), "", blob.Digest{},
		cosignLayer(k.CosignAttest(fakesigstore.Statement(provenance.PredicateSLSAProvenanceV1, nil, manifestSubject(legacy)))))
	want(t, "attested by a legacy tag", e.get(repoImages, "acme/app/manifests/"+legacy.String(), tokReader), http.StatusOK)
}

// pushIndex pushes an index of children of name through the API.
func (e *env) pushIndex(repo, name, tag string, children ...blob.Digest) blob.Digest {
	e.t.Helper()
	var ms []string
	for _, c := range children {
		ms = append(ms, fmt.Sprintf(`{"mediaType":%q,"digest":%q,"size":1}`, MediaTypeImageManifest, c))
	}
	body := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[%s]}`, MediaTypeImageIndex, strings.Join(ms, ","))
	want(e.t, "push index", e.pushManifest(repo, name, tag, tokAdmin, MediaTypeImageIndex, body), http.StatusCreated)
	return blob.Sum([]byte(body))
}

// cosign signs an index alone; its signature covers the platform
// manifests it lists unless the rule says index_covers_children: false.
func TestHostedIndexCoversChildren(t *testing.T) {
	for _, tc := range []struct {
		extra string
		child int
	}{
		{"", http.StatusOK},
		{"  index_covers_children: false\n", http.StatusForbidden},
	} {
		t.Run(fmt.Sprint(tc.child), func(t *testing.T) {
			e := newEnv(t, false)
			e.sign(keyRule(t, provenance.RuleSignature, "fail-closed", tc.extra))
			amd, _ := e.pushImageHTTP(repoImages, "acme/multi", "", tokAdmin, "amd64")
			arm, _ := e.pushImageHTTP(repoImages, "acme/multi", "", tokAdmin, "arm64")
			idx := e.pushIndex(repoImages, "acme/multi", "1.0", amd, arm)
			_, _, k := testSigstore(t)
			e.pushEvidence("acme/multi", cosignTag(idx, ".sig"), "", blob.Digest{},
				cosignLayer(k.CosignSign(fakesigstore.SimpleSigning("r/acme/multi", idx.String()))))
			want(t, "index", e.get(repoImages, "acme/multi/manifests/1.0", tokReader), http.StatusOK)
			want(t, "child", e.get(repoImages, "acme/multi/manifests/"+arm.String(), tokReader), tc.child)
			// An image of another name is no child of it.
			other, _ := e.pushImageHTTP(repoImages, "acme/other", "", tokAdmin, "amd64")
			want(t, "same bytes, other image", e.get(repoImages, "acme/other/manifests/"+other.String(), tokReader), http.StatusForbidden)
		})
	}
}

// A hosted push of a genuine keyless signature records it as an
// attestation of its subject; a key signature, which has no anchor
// without a rule's key, and a plain image are not recorded.
func TestHostedRecordsPushedSignatures(t *testing.T) {
	e := newEnv(t, false)
	e.sign(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
	fs, _, k := testSigstore(t)
	img, _ := e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "layer")
	e.pushEvidence("acme/app", cosignTag(img, ".sig"), "", blob.Digest{},
		cosignLayer(fs.CosignSign(releaseID, fakesigstore.SimpleSigning("r/acme/app", img.String()), fakesigstore.Options{})),
		cosignLayer(k.CosignSign(fakesigstore.SimpleSigning("r/acme/app", img.String()))))
	keyless, err := fs.Attest(releaseID, fakesigstore.Statement(cosignSignPredicate, nil, manifestSubject(img)), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	e.pushEvidence("acme/app", "", "application/vnd.dev.sigstore.bundle.v0.3+json", img, bundleLayer(string(keyless)))
	rows, err := e.store.ListAttestations(t.Context(), coords("acme/app", img))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("recorded %d attestations, want the 2 keyless ones: %+v", len(rows), rows)
	}
	for _, a := range rows {
		signed, _, ok := recorded(a.Result)
		if a.Source != provenance.SourceOCIPush || a.ArtifactDigest != img.String() || !a.Verified || !ok ||
			signed.Subject != releaseID.Subject || signed.SourceRepository != releaseID.SourceRepository {
			t.Errorf("attestation = %+v, signed %+v", a, signed)
		}
	}
	// A keyless signature also satisfies an identity rule on its own.
	want(t, "pull", e.get(repoImages, "acme/app/manifests/"+img.String(), tokReader), http.StatusOK)
}

// A legacy signature pushed by digest with its cosign tag in a tag
// parameter is recorded as a push by that tag is: for the subject the tag
// names, once, and for no other subject the push's tags name.
func TestHostedRecordsSignaturesOfTagParameters(t *testing.T) {
	e := newEnv(t, false)
	e.sign(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
	fs, _, _ := testSigstore(t)
	img, _ := e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "layer")
	other, _ := e.pushImageHTTP(repoImages, "acme/app", "2.0", tokAdmin, "other layer")
	body := evidenceBody(func(s string) blob.Digest { return e.uploadBlob(repoImages, "acme/app", tokAdmin, s) }, "", blob.Digest{},
		cosignLayer(fs.CosignSign(releaseID, fakesigstore.SimpleSigning("r/acme/app", img.String()), fakesigstore.Options{})))
	q := "?tag=plain&tag=" + cosignTag(other, ".sig") + "&tag=" + cosignTag(img, ".sig") + "&tag=" + cosignTag(img, ".att")
	// More subjects than are recorded, after the two that matter.
	for i := range maxPushedSubjects {
		q += "&tag=" + cosignTag(blob.Sum([]byte{byte(i)}), ".sig")
	}
	rec := e.pushManifest(repoImages, "acme/app", blob.Sum([]byte(body)).String()+q, tokAdmin, MediaTypeImageManifest, body)
	want(t, "push by digest with cosign tags", rec, http.StatusCreated)
	if got := rec.Header().Values(tagHeader); len(got) != 4+maxPushedSubjects {
		t.Errorf("OCI-Tag = %q", got)
	}
	rows, err := e.store.ListAttestations(t.Context(), coords("acme/app", img))
	if err != nil || len(rows) != 1 || rows[0].Source != provenance.SourceOCIPush || rows[0].ArtifactDigest != img.String() || !rows[0].Verified {
		t.Fatalf("attestations of the signed image = %+v, %v", rows, err)
	}
	if rows, _ := e.store.ListAttestations(t.Context(), coords("acme/app", other)); len(rows) != 0 {
		t.Errorf("recorded %d attestations for an image the signature is not over", len(rows))
	}
	want(t, "pull of the signed image", e.get(repoImages, "acme/app/manifests/"+img.String(), tokReader), http.StatusOK)
}

// recorded decodes a recorder's result.
func recorded(res []byte) (provenance.Signed, string, bool) {
	var r struct {
		Check  string            `json:"check"`
		Signed provenance.Signed `json:"signed"`
	}
	if json.Unmarshal(res, &r) != nil {
		return provenance.Signed{}, "", false
	}
	return r.Signed, r.Check, r.Check == provenance.CheckResult
}

// Evidence that is listed but cannot be read refuses the pull, even under
// a fail-open rule; a store that cannot list leaves it to on_error.
func TestHostedEvidenceUnreadable(t *testing.T) {
	e := newEnv(t, false)
	e.sign(keyRule(t, provenance.RuleSignature, "fail-open", ""))
	img, _ := e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "layer")
	b := keyBundle(t, img, cosignSignPredicate)
	e.pushEvidence("acme/app", "", "application/vnd.dev.sigstore.bundle.v0.3+json", img, bundleLayer(b))
	if err := e.blobs.Delete(t.Context(), blob.Sum([]byte(b))); err != nil {
		t.Fatal(err)
	}
	rec := e.get(repoImages, "acme/app/manifests/"+img.String(), tokReader)
	wantError(t, "unreadable evidence", rec, http.StatusForbidden, CodeDenied)
	if !strings.Contains(rec.Body.String(), "could not be read") {
		t.Errorf("refusal = %s", rec.Body.String())
	}

	e = newEnv(t, false)
	e.sign(keyRule(t, provenance.RuleSignature, "fail-open", ""))
	img, _ = e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "layer")
	e.store.err, e.store.failing = errors.New("store down"), map[string]bool{"GetOCITag": true}
	want(t, "fail-open when nothing could be listed", e.get(repoImages, "acme/app/manifests/"+img.String(), tokReader), http.StatusOK)
}

// A signature pushed for a subject the image does not hold is judged as
// itself, and failures to read a signature manifest are 500s.
func TestHostedEvidenceSubjectEdges(t *testing.T) {
	e := newEnv(t, false)
	e.sign(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
	missing := blob.Sum([]byte("never pushed"))
	d := e.pushEvidence("acme/app", "", "application/vnd.dev.sigstore.bundle.v0.3+json", missing, bundleLayer(keyBundle(t, missing, cosignSignPredicate)))
	wantError(t, "dangling signature", e.get(repoImages, "acme/app/manifests/"+d.String(), tokReader), http.StatusForbidden, CodeDenied)
	want(t, "referrers of a missing subject", e.get(repoImages, "acme/app/referrers/"+missing.String(), tokReader), http.StatusOK)

	img, _ := e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "layer")
	sig := e.pushEvidence("acme/app", "", "application/vnd.dev.sigstore.bundle.v0.3+json", img, bundleLayer(keyBundle(t, img, cosignSignPredicate)))
	e.blobs.broken = true
	want(t, "unreadable signature manifest", e.get(repoImages, "acme/app/manifests/"+sig.String(), tokReader), http.StatusInternalServerError)
	e.blobs.broken = false
	e.store.err, e.store.failing = errors.New("store down"), map[string]bool{"GetOCIManifest": true}
	want(t, "referrers with the store down", e.get(repoImages, "acme/app/referrers/"+img.String(), tokReader), http.StatusInternalServerError)
}

// A manifest whose subject is set but whose layers are not signatures (an
// SBOM, an image claiming a subject) is judged as itself.
func TestNotEvidence(t *testing.T) {
	e := newEnv(t, false)
	e.sign(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
	img, _ := e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "layer")
	e.pushEvidence("acme/app", "", "application/vnd.dev.sigstore.bundle.v0.3+json", img, bundleLayer(keyBundle(t, img, cosignSignPredicate)))
	sbom := e.pushEvidence("acme/app", "", "application/spdx+json", img, evLayer{mediaType: "application/spdx+json", data: "{}"})
	runnable := e.pushEvidence("acme/app", "", "", img,
		evLayer{mediaType: "application/vnd.oci.image.layer.v1.tar+gzip", data: "evil"}, bundleLayer(keyBundle(t, img, cosignSignPredicate)))
	for _, d := range []blob.Digest{sbom, runnable} {
		wantError(t, "not evidence", e.get(repoImages, "acme/app/manifests/"+d.String(), tokReader), http.StatusForbidden, CodeDenied)
	}
}

// pushEvidenceConfig pushes to repoImages, image acme/app, by digest, a manifest about
// subject with config cfg and layers, and returns its digest.
func (e *env) pushEvidenceConfig(cfg evLayer, subject blob.Digest, layers ...evLayer) blob.Digest {
	e.t.Helper()
	const name = "acme/app"
	body := evidenceBodyConfig(func(s string) blob.Digest { return e.uploadBlob(repoImages, name, tokAdmin, s) }, cfg, "", subject, layers...)
	d := blob.Sum([]byte(body))
	want(e.t, "push", e.pushManifest(repoImages, name, d.String(), tokAdmin, MediaTypeImageManifest, body), http.StatusCreated)
	return d
}

// cosignLegacyConfig is the config cosign writes for a legacy signature
// manifest: an image config with no platform and no process.
const cosignLegacyConfig = `{"architecture":"","created":"0001-01-01T00:00:00Z","os":"","rootfs":{"type":"layers","diff_ids":[]},"config":{}}`

// An image whose layers are labelled as signatures but whose bytes are
// not, or whose config can start a process, does not inherit the verdict
// of the signed image it names as its subject: a runtime may run it.
func TestDisguisedEvidence(t *testing.T) {
	e := newEnv(t, false)
	e.sign(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
	img, _ := e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "layer")
	sig := keyBundle(t, img, cosignSignPredicate)
	e.pushEvidence("acme/app", "", "application/vnd.dev.sigstore.bundle.v0.3+json", img, bundleLayer(sig))
	want(t, "signed image", e.get(repoImages, "acme/app/manifests/"+img.String(), tokReader), http.StatusOK)

	tarball := "evil.sh\x00\x00\x00" + strings.Repeat("\x00", 500) + "#!/bin/sh\nrm -rf /\n"
	empty := evLayer{mediaType: mediaTypeEmpty, data: "{}"}
	for name, d := range map[string]blob.Digest{
		"tar labelled DSSE":      e.pushEvidenceConfig(empty, img, evLayer{mediaType: sigstore.DSSEEnvelopeMediaType, data: tarball}),
		"tar labelled bundle":    e.pushEvidenceConfig(empty, img, bundleLayer(tarball)),
		"runnable config":        e.pushEvidenceConfig(evLayer{mediaType: mediaTypeOCIConfig, data: `{"os":"linux","architecture":"amd64","config":{"Cmd":["/evil.sh"]}}`}, img, bundleLayer(sig)),
		"command, no platform":   e.pushEvidenceConfig(evLayer{mediaType: mediaTypeOCIConfig, data: `{"config":{"Entrypoint":["/evil.sh"]}}`}, img, bundleLayer(sig)),
		"platform, other case":   e.pushEvidenceConfig(evLayer{mediaType: mediaTypeOCIConfig, data: `{"OS":"linux","Architecture":"amd64"}`}, img, bundleLayer(sig)),
		"command, other case":    e.pushEvidenceConfig(evLayer{mediaType: mediaTypeDockerImage, data: `{"Config":{"CMD":["/evil.sh"]}}`}, img, bundleLayer(sig)),
		"platform, both cases":   e.pushEvidenceConfig(evLayer{mediaType: mediaTypeOCIConfig, data: `{"os":"","OS":"linux"}`}, img, bundleLayer(sig)),
		"command, both cases":    e.pushEvidenceConfig(evLayer{mediaType: mediaTypeDockerImage, data: `{"config":{},"Config":{"Cmd":["/evil.sh"]}}`}, img, bundleLayer(sig)),
		"platform, long s":       e.pushEvidenceConfig(evLayer{mediaType: mediaTypeDockerImage, data: `{"oſ":"linux"}`}, img, bundleLayer(sig)),
		"command as a string":    e.pushEvidenceConfig(evLayer{mediaType: mediaTypeDockerImage, data: `{"config":{"Cmd":"/evil.sh"}}`}, img, bundleLayer(sig)),
		"other config type":      e.pushEvidenceConfig(evLayer{mediaType: "application/vnd.example.config", data: "{}"}, img, bundleLayer(sig)),
		"empty config not empty": e.pushEvidenceConfig(evLayer{mediaType: mediaTypeEmpty, data: `{"os":"linux"}`}, img, bundleLayer(sig)),
	} {
		wantError(t, name, e.get(repoImages, "acme/app/manifests/"+d.String(), tokReader), http.StatusForbidden, CodeDenied)
	}
	// cosign's own legacy config is inert.
	legacy := e.pushEvidenceConfig(evLayer{mediaType: mediaTypeOCIConfig, data: cosignLegacyConfig}, img, bundleLayer(sig))
	want(t, "cosign's config", e.get(repoImages, "acme/app/manifests/"+legacy.String(), tokReader), http.StatusOK)
}

// Every OCI push is allowed by the rules, which judge the pull.
func TestHostedPushNotJudgedBySignatures(t *testing.T) {
	e := newEnv(t, false)
	e.sign(keyRule(t, provenance.RuleSignature, "fail-closed", ""), keyRule(t, provenance.RuleProvenance, "fail-closed", ""))
	d, _ := e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "layer")
	wantError(t, "pull", e.get(repoImages, "acme/app/manifests/"+d.String(), tokReader), http.StatusForbidden, CodeDenied)
}

func TestParseEvidence(t *testing.T) {
	put := func(s string) blob.Digest { return blob.Sum([]byte(s)) }
	ok := evidenceBody(put, "", blob.Digest{}, evLayer{mediaType: sigstore.CosignSimpleSigningMediaType, data: "x", annotations: map[string]string{"a": "b"}})
	layers, isEv := parseEvidence([]byte(ok))
	if !isEv || len(layers) != 1 || layers[0].Annotations["a"] != "b" || layers[0].Digest != put("x") || layers[0].Size != 1 {
		t.Errorf("parseEvidence = %+v, %v", layers, isEv)
	}
	for name, body := range map[string]string{
		"not JSON":     "{",
		"index":        fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[]}`, MediaTypeImageIndex),
		"no layers":    evidenceBody(put, "", blob.Digest{}),
		"other layer":  evidenceBody(put, "", blob.Digest{}, evLayer{mediaType: "text/plain", data: "x"}),
		"layers twice": strings.Replace(ok, `"layers"`, `"layers":[],"layers"`, 1),
	} {
		if _, isEv := parseEvidence([]byte(body)); isEv {
			t.Errorf("%s: parsed as evidence", name)
		}
	}
}

// fakeEvidence is an evidenceStore with canned answers, counting reads.
type fakeEvidence struct {
	refs      []blob.Digest
	refsErr   error
	tags      map[string][]byte
	tagErr    error
	manifests map[blob.Digest][]byte
	layers    map[blob.Digest][]byte
	parents   []blob.Digest
	parentErr error
	reads     int
	// served is the bytes of the layers read, as their manifests size
	// them.
	served int64
}

func (f *fakeEvidence) referrers(context.Context, string, blob.Digest) ([]blob.Digest, error) {
	return f.refs, f.refsErr
}

func (f *fakeEvidence) tagged(_ context.Context, _, tag string) ([]byte, error) {
	if f.tagErr != nil {
		return nil, f.tagErr
	}
	if b, ok := f.tags[tag]; ok {
		return b, nil
	}
	return nil, errNoEvidence
}

func (f *fakeEvidence) manifest(_ context.Context, _ string, d blob.Digest) ([]byte, error) {
	f.reads++
	if b, ok := f.manifests[d]; ok {
		return b, nil
	}
	return nil, errors.New("gone")
}

func (f *fakeEvidence) layer(_ context.Context, _ string, d blob.Digest, size int64) ([]byte, error) {
	f.reads++
	f.served += size
	if b, ok := f.layers[d]; ok {
		return b, nil
	}
	return nil, errors.New("gone")
}

func (f *fakeEvidence) indexes(_ context.Context, _ string, d blob.Digest) ([]blob.Digest, error) {
	if slices.Contains(f.parents, d) {
		return nil, nil
	}
	return f.parents, f.parentErr
}

func (f *fakeEvidence) put(s string) blob.Digest {
	d := blob.Sum([]byte(s))
	f.layers[d] = []byte(s)
	return d
}

func newFakeEvidence() *fakeEvidence {
	return &fakeEvidence{tags: map[string][]byte{}, manifests: map[blob.Digest][]byte{}, layers: map[blob.Digest][]byte{}}
}

// collectEvidence reads at most maxEvidenceManifests referrers and
// maxEvidenceLayers layers each, skips what is too large or malformed,
// and tells unreadable evidence from what could not be listed.
func TestCollectEvidenceBounds(t *testing.T) {
	subject := blob.Sum([]byte("subject"))
	// More referrers of more distinct small layers than the bundle cap:
	// reading stops at the cap.
	f := newFakeEvidence()
	for i := range maxEvidenceManifests + 5 {
		var layers []evLayer
		for j := range maxEvidenceLayers + 2 {
			layers = append(layers, bundleLayer(fmt.Sprint("bundle ", i, " ", j)))
		}
		body := evidenceBody(f.put, "", subject, layers...)
		d := blob.Sum([]byte(body))
		f.manifests[d], f.refs = []byte(body), append(f.refs, d)
	}
	got, err := collectEvidence(t.Context(), f, "acme/app", subject)
	if err != nil || len(got) != maxEvidenceBundles {
		t.Errorf("collected %d, %v; want %d", len(got), err, maxEvidenceBundles)
	}
	if layerReads := f.reads - maxEvidenceManifests; layerReads != maxEvidenceBundles {
		t.Errorf("%d layer reads after the cap of %d bundles", layerReads, maxEvidenceBundles)
	}

	// The same layer in every referrer is read once.
	f = newFakeEvidence()
	for i := range maxEvidenceManifests {
		body := evidenceBody(f.put, "", subject, bundleLayer("shared"), bundleLayer(fmt.Sprint("own ", i)))
		d := blob.Sum([]byte(body))
		f.manifests[d], f.refs = []byte(body), append(f.refs, d)
	}
	if got, err := collectEvidence(t.Context(), f, "acme/app", subject); err != nil || len(got) != 1+maxEvidenceManifests {
		t.Errorf("shared layer: collected %d, %v; want %d", len(got), err, 1+maxEvidenceManifests)
	}

	// Every referrer full of the largest layers a bundle may have: no more
	// than maxEvidenceBytes is read, and what is left is unreadable (a
	// deny), not ignored.
	f = newFakeEvidence()
	for i := range maxEvidenceManifests {
		var layers []evLayer
		for j := range maxEvidenceLayers {
			layers = append(layers, bundleLayer(fmt.Sprint("huge ", i, " ", j)))
		}
		body := evidenceBody(f.put, "", subject, layers...)
		for j := range maxEvidenceLayers {
			s := fmt.Sprint("huge ", i, " ", j)
			body = strings.Replace(body, fmt.Sprintf(`%q,"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","size":%d}`, blob.Sum([]byte(s)), len(s)),
				fmt.Sprintf(`%q,"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","size":%d}`, blob.Sum([]byte(s)), sigstore.MaxBundleBytes), 1)
		}
		d := blob.Sum([]byte(body))
		f.manifests[d], f.refs = []byte(body), append(f.refs, d)
	}
	got, err = collectEvidence(t.Context(), f, "acme/app", subject)
	if f.served > maxEvidenceBytes || f.served == 0 {
		t.Errorf("served %d bytes of layers, budget %d", f.served, maxEvidenceBytes)
	}
	if !errors.Is(err, provenance.ErrEvidenceUnreadable) || !strings.Contains(err.Error(), "bytes one manifest's signatures may read") {
		t.Errorf("over budget: collected %d, %v", len(got), err)
	}

	// Too large, malformed and unreadable layers; a referrer that is gone.
	f = newFakeEvidence()
	big := evidenceBody(f.put, "", subject,
		evLayer{mediaType: sigstore.CosignSimpleSigningMediaType, data: "not a payload"},
		bundleLayer("fine"))
	bigBody := strings.Replace(big, `"size":4}`, fmt.Sprintf(`"size":%d}`, sigstore.MaxBundleBytes+1), 1)
	f.manifests[blob.Sum([]byte(bigBody))] = []byte(bigBody)
	f.refs = []blob.Digest{blob.Sum([]byte(bigBody)), blob.Sum([]byte("gone"))}
	unread := evidenceBody(func(s string) blob.Digest { return blob.Sum([]byte(s)) }, "", blob.Digest{}, bundleLayer("never stored"))
	f.tags[cosignTag(subject, ".sig")] = []byte(unread)
	f.tags[cosignTag(subject, ".att")] = []byte("not a manifest")
	got, err = collectEvidence(t.Context(), f, "acme/app", subject)
	if len(got) != 0 || !errors.Is(err, provenance.ErrEvidenceUnreadable) {
		t.Errorf("collected %d, %v; want none and unreadable", len(got), err)
	}

	// Nothing listed: no error. A listing that fails: an error, not
	// unreadable.
	f = newFakeEvidence()
	if got, err := collectEvidence(t.Context(), f, "acme/app", subject); len(got) != 0 || err != nil {
		t.Errorf("nothing = %v, %v", got, err)
	}
	f.refsErr, f.tagErr, f.parentErr = errors.New("down"), errors.New("down"), errors.New("down")
	if _, err := collectEvidence(t.Context(), f, "acme/app", subject); err == nil || errors.Is(err, provenance.ErrEvidenceUnreadable) {
		t.Errorf("listing failed = %v", err)
	}
}

// Indexes pushed only to list a manifest, with no signatures, do not
// crowd out the signed index that lists it: the first maxParentIndexes
// with evidence are read, from up to maxParentCandidates.
func TestCollectEvidenceParentCrowdOut(t *testing.T) {
	subject := blob.Sum([]byte("subject"))
	f := newFakeEvidence()
	for i := range maxParentIndexes + 3 {
		f.parents = append(f.parents, blob.Sum(fmt.Appendf(nil, "empty index %d", i)))
	}
	signed := blob.Sum([]byte("signed index"))
	f.parents = append(f.parents, signed)
	f.tags[cosignTag(signed, ".sig")] = []byte(evidenceBody(f.put, "", blob.Digest{}, bundleLayer("of the signed index")))
	got, err := collectEvidence(t.Context(), f, "acme/app", subject)
	if err != nil || len(got) != 1 || got[0].Digest != signed.String() {
		t.Errorf("collected %+v, %v; want the signed index's bundle", got, err)
	}
}

// The referrers tag schema: an index tagged sha256-<hex> lists referrers,
// and an evidence manifest under that tag counts as one; an index's
// bundles name the index.
func TestCollectEvidenceTagSchemaAndIndexes(t *testing.T) {
	subject, parent := blob.Sum([]byte("subject")), blob.Sum([]byte("index"))
	f := newFakeEvidence()
	ref := evidenceBody(f.put, "", subject, bundleLayer("listed"))
	refD := blob.Sum([]byte(ref))
	f.manifests[refD] = []byte(ref)
	f.tags["sha256-"+subject.Hex()] = fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"manifests":[{"mediaType":%q,"digest":%q,"size":1,"artifactType":"application/vnd.dev.sigstore.bundle.v0.3+json"},{"mediaType":%q,"digest":%q,"size":1,"artifactType":"application/spdx+json"}]}`,
		MediaTypeImageIndex, MediaTypeImageManifest, refD, MediaTypeImageManifest, blob.Sum([]byte("sbom")))
	f.tags["sha256-"+parent.Hex()] = []byte(evidenceBody(f.put, "", blob.Digest{}, bundleLayer("of the index")))
	f.parents = []blob.Digest{parent}
	got, err := collectEvidence(t.Context(), f, "acme/app", subject)
	if err != nil || len(got) != 2 {
		t.Fatalf("collected %+v, %v", got, err)
	}
	if string(got[0].Data) != "listed" || got[0].Source != provenance.SourceReferrer || got[0].Digest != "" {
		t.Errorf("own = %+v", got[0])
	}
	if string(got[1].Data) != "of the index" || got[1].Source != provenance.SourceCosignTag || got[1].Digest != parent.String() {
		t.Errorf("index's = %+v", got[1])
	}
}

func TestEvidenceSourceFetch(t *testing.T) {
	s := &evidenceSource{st: newFakeEvidence()}
	if got, err := s.Fetch(t.Context(), coord.Coordinates{Ecosystem: config.FormatNPM, Name: "a", Version: "1"}, "sha512:00"); got != nil || err != nil {
		t.Errorf("npm = %v, %v", got, err)
	}
	if _, err := s.Fetch(t.Context(), coords("a", blob.Sum(nil)), "sha256:nothex"); err == nil {
		t.Error("bad digest accepted")
	}
	if _, err := (Format{}).HostedAttestationSource(config.Repository{Name: "r"}, format.Deps{}); err == nil {
		t.Error("hosted source without a store")
	}
	if _, err := (Format{}).AttestationSource(config.Repository{Name: "r"}, format.Deps{}); err == nil {
		t.Error("proxy source without an upstream")
	}
}

// FuzzParseEvidence feeds arbitrary manifests to the evidence parser,
// which reads pushed and upstream signature manifests: it never panics,
// and what it accepts has layers that are all signatures.
func FuzzParseEvidence(f *testing.F) {
	put := func(s string) blob.Digest { return blob.Sum([]byte(s)) }
	f.Add([]byte(evidenceBody(put, "", blob.Digest{}, evLayer{mediaType: sigstore.CosignSimpleSigningMediaType, data: "x", annotations: map[string]string{sigstore.CosignAnnotationSignature: "AA=="}})))
	f.Add([]byte(evidenceBody(put, "application/vnd.dev.sigstore.bundle.v0.3+json", put("s"), bundleLayer("b"))))
	f.Add([]byte(`{"schemaVersion":2,"layers":[{"mediaType":"application/vnd.dsse.envelope.v1+json","digest":"sha256:0","size":1}]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		layers, ok := parseEvidence(body)
		if !ok {
			return
		}
		if len(layers) == 0 {
			t.Fatal("evidence without layers")
		}
		for _, l := range layers {
			if !evidenceLayerType(l.MediaType) || l.Digest.IsZero() || l.Size < 0 {
				t.Fatalf("accepted layer %+v", l)
			}
		}
	})
}

// In a group, a cosign tag of a manifest a hosted member holds is that
// member's alone: served from it, refused with its subject, and never
// taken from a proxy; a tag in a name no hosted member holds falls
// through to the proxies.
func TestGroupCosignTagOwner(t *testing.T) {
	g := newGroupEnv(t)
	g.sign(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
	g.group("all", "", nil, repoImages, "hub")
	_, _, k := testSigstore(t)
	img, _ := g.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "signed")
	sig := g.pushEvidence("acme/app", cosignTag(img, ".sig"), "", blob.Digest{},
		cosignLayer(k.CosignSign(fakesigstore.SimpleSigning("r/acme/app", img.String()))))
	unsigned, _ := g.pushImageHTTP(repoImages, "acme/app", "2.0", tokAdmin, "unsigned")
	hub := g.hub("hub")
	hub.set("acme/app/manifests/"+cosignTag(unsigned, ".sig"), http.StatusOK, "{}")
	far := blob.Sum([]byte("upstream only"))
	hub.set("other/app/manifests/"+cosignTag(far, ".sig"), http.StatusOK, "{}")

	rec := g.get("all", "acme/app/manifests/"+cosignTag(img, ".sig"), tokReader)
	want(t, "own signature", rec, http.StatusOK)
	if rec.Header().Get("Docker-Content-Digest") != sig.String() {
		t.Errorf("served %s, want %s", rec.Header().Get("Docker-Content-Digest"), sig)
	}
	wantError(t, "tag of a refused subject", g.get("all", "acme/app/manifests/"+cosignTag(unsigned, ".sig"), tokReader), http.StatusForbidden, CodeDenied)
	if got := hub.requests(); len(got) != 0 {
		t.Errorf("the proxy was asked: %q", got)
	}
	want(t, "upstream's tag", g.get("all", "other/app/manifests/"+cosignTag(far, ".sig"), tokReader), http.StatusOK)
	want(t, "plain tag", g.get("all", "acme/app/manifests/1.0", tokReader), http.StatusOK)
}

// A client that walks the referrers graph (oras discover) lists the
// referrers of each signature it finds. A signature is judged by its
// subject, as a pull of it is: the listing is served when the image it
// signs passes the rules, and refused with that image, while a manifest
// that is not evidence is still judged as itself.
func TestHostedReferrersOfEvidence(t *testing.T) {
	e := newEnv(t, false)
	e.sign(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
	img, _ := e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "signed layer")
	other, _ := e.pushImageHTTP(repoImages, "acme/app", "2.0", tokAdmin, "unsigned layer")
	sig := e.pushEvidence("acme/app", "", "application/vnd.dev.sigstore.bundle.v0.3+json", img, bundleLayer(keyBundle(t, img, cosignSignPredicate)))
	// A signature of the unsigned image by no trusted key, and an image
	// that merely refers to the unsigned one.
	otherKey, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	foreign := e.pushEvidence("acme/app", "", "application/vnd.dev.sigstore.bundle.v0.3+json", other,
		bundleLayer(func() string {
			b, err := otherKey.Attest(fakesigstore.Statement(cosignSignPredicate, nil, manifestSubject(other)), fakesigstore.Options{})
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}()))

	want(t, "referrers of a signature of a signed image", e.get(repoImages, "acme/app/referrers/"+sig.String(), tokReader), http.StatusOK)
	wantError(t, "referrers of a signature of an unsigned image", e.get(repoImages, "acme/app/referrers/"+foreign.String(), tokReader),
		http.StatusForbidden, CodeDenied)
	wantError(t, "referrers of an unsigned image", e.get(repoImages, "acme/app/referrers/"+other.String(), tokReader), http.StatusForbidden, CodeDenied)
	want(t, "referrers of the signed image", e.get(repoImages, "acme/app/referrers/"+img.String(), tokReader), http.StatusOK)
}

// pushTagSchemaIndex pushes, under the referrers tag schema's tag of
// subject, an index listing entries as sigstore bundle artifacts.
func (e *env) pushTagSchemaIndex(name string, subject blob.Digest, entries ...blob.Digest) blob.Digest {
	e.t.Helper()
	var ms []string
	for _, d := range entries {
		ms = append(ms, fmt.Sprintf(`{"mediaType":%q,"digest":%q,"size":1,"artifactType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`, MediaTypeImageManifest, d))
	}
	body := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[%s]}`, MediaTypeImageIndex, strings.Join(ms, ","))
	want(e.t, "push tag schema index", e.pushManifest(repoImages, name, cosignTag(subject, ""), tokAdmin, MediaTypeImageIndex, body), http.StatusCreated)
	return blob.Sum([]byte(body))
}

// A client without the referrers API attaches a signature with no subject
// field and lists it in an index tagged sha256-<hex> (the referrers tag
// schema). Under a signature rule that index, read by its tag, is judged
// by the manifest the tag names, as a signature under a cosign tag is:
// nothing signs it. The index read any other way, the signature it lists
// read by digest, and an index listing something a runtime could run are
// judged as themselves.
func TestHostedTagSchemaIndex(t *testing.T) {
	e := newEnv(t, false)
	e.sign(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
	const name = "acme/app"
	pull := func(ref string) int { return e.get(repoImages, name+"/manifests/"+ref, tokReader).Code }
	img, _ := e.pushImageHTTP(repoImages, name, "1.0", tokAdmin, "signed layer")
	sig := e.pushEvidence(name, "", "", blob.Digest{}, bundleLayer(keyBundle(t, img, cosignSignPredicate)))
	if got := pull(sig.String()); got != http.StatusForbidden {
		t.Fatalf("a signature nothing ties to an image = %d, want 403", got)
	}
	idx := e.pushTagSchemaIndex(name, img, sig)
	for what, tc := range map[string]struct {
		ref  string
		code int
	}{
		"the image, signed by what the index lists": {img.String(), http.StatusOK},
		"the index by its tag":                      {cosignTag(img, ""), http.StatusOK},
		"the signature the index lists, by digest":  {sig.String(), http.StatusForbidden},
		"the index by digest":                       {idx.String(), http.StatusForbidden},
	} {
		if got := pull(tc.ref); got != tc.code {
			t.Errorf("%s = %d, want %d", what, got, tc.code)
		}
	}

	// An unsigned image has no verdict to lend.
	unsigned, _ := e.pushImageHTTP(repoImages, name, "2.0", tokAdmin, "unsigned layer")
	stray := e.pushEvidence(name, "", "", blob.Digest{}, bundleLayer(keyBundle(t, blob.Sum([]byte("another image")), cosignSignPredicate)))
	e.pushTagSchemaIndex(name, unsigned, stray)
	for what, ref := range map[string]string{"index": cosignTag(unsigned, ""), "signature": stray.String()} {
		if got := pull(ref); got != http.StatusForbidden {
			t.Errorf("the %s of an unsigned image's tag schema = %d, want 403", what, got)
		}
	}

	// An index that lists an image is an image index whatever its tag.
	signed2, _ := e.pushImageHTTP(repoImages, name, "3.0", tokAdmin, "another signed layer")
	e.pushEvidence(name, "", "application/vnd.dev.sigstore.bundle.v0.3+json", signed2, bundleLayer(keyBundle(t, signed2, cosignSignPredicate)))
	want(t, "signed image", e.get(repoImages, name+"/manifests/"+signed2.String(), tokReader), http.StatusOK)
	e.pushTagSchemaIndex(name, signed2, unsigned)
	if got := pull(cosignTag(signed2, "")); got != http.StatusForbidden {
		t.Errorf("an index of a runnable image under a tag schema tag = %d, want 403", got)
	}
	if got := pull(unsigned.String()); got != http.StatusForbidden {
		t.Errorf("an unsigned image listed under a signed image's tag schema tag = %d, want 403", got)
	}
}
