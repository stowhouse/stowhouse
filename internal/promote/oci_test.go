package promote

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	stowformat "github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/format/oci"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

const (
	bundleType  = "application/vnd.dev.sigstore.bundle.v0.3+json"
	signedBy    = "https://sigstore.dev/cosign/sign/v1"
	emptyConfig = "application/vnd.oci.empty.v1+json"
)

// ociEnv is env with OCI repositories: oci-stage without rules,
// oci-prod enforcing a signature rule that trusts key (its tags v* are
// immutable), oci-gate with the publish gate, and oci-dry enforcing the
// signature rule in dry run.
type ociEnv struct {
	*env
	key *fakesigstore.Key
	// into is the repository the push helpers write to (ociStage unless
	// in changed it), and at when they say they do (t0 unless set).
	into string
	at   time.Time
	// repo builds a repository as newOCIEnv builds its own.
	repo func(name string, dryRun bool, immutable []string, rules ...config.Rule) Repository
}

// in returns e with its push helpers writing to repo at time at.
func (e *ociEnv) in(repo string, at time.Time) *ociEnv {
	c := *e
	c.into, c.at = repo, at
	return &c
}

func newOCIEnv(t *testing.T) *ociEnv {
	t.Helper()
	e := newEnv(t)
	fs, err := fakesigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	rootJSON, err := fs.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	tr, err := sigstore.ParseTrustedRoot(rootJSON)
	if err != nil {
		t.Fatal(err)
	}
	key, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	pem := strings.ReplaceAll(strings.TrimSpace(string(key.PublicKeyPEM())), "\n", "\n            ")
	cfg, err := config.Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: x, format: oci, type: hosted}
policy:
  rules:
    - name: signed
      type: signature
      on_error: fail-closed
      signature:
        keys:
          - |
            ` + pem + `
`))
	if err != nil {
		t.Fatal(err)
	}
	repo := func(name string, dryRun bool, immutable []string, rules ...config.Rule) Repository {
		rc := config.Repository{Name: name, Format: config.FormatOCI, Type: config.TypeHosted,
			Hosted: &config.Hosted{Deployment: config.DeployReadOnly}, OCI: &config.OCISettings{ImmutableTags: immutable}}
		src, err := oci.Format{}.HostedAttestationSource(rc, stowformat.Deps{OCI: e.store, Blobs: e.blobs})
		if err != nil {
			t.Fatal(err)
		}
		eng, err := policy.New(policy.Options{Repo: name, Rules: rules, Store: e.store, DryRun: dryRun,
			Facts: provenance.NewFacts(e.store, e.blobs, tr, src), Now: func() time.Time { return t0.Add(time.Hour) }})
		if err != nil {
			t.Fatal(err)
		}
		return Repository{Config: rc, Policy: eng}
	}
	e.repos["oci-stage"] = repo("oci-stage", false, nil)
	e.repos["oci-stage"].Config.Hosted.Deployment = config.DeployDisableRedeploy
	e.repos["oci-prod"] = repo("oci-prod", false, []string{"v*"}, cfg.Policy.Rules[0])
	e.repos["oci-gate"] = repo("oci-gate", false, nil, testutil.PublishGateRule())
	e.repos["oci-dry"] = repo("oci-dry", true, nil, cfg.Policy.Rules[0])
	return &ociEnv{env: e, key: key, into: ociStage, at: t0, repo: repo}
}

// ociStage is the staging repository every push helper below writes to.
const ociStage = "oci-stage"

// blob stores content and links it under name in the staging repository.
func (e *ociEnv) blob(name, content string) blob.Digest {
	e.t.Helper()
	d := blob.Sum([]byte(content))
	info, err := e.blobs.Put(e.t.Context(), bytes.NewReader([]byte(content)), d)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.store.LinkOCIBlob(e.t.Context(), meta.OCIBlobLink{Repo: e.into, Name: name, Digest: d, CreatedAt: e.at, CreatedBy: "ci",
		Size: int64(len(content)), Pin: info.Pin}); err != nil {
		e.t.Fatal(err)
	}
	return d
}

// manifest stores body as a manifest of name in the staging repository,
// tagged tag unless it is "", as a push does.
func (e *ociEnv) manifest(name, tag string, v any) blob.Digest {
	e.t.Helper()
	body, err := json.Marshal(v)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.put(name, tag, body)
}

// put stores the manifest with bytes body, as manifest does.
func (e *ociEnv) put(name, tag string, body []byte) blob.Digest {
	e.t.Helper()
	m, err := oci.ParseManifest("", body)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.putParsed(name, tag, body, m)
}

// putParsed stores the manifest with bytes body, which parsed as m.
func (e *ociEnv) putParsed(name, tag string, body []byte, m oci.Manifest) blob.Digest {
	e.t.Helper()
	d := blob.Sum(body)
	info, err := e.blobs.Put(e.t.Context(), bytes.NewReader(body), d)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.store.PutOCIManifest(e.t.Context(), meta.OCIManifestPut{
		Manifest: meta.OCIManifest{Repo: e.into, Name: name, Digest: d, MediaType: m.MediaType, ArtifactType: m.ArtifactType,
			Subject: m.Subject, Size: int64(len(body))},
		Refs: m.Refs(), Tag: tag, MoveTag: true, Actor: "ci", Time: e.at, Pin: info.Pin,
	}); err != nil {
		e.t.Fatal(err)
	}
	return d
}

func desc(mediaType string, d blob.Digest, size int) map[string]any {
	return map[string]any{"mediaType": mediaType, "digest": d.String(), "size": size}
}

// image pushes an image of name to the staging repository, tagged tag.
func (e *ociEnv) image(name, tag, layer string) blob.Digest {
	e.t.Helper()
	cfg := `{"os":"linux","architecture":"amd64"}`
	return e.manifest(name, tag, map[string]any{"schemaVersion": 2, "mediaType": oci.MediaTypeImageManifest,
		"config": desc("application/vnd.oci.image.config.v1+json", e.blob(name, cfg), len(cfg)),
		"layers": []any{desc("application/vnd.oci.image.layer.v1.tar", e.blob(name, layer), len(layer))}})
}

// index pushes an index of children to the staging repository, tagged tag.
func (e *ociEnv) index(name, tag string, children ...blob.Digest) blob.Digest {
	e.t.Helper()
	var ms []any
	for _, c := range children {
		ms = append(ms, desc(oci.MediaTypeImageManifest, c, 1))
	}
	return e.manifest(name, tag, map[string]any{"schemaVersion": 2, "mediaType": oci.MediaTypeImageIndex, "manifests": ms})
}

// sign pushes to the staging repository a cosign v3 signature of
// subject by k, as a referrer.
func (e *ociEnv) sign(name string, subject blob.Digest, k *fakesigstore.Key) blob.Digest {
	e.t.Helper()
	return e.manifest(name, "", e.signature(name, subject, k, true))
}

// signature is a cosign v3 signature manifest of subject by k, its layers
// stored: a referrer of subject, or without the subject field what a
// cosign tag points at.
func (e *ociEnv) signature(name string, subject blob.Digest, k *fakesigstore.Key, referrer bool) map[string]any {
	e.t.Helper()
	b, err := k.Attest(fakesigstore.Statement(signedBy, nil, fakesigstore.Subject{Name: "r/" + name, Digest: map[string]string{"sha256": subject.Hex()}}),
		fakesigstore.Options{})
	if err != nil {
		e.t.Fatal(err)
	}
	m := map[string]any{"schemaVersion": 2, "mediaType": oci.MediaTypeImageManifest, "artifactType": bundleType,
		"config": desc(emptyConfig, e.blob(name, "{}"), 2),
		"layers": []any{desc(bundleType, e.blob(name, string(b)), len(b))}}
	if referrer {
		m["subject"] = desc(oci.MediaTypeImageManifest, subject, 1)
	}
	return m
}

// signTag pushes a signature of subject by k under subject's cosign .sig
// tag, as cosign without the referrers API does.
func (e *ociEnv) signTag(name string, subject blob.Digest, k *fakesigstore.Key) blob.Digest {
	e.t.Helper()
	return e.manifest(name, "sha256-"+subject.Hex()+".sig", e.signature(name, subject, k, false))
}

// artifact pushes a referrer of subject that is no evidence (an SBOM):
// reads judge it as itself.
func (e *ociEnv) artifact(name string, subject blob.Digest, content string) blob.Digest {
	e.t.Helper()
	const sbom = "application/spdx+json"
	return e.manifest(name, "", map[string]any{"schemaVersion": 2, "mediaType": oci.MediaTypeImageManifest, "artifactType": sbom,
		"config":  desc(emptyConfig, e.blob(name, "{}"), 2),
		"layers":  []any{desc(sbom, e.blob(name, content), len(content))},
		"subject": desc(oci.MediaTypeImageManifest, subject, 1)})
}

// refusedBySignature reports whether err is a refusal of the manifest at
// c by the signature rule at the promote stage.
func refusedBySignature(err error, c coord.Coordinates) bool {
	var re *RefusedError
	return errors.As(err, &re) && re.Rule == "signed" && re.Stage == StagePromote && re.Coordinates == c
}

// readable reports whether repo's rules allow a read of manifest d of
// acme/app, as the oci handler judges a pull.
func (e *ociEnv) readable(repo string, d blob.Digest) (policy.Result, error) {
	e.t.Helper()
	c := ociCoords("acme/app", d)
	return e.repos[repo].Policy.Evaluate(e.t.Context(), c, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, Published: t0, ArtifactDigest: d.String()}, nil
	}))
}

// An image signed in staging is promoted into a prod repository whose
// signature rule trusts the signing key: the key-signed bundle, which no
// attestation records, reaches the rule from the source, so the image is
// judged with the evidence that comes with it. Prod then holds the image,
// its tag and its signature, and a read of it passes the rule.
func TestPromoteOCISigned(t *testing.T) {
	e := newOCIEnv(t)
	amd := e.image("acme/app", "", "amd64")
	arm := e.image("acme/app", "", "arm64")
	idx := e.index("acme/app", "1.0", amd, arm)
	sig := e.sign("acme/app", idx, e.key)

	if res, err := e.readable("oci-prod", idx); err != nil || !res.Refused() {
		t.Fatalf("prod's rule before the promotion = %+v, %v; want refused", res, err)
	}
	res, err := e.svc.Promote(t.Context(), Caller{Principal: "release"}, Request{From: "oci-stage", To: "oci-prod", Package: "acme/app", Version: "1.0"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Coordinates != ociCoords("acme/app", idx) || res.Promotion.Version != "1.0" || res.Promotion.Actor != "release" {
		t.Errorf("result = %+v", res)
	}
	if n := len(res.Promotion.Files); n != 4+5 {
		t.Errorf("files = %+v, want 4 manifests and 5 blobs", res.Promotion.Files)
	}
	if d, err := e.store.GetOCITag(t.Context(), "oci-prod", "acme/app", "1.0"); err != nil || d != idx {
		t.Errorf("prod tag = %s, %v", d, err)
	}
	// The promotion claims the image name in prod as a push does (ADR 0041,
	// OCI-G2), for the promoting principal, so that prod's groups and
	// proxies treat it as internal and a release of it is refused.
	if c, err := e.store.GetHostedClaim(t.Context(), "oci-prod", "acme/app"); err != nil || c.ClaimedBy != "release" {
		t.Errorf("prod's claim of acme/app = %+v, %v; want one for release", c, err)
	}
	for _, d := range []blob.Digest{idx, amd, arm, sig} {
		m, err := e.store.GetOCIManifest(t.Context(), "oci-prod", "acme/app", d)
		if err != nil || !m.CreatedAt.Equal(t0) || m.CreatedBy != "ci" {
			t.Errorf("prod manifest %s = %+v, %v; want the source's row", d, m, err)
		}
	}
	for _, d := range []blob.Digest{idx, amd, arm} {
		if res, err := e.readable("oci-prod", d); err != nil || res.Refused() {
			t.Errorf("prod's rule on %s after the promotion = %+v, %v; want allowed", d, res, err)
		}
	}
	audit := e.out.String()
	for _, want := range []string{`"action":"promote"`, `"repo":"oci-prod"`, `"repo":"oci-stage"`, "oci:acme/app@" + idx.String()} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit lacks %s:\n%s", want, audit)
		}
	}
}

// An image without a signature, or signed by a key prod does not trust,
// is refused at the promote stage with the rule and the manifest named,
// audited, and prod holds nothing of it. The refusal names the first
// manifest judged, and in dry run nothing is refused.
func TestPromoteOCIRefused(t *testing.T) {
	e := newOCIEnv(t)
	unsigned := e.image("acme/app", "1.1", "unsigned")
	other, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	forged := e.image("acme/app", "1.2", "forged")
	e.sign("acme/app", forged, other)
	for _, tc := range []struct {
		tag    string
		digest blob.Digest
		reason string
	}{
		{"1.1", unsigned, "no signature covers"},
		{"1.2", forged, "no policy key verifies the bundle"},
	} {
		_, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-prod", Package: "acme/app", Version: tc.tag})
		var re *RefusedError
		if !errors.As(err, &re) || re.Rule != "signed" || re.Stage != StagePromote || re.Coordinates != ociCoords("acme/app", tc.digest) ||
			!strings.Contains(re.Reason, tc.reason) {
			t.Errorf("promote %s = %v; want refused by signed at the promote stage: %s", tc.tag, err, tc.reason)
		}
		if _, err := e.store.GetOCIManifest(t.Context(), "oci-prod", "acme/app", tc.digest); !errors.Is(err, meta.ErrNotFound) {
			t.Errorf("a refused promotion of %s wrote it: %v", tc.tag, err)
		}
		if !strings.Contains(e.out.String(), `"action":"promote_refuse"`) {
			t.Errorf("no promote_refuse audited:\n%s", e.out.String())
		}
	}
	res, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-dry", Package: "acme/app", Version: "1.1"})
	if err != nil || len(res.DryRunFindings) != 1 || res.DryRunFindings[0] != "signed" {
		t.Errorf("dry-run promotion = %+v, %v", res, err)
	}
}

// The target's publish stage judges every manifest copied, the signature
// with it, as a push of each would be judged.
func TestPromoteOCIPublishStage(t *testing.T) {
	e := newOCIEnv(t)
	img := e.image("blocked/app", "1.0", "layer")
	sig := e.sign("blocked/app", img, e.key)
	_, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-gate", Package: "blocked/app", Version: "1.0"})
	var re *RefusedError
	if !errors.As(err, &re) || re.Rule != "gate" || re.Stage != StagePublish || re.Coordinates != ociCoords("blocked/app", sig) {
		t.Fatalf("promote = %v; want the signature, copied first, refused by the gate at the publish stage", err)
	}
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-gate", Package: "acme/app", Version: "1.0"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("promote of an image the source lacks = %v", err)
	}
}

// By digest a promotion copies no tag; an immutable tag of the target that
// points elsewhere refuses the promotion, a mutable one moves.
func TestPromoteOCITags(t *testing.T) {
	e := newOCIEnv(t)
	one := e.image("acme/app", "v1", "one")
	e.sign("acme/app", one, e.key)
	res, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-prod", Package: "acme/app", Version: one.String()})
	if err != nil || res.Promotion.Version != one.String() {
		t.Fatalf("promote by digest = %+v, %v", res, err)
	}
	if _, err := e.store.GetOCITag(t.Context(), "oci-prod", "acme/app", "v1"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("a promotion by digest set a tag: %v", err)
	}
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-prod", Package: "acme/app", Version: "v1"}); err != nil {
		t.Fatal(err)
	}
	two := e.image("acme/app", "v1", "two")
	e.sign("acme/app", two, e.key)
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-prod", Package: "acme/app", Version: "v1"}); !errors.Is(err, ErrConflict) ||
		!strings.Contains(err.Error(), "immutable") {
		t.Errorf("promote over an immutable tag = %v", err)
	}
	if d, err := e.store.GetOCITag(t.Context(), "oci-prod", "acme/app", "v1"); err != nil || d != one {
		t.Errorf("prod v1 after the refused promotion = %s, %v", d, err)
	}
	// A tag outside oci.immutable_tags moves.
	retag := func(d blob.Digest) {
		t.Helper()
		m, err := e.store.GetOCIManifest(t.Context(), "oci-stage", "acme/app", d)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.store.PutOCIManifest(t.Context(), meta.OCIManifestPut{Manifest: m, Tag: "latest", MoveTag: true, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	retag(one)
	latest := Request{From: "oci-stage", To: "oci-prod", Package: "acme/app", Version: "latest"}
	if res, err := e.svc.Promote(t.Context(), admin, latest); err != nil || res.Promotion.Replaced {
		t.Fatalf("first latest = %+v, %v", res, err)
	}
	retag(two)
	if res, err := e.svc.Promote(t.Context(), admin, latest); err != nil || !res.Promotion.Replaced {
		t.Fatalf("moving latest = %+v, %v", res, err)
	}
	if d, err := e.store.GetOCITag(t.Context(), "oci-prod", "acme/app", "latest"); err != nil || d != two {
		t.Errorf("prod latest = %s, %v; want %s", d, err, two)
	}
}

// Requests OCI promotion cannot carry out are refused before anything is
// judged: a move, a cosign tag, a name or reference OCI does not allow, a
// tag the source lacks; a caller without the rights learns nothing.
func TestPromoteOCIInvalid(t *testing.T) {
	e := newOCIEnv(t)
	img := e.image("acme/app", "1.0", "layer")
	for _, tc := range []struct {
		req  Request
		want error
	}{
		{Request{From: "oci-stage", To: "oci-prod", Package: "acme/app", Version: "1.0", Move: true}, ErrInvalid},
		{Request{From: "oci-stage", To: "oci-prod", Package: "acme/app", Version: "sha256-" + img.Hex() + ".sig"}, ErrInvalid},
		{Request{From: "oci-stage", To: "oci-prod", Package: "Acme/App", Version: "1.0"}, ErrInvalid},
		{Request{From: "oci-stage", To: "oci-prod", Package: "acme/app", Version: "sha512:" + strings.Repeat("0", 128)}, ErrInvalid},
		{Request{From: "oci-stage", To: "oci-prod", Package: "acme/app", Version: "no tag!"}, ErrInvalid},
		{Request{From: "oci-stage", To: "oci-prod", Package: "acme/app", Version: "2.0"}, ErrNotFound},
		{Request{From: "oci-stage", To: "prod", Package: "acme/app", Version: "1.0"}, ErrInvalid},
	} {
		if _, err := e.svc.Promote(t.Context(), admin, tc.req); !errors.Is(err, tc.want) {
			t.Errorf("promote %+v = %v, want %v", tc.req, err, tc.want)
		}
	}
	denied := Caller{Principal: "ci", Authorize: func(repo string, action auth.Action, path string) error {
		if repo == "oci-prod" && action == auth.ActionWrite {
			return &auth.DeniedError{Principal: "ci", Repo: repo, Action: action, Path: path}
		}
		return nil
	}}
	var de *auth.DeniedError
	if _, err := e.svc.Promote(t.Context(), denied, Request{From: "oci-stage", To: "oci-prod", Package: "acme/app", Version: "1.0"}); !errors.As(err, &de) {
		t.Errorf("promote without write on the target = %v", err)
	}
}

// A manifest stored before the parser refused members in another case
// (oci.ParseManifest) is not promoted, as one no push would store: the
// request is invalid, not a server error.
func TestPromoteOCIRefusedSpelling(t *testing.T) {
	e := newOCIEnv(t)
	cfg := e.blob("acme/app", "{}")
	body := `{"schemaVersion":2,"mediaType":"` + oci.MediaTypeImageManifest + `","config":{"mediaType":"c","digest":"` + cfg.String() + `","size":2}`
	m, err := oci.ParseManifest("", []byte(body+"}"))
	if err != nil {
		t.Fatal(err)
	}
	e.putParsed("acme/app", "1.0", []byte(body+`,"Layers":[]}`), m)
	_, err = e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-prod", Package: "acme/app", Version: "1.0"})
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), `"Layers"`) {
		t.Errorf("promote = %v, want ErrInvalid naming the member", err)
	}
}

// What is attached to a manifest that came with a referrer is copied too:
// an index that is a referrer brings its children, and the signature and
// the cosign tag of such a child come with it (it would otherwise pass
// the target's rules on evidence the target never holds).
func TestPromoteOCIReferrerChildren(t *testing.T) {
	e := newOCIEnv(t)
	const name = "acme/app"
	img := e.image(name, "1.0", "layer")
	child := e.artifact(name, blob.Digest{1}, "sbom of one platform")
	set := e.manifest(name, "", map[string]any{"schemaVersion": 2, "mediaType": oci.MediaTypeImageIndex,
		"manifests": []any{desc(oci.MediaTypeImageManifest, child, 1)}, "subject": desc(oci.MediaTypeImageManifest, img, 1)})
	childSig := e.sign(name, child, e.key)
	childTagged := e.signTag(name, child, e.key)
	cl, err := oci.PromotionClosure(t.Context(), e.store, e.blobs, ociStage, "oci-prod", name, img)
	if err != nil {
		t.Fatal(err)
	}
	held := map[blob.Digest]bool{}
	for _, m := range cl.Manifests {
		held[m.Manifest.Digest] = true
	}
	for what, d := range map[string]blob.Digest{"the referrer index": set, "its child": child, "the child's signature": childSig, "the child's tagged signature": childTagged} {
		if !held[d] {
			t.Errorf("the closure lacks %s (%s)", what, d)
		}
	}
	if len(cl.Tags) != 1 || cl.Tags[0].Digest != childTagged {
		t.Errorf("tags = %+v, want the child's .sig tag", cl.Tags)
	}
}

// A promotion is judged on the evidence the target will hold, not on what
// the source can list: a signature the closure does not reach (beyond the
// referrer hops it follows) does not let the manifest it signs through,
// because the target would then refuse every pull of it.
func TestPromoteOCIEvidenceNotCopied(t *testing.T) {
	e := newOCIEnv(t)
	const name = "acme/app"
	img := e.image(name, "1.0", "layer")
	e.sign(name, img, e.key)
	last := img
	for i := range meta.MaxOCISubjectDepth {
		last = e.artifact(name, last, "sbom "+string(rune('a'+i)))
		if i < meta.MaxOCISubjectDepth-1 {
			e.sign(name, last, e.key)
		}
	}
	// The signature of the last artifact is one hop further than the
	// closure follows.
	beyond := e.sign(name, last, e.key)
	_, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-prod", Package: name, Version: "1.0"})
	if !refusedBySignature(err, ociCoords(name, last)) {
		t.Fatalf("promote = %v; want the artifact whose signature is not copied refused", err)
	}
	if _, err := e.store.GetOCIManifest(t.Context(), "oci-prod", name, beyond); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the signature beyond the hop limit was copied: %v", err)
	}
}

// Evidence promoted without the manifest it is about is judged as itself,
// as the target's reads will judge it: nothing stands in for its subject's
// verdict, so the promote stage is not skipped for it.
func TestPromoteOCIEvidenceAlone(t *testing.T) {
	e := newOCIEnv(t)
	const name = "acme/app"
	img := e.image(name, "1.0", "layer")
	sig := e.sign(name, img, e.key)
	_, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-prod", Package: name, Version: sig.String()})
	if !refusedBySignature(err, ociCoords(name, sig)) {
		t.Fatalf("promote of a signature alone = %v; want it judged as itself and refused", err)
	}
	if _, err := e.store.GetOCIManifest(t.Context(), "oci-prod", name, sig); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the refused signature was copied: %v", err)
	}
}

// A signature the target holds does not approve a promotion that replaces
// it: the cosign tag moves to the source's signature, so the promotion is
// judged on that one, and prod keeps its working image.
func TestPromoteOCIReplacedSignature(t *testing.T) {
	e := newOCIEnv(t)
	const name = "acme/app"
	other, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	prod := e.in("oci-prod", t0)
	img := prod.image(name, "", "layer")
	trusted := prod.signTag(name, img, e.key)
	if res, err := e.readable("oci-prod", img); err != nil || res.Refused() {
		t.Fatalf("prod's image before the promotion = %+v, %v; want allowed", res, err)
	}
	if d := e.image(name, "", "layer"); d != img {
		t.Fatalf("staging's image is %s, prod's %s", d, img)
	}
	e.signTag(name, img, other)
	_, err = e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-prod", Package: name, Version: img.String()})
	if !refusedBySignature(err, ociCoords(name, img)) {
		t.Fatalf("promote = %v; want refused: the signature it brings replaces the trusted one", err)
	}
	if d, err := e.store.GetOCITag(t.Context(), "oci-prod", name, "sha256-"+img.Hex()+".sig"); err != nil || d != trusted {
		t.Errorf("prod's .sig tag = %s, %v; want the trusted signature kept", d, err)
	}
	if res, err := e.readable("oci-prod", img); err != nil || res.Refused() {
		t.Errorf("prod's image after the refused promotion = %+v, %v; want still allowed", res, err)
	}
}

// The target's evidence reader reads the first referrers of a manifest
// only. A promotion is judged within the same bound on the referrers the
// target will list, so a signature that would arrive behind others the
// reader stops at does not approve an image no pull could then verify.
func TestPromoteOCIEvidenceBounds(t *testing.T) {
	e := newOCIEnv(t)
	const name = "acme/app"
	img := e.image(name, "1.0", "layer")
	// A signature whose digest sorts in the upper half, and in prod
	// sixteen referrers that are no signature sorting before it.
	var sig blob.Digest
	for sig[0] < 0x80 {
		body, err := json.Marshal(e.signature(name, img, e.key, true))
		if err != nil {
			t.Fatal(err)
		}
		if sig = blob.Sum(body); sig[0] >= 0x80 {
			e.put(name, "", body)
		}
	}
	prod := e.in("oci-prod", t0)
	for n, i := 0, 0; n < 16; i++ {
		junk := "not a bundle " + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676))
		body, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": oci.MediaTypeImageManifest, "artifactType": bundleType,
			"config":  desc(emptyConfig, prod.blob(name, "{}"), 2),
			"layers":  []any{desc(bundleType, prod.blob(name, junk), len(junk))},
			"subject": desc(oci.MediaTypeImageManifest, img, 1)})
		if err != nil {
			t.Fatal(err)
		}
		if d := blob.Sum(body); d[0] < 0x80 {
			prod.put(name, "", body)
			n++
		}
	}
	_, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-prod", Package: name, Version: "1.0"})
	if !refusedBySignature(err, ociCoords(name, img)) {
		t.Fatalf("promote = %v; want refused: prod's reader would not reach the signature", err)
	}
}

// A manifest the target holds already keeps the target's row, so the
// promotion judges its age by that row, as the target's reads do, and not
// by an older copy in the source.
func TestPromoteOCITargetAge(t *testing.T) {
	e := newOCIEnv(t)
	const name = "acme/app"
	e.repos["oci-aged"] = e.repo("oci-aged", false, nil,
		config.Rule{Name: "settled", Type: config.RuleMinAge, MinAge: config.Duration(30 * time.Minute), OnError: config.FailClosed})
	img := e.image(name, "1.0", "layer") // at t0, an hour before the engine's now
	fresh := e.image(name, "2.0", "fresh")
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-aged", Package: name, Version: "2.0"}); err != nil {
		t.Fatalf("promote of an image old enough = %v", err)
	}
	if res, err := e.readable("oci-aged", fresh); err != nil || res.Refused() {
		t.Errorf("the promoted image in the target = %+v, %v; want allowed", res, err)
	}
	if d := e.in("oci-aged", t0.Add(50*time.Minute)).image(name, "", "layer"); d != img {
		t.Fatalf("the target's image is %s, staging's %s", d, img)
	}
	_, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-aged", Package: name, Version: "1.0"})
	var re *RefusedError
	if !errors.As(err, &re) || re.Rule != "settled" || re.Stage != StagePromote || re.Coordinates != ociCoords(name, img) {
		t.Fatalf("promote = %v; want refused by the age of the target's own row (%s)", err, fresh)
	}
}

// A promotion is charged to the target's quotas as a push is: the image's
// namespace has its own limit (quota.namespaces), and a blob whose link
// the source wrote without a size is measured first.
func TestPromoteOCIQuotas(t *testing.T) {
	e := newOCIEnv(t)
	const name = "acme/app"
	img := e.image(name, "1.0", "a layer of some bytes")
	unsized := []byte("a blob linked without its size")
	d := blob.Sum(unsized)
	info, err := e.blobs.Put(t.Context(), bytes.NewReader(unsized), d)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.LinkOCIBlob(t.Context(), meta.OCIBlobLink{Repo: ociStage, Name: name, Digest: d, CreatedAt: t0, CreatedBy: "ci", Pin: info.Pin}); err != nil {
		t.Fatal(err)
	}
	withBlob := e.manifest(name, "2.0", map[string]any{"schemaVersion": 2, "mediaType": oci.MediaTypeImageManifest,
		"config": desc("application/vnd.oci.image.config.v1+json", e.blob(name, `{"os":"linux"}`), 14),
		"layers": []any{desc("application/vnd.oci.image.layer.v1.tar", d, len(unsized))}})
	cl, err := oci.PromotionClosure(t.Context(), e.store, e.blobs, ociStage, "oci-ns", name, withBlob)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range cl.Links {
		if l.Digest == d && l.Size != int64(len(unsized)) {
			t.Errorf("the unsized link is promoted with size %d, want the blob's %d", l.Size, len(unsized))
		}
	}

	ns := e.repo("oci-ns", false, nil)
	ns.Config.Quota = &config.RepositoryQuota{Namespaces: map[string]int64{"acme": 10}}
	e.repos["oci-ns"] = ns
	_, err = e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-ns", Package: name, Version: "1.0"})
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "acme") {
		t.Fatalf("promote over the namespace's quota = %v; want a conflict naming the namespace", err)
	}
	if _, err := e.store.GetOCIManifest(t.Context(), "oci-ns", name, img); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("a promotion over the namespace's quota wrote the image: %v", err)
	}
	ns.Config.Quota.Namespaces["acme"] = 1 << 20
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-ns", Package: name, Version: "1.0"}); err != nil {
		t.Fatalf("promote within the namespace's quota = %v", err)
	}
}

// A promotion counts as a use of what it copies in the target: an old
// image promoted by digest, which no tag keeps, is not unused since its
// push to the source as far as the target's retention can tell.
func TestPromoteOCIUse(t *testing.T) {
	e := newOCIEnv(t)
	const name = "acme/app"
	img := e.image(name, "1.0", "layer")
	sig := e.sign(name, img, e.key)
	res, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-prod", Package: name, Version: img.String()})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []blob.Digest{img, sig} {
		at, err := e.store.GetAccess(t.Context(), "oci-prod", name, meta.OCIDigestVersion(d))
		if err != nil || !at.Equal(res.Promotion.Time) || !at.After(t0) {
			t.Errorf("last use of %s in prod = %s, %v; want the promotion's time %s", d, at, err, res.Promotion.Time)
		}
	}
	if m, err := e.store.GetOCIManifest(t.Context(), "oci-prod", name, img); err != nil || !m.CreatedAt.Equal(t0) {
		t.Errorf("prod's manifest = %+v, %v; want the source's age kept", m, err)
	}
}

// A referrers tag schema index that only lists referrers the promotion
// copies anyway is left behind with its tag (the target lists them
// through the referrers API, and nothing signs the index); one that lists
// anything else is copied.
func TestPromoteOCIFallbackIndex(t *testing.T) {
	e := newOCIEnv(t)
	const name = "acme/app"
	img := e.image(name, "1.0", "layer")
	sig := e.sign(name, img, e.key)
	fallback := "sha256-" + img.Hex()
	listing := func(ds ...blob.Digest) blob.Digest {
		var ms []any
		for _, d := range ds {
			m := desc(oci.MediaTypeImageManifest, d, 1)
			m["artifactType"] = bundleType
			ms = append(ms, m)
		}
		return e.manifest(name, fallback, map[string]any{"schemaVersion": 2, "mediaType": oci.MediaTypeImageIndex, "manifests": ms})
	}
	idx := listing(sig)
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-prod", Package: name, Version: "1.0"}); err != nil {
		t.Fatalf("promote of an image with a referrers tag index = %v", err)
	}
	if _, err := e.store.GetOCITag(t.Context(), "oci-prod", name, fallback); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the redundant referrers tag was copied: %v", err)
	}
	if _, err := e.store.GetOCIManifest(t.Context(), "oci-prod", name, idx); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the redundant referrers index was copied: %v", err)
	}
	if res, err := e.readable("oci-prod", img); err != nil || res.Refused() {
		t.Errorf("prod's image = %+v, %v; want allowed on the signature the referrers API lists", res, err)
	}
	// An index naming a signature that is no referrer by its subject field
	// is the only way to it: it is copied, tag and all.
	untied := e.manifest(name, "", e.signature(name, img, e.key, false))
	idx = listing(sig, untied)
	cl, err := oci.PromotionClosure(t.Context(), e.store, e.blobs, ociStage, "oci-prod", name, img)
	if err != nil {
		t.Fatal(err)
	}
	held := map[blob.Digest]bool{}
	for _, m := range cl.Manifests {
		held[m.Manifest.Digest] = true
	}
	if !held[idx] || !held[untied] || len(cl.Tags) != 1 || cl.Tags[0].Tag != fallback {
		t.Errorf("closure = %v with tags %+v; want the index, the signature it alone lists and its tag", held, cl.Tags)
	}
	// Nothing signs the index or the signature it lists: both are judged
	// by the image the tag names, as the target's reads judge them, so an
	// enforcing target takes them.
	for _, m := range cl.Manifests {
		if d := m.Manifest.Digest; (d == idx || d == untied || d == sig) && m.Judged {
			t.Errorf("manifest %s of the tag schema is judged as itself", d)
		}
	}
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-prod", Package: name, Version: "1.0"}); err != nil {
		t.Fatalf("promote of an image whose tag schema index lists a signature without a subject = %v", err)
	}
	if d, err := e.store.GetOCITag(t.Context(), "oci-prod", name, fallback); err != nil || d != idx {
		t.Errorf("prod's referrers tag = %s, %v; want the index %s", d, err, idx)
	}
	if _, err := e.store.GetOCIManifest(t.Context(), "oci-prod", name, untied); err != nil {
		t.Errorf("prod does not hold the signature the index lists: %v", err)
	}
}

// An index under the tag schema's tag that lists something a runtime
// could run is an image index: it and what it lists are judged as
// themselves, and an enforcing target refuses the promotion.
func TestPromoteOCIFallbackIndexOfImages(t *testing.T) {
	e := newOCIEnv(t)
	const name = "acme/app"
	img := e.image(name, "1.0", "layer")
	e.sign(name, img, e.key)
	unsigned := e.image(name, "", "another layer")
	e.manifest(name, "sha256-"+img.Hex(), map[string]any{"schemaVersion": 2, "mediaType": oci.MediaTypeImageIndex,
		"manifests": []any{desc(oci.MediaTypeImageManifest, unsigned, 1)}})
	_, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-prod", Package: name, Version: "1.0"})
	if !refusedBySignature(err, ociCoords(name, unsigned)) {
		t.Fatalf("promote = %v; want refused for the unsigned image the index lists", err)
	}
}

// The judgement and the copy are two steps. What the judgement read from
// the target is checked again in the copy's transaction: a referrer or a
// cosign tag written to the target in between, or a manifest deleted
// from it and pushed again, is a 409 that names the target, nothing is
// written, and the promotion passes when it is tried again.
func TestPromoteOCITargetChanged(t *testing.T) {
	const name = "acme/app"
	other, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	for what, tc := range map[string]struct {
		to     string
		before func(e *ociEnv, img blob.Digest)
		change func(e *ociEnv, img blob.Digest)
		// again is the outcome of the same promotion tried again.
		again func(err error, img blob.Digest) bool
	}{
		"a referrer pushed": {
			to:     "oci-prod",
			change: func(e *ociEnv, img blob.Digest) { e.in("oci-prod", t0).artifact(name, img, "an sbom") },
			again:  func(err error, _ blob.Digest) bool { return err == nil },
		},
		"a cosign tag set": {
			to:     "oci-prod",
			change: func(e *ociEnv, img blob.Digest) { e.in("oci-prod", t0).signTag(name, img, other) },
			again:  func(err error, _ blob.Digest) bool { return err == nil },
		},
		"a manifest deleted and pushed again": {
			to: "oci-aged",
			// Held since t0, the image is old enough for the target's
			// min-age rule; pushed again ten minutes ago, it is not.
			before: func(e *ociEnv, _ blob.Digest) { e.in("oci-aged", t0).image(name, "", "layer") },
			change: func(e *ociEnv, img blob.Digest) {
				if _, err := e.store.DeleteOCIManifest(e.t.Context(), meta.OCIManifestDelete{Repo: "oci-aged", Name: name, Digest: img}); err != nil {
					e.t.Fatal(err)
				}
				e.in("oci-aged", t0.Add(50*time.Minute)).image(name, "", "layer")
			},
			again: func(err error, img blob.Digest) bool {
				var re *RefusedError
				return errors.As(err, &re) && re.Rule == "settled" && re.Coordinates == ociCoords(name, img)
			},
		},
	} {
		t.Run(what, func(t *testing.T) {
			e := newOCIEnv(t)
			e.repos["oci-aged"] = e.repo("oci-aged", false, nil,
				config.Rule{Name: "settled", Type: config.RuleMinAge, MinAge: config.Duration(30 * time.Minute), OnError: config.FailClosed})
			img := e.image(name, "1.0", "layer")
			e.sign(name, img, e.key)
			if tc.before != nil {
				tc.before(e, img)
			}
			req := Request{From: "oci-stage", To: tc.to, Package: name, Version: "1.0"}
			e.store.beforePromoteOCI = func() { tc.change(e, img) }
			_, err := e.svc.Promote(t.Context(), admin, req)
			if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "in repository "+tc.to+" changed during the promotion; retry") {
				t.Fatalf("promote into a target that changed after it was judged = %v; want a conflict naming %s", err, tc.to)
			}
			if _, err := e.store.GetOCITag(t.Context(), tc.to, name, "1.0"); !errors.Is(err, meta.ErrNotFound) {
				t.Errorf("the refused promotion set the tag: %v", err)
			}
			if _, err := e.svc.Promote(t.Context(), admin, req); !tc.again(err, img) {
				t.Errorf("the promotion tried again = %v", err)
			}
		})
	}
}

// Evidence the target lists and no longer holds when it is read is the
// target's change: the 409 names the target, not the source.
func TestPromoteOCITargetEvidenceGone(t *testing.T) {
	e := newOCIEnv(t)
	const name = "acme/svc"
	img := e.image(name, "1.0", "layer")
	e.sign(name, img, e.key)
	// Prod holds a legacy signature of the image, which a delete removes
	// while the promotion reads it.
	legacy := e.in("oci-prod", t0).signTag(name, img, e.key)
	e.store.goneManifest = func(repo string, d blob.Digest) bool { return repo == "oci-prod" && d == legacy }
	_, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-prod", Package: name, Version: "1.0"})
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "in repository oci-prod changed") || strings.Contains(err.Error(), "oci-stage") {
		t.Fatalf("promote while the target's evidence goes = %v; want a conflict naming oci-prod", err)
	}
}

// A promotion the process has no room for (the manifest bytes all
// promotions in flight may hold together) is a conflict to try again, not
// an invalid request.
func TestPromoteOCIBusy(t *testing.T) {
	e := newOCIEnv(t)
	const name = "acme/app"
	img := e.image(name, "1.0", "layer")
	e.store.manifestErr = fmt.Errorf("manifest %s: %w", img, oci.ErrPromotionsBusy)
	_, err := e.svc.Promote(t.Context(), admin, Request{From: "oci-stage", To: "oci-prod", Package: name, Version: img.String()})
	if !errors.Is(err, ErrConflict) || errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "retry") {
		t.Fatalf("promote with the promotions' budget spent = %v; want a conflict to retry", err)
	}
}
