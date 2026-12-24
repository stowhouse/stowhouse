package bundle

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// denyDigestType is a publish-stage rule type denying the one manifest
// digest in deniedDigest.
const denyDigestType = "test-deny-digest"

var (
	registerDenyDigest sync.Once
	deniedDigest       string
)

type denyDigest struct{}

func (denyDigest) Evaluate(_ context.Context, in *policy.Input) (policy.Outcome, error) {
	if in.Coordinates.Version == deniedDigest {
		return policy.Outcome{Verdict: policy.Deny, Reason: "denied for the test"}, nil
	}
	return policy.Outcome{Verdict: policy.Allow, Reason: "fine"}, nil
}

func (denyDigest) StateToken(context.Context, coord.Coordinates) (string, error) { return "", nil }

// TestImportReferrerOfRefusedManifest: a referrer whose subject the
// target refused is refused with it, as are the index listing it and the
// tag naming the index.
func TestImportReferrerOfRefusedManifest(t *testing.T) {
	registerDenyDigest.Do(func() {
		policy.RegisterRule(denyDigestType, policy.RuleType{
			New:    func(config.Rule, policy.RuleDeps) (policy.Rule, error) { return denyDigest{}, nil },
			Stages: []policy.Stage{policy.StagePublish},
		})
	})
	s := importableSource(t)
	b := fullExport(s)
	manifest := blob.Sum([]byte("manifest-body"))
	deniedDigest = manifest.String()
	tg := newTarget(t, importConfig(t, nil, nil))
	opts := tg.opts(s.pub)
	opts.OnConflict = ConflictSkip
	opts.Engines = func(_ *config.Config, repo config.Repository) (*policy.Engine, error) {
		return policy.New(policy.Options{Repo: repo.Name, Store: tg.store,
			Rules: []config.Rule{{Name: "deny-one", Type: denyDigestType, OnError: config.FailClosed}}})
	}
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatal(err)
	}
	if c := rep.Counts[record.KindOCIManifest]; c.Refused != 3 {
		t.Errorf("manifests %+v: want the manifest, its index and its referrer refused", c)
	}
	if _, err := tg.store.GetOCIManifest(t.Context(), "images", "app", blob.Sum([]byte("referrer-body"))); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the referrer of a refused manifest = %v", err)
	}
}

// TestImportConflictRefusesDependents: under skip, a version the target
// keeps as its own is not retagged by the bundle's dist-tag, which meant
// the bundle's bytes.
func TestImportConflictRefusesDependents(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, nil, nil))
	content := "the target's own 2.0.0"
	info, err := tg.blobs.Put(t.Context(), strings.NewReader(content), blob.Sum([]byte(content)))
	if err != nil {
		t.Fatal(err)
	}
	f := newSource(t).file("pkg/-/pkg-2.0.0.tgz", content)
	f.Pin = info.Pin
	if _, err := tg.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "npm-internal", Name: "pkg",
		Version: &meta.HostedVersion{Version: "2.0.0", Metadata: []byte(`{}`)}, Files: []meta.HostedFile{f}, Actor: "bob", Time: t0}); err != nil {
		t.Fatal(err)
	}
	opts := tg.opts(s.pub)
	opts.OnConflict, opts.SkipPublishPolicy = ConflictSkip, true
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatal(err)
	}
	tags, _ := tg.store.GetHostedDistTags(t.Context(), "npm-internal", "pkg")
	if tags["latest"] == "2.0.0" {
		t.Errorf("dist-tags %v: latest moved to the target's own 2.0.0", tags)
	}
	if rep.Counts[record.KindHostedDistTag].Refused == 0 {
		t.Errorf("dist-tags %+v", rep.Counts[record.KindHostedDistTag])
	}
}

// TestImportClearsAttestationVerification: the source's verification
// result is not carried as the target's.
func TestImportClearsAttestationVerification(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, nil, nil))
	opts := tg.opts(s.pub)
	opts.SkipPublishPolicy = true
	if _, err := tg.importBytes(b, opts); err != nil {
		t.Fatal(err)
	}
	as, err := tg.store.ListAttestations(t.Context(), coord.Coordinates{Ecosystem: "npm", Name: "pkg", Version: "1.0.0"})
	if err != nil || len(as) == 0 {
		t.Fatalf("attestations = %v, %v", as, err)
	}
	for _, a := range as {
		if a.Verified || a.TrustedRootID != "" || !a.VerifiedAt.IsZero() || len(a.Result) > 0 && string(a.Result) != "{}" {
			t.Errorf("imported attestation keeps the source's verification: %+v", a)
		}
	}
}
