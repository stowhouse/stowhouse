package meta

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// ociImage is an image of "app" in repository "staging" for the OCI
// promotion tests: an index over one platform manifest (a config and a
// layer), a referrer of the index, a legacy cosign signature tagged after
// the index, and the tag "1.0" on the index.
type ociImage struct {
	cfg, layer, sigLayer      blob.Digest
	platform, index, referrer OCIManifest
	legacy                    OCIManifest
	legacyTag                 string
	name                      string
}

func pushOCIImage(t *testing.T, s Store, seed string) ociImage {
	t.Helper()
	return pushOCIImageNamed(t, s, "app", seed)
}

// pushOCIImageNamed is pushOCIImage for image name.
func pushOCIImageNamed(t *testing.T, s Store, name, seed string) ociImage {
	t.Helper()
	ctx := context.Background()
	const repo = "staging"
	var img ociImage
	img.name = name
	img.cfg = ociLink(t, s, repo, name, seed+" config")
	img.layer = ociLink(t, s, repo, name, seed+" layer")
	img.sigLayer = ociLink(t, s, repo, name, seed+" signature")
	put := func(m OCIManifest, tag string, refs ...OCIRef) OCIManifest {
		t.Helper()
		m.Repo = repo
		if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: m, Refs: refs, Tag: tag, MoveTag: true, Actor: "ci", Time: t0}); err != nil {
			t.Fatalf("put %s: %v", m.Digest, err)
		}
		got, err := s.GetOCIManifest(ctx, repo, name, m.Digest)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	img.platform = put(ociManifest(name, seed+" platform"), "", OCIRef{OCIRefBlob, img.cfg}, OCIRef{OCIRefBlob, img.layer})
	idx := ociManifest(name, seed+" index")
	idx.MediaType = "application/vnd.oci.image.index.v1+json"
	img.index = put(idx, "1.0", OCIRef{OCIRefManifest, img.platform.Digest})
	ref := ociManifest(name, seed+" referrer")
	ref.Subject, ref.ArtifactType = img.index.Digest, "application/vnd.dev.sigstore.bundle.v0.3+json"
	img.referrer = put(ref, "", OCIRef{OCIRefBlob, img.cfg}, OCIRef{OCIRefBlob, img.sigLayer})
	img.legacyTag = "sha256-" + img.index.Digest.Hex() + ".sig"
	img.legacy = put(ociManifest(name, seed+" legacy"), img.legacyTag, OCIRef{OCIRefBlob, img.cfg}, OCIRef{OCIRefBlob, img.sigLayer})
	return img
}

// promotion is the OCIPromotion of img from staging to prod, its tag
// moving.
func (img ociImage) promotion(t *testing.T, s Store) OCIPromotion {
	t.Helper()
	ctx := context.Background()
	var links []OCIBlobLink
	for _, d := range []blob.Digest{img.cfg, img.layer, img.sigLayer} {
		l, err := s.GetOCIBlobLink(ctx, "staging", img.name, d)
		if err != nil {
			t.Fatal(err)
		}
		links = append(links, l)
	}
	return OCIPromotion{From: "staging", To: "prod", Name: img.name, Version: "1.0",
		Manifests: []OCIPromotedManifest{
			{Manifest: img.referrer, Refs: []OCIRef{{OCIRefBlob, img.cfg}, {OCIRefBlob, img.sigLayer}}},
			{Manifest: img.legacy, Refs: []OCIRef{{OCIRefBlob, img.sigLayer}, {OCIRefBlob, img.cfg}}},
			{Manifest: img.platform, Refs: []OCIRef{{OCIRefBlob, img.cfg}, {OCIRefBlob, img.layer}}},
			{Manifest: img.index, Refs: []OCIRef{{OCIRefManifest, img.platform.Digest}}},
		},
		Links: links,
		Tags:  []OCIPromotedTag{{Tag: img.legacyTag, Digest: img.legacy.Digest, MoveTag: true}, {Tag: "1.0", Digest: img.index.Digest, MoveTag: true}},
		Actor: "promoter", Time: t0.Add(time.Hour),
	}
}

func testPromotionOCI(t *testing.T, s Store) {
	ctx := context.Background()
	img := pushOCIImage(t, s, "one")
	p := img.promotion(t, s)
	res, err := s.PromoteOCI(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if res.Created != 4 || len(res.Moved) != 0 || res.Promotion.ID == 0 || res.Promotion.Replaced || res.Promotion.Move {
		t.Errorf("result = %+v", res)
	}
	if got := len(res.Promotion.Files); got != 7 {
		t.Errorf("logged files = %v, want 4 manifests and 3 blobs", res.Promotion.Files)
	}
	for _, f := range res.Promotion.Files {
		if !strings.HasPrefix(f.Path, OCIPromotedManifestPrefix+"sha256:") && !strings.HasPrefix(f.Path, OCIPromotedBlobPrefix+"sha256:") {
			t.Errorf("logged path %q", f.Path)
		}
	}

	// The target serves the closure, with the source rows' times and
	// creators, and the references that tie it together.
	if d, err := s.GetOCITag(ctx, "prod", "app", "1.0"); err != nil || d != img.index.Digest {
		t.Errorf("prod tag 1.0 = %s, %v", d, err)
	}
	if d, err := s.GetOCITag(ctx, "prod", "app", img.legacyTag); err != nil || d != img.legacy.Digest {
		t.Errorf("prod legacy tag = %s, %v", d, err)
	}
	for _, m := range []OCIManifest{img.index, img.platform, img.referrer, img.legacy} {
		got, err := s.GetOCIManifest(ctx, "prod", "app", m.Digest)
		want := m
		want.Repo = "prod"
		if err != nil || got != want {
			t.Errorf("prod manifest %s = %+v, %v; want %+v", m.Digest, got, err, want)
		}
	}
	l, err := s.GetOCIBlobLink(ctx, "prod", "app", img.layer)
	if err != nil || l.CreatedBy != "ci" || !l.CreatedAt.Equal(us(t0)) {
		t.Errorf("prod layer link = %+v, %v", l, err)
	}
	if refs, err := s.ListOCIReferrers(ctx, OCIReferrerFilter{Repo: "prod", Name: "app", Subject: img.index.Digest}); err != nil ||
		len(refs) != 1 || refs[0].Digest != img.referrer.Digest {
		t.Errorf("prod referrers of the index = %v, %v", refs, err)
	}
	if idx, err := s.ListOCIIndexes(ctx, "prod", "app", img.platform.Digest, 0); err != nil || !slices.Equal(idx, []blob.Digest{img.index.Digest}) {
		t.Errorf("prod indexes listing the platform manifest = %v, %v", idx, err)
	}
	var re *OCIReferencedError
	if err := s.DeleteOCIBlobLink(ctx, "prod", "app", img.layer); !errors.As(err, &re) {
		t.Errorf("unlinking a referenced layer from prod = %v; the references were not copied", err)
	}
	if log, err := s.ListPromotions(ctx, PromotionFilter{Repo: "prod"}); err != nil || len(log) != 1 || log[0].Version != "1.0" ||
		log[0].Name != "app" || len(log[0].Files) != 7 || log[0].ID != res.Promotion.ID {
		t.Errorf("log = %+v, %v", log, err)
	}
	// The source is untouched.
	if d, err := s.GetOCITag(ctx, "staging", "app", "1.0"); err != nil || d != img.index.Digest {
		t.Errorf("staging tag 1.0 after the promotion = %s, %v", d, err)
	}

	// Promoting again keeps what prod holds and writes another log row.
	again, err := s.PromoteOCI(ctx, p)
	if err != nil || again.Created != 0 || len(again.Moved) != 0 || again.Promotion.ID == res.Promotion.ID {
		t.Errorf("promoting again = %+v, %v", again, err)
	}

	// A second image under the same tag moves it, or is refused when the
	// tag may not move, writing nothing.
	two := pushOCIImage(t, s, "two")
	p2 := two.promotion(t, s)
	p2.Tags[1].MoveTag = false
	var te *OCITagExistsError
	if _, err := s.PromoteOCI(ctx, p2); !errors.As(err, &te) || te.Tag != "1.0" || te.Digest != img.index.Digest {
		t.Fatalf("immutable tag = %v", err)
	}
	if _, err := s.GetOCIManifest(ctx, "prod", "app", two.index.Digest); !errors.Is(err, ErrNotFound) {
		t.Errorf("a refused promotion wrote its manifests: %v", err)
	}
	p2.Tags[1].MoveTag = true
	moved, err := s.PromoteOCI(ctx, p2)
	if err != nil || !slices.Equal(moved.Moved, []string{"1.0"}) || !moved.Promotion.Replaced {
		t.Errorf("moving promotion = %+v, %v", moved, err)
	}
	if d, err := s.GetOCITag(ctx, "prod", "app", "1.0"); err != nil || d != two.index.Digest {
		t.Errorf("prod tag 1.0 after the move = %s, %v", d, err)
	}
}

func testPromotionOCISourceChanged(t *testing.T, s Store) {
	ctx := context.Background()
	img := pushOCIImage(t, s, "one")
	for name, edit := range map[string]func(*OCIPromotion){
		"tag moved": func(p *OCIPromotion) { p.Tags[1].Digest = img.platform.Digest },
		"tag gone":  func(p *OCIPromotion) { p.Tags[1].Tag = "2.0" },
		"pushed again": func(p *OCIPromotion) {
			p.Manifests[3].Manifest.CreatedBy = "someone else"
		},
		"pushed later": func(p *OCIPromotion) {
			p.Manifests[3].Manifest.CreatedAt = t0.Add(time.Minute)
		},
		"manifest gone": func(p *OCIPromotion) {
			m := ociManifest("app", "never pushed")
			m.Repo, m.CreatedAt, m.CreatedBy = "staging", t0, "ci"
			p.Manifests = append(p.Manifests, OCIPromotedManifest{Manifest: m})
		},
		"link gone": func(p *OCIPromotion) {
			p.Links = append(p.Links, OCIBlobLink{Repo: "staging", Name: "app", Digest: blob.Sum([]byte("never linked")), CreatedAt: t0, CreatedBy: "ci"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := img.promotion(t, s)
			edit(&p)
			if _, err := s.PromoteOCI(ctx, p); !errors.Is(err, ErrSourceChanged) || !errors.Is(err, ErrConflict) {
				t.Fatalf("promote = %v, want ErrSourceChanged", err)
			}
			if _, err := s.GetOCIManifest(ctx, "prod", "app", img.index.Digest); !errors.Is(err, ErrNotFound) {
				t.Errorf("a refused promotion wrote the index: %v", err)
			}
			if _, err := s.GetOCIBlobLink(ctx, "prod", "app", img.layer); !errors.Is(err, ErrNotFound) {
				t.Errorf("a refused promotion linked the layer: %v", err)
			}
		})
	}
}

func testPromotionOCIValidation(t *testing.T, s Store) {
	ctx := context.Background()
	img := pushOCIImage(t, s, "one")
	for name, edit := range map[string]func(*OCIPromotion){
		"same repository":  func(p *OCIPromotion) { p.To = p.From },
		"no actor":         func(p *OCIPromotion) { p.Actor = "" },
		"no time":          func(p *OCIPromotion) { p.Time = time.Time{} },
		"no version":       func(p *OCIPromotion) { p.Version = "" },
		"no manifest":      func(p *OCIPromotion) { p.Manifests, p.Tags = nil, nil },
		"child after":      func(p *OCIPromotion) { p.Manifests[2], p.Manifests[3] = p.Manifests[3], p.Manifests[2] },
		"blob not linked":  func(p *OCIPromotion) { p.Links = p.Links[1:] },
		"manifest twice":   func(p *OCIPromotion) { p.Manifests = append(p.Manifests, p.Manifests[3]) },
		"tag not copied":   func(p *OCIPromotion) { p.Tags[1].Digest = blob.Sum([]byte("elsewhere")) },
		"tag twice":        func(p *OCIPromotion) { p.Tags = append(p.Tags, p.Tags[1]) },
		"other image":      func(p *OCIPromotion) { p.Manifests[0].Manifest.Name = "other" },
		"forget unversion": func(p *OCIPromotion) { p.Forget = []coord.Coordinates{{Ecosystem: "oci", Name: "app"}} },
	} {
		t.Run(name, func(t *testing.T) {
			p := img.promotion(t, s)
			edit(&p)
			if _, err := s.PromoteOCI(ctx, p); !errors.Is(err, ErrInvalid) {
				t.Fatalf("promote = %v, want ErrInvalid", err)
			}
		})
	}
	if log, err := s.ListPromotions(ctx, PromotionFilter{}); err != nil || len(log) != 0 {
		t.Errorf("invalid promotions logged: %v, %v", log, err)
	}
}

func testPromotionOCIForget(t *testing.T, s Store) {
	ctx := context.Background()
	img := pushOCIImage(t, s, "one")
	c := coord.Coordinates{Ecosystem: "oci", Name: "app", Version: img.index.Digest.String()}
	if err := s.PutDecision(ctx, Decision{Coordinates: c, RuleSetHash: "rules", Verdict: "deny", Reason: "unsigned",
		DecidedAt: t0, ExpiresAt: t0.Add(24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	p := img.promotion(t, s)
	p.Forget = []coord.Coordinates{c}
	if _, err := s.PromoteOCI(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetDecision(ctx, c, "rules", t0.Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Errorf("a decision cached before the promotion survived it: %v", err)
	}
}

func testPromotionOCIQuota(t *testing.T, s Store) {
	ctx := context.Background()
	img := pushOCIImage(t, s, "one")
	p := img.promotion(t, s)
	p.MaxBytes = 1
	var qe *QuotaError
	if _, err := s.PromoteOCI(ctx, p); !errors.As(err, &qe) || qe.Repo != "prod" {
		t.Fatalf("promotion over the quota = %v", err)
	}
	if _, err := s.GetOCIManifest(ctx, "prod", "app", img.index.Digest); !errors.Is(err, ErrNotFound) {
		t.Errorf("a promotion over the quota wrote the index: %v", err)
	}
	// The image's namespace has its own limit, as for a push; "app" has no
	// namespace, so the limit of another image's is not its own.
	ns := pushOCIImageNamed(t, s, "acme/app", "two")
	p = ns.promotion(t, s)
	p.NamespaceMaxBytes = map[string]int64{"acme": 1}
	if _, err := s.PromoteOCI(ctx, p); !errors.As(err, &qe) || qe.Repo != "prod" || qe.Namespace != "acme" {
		t.Fatalf("promotion over the namespace's quota = %v", err)
	}
	if _, err := s.GetOCIManifest(ctx, "prod", "acme/app", ns.index.Digest); !errors.Is(err, ErrNotFound) {
		t.Errorf("a promotion over the namespace's quota wrote the index: %v", err)
	}
	// The source's links were written without a size, and are copied so:
	// the manifests the promotion adds cannot be held to the limit while
	// the target's links are unmeasured, however much room it has.
	p.NamespaceMaxBytes = map[string]int64{"acme": 1 << 30, "other": 1}
	if _, err := s.PromoteOCI(ctx, p); !errors.As(err, &qe) || !qe.Unmeasured || qe.Repo != "prod" || qe.Namespace != "acme" {
		t.Fatalf("promotion of unmeasured links under a limit = %v, want an unmeasured refusal", err)
	}
	if _, err := s.GetOCIBlobLink(ctx, "prod", "acme/app", ns.cfg); !errors.Is(err, ErrNotFound) {
		t.Errorf("a refused promotion linked a blob: %v", err)
	}
	// Measured in the source, they are copied with their sizes.
	for _, d := range []blob.Digest{ns.cfg, ns.layer, ns.sigLayer} {
		if err := s.SetBlobLinkSize(ctx, UnsizedBlobLink{Repo: "staging", Name: "acme/app", Digest: d}, 3); err != nil {
			t.Fatal(err)
		}
	}
	p = ns.promotion(t, s)
	p.NamespaceMaxBytes = map[string]int64{"acme": 1 << 30, "other": 1}
	if _, err := s.PromoteOCI(ctx, p); err != nil {
		t.Fatalf("promotion within the namespace's quota = %v", err)
	}
}

// A promotion is a use of every manifest it copies or finds in the
// target, at its own time: an access row, never moved back.
func testPromotionOCIUse(t *testing.T, s Store) {
	ctx := context.Background()
	img := pushOCIImage(t, s, "one")
	p := img.promotion(t, s)
	if _, err := s.PromoteOCI(ctx, p); err != nil {
		t.Fatal(err)
	}
	used := func(want time.Time) {
		t.Helper()
		want = want.Truncate(time.Microsecond) // as the stores keep times
		for _, m := range p.Manifests {
			at, err := s.GetAccess(ctx, "prod", "app", OCIDigestVersion(m.Manifest.Digest))
			if err != nil || !at.Equal(want) {
				t.Errorf("last use of %s in prod = %s, %v; want %s", m.Manifest.Digest, at, err, want)
			}
		}
	}
	used(p.Time)
	if _, err := s.GetAccess(ctx, "staging", "app", OCIDigestVersion(img.index.Digest)); !errors.Is(err, ErrNotFound) {
		t.Errorf("the promotion recorded a use in the source: %v", err)
	}
	again := p
	again.Time = p.Time.Add(-time.Minute)
	if _, err := s.PromoteOCI(ctx, again); err != nil {
		t.Fatal(err)
	}
	used(p.Time)
	again.Time = p.Time.Add(time.Hour)
	if _, err := s.PromoteOCI(ctx, again); err != nil {
		t.Fatal(err)
	}
	used(again.Time)
}

// PromoteOCI compares the target with what the promotion was judged
// against (OCIPromotion.Judged) and writes nothing when they differ.
func testPromotionOCITargetChanged(t *testing.T, s Store) {
	ctx := context.Background()
	const artifact = "application/vnd.dev.sigstore.bundle.v0.3+json"
	prodPut := func(t *testing.T, m OCIManifest, tag string, at time.Time, refs ...OCIRef) {
		t.Helper()
		m.Repo = "prod"
		if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: m, Refs: refs, Tag: tag, MoveTag: true, Actor: "other", Time: at}); err != nil {
			t.Fatalf("put %s in prod: %v", m.Digest, err)
		}
	}
	referrer := func(img ociImage, content string) OCIManifest {
		m := ociManifest(img.name, content)
		m.Subject, m.ArtifactType = img.index.Digest, artifact
		return m
	}
	att := func(img ociImage) string { return "sha256-" + img.index.Digest.Hex() + ".att" }
	// Each case judges against prod as before sets it up, then prod
	// changes (change) before the commit.
	cases := map[string]struct {
		before func(t *testing.T, img ociImage)
		judged func(img ociImage) OCITargetState
		change func(t *testing.T, img ociImage)
	}{
		"referrer pushed": {
			judged: func(img ociImage) OCITargetState {
				return OCITargetState{Referrers: []OCITargetList{{Of: img.index.Digest, Limit: 10}}}
			},
			change: func(t *testing.T, img ociImage) { prodPut(t, referrer(img, "late referrer"), "", t0) },
		},
		"referrer deleted": {
			before: func(t *testing.T, img ociImage) { prodPut(t, referrer(img, "old referrer"), "", t0) },
			judged: func(img ociImage) OCITargetState {
				return OCITargetState{Referrers: []OCITargetList{{Of: img.index.Digest, Limit: 10, Digests: []blob.Digest{referrer(img, "old referrer").Digest}}}}
			},
			change: func(t *testing.T, img ociImage) {
				if _, err := s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: "prod", Name: img.name, Digest: referrer(img, "old referrer").Digest}); err != nil {
					t.Fatal(err)
				}
			},
		},
		"tag set": {
			judged: func(img ociImage) OCITargetState { return OCITargetState{Tags: []OCITargetTag{{Tag: att(img)}}} },
			change: func(t *testing.T, img ociImage) { prodPut(t, ociManifest(img.name, "attestation"), att(img), t0) },
		},
		"tag moved": {
			before: func(t *testing.T, img ociImage) { prodPut(t, ociManifest(img.name, "attestation"), att(img), t0) },
			judged: func(img ociImage) OCITargetState {
				return OCITargetState{Tags: []OCITargetTag{{Tag: att(img), Digest: ociManifest(img.name, "attestation").Digest}}}
			},
			change: func(t *testing.T, img ociImage) {
				prodPut(t, ociManifest(img.name, "another attestation"), att(img), t0)
			},
		},
		"tag deleted": {
			before: func(t *testing.T, img ociImage) { prodPut(t, ociManifest(img.name, "attestation"), att(img), t0) },
			judged: func(img ociImage) OCITargetState {
				return OCITargetState{Tags: []OCITargetTag{{Tag: att(img), Digest: ociManifest(img.name, "attestation").Digest}}}
			},
			change: func(t *testing.T, img ociImage) {
				if _, err := s.DeleteOCITag(ctx, "prod", img.name, att(img)); err != nil {
					t.Fatal(err)
				}
			},
		},
		"manifest pushed": {
			judged: func(img ociImage) OCITargetState {
				return OCITargetState{Manifests: []OCITargetManifest{{Digest: img.legacy.Digest}}}
			},
			change: func(t *testing.T, img ociImage) {
				m := img.legacy
				m.CreatedAt, m.CreatedBy = time.Time{}, ""
				prodPut(t, m, "", t0)
			},
		},
		"manifest deleted and pushed again": {
			before: func(t *testing.T, img ociImage) {
				m := img.legacy
				m.CreatedAt, m.CreatedBy = time.Time{}, ""
				prodPut(t, m, "", t0)
			},
			judged: func(img ociImage) OCITargetState {
				return OCITargetState{Manifests: []OCITargetManifest{{Digest: img.legacy.Digest, Held: true, CreatedAt: t0, CreatedBy: "other"}}}
			},
			change: func(t *testing.T, img ociImage) {
				if _, err := s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: "prod", Name: img.name, Digest: img.legacy.Digest}); err != nil {
					t.Fatal(err)
				}
				m := img.legacy
				m.CreatedAt, m.CreatedBy = time.Time{}, ""
				prodPut(t, m, "", t0.Add(time.Minute))
			},
		},
		"index pushed": {
			before: func(t *testing.T, img ociImage) {
				m := img.legacy
				m.CreatedAt, m.CreatedBy = time.Time{}, ""
				prodPut(t, m, "", t0)
			},
			judged: func(img ociImage) OCITargetState {
				return OCITargetState{Indexes: []OCITargetList{{Of: img.legacy.Digest, Limit: 16}}}
			},
			change: func(t *testing.T, img ociImage) {
				idx := ociManifest(img.name, "an index of prod")
				idx.MediaType = "application/vnd.oci.image.index.v1+json"
				prodPut(t, idx, "", t0, OCIRef{OCIRefManifest, img.legacy.Digest})
			},
		},
		"blob linked": {
			judged: func(img ociImage) OCITargetState {
				return OCITargetState{Links: []OCITargetLink{{Digest: img.sigLayer}}}
			},
			change: func(t *testing.T, img ociImage) { ociLink(t, s, "prod", img.name, img.name+" signature") },
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			image := "app-" + strings.ReplaceAll(name, " ", "-")
			img := pushOCIImageNamed(t, s, image, image)
			if tc.before != nil {
				tc.before(t, img)
			}
			p := img.promotion(t, s)
			p.Judged = tc.judged(img)
			// Unchanged, the judged state is what prod holds: the same
			// promotion of another image name would pass. Changed, it is
			// refused whole.
			tc.change(t, img)
			_, err := s.PromoteOCI(ctx, p)
			if !errors.Is(err, ErrTargetChanged) || !errors.Is(err, ErrConflict) || errors.Is(err, ErrSourceChanged) {
				t.Fatalf("promote = %v, want ErrTargetChanged", err)
			}
			if !strings.Contains(err.Error(), "prod") {
				t.Errorf("the error does not name the target: %v", err)
			}
			if _, err := s.GetOCIManifest(ctx, "prod", image, img.index.Digest); !errors.Is(err, ErrNotFound) {
				t.Errorf("a refused promotion wrote the index: %v", err)
			}
			if _, err := s.GetOCIBlobLink(ctx, "prod", image, img.layer); !errors.Is(err, ErrNotFound) {
				t.Errorf("a refused promotion linked the layer: %v", err)
			}
		})
	}
	t.Run("unchanged", func(t *testing.T) {
		img := pushOCIImageNamed(t, s, "app-unchanged", "unchanged")
		old := referrer(img, "prod's referrer")
		prodPut(t, old, "", t0)
		held := img.legacy
		held.CreatedAt, held.CreatedBy = time.Time{}, ""
		prodPut(t, held, att(img), t0)
		p := img.promotion(t, s)
		p.Judged = OCITargetState{
			Manifests: []OCITargetManifest{{Digest: img.index.Digest}, {Digest: img.legacy.Digest, Held: true, CreatedAt: t0, CreatedBy: "other"}},
			Links:     []OCITargetLink{{Digest: img.layer}},
			Tags:      []OCITargetTag{{Tag: att(img), Digest: img.legacy.Digest}, {Tag: "sha256-" + img.index.Digest.Hex()}},
			Referrers: []OCITargetList{{Of: img.index.Digest, Limit: 10, Digests: []blob.Digest{old.Digest}}, {Of: img.platform.Digest, Limit: 10}},
			Indexes:   []OCITargetList{{Of: img.platform.Digest, Limit: 16}},
		}
		if _, err := s.PromoteOCI(ctx, p); err != nil {
			t.Fatalf("promote into a target that holds what was judged = %v", err)
		}
		// The same judgement no longer holds once the promotion is in.
		if _, err := s.PromoteOCI(ctx, p); !errors.Is(err, ErrTargetChanged) {
			t.Fatalf("promote judged against the target before the first promotion = %v, want ErrTargetChanged", err)
		}
	})
	t.Run("invalid", func(t *testing.T) {
		img := pushOCIImageNamed(t, s, "app-invalid", "invalid")
		for name, j := range map[string]OCITargetState{
			"zero digest":  {Manifests: []OCITargetManifest{{}}},
			"twice":        {Links: []OCITargetLink{{Digest: img.layer}, {Digest: img.layer, Held: true}}},
			"empty tag":    {Tags: []OCITargetTag{{}}},
			"no limit":     {Referrers: []OCITargetList{{Of: img.index.Digest}}},
			"over a limit": {Indexes: []OCITargetList{{Of: img.index.Digest, Limit: 1, Digests: []blob.Digest{img.cfg, img.layer}}}},
		} {
			p := img.promotion(t, s)
			p.Judged = j
			if _, err := s.PromoteOCI(ctx, p); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s: promote = %v, want ErrInvalid", name, err)
			}
		}
	})
}
