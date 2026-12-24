package meta

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// cacheArtifact indexes content as the artifact file of c in proxy
// repository repo, as a proxy's fetch does, and returns its key.
func cacheArtifact(t *testing.T, s Store, repo string, c coord.Coordinates, file, content string) ArtifactKey {
	t.Helper()
	k := ArtifactKey{Repo: repo, Coordinates: c, Filename: file}
	a := Artifact{ArtifactKey: k, Digest: blob.Sum([]byte(content)), Size: int64(len(content)),
		UpstreamURL: "https://registry.example/" + file, CreatedAt: t0}
	if err := s.PutArtifact(context.Background(), a); err != nil {
		t.Fatalf("cache %s %s: %v", c, file, err)
	}
	return k
}

// cachedPromotion is a promotion of lib 1.0.0 out of proxy's cache into
// prod: one tarball with content, published upstream at t0 minus a day.
func cachedPromotion(key ArtifactKey, content string) HostedPromotion {
	return HostedPromotion{From: key.Repo, To: "prod", Name: "lib", Version: "1.0.0", Claim: true, Actor: "promoter", Time: t0.Add(time.Hour),
		Cache: &CachedSource{
			Version: HostedVersion{Metadata: []byte(`{"name": "lib", "version": "1.0.0"}`), CreatedAt: t0.Add(-24 * time.Hour), CreatedBy: "proxy:" + key.Repo},
			Files:   []CachedFile{{Key: key, File: hostedFile("lib/-/lib-1.0.0.tgz", content)}},
		}}
}

func testPromotionCached(t *testing.T, s Store) {
	ctx := context.Background()
	c := coord.Coordinates{Ecosystem: "npm", Name: "lib", Version: "1.0.0"}
	key := cacheArtifact(t, s, "proxy", c, "lib-1.0.0.tgz", "tarball")
	p := cachedPromotion(key, "tarball")
	p.CopyDistTags = true
	p.Cache.DistTags = []string{"latest", "next", "latest"}

	res, err := s.PromoteHosted(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	rec := res.Promotion
	if rec.ID == 0 || rec.From != "proxy" || rec.To != "prod" || rec.Move || rec.Replaced || len(rec.Files) != 1 ||
		rec.Files[0].Path != "lib/-/lib-1.0.0.tgz" || rec.Files[0].Digest != blob.Sum([]byte("tarball")) {
		t.Errorf("promotion = %+v", rec)
	}
	if !slices.Equal(res.DistTags, []string{"latest", "next"}) {
		t.Errorf("dist-tags set = %v", res.DistTags)
	}
	// The target holds the rows the caller built: the upstream's publish
	// time, the publisher given, the file's digests.
	v, err := s.GetHostedVersion(ctx, "prod", "lib", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if !v.CreatedAt.Equal(us(t0.Add(-24*time.Hour))) || v.CreatedBy != "proxy:proxy" || !sameJSON(t, v.Metadata, p.Cache.Version.Metadata) {
		t.Errorf("version = %+v", v)
	}
	f, err := s.GetHostedFile(ctx, "prod", "lib/-/lib-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	want := hostedFile("lib/-/lib-1.0.0.tgz", "tarball")
	if f.Digest != want.Digest || f.Size != want.Size || f.Name != "lib" || f.Version != "1.0.0" || string(f.SHA1) != string(want.SHA1) ||
		string(f.SHA512) != string(want.SHA512) || !f.CreatedAt.Equal(v.CreatedAt) || f.CreatedBy != v.CreatedBy {
		t.Errorf("file = %+v", f)
	}
	if tags, _ := s.GetHostedDistTags(ctx, "prod", "lib"); tags["latest"] != "1.0.0" || tags["next"] != "1.0.0" || len(tags) != 2 {
		t.Errorf("target tags = %v", tags)
	}
	if _, err := s.GetHostedClaim(ctx, "prod", "lib"); err != nil {
		t.Errorf("claim: %v", err)
	}
	// The cache keeps its entry: nothing is removed from a proxy.
	if a, err := s.GetArtifact(ctx, key); err != nil || a.Digest != want.Digest {
		t.Errorf("cache entry after the promotion = %+v, %v", a, err)
	}
	// The blob is referenced by the copy alone once the cache entry goes.
	if ok, err := s.DigestReferenced(ctx, want.Digest); err != nil || !ok {
		t.Errorf("digest referenced = %v, %v", ok, err)
	}

	// Again without redeploy: the target holds it.
	var exists *ExistsError
	if _, err := s.PromoteHosted(ctx, cachedPromotion(key, "tarball")); !errors.As(err, &exists) {
		t.Errorf("second promotion: %v, want *ExistsError", err)
	}
	// With redeploy the copy is replaced and logged so.
	again := cachedPromotion(key, "tarball")
	again.Redeploy = true
	if res, err := s.PromoteHosted(ctx, again); err != nil || !res.Promotion.Replaced || len(res.DistTags) != 0 {
		t.Errorf("redeploy = %+v, %v", res, err)
	}
}

// testPromotionCachedChanged: a promotion out of a cache copies only what
// was judged. An entry that is gone, never existed or holds other bytes
// than the file built from it fails with ErrSourceChanged and writes
// nothing.
func testPromotionCachedChanged(t *testing.T, s Store) {
	ctx := context.Background()
	c := coord.Coordinates{Ecosystem: "npm", Name: "lib", Version: "1.0.0"}
	key := cacheArtifact(t, s, "proxy", c, "lib-1.0.0.tgz", "tarball")
	nothing := func(what string) {
		t.Helper()
		if _, err := s.GetHostedVersion(ctx, "prod", "lib", "1.0.0"); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: target version: %v, want ErrNotFound", what, err)
		}
		if log, _ := s.ListPromotions(ctx, PromotionFilter{}); len(log) != 0 {
			t.Errorf("%s: log = %+v", what, log)
		}
		if tags, _ := s.GetHostedDistTags(ctx, "prod", "lib"); len(tags) != 0 {
			t.Errorf("%s: tags = %v", what, tags)
		}
	}

	// The file was built from other bytes than the cache holds now: the
	// blob must exist for the guard to pass, so another repository
	// caches it.
	cacheArtifact(t, s, "other", c, "lib-1.0.0.tgz", "other bytes")
	p := cachedPromotion(key, "other bytes")
	p.CopyDistTags, p.Cache.DistTags = true, []string{"latest"}
	if _, err := s.PromoteHosted(ctx, p); !errors.Is(err, ErrSourceChanged) {
		t.Errorf("entry with other bytes: %v, want ErrSourceChanged", err)
	}
	nothing("other bytes")

	// An entry the cache never held.
	missing := key
	missing.Filename = "lib-1.0.0-missing.tgz"
	if _, err := s.PromoteHosted(ctx, cachedPromotion(missing, "tarball")); !errors.Is(err, ErrSourceChanged) {
		t.Errorf("missing entry: %v, want ErrSourceChanged", err)
	}
	nothing("missing entry")

	// Another repository's entry is not this cache's.
	elsewhere := cachedPromotion(key, "tarball")
	elsewhere.From = "empty"
	if _, err := s.PromoteHosted(ctx, elsewhere); !errors.Is(err, ErrSourceChanged) {
		t.Errorf("another repository's entry: %v, want ErrSourceChanged", err)
	}
	nothing("another repository's entry")

	for name, edit := range map[string]func(*HostedPromotion){
		"move":             func(p *HostedPromotion) { p.Move = true },
		"expect":           func(p *HostedPromotion) { p.Expect = []HostedFile{hostedFile("lib/-/lib-1.0.0.tgz", "tarball")} },
		"expected version": func(p *HostedPromotion) { p.ExpectVersion = HostedVersion{Version: "1.0.0"} },
		"no file":          func(p *HostedPromotion) { p.Cache.Files = nil },
		"no time":          func(p *HostedPromotion) { p.Cache.Version.CreatedAt = time.Time{} },
		"no publisher":     func(p *HostedPromotion) { p.Cache.Version.CreatedBy = "" },
		"metadata":         func(p *HostedPromotion) { p.Cache.Version.Metadata = []byte(`[]`) },
		"no filename":      func(p *HostedPromotion) { p.Cache.Files[0].Key.Filename = "" },
		"no digest":        func(p *HostedPromotion) { p.Cache.Files[0].File.Digest = blob.Digest{} },
		"path twice": func(p *HostedPromotion) {
			f := p.Cache.Files[0]
			f.Key.Filename = "second.tgz"
			p.Cache.Files = append(p.Cache.Files, f)
		},
		"key twice": func(p *HostedPromotion) {
			f := p.Cache.Files[0]
			f.File.Path = "lib/-/second.tgz"
			p.Cache.Files = append(p.Cache.Files, f)
		},
		"empty tag": func(p *HostedPromotion) { p.Cache.DistTags = []string{""} },
	} {
		p := cachedPromotion(key, "tarball")
		edit(&p)
		if _, err := s.PromoteHosted(ctx, p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
		nothing(name)
	}
}

// testPromotionDistTags: with CopyDistTags the dist-tags naming the
// version in the source name it in the target when the promotion
// commits; the other tags of either repository stay.
func testPromotionDistTags(t *testing.T, s Store) {
	ctx := context.Background()
	src := publishForPromotion(t, s, "staging", "lib", "1.0.0", "ci", t0, "lib/-/lib-1.0.0.tgz", "one")
	next := publishForPromotion(t, s, "staging", "lib", "2.0.0-rc.1", "ci", t0, "lib/-/lib-2.0.0-rc.1.tgz", "two")
	publishForPromotion(t, s, "prod", "lib", "0.9.0", "ci", t0, "lib/-/lib-0.9.0.tgz", "zero")
	for tag, v := range map[string]string{"latest": "1.0.0", "stable": "1.0.0", "next": "2.0.0-rc.1"} {
		if err := s.SetHostedDistTag(ctx, "staging", "lib", tag, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetHostedDistTag(ctx, "prod", "lib", "legacy", "0.9.0"); err != nil {
		t.Fatal(err)
	}

	// Without CopyDistTags nothing changes in the target, as before.
	plain := promotion(s, "staging", "prod", "lib", "2.0.0-rc.1", next)
	res, err := s.PromoteHosted(ctx, plain)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.DistTags) != 0 {
		t.Errorf("tags set without CopyDistTags = %v", res.DistTags)
	}
	if tags, _ := s.GetHostedDistTags(ctx, "prod", "lib"); tags["latest"] != "0.9.0" || tags["legacy"] != "0.9.0" || len(tags) != 2 {
		t.Errorf("target tags after a plain promotion = %v", tags)
	}

	p := promotion(s, "staging", "prod", "lib", "1.0.0", src)
	p.CopyDistTags = true
	res, err = s.PromoteHosted(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.DistTags, []string{"latest", "stable"}) {
		t.Errorf("tags set = %v, want latest and stable", res.DistTags)
	}
	tags, err := s.GetHostedDistTags(ctx, "prod", "lib")
	if err != nil {
		t.Fatal(err)
	}
	// latest moved from 0.9.0; legacy, which the source does not hold, and
	// next, which names another version, are untouched.
	if tags["latest"] != "1.0.0" || tags["stable"] != "1.0.0" || tags["legacy"] != "0.9.0" || len(tags) != 3 {
		t.Errorf("target tags = %v", tags)
	}
	if tags, _ := s.GetHostedDistTags(ctx, "staging", "lib"); tags["latest"] != "1.0.0" || tags["stable"] != "1.0.0" || tags["next"] != "2.0.0-rc.1" {
		t.Errorf("source tags = %v", tags)
	}

	// A move copies the tags it then removes from the source.
	mv := promotion(s, "staging", "prod", "lib", "2.0.0-rc.1", next)
	mv.Move, mv.Redeploy, mv.CopyDistTags = true, true, true
	res, err = s.PromoteHosted(ctx, mv)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.DistTags, []string{"next"}) {
		t.Errorf("tags a move set = %v", res.DistTags)
	}
	if tags, _ := s.GetHostedDistTags(ctx, "prod", "lib"); tags["next"] != "2.0.0-rc.1" {
		t.Errorf("target tags after the move = %v", tags)
	}
	if tags, _ := s.GetHostedDistTags(ctx, "staging", "lib"); tags["next"] != "" {
		t.Errorf("source tags after the move = %v", tags)
	}

	// A promotion that fails sets no tag.
	if err := s.SetHostedDistTag(ctx, "staging", "lib", "pinned", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	var exists *ExistsError
	if _, err := s.PromoteHosted(ctx, p); !errors.As(err, &exists) {
		t.Fatalf("second promotion: %v, want *ExistsError", err)
	}
	if tags, _ := s.GetHostedDistTags(ctx, "prod", "lib"); tags["pinned"] != "" {
		t.Errorf("a refused promotion set a tag: %v", tags)
	}
}

// cachedOCIImage caches an image of "library/app" in proxy repository
// "hub" as an oci proxy does: a manifest, its config and its layer as
// artifact index entries, the tag "1.0" as a cached document. It returns
// the promotion of it into prod as image "app".
func cachedOCIImage(t *testing.T, s Store) OCIPromotion {
	t.Helper()
	ctx := context.Background()
	const up = "library/app"
	entry := func(content, file string) Artifact {
		d := blob.Sum([]byte(content))
		k := cacheArtifact(t, s, "hub", coord.Coordinates{Ecosystem: "oci", Name: up, Version: d.String()}, file, content)
		a, err := s.GetArtifact(ctx, k)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	cfg, layer := entry("cached config", OCICachedBlobFilename), entry("cached layer", OCICachedBlobFilename)
	ma := entry("cached manifest", OCICachedManifestFilename)
	if err := s.PutDocument(ctx, Document{Repo: "hub", Key: "manifests/" + up + ":1.0", FetchedAt: t0, Digest: ma.Digest, Size: ma.Size}); err != nil {
		t.Fatal(err)
	}
	m := ociManifest("app", "cached manifest")
	m.Repo, m.CreatedAt, m.CreatedBy = "hub", ma.CreatedAt, "proxy:hub"
	link := func(a Artifact) OCIBlobLink {
		return OCIBlobLink{Repo: "hub", Name: "app", Digest: a.Digest, Size: a.Size, CreatedAt: a.CreatedAt, CreatedBy: "proxy:hub"}
	}
	return OCIPromotion{From: "hub", To: "prod", Name: "app", Version: "1.0", Actor: "promoter", Time: t0.Add(time.Hour),
		Manifests: []OCIPromotedManifest{{Manifest: m, Refs: []OCIRef{{OCIRefBlob, cfg.Digest}, {OCIRefBlob, layer.Digest}}}},
		Links:     []OCIBlobLink{link(cfg), link(layer)},
		Tags:      []OCIPromotedTag{{Tag: "1.0", Digest: m.Digest, MoveTag: true}},
		Cache:     &OCICachedSource{Name: up, TagKeys: map[string]string{"1.0": "manifests/" + up + ":1.0"}}}
}

// testPromotionOCICached: an image is copied out of a proxy's cache as it
// is out of a hosted repository, from the cache's artifact index entries
// and tag documents, and only while they are what the caller read.
func testPromotionOCICached(t *testing.T, s Store) {
	ctx := context.Background()
	p := cachedOCIImage(t, s)
	m := p.Manifests[0].Manifest
	res, err := s.PromoteOCI(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if res.Created != 1 || len(res.Promotion.Files) != 3 || res.Promotion.From != "hub" || res.Promotion.Name != "app" {
		t.Errorf("result = %+v", res)
	}
	got, err := s.GetOCIManifest(ctx, "prod", "app", m.Digest)
	if err != nil || got.CreatedBy != "proxy:hub" || !got.CreatedAt.Equal(us(m.CreatedAt)) || got.MediaType != m.MediaType {
		t.Errorf("prod manifest = %+v, %v", got, err)
	}
	if d, err := s.GetOCITag(ctx, "prod", "app", "1.0"); err != nil || d != m.Digest {
		t.Errorf("prod tag = %s, %v", d, err)
	}
	for _, l := range p.Links {
		if got, err := s.GetOCIBlobLink(ctx, "prod", "app", l.Digest); err != nil || got.Size != l.Size {
			t.Errorf("prod link %s = %+v, %v", l.Digest, got, err)
		}
	}
	if _, err := s.GetHostedClaim(ctx, "prod", "app"); err != nil {
		t.Errorf("claim: %v", err)
	}

	changed := func(what string, edit func(*OCIPromotion)) {
		t.Helper()
		q := cachedOCIImage(t, s)
		q.To = "other"
		edit(&q)
		if _, err := s.PromoteOCI(ctx, q); !errors.Is(err, ErrSourceChanged) {
			t.Errorf("%s: %v, want ErrSourceChanged", what, err)
		}
		if _, err := s.GetOCIManifest(ctx, "other", "app", m.Digest); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: the refused promotion wrote the manifest: %v", what, err)
		}
	}
	// The image under a name the cache does not hold it under.
	changed("another cached name", func(q *OCIPromotion) { q.Cache.Name = "app" })
	// A manifest cached at another time than the one judged.
	changed("manifest time", func(q *OCIPromotion) { q.Manifests[0].Manifest.CreatedAt = t0.Add(time.Minute) })
	// A blob the cache holds only as a manifest is not a cached blob.
	changed("blob not cached", func(q *OCIPromotion) {
		q.Links[1].Digest = m.Digest
		q.Manifests[0].Refs[1].Digest = m.Digest
	})
	// The tag moved upstream since it was read.
	other := blob.Sum([]byte("cached config"))
	if err := s.PutDocument(ctx, Document{Repo: "hub", Key: "manifests/library/app:moved", FetchedAt: t0, Digest: other, Size: 1}); err != nil {
		t.Fatal(err)
	}
	changed("tag moved", func(q *OCIPromotion) { q.Cache.TagKeys["1.0"] = "manifests/library/app:moved" })
	changed("tag not cached", func(q *OCIPromotion) { q.Cache.TagKeys["1.0"] = "manifests/library/app:none" })
	// A remembered 404 is no tag.
	if err := s.PutDocument(ctx, Document{Repo: "hub", Key: "manifests/library/app:gone", FetchedAt: t0, NotFound: true}); err != nil {
		t.Fatal(err)
	}
	changed("tag answered 404", func(q *OCIPromotion) { q.Cache.TagKeys["1.0"] = "manifests/library/app:gone" })

	for name, edit := range map[string]func(*OCIPromotion){
		"no cached name": func(q *OCIPromotion) { q.Cache.Name = "" },
		"no tag key":     func(q *OCIPromotion) { q.Cache.TagKeys = nil },
	} {
		q := cachedOCIImage(t, s)
		q.To = "other"
		edit(&q)
		if _, err := s.PromoteOCI(ctx, q); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}
