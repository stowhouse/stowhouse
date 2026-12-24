package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// TestPostgresOCI runs the oci conformance suite against Postgres.
func TestPostgresOCI(t *testing.T) {
	testDSN(t)
	for name, fn := range OCIConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, autoPin(newTestPostgres(t))) })
	}
}

// ociManifest returns a manifest of image name in repository "oci" whose
// digest is that of content.
func ociManifest(name, content string) OCIManifest {
	return OCIManifest{Repo: "oci", Name: name, Digest: blob.Sum([]byte(content)),
		MediaType: "application/vnd.oci.image.manifest.v1+json", Size: int64(len(content))}
}

func ociLink(t *testing.T, s Store, repo, name, content string) blob.Digest {
	t.Helper()
	d := blob.Sum([]byte(content))
	if err := s.LinkOCIBlob(context.Background(), OCIBlobLink{Repo: repo, Name: name, Digest: d, CreatedAt: t0, CreatedBy: "ci"}); err != nil {
		t.Fatalf("link %s: %v", content, err)
	}
	return d
}

func testOCI(t *testing.T, s Store) {
	ctx := context.Background()
	const repo, name = "oci", "library/app"
	img := ociManifest(name, "manifest one")
	if _, err := s.GetOCIManifest(ctx, repo, name, img.Digest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing manifest: %v", err)
	}
	if _, err := s.GetOCITag(ctx, repo, name, "latest"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing tag: %v", err)
	}
	if _, err := s.GetOCIBlobLink(ctx, repo, name, blob.Sum([]byte("layer"))); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing link: %v", err)
	}
	if tags, err := s.ListOCITags(ctx, OCITagFilter{Repo: repo, Name: name}); err != nil || tags == nil || len(tags) != 0 {
		t.Fatalf("no tags = %v, %v", tags, err)
	}
	if ok, err := s.HasOCIName(ctx, repo, name); err != nil || ok {
		t.Fatalf("HasOCIName before anything = %v, %v", ok, err)
	}

	// A manifest whose layer is not linked is refused.
	layer := blob.Sum([]byte("layer"))
	_, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Refs: []OCIRef{{OCIRefBlob, layer}}, Tag: "latest", Actor: "ci", Time: t0})
	var ue *OCIRefUnknownError
	if !errors.As(err, &ue) || !errors.Is(err, ErrOCIRefUnknown) || ue.Ref.Digest != layer || ue.Ref.Kind != OCIRefBlob {
		t.Fatalf("put with an unlinked layer = %v", err)
	}
	if _, err := s.GetOCITag(ctx, repo, name, "latest"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused put set its tag: %v", err)
	}

	cfg := ociLink(t, s, repo, name, "config")
	ociLink(t, s, repo, name, "layer")
	if ok, err := s.HasOCIName(ctx, repo, name); err != nil || !ok {
		t.Fatalf("HasOCIName with a link = %v, %v", ok, err)
	}
	// Linking again keeps the first link.
	if err := s.LinkOCIBlob(ctx, OCIBlobLink{Repo: repo, Name: name, Digest: layer, CreatedAt: t0.Add(1e9), CreatedBy: "other"}); err != nil {
		t.Fatal(err)
	}
	l, err := s.GetOCIBlobLink(ctx, repo, name, layer)
	if err != nil || l.CreatedBy != "ci" || !l.CreatedAt.Equal(us(t0)) || l.Digest != layer || l.Repo != repo || l.Name != name {
		t.Fatalf("link = %+v, %v", l, err)
	}
	if ok, err := s.DigestReferenced(ctx, layer); err != nil || !ok {
		t.Fatalf("DigestReferenced(linked layer) = %v, %v", ok, err)
	}

	img.ArtifactType = "application/vnd.example"
	img.CreatedBy, img.CreatedAt = "ignored", t0.Add(5e9) // set from the put
	res, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Refs: []OCIRef{{OCIRefBlob, layer}, {OCIRefBlob, cfg}},
		Tag: "latest", Actor: "ci", Time: t0})
	if err != nil || !res.Created || !res.Moved.IsZero() {
		t.Fatalf("put = %+v, %v", res, err)
	}
	got, err := s.GetOCIManifest(ctx, repo, name, img.Digest)
	want := img
	want.CreatedBy, want.CreatedAt = "ci", us(t0)
	if err != nil || got != want {
		t.Fatalf("manifest = %+v, %v; want %+v", got, err, want)
	}
	if ok, err := s.DigestReferenced(ctx, img.Digest); err != nil || !ok {
		t.Fatalf("DigestReferenced(manifest) = %v, %v", ok, err)
	}
	if d, err := s.GetOCITag(ctx, repo, name, "latest"); err != nil || d != img.Digest {
		t.Fatalf("tag latest = %s, %v", d, err)
	}

	// The same manifest again is no change; the same tag on it is none either.
	res, err = s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Refs: []OCIRef{{OCIRefBlob, cfg}, {OCIRefBlob, layer}},
		Tag: "latest", Actor: "other", Time: t0.Add(1e9)})
	if err != nil || res.Created || !res.Moved.IsZero() {
		t.Fatalf("put again = %+v, %v", res, err)
	}
	if got, _ := s.GetOCIManifest(ctx, repo, name, img.Digest); got.CreatedBy != "ci" {
		t.Fatalf("put again replaced the row: %+v", got)
	}

	// An index referencing the image, with a subject and a second tag.
	idx := ociManifest(name, "index")
	idx.MediaType, idx.Subject = "application/vnd.oci.image.index.v1+json", img.Digest
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: idx, Refs: []OCIRef{{OCIRefManifest, img.Digest}}, Tag: "v1", Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetOCIManifest(ctx, repo, name, idx.Digest); err != nil || got.Subject != img.Digest || got.MediaType != idx.MediaType {
		t.Fatalf("index = %+v, %v", got, err)
	}
	// An index referencing a manifest the image does not hold is refused.
	other := blob.Sum([]byte("elsewhere"))
	_, err = s.PutOCIManifest(ctx, OCIManifestPut{Manifest: ociManifest(name, "index two"),
		Refs: []OCIRef{{OCIRefManifest, other}}, Actor: "ci", Time: t0})
	if !errors.As(err, &ue) || ue.Ref.Kind != OCIRefManifest || ue.Ref.Digest != other {
		t.Fatalf("index with an unknown child = %v", err)
	}

	// Tags are immutable unless the put moves them.
	_, err = s.PutOCIManifest(ctx, OCIManifestPut{Manifest: idx, Refs: []OCIRef{{OCIRefManifest, img.Digest}}, Tag: "latest", Actor: "ci", Time: t0})
	var te *OCITagExistsError
	if !errors.As(err, &te) || !errors.Is(err, ErrExists) || !errors.Is(err, ErrConflict) || te.Digest != img.Digest || te.Tag != "latest" {
		t.Fatalf("immutable tag = %v", err)
	}
	if te.Error() == "" {
		t.Error("empty error text")
	}
	res, err = s.PutOCIManifest(ctx, OCIManifestPut{Manifest: idx, Refs: []OCIRef{{OCIRefManifest, img.Digest}}, Tag: "latest", MoveTag: true, Actor: "ci", Time: t0})
	if err != nil || res.Created || res.Moved != img.Digest {
		t.Fatalf("moving latest = %+v, %v", res, err)
	}
	if d, _ := s.GetOCITag(ctx, repo, name, "latest"); d != idx.Digest {
		t.Fatalf("latest after the move = %s", d)
	}

	// Tags list in byte order, by page.
	for _, tag := range []string{"B", "a", "1.0", "_x"} {
		if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Refs: []OCIRef{{OCIRefBlob, cfg}, {OCIRefBlob, layer}}, Tag: tag, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	all := []string{"1.0", "B", "_x", "a", "latest", "v1"}
	if tags, err := s.ListOCITags(ctx, OCITagFilter{Repo: repo, Name: name}); err != nil || !slices.Equal(tags, all) {
		t.Fatalf("tags = %v, %v", tags, err)
	}
	if tags, err := s.ListOCITags(ctx, OCITagFilter{Repo: repo, Name: name, After: "B", Limit: 2}); err != nil || !slices.Equal(tags, []string{"_x", "a"}) {
		t.Fatalf("tags page = %v, %v", tags, err)
	}

	// Content is per repository and image name.
	for _, other := range [][2]string{{repo, "library/app/sub"}, {repo, "library"}, {"other", name}} {
		if _, err := s.GetOCIManifest(ctx, other[0], other[1], img.Digest); !errors.Is(err, ErrNotFound) {
			t.Errorf("manifest under %v: %v", other, err)
		}
		if _, err := s.GetOCIBlobLink(ctx, other[0], other[1], layer); !errors.Is(err, ErrNotFound) {
			t.Errorf("link under %v: %v", other, err)
		}
		if _, err := s.GetOCITag(ctx, other[0], other[1], "latest"); !errors.Is(err, ErrNotFound) {
			t.Errorf("tag under %v: %v", other, err)
		}
		if tags, err := s.ListOCITags(ctx, OCITagFilter{Repo: other[0], Name: other[1]}); err != nil || len(tags) != 0 {
			t.Errorf("tags under %v = %v, %v", other, tags, err)
		}
		if ok, err := s.HasOCIName(ctx, other[0], other[1]); err != nil || ok {
			t.Errorf("HasOCIName under %v = %v, %v", other, ok, err)
		}
	}
	// A blob linked elsewhere does not satisfy a reference here.
	ociLink(t, s, "other", "x", "foreign")
	_, err = s.PutOCIManifest(ctx, OCIManifestPut{Manifest: ociManifest(name, "foreign manifest"),
		Refs: []OCIRef{{OCIRefBlob, blob.Sum([]byte("foreign"))}}, Actor: "ci", Time: t0})
	if !errors.Is(err, ErrOCIRefUnknown) {
		t.Fatalf("reference to a blob of another image = %v", err)
	}
	if ue.Error() == "" {
		t.Error("empty error text")
	}

	// A manifest alone (an artifact without blobs) makes the name known.
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: ociManifest("bare", "bare"), Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.HasOCIName(ctx, repo, "bare"); err != nil || !ok {
		t.Fatalf("HasOCIName with a manifest only = %v, %v", ok, err)
	}

	// Unstorable or empty lookups find nothing.
	if _, err := s.GetOCIManifest(ctx, repo, "bad\xff", img.Digest); !errors.Is(err, ErrNotFound) {
		t.Errorf("unstorable name: %v", err)
	}
	if _, err := s.GetOCIManifest(ctx, repo, name, blob.Digest{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("zero digest: %v", err)
	}
	if _, err := s.GetOCITag(ctx, repo, name, "bad\x00"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unstorable tag: %v", err)
	}
	if _, err := s.GetOCIBlobLink(ctx, "bad\x00", name, layer); !errors.Is(err, ErrNotFound) {
		t.Errorf("unstorable repo: %v", err)
	}
	if _, err := s.GetOCIBlobLink(ctx, repo, name, blob.Digest{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("zero link digest: %v", err)
	}
	if tags, err := s.ListOCITags(ctx, OCITagFilter{Repo: repo}); err != nil || len(tags) != 0 {
		t.Errorf("tags without a name = %v, %v", tags, err)
	}
	if tags, err := s.ListOCITags(ctx, OCITagFilter{Repo: repo, Name: name, After: "\xff"}); err != nil || len(tags) != 0 {
		t.Errorf("tags after an unstorable cursor = %v, %v", tags, err)
	}
	if ok, err := s.HasOCIName(ctx, repo, "bad\xff"); err != nil || ok {
		t.Errorf("HasOCIName(unstorable) = %v, %v", ok, err)
	}
}

func testOCIValidation(t *testing.T, s Store) {
	ctx := context.Background()
	good := func() OCIManifestPut {
		return OCIManifestPut{Manifest: ociManifest("app", "m"), Actor: "ci", Time: t0}
	}
	d := blob.Sum([]byte("d"))
	for name, mut := range map[string]func(p *OCIManifestPut){
		"no actor":         func(p *OCIManifestPut) { p.Actor = "" },
		"no time":          func(p *OCIManifestPut) { p.Time = time.Time{} },
		"no repo":          func(p *OCIManifestPut) { p.Manifest.Repo = "" },
		"no name":          func(p *OCIManifestPut) { p.Manifest.Name = "" },
		"no digest":        func(p *OCIManifestPut) { p.Manifest.Digest = blob.Digest{} },
		"no media type":    func(p *OCIManifestPut) { p.Manifest.MediaType = "" },
		"negative size":    func(p *OCIManifestPut) { p.Manifest.Size = -1 },
		"unstorable name":  func(p *OCIManifestPut) { p.Manifest.Name = "a\x00b" },
		"unstorable type":  func(p *OCIManifestPut) { p.Manifest.ArtifactType = "\xff" },
		"unstorable tag":   func(p *OCIManifestPut) { p.Tag = "\xff" },
		"unstorable actor": func(p *OCIManifestPut) { p.Actor = "\x00" },
		"bad ref kind":     func(p *OCIManifestPut) { p.Refs = []OCIRef{{"layer", d}} },
		"zero ref":         func(p *OCIManifestPut) { p.Refs = []OCIRef{{OCIRefBlob, blob.Digest{}}} },
		"self ref":         func(p *OCIManifestPut) { p.Refs = []OCIRef{{OCIRefManifest, p.Manifest.Digest}} },
		"duplicate ref":    func(p *OCIManifestPut) { p.Refs = []OCIRef{{OCIRefBlob, d}, {OCIRefBlob, d}} },
		"empty extra tag":  func(p *OCIManifestPut) { p.Tags = []OCITagPut{{Tag: ""}} },
		"unstorable extra": func(p *OCIManifestPut) { p.Tags = []OCITagPut{{Tag: "\xff"}} },
		"extra tag twice":  func(p *OCIManifestPut) { p.Tags = []OCITagPut{{Tag: "a"}, {Tag: "b"}, {Tag: "a", Move: true}} },
		"extra tag is tag": func(p *OCIManifestPut) { p.Tag, p.Tags = "a", []OCITagPut{{Tag: "a"}} },
	} {
		p := good()
		mut(&p)
		if _, err := s.PutOCIManifest(ctx, p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	for name, l := range map[string]OCIBlobLink{
		"no repo":    {Name: "app", Digest: d, CreatedAt: t0, CreatedBy: "ci"},
		"no name":    {Repo: "oci", Digest: d, CreatedAt: t0, CreatedBy: "ci"},
		"no creator": {Repo: "oci", Name: "app", Digest: d, CreatedAt: t0},
		"no digest":  {Repo: "oci", Name: "app", CreatedAt: t0, CreatedBy: "ci"},
		"no time":    {Repo: "oci", Name: "app", Digest: d, CreatedBy: "ci"},
		"unstorable": {Repo: "oci", Name: "a\xff", Digest: d, CreatedAt: t0, CreatedBy: "ci"},
	} {
		if err := s.LinkOCIBlob(ctx, l); !errors.Is(err, ErrInvalid) {
			t.Errorf("link %s: %v, want ErrInvalid", name, err)
		}
	}
	if ok, err := s.HasOCIName(ctx, "oci", "app"); err != nil || ok {
		t.Errorf("an invalid write left content: %v, %v", ok, err)
	}
}

// testOCIConcurrent races puts of one new manifest and one new tag from
// many writers: exactly one creates the manifest, and of writers pointing
// an immutable tag at different manifests exactly one wins.
func testOCIConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	const repo, name, n = "oci", "app", 8
	var wg sync.WaitGroup
	created := make(chan bool, n)
	for range n {
		wg.Go(func() {
			res, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: ociManifest(name, "same"), Tag: "same", Actor: "ci", Time: t0})
			if err != nil {
				t.Error(err)
			}
			created <- res.Created
		})
	}
	wg.Wait()
	close(created)
	wins := 0
	for c := range created {
		if c {
			wins++
		}
	}
	if wins != 1 {
		t.Errorf("%d puts created the same manifest, want 1", wins)
	}

	errs := make(chan error, n)
	for i := range n {
		wg.Go(func() {
			_, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: ociManifest(name, fmt.Sprint("m", i)), Tag: "race", Actor: "ci", Time: t0})
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	ok := 0
	for err := range errs {
		switch {
		case err == nil:
			ok++
		case !errors.Is(err, ErrExists):
			t.Errorf("racing tag: %v", err)
		}
	}
	if ok != 1 {
		t.Errorf("%d puts set the immutable tag, want 1", ok)
	}
}

// testOCITags covers OCIManifestPut.Tags: several tags set by one put, each
// with its own permission to move, all or none.
func testOCITags(t *testing.T, s Store) {
	ctx := context.Background()
	const repo, name = "oci", "library/tags"
	one, two := ociManifest(name, "tags one"), ociManifest(name, "tags two")
	res, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: one, Tags: []OCITagPut{{Tag: "v1"}, {Tag: "latest", Move: true}, {Tag: "1"}},
		Actor: "ci", Time: t0})
	if err != nil || !res.Created || !res.Moved.IsZero() || len(res.MovedTags) != 0 {
		t.Fatalf("first put = %+v, %v", res, err)
	}
	if tags, err := s.ListOCITags(ctx, OCITagFilter{Repo: repo, Name: name}); err != nil || !slices.Equal(tags, []string{"1", "latest", "v1"}) {
		t.Fatalf("tags = %v, %v", tags, err)
	}

	// One tag that may not move refuses the put whole: the manifest is
	// not stored and no other tag is set or moved.
	_, err = s.PutOCIManifest(ctx, OCIManifestPut{Manifest: two, Tag: "edge",
		Tags: []OCITagPut{{Tag: "latest", Move: true}, {Tag: "new"}, {Tag: "v1"}}, Actor: "ci", Time: t0.Add(time.Minute)})
	var te *OCITagExistsError
	if !errors.As(err, &te) || te.Tag != "v1" || te.Digest != one.Digest {
		t.Fatalf("put with an immutable tag = %v", err)
	}
	if _, err := s.GetOCIManifest(ctx, repo, name, two.Digest); !errors.Is(err, ErrNotFound) {
		t.Errorf("manifest of the refused put: %v", err)
	}
	for _, tag := range []string{"edge", "new"} {
		if _, err := s.GetOCITag(ctx, repo, name, tag); !errors.Is(err, ErrNotFound) {
			t.Errorf("tag %s of the refused put: %v", tag, err)
		}
	}
	if d, err := s.GetOCITag(ctx, repo, name, "latest"); err != nil || d != one.Digest {
		t.Errorf("latest after the refused put = %s, %v", d, err)
	}

	// Tags that may move do, and the result names each with where it was.
	res, err = s.PutOCIManifest(ctx, OCIManifestPut{Manifest: two, Tag: "edge",
		Tags: []OCITagPut{{Tag: "new"}, {Tag: "latest", Move: true}, {Tag: "1", Move: true}}, Actor: "ci", Time: t0.Add(time.Minute)})
	moved := []OCITagMove{{Tag: "1", From: one.Digest}, {Tag: "latest", From: one.Digest}}
	if err != nil || !res.Created || !res.Moved.IsZero() || !slices.Equal(res.MovedTags, moved) {
		t.Fatalf("moving put = %+v, %v", res, err)
	}
	for tag, want := range map[string]blob.Digest{"1": two.Digest, "latest": two.Digest, "new": two.Digest, "edge": two.Digest, "v1": one.Digest} {
		if d, err := s.GetOCITag(ctx, repo, name, tag); err != nil || d != want {
			t.Errorf("tag %s = %s, %v, want %s", tag, d, err, want)
		}
	}

	// Tag and Tags together: Moved is Tag's, MovedTags the others', in tag
	// order wherever Tag sorts among them.
	three := ociManifest(name, "tags three")
	res, err = s.PutOCIManifest(ctx, OCIManifestPut{Manifest: three, Tag: "latest", MoveTag: true,
		Tags: []OCITagPut{{Tag: "new", Move: true}, {Tag: "1", Move: true}, {Tag: "three"}}, Actor: "ci", Time: t0.Add(2 * time.Minute)})
	moved = []OCITagMove{{Tag: "1", From: two.Digest}, {Tag: "new", From: two.Digest}}
	if err != nil || !res.Created || res.Moved != two.Digest || !slices.Equal(res.MovedTags, moved) {
		t.Fatalf("put with Tag and Tags = %+v, %v", res, err)
	}
	_, err = s.PutOCIManifest(ctx, OCIManifestPut{Manifest: two, Tag: "v1", Tags: []OCITagPut{{Tag: "1", Move: true}}, Actor: "ci", Time: t0.Add(3 * time.Minute)})
	if !errors.As(err, &te) || te.Tag != "v1" {
		t.Fatalf("put whose Tag may not move = %v", err)
	}
	if d, _ := s.GetOCITag(ctx, repo, name, "1"); d != three.Digest {
		t.Errorf("tag 1 after the refused put = %s", d)
	}
	res, err = s.PutOCIManifest(ctx, OCIManifestPut{Manifest: two, Tag: "latest", MoveTag: true,
		Tags: []OCITagPut{{Tag: "new", Move: true}, {Tag: "1", Move: true}}, Actor: "ci", Time: t0.Add(4 * time.Minute)})
	if err != nil || res.Moved != three.Digest || len(res.MovedTags) != 2 {
		t.Fatalf("moving back = %+v, %v", res, err)
	}

	// Setting tags again on the manifest they point at moves nothing.
	res, err = s.PutOCIManifest(ctx, OCIManifestPut{Manifest: two, Tags: []OCITagPut{{Tag: "latest"}, {Tag: "new"}}, Actor: "ci", Time: t0.Add(time.Hour)})
	if err != nil || res.Created || len(res.MovedTags) != 0 {
		t.Fatalf("repeated put = %+v, %v", res, err)
	}
}

// testOCITagsConcurrent races puts that move the same tags, named through
// Tag, Tags or both and in different orders, with deletes of the
// manifests the tags point at. The manifests are stored first, untagged,
// so that the racing puts take no usage lock and meet on the tag rows
// alone. Every put and delete succeeds (tag rows are locked in one order,
// so none is a deadlock's victim past its retries, and a tag row deleted
// under a put is set again), and since every delete is of a first-round
// manifest and every second-round put sets a and b, both end on a
// second-round manifest: a missing tag is a lost write.
func testOCITagsConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	const repo, name, n = "oci", "library/racing", 12
	put := func(i int) OCIManifestPut {
		p := OCIManifestPut{Manifest: ociManifest(name, fmt.Sprint("racing ", i)), Actor: "ci", Time: t0.Add(time.Duration(i) * time.Second)}
		switch i % 3 {
		case 0:
			p.Tags = []OCITagPut{{Tag: "a", Move: true}, {Tag: "b", Move: true}, {Tag: "c", Move: true}}
		case 1:
			p.Tag, p.MoveTag = "c", true
			p.Tags = []OCITagPut{{Tag: "b", Move: true}, {Tag: "a", Move: true}}
		default:
			p.Tag, p.MoveTag = "b", true
			p.Tags = []OCITagPut{{Tag: "a", Move: true}}
		}
		return p
	}
	second := map[blob.Digest]bool{}
	for i := range 2 * n {
		p := put(i)
		p.Tag, p.Tags = "", nil
		if _, err := s.PutOCIManifest(ctx, p); err != nil {
			t.Fatalf("storing manifest %d: %v", i, err)
		}
		if i >= n {
			second[p.Manifest.Digest] = true
		}
	}
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			if res, err := s.PutOCIManifest(ctx, put(i)); err != nil || res.Created {
				t.Errorf("put %d = %+v, %v", i, res, err)
			}
		})
	}
	wg.Wait()
	// The first round's manifests are deleted, tags and all, while a
	// second round moves the tags to manifests that stay.
	for i := range n {
		wg.Go(func() {
			if _, err := s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: repo, Name: name, Digest: put(i).Manifest.Digest}); err != nil {
				t.Errorf("delete %d: %v", i, err)
			}
		})
		wg.Go(func() {
			if res, err := s.PutOCIManifest(ctx, put(n+i)); err != nil || res.Created {
				t.Errorf("put %d = %+v, %v", n+i, res, err)
			}
		})
	}
	wg.Wait()
	for _, tag := range []string{"a", "b", "c"} {
		d, err := s.GetOCITag(ctx, repo, name, tag)
		if err != nil || !second[d] {
			t.Errorf("tag %s = %s, %v, want a manifest of the second round", tag, d, err)
		}
	}
}

// TestPostgresOCITagDeletedUnderPut: a put whose tag row is held, then
// deleted, by another transaction (a delete of the manifest the tag
// pointed at) finds the row at its insert and gone at its read; it sets
// the tag again rather than failing.
func TestPostgresOCITagDeletedUnderPut(t *testing.T) {
	testDSN(t)
	pg := newTestPostgres(t)
	s := autoPin(pg)
	ctx := context.Background()
	const repo, name = "oci", "library/held"
	one, two := ociManifest(name, "held one"), ociManifest(name, "held two")
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: one, Tag: "latest", Tags: []OCITagPut{{Tag: "stable"}}, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: two, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	tx, err := pg.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockOCITagsOf(ctx, tx, repo, name, one.Digest); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: two, Tag: "stable", MoveTag: true,
			Tags: []OCITagPut{{Tag: "latest", Move: true}}, Actor: "ci", Time: t0.Add(time.Minute)})
		done <- err
	}()
	// Wait until the put's read of a tag row blocks on this transaction's
	// lock: its insert has then found the row and done nothing.
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := pg.pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE wait_event_type = 'Lock' AND query LIKE 'SELECT digest FROM oci_tags%FOR UPDATE%'
			AND pg_backend_pid() <> pid AND $1 = ANY(pg_blocking_pids(pid))`, tx.Conn().PgConn().PID()).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("the put did not wait for the held tags: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the put never waited on a held tag row")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM oci_tags WHERE repo = $1 AND name = $2 AND digest = $3`, repo, name, one.Digest[:]); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("put after its tags were deleted: %v", err)
	}
	for _, tag := range []string{"latest", "stable"} {
		if d, err := s.GetOCITag(ctx, repo, name, tag); err != nil || d != two.Digest {
			t.Errorf("tag %s = %s, %v, want %s", tag, d, err, two.Digest)
		}
	}
}
