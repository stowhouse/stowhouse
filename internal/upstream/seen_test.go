package upstream

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func manifestArtifactKey(d blob.Digest) meta.ArtifactKey {
	return meta.ArtifactKey{Repo: "ignored", Coordinates: coord.Coordinates{Ecosystem: "oci", Name: "library/alpine", Version: d.String()}, Filename: "manifest"}
}

func TestIndexDocument(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	f.handle(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("manifest")) })
	doc, err := f.client.Document(ctx, DocumentRequest{Key: "m", URL: "/m"})
	if err != nil {
		t.Fatal(err)
	}
	_ = doc.Body.Close()
	key := manifestArtifactKey(doc.Digest)
	first, err := f.client.IndexDocument(ctx, key, doc, "https://x/m")
	if err != nil {
		t.Fatal(err)
	}
	if !first.CreatedAt.Equal(t0) || first.Repo != "npm" || first.Digest != doc.Digest || first.Size != doc.Size {
		t.Fatalf("indexed = %+v", first)
	}
	// Indexed again later: the first time stands.
	f.clock.Advance(48 * time.Hour)
	again, err := f.client.IndexDocument(ctx, key, doc, "https://x/m")
	if err != nil || !again.CreatedAt.Equal(t0) {
		t.Fatalf("again = %+v, %v", again, err)
	}
	// The indexed key serves Artifact from the store, no upstream request.
	hits := f.hits.Load()
	art, err := f.client.Artifact(ctx, ArtifactRequest{Key: key, URL: "/m", Expect: doc.Digest})
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, art.Body); got != "manifest" || art.Result != CacheHit || f.hits.Load() != hits {
		t.Fatalf("artifact = %q %s", got, art.Result)
	}
	if a, err := f.client.Indexed(ctx, key); err != nil || !a.CreatedAt.Equal(t0) {
		t.Fatalf("Indexed = %+v, %v", a, err)
	}
	if _, err := f.client.Indexed(ctx, manifestArtifactKey(blob.Sum([]byte("other")))); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("Indexed of a missing key: %v", err)
	}
}

func TestIndexDocumentErrors(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	d := blob.Sum([]byte("x"))
	doc := &Document{Digest: d, Size: 1}
	for name, tc := range map[string]struct {
		key meta.ArtifactKey
		doc *Document
	}{
		"no document": {manifestArtifactKey(d), nil},
		"no digest":   {manifestArtifactKey(d), &Document{}},
		"no version":  {func() meta.ArtifactKey { k := manifestArtifactKey(d); k.Coordinates.Version = ""; return k }(), doc},
		"no filename": {func() meta.ArtifactKey { k := manifestArtifactKey(d); k.Filename = ""; return k }(), doc},
		"bad coords":  {func() meta.ArtifactKey { k := manifestArtifactKey(d); k.Coordinates.Ecosystem = "OCI"; return k }(), doc},
	} {
		if _, err := f.client.IndexDocument(ctx, tc.key, tc.doc, ""); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	boom := errors.New("boom")
	f.meta.readErr = boom
	if _, err := f.client.IndexDocument(ctx, manifestArtifactKey(d), doc, ""); !errors.Is(err, boom) {
		t.Errorf("read failure: %v", err)
	}
	f.meta.readErr = nil
	f.meta.putErr = boom
	if _, err := f.client.IndexDocument(ctx, manifestArtifactKey(d), doc, ""); !errors.Is(err, boom) {
		t.Errorf("write failure: %v", err)
	}
}

func TestLink(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	p1, p2 := blob.Sum([]byte("p1")), blob.Sum([]byte("p2"))
	if _, ok, err := f.client.Linked(ctx, "via/a"); ok || err != nil {
		t.Fatalf("unlinked: %v %v", ok, err)
	}
	if err := f.client.Link(ctx, "via/a", p1); err != nil {
		t.Fatal(err)
	}
	if err := f.client.Link(ctx, "via/a", p2); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := f.client.Linked(ctx, "via/a"); !ok || err != nil || got != p1 {
		t.Fatalf("Linked = %s %v %v, want the first target", got, ok, err)
	}
	// A link is never an artifact: Artifact for the target fetches it.
	if _, err := f.client.Indexed(ctx, manifestArtifactKey(p1)); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("a link created an artifact index entry: %v", err)
	}
	// A cached document under the key is not a link.
	f.handle(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("doc")) })
	doc, err := f.client.Document(ctx, DocumentRequest{Key: "plain", URL: "/d"})
	if err != nil {
		t.Fatal(err)
	}
	_ = doc.Body.Close()
	if _, ok, _ := f.client.Linked(ctx, "plain"); ok {
		t.Error("a document read as a link")
	}
	for _, bad := range []error{f.client.Link(ctx, "", p1), f.client.Link(ctx, "k", blob.Digest{})} {
		if bad == nil {
			t.Error("invalid link accepted")
		}
	}
	boom := errors.New("boom")
	f.meta.readErr = boom
	if err := f.client.Link(ctx, "via/b", p1); !errors.Is(err, boom) {
		t.Errorf("Link read failure: %v", err)
	}
	if _, _, err := f.client.Linked(ctx, "via/a"); !errors.Is(err, boom) {
		t.Errorf("Linked read failure: %v", err)
	}
}

// failPutDocs fails PutDocument.
type failPutDocs struct{ *fakeMeta }

func (failPutDocs) PutDocument(context.Context, meta.Document) error { return errors.New("boom") }

// vanishingMeta loses every artifact it is given: the read after a write
// finds nothing.
type vanishingMeta struct{ *fakeMeta }

func (vanishingMeta) PutArtifact(context.Context, meta.Artifact) error { return nil }

func TestIndexAndLinkStoreFailures(t *testing.T) {
	cfg := testConfig()
	cfg.URL = "https://registry.example"
	c, err := New(Options{Repo: "oci", Config: cfg, Blobs: nopBlobs{}, Meta: vanishingMeta{newFakeMeta()}})
	if err != nil {
		t.Fatal(err)
	}
	d := blob.Sum([]byte("x"))
	if _, err := c.IndexDocument(context.Background(), manifestArtifactKey(d), &Document{Digest: d}, ""); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("read back: %v", err)
	}
	c, err = New(Options{Repo: "oci", Config: cfg, Blobs: nopBlobs{}, Meta: failPutDocs{newFakeMeta()}})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Link(context.Background(), "k", d); err == nil {
		t.Error("link write failure not reported")
	}
}
