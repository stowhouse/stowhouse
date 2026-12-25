package ui_test

import (
	"context"
	"crypto/sha1" //nolint:gosec // What a search is asked for.
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// assetFaultStore is the in-memory store whose file search fails on
// demand.
type assetFaultStore struct {
	*testutil.Store
	err error
}

func (s *assetFaultStore) SearchAssets(ctx context.Context, q meta.AssetQuery) ([]meta.Asset, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.Store.SearchAssets(ctx, q)
}

// TestAssetsPage finds stored files by checksum and coordinates from the
// form, links each to its package, and pages.
func TestAssetsPage(t *testing.T) {
	var fs *assetFaultStore
	e := newEnvWith(t, true, func(s *testutil.Store) meta.Store {
		fs = &assetFaultStore{Store: s}
		return fs
	})
	viewer, _ := e.signIn(t, "victor", "viewers")
	expect(t, "link", e.get(t, "/ui/search", viewer), http.StatusOK, `href="/ui/search/assets"`, `<option value="maven">`)
	r := e.get(t, "/ui/search/assets", viewer)
	wantHeaders(t, "form", r)
	expect(t, "form", r, http.StatusOK, `name="checksum"`, `<option value="npm">`, `<option value="-created">`)
	if strings.Contains(r.body, `id="files-h"`) {
		t.Error("the form alone shows a result")
	}

	put := func(name, version, file, content string) {
		t.Helper()
		d := blob.Sum([]byte(content))
		if err := e.store.PutArtifact(t.Context(), meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "npm",
			Coordinates: coord.Coordinates{Ecosystem: "npm", Name: name, Version: version}, Filename: file}, Digest: d, Size: 2048,
			SHA1: sha1.Sum([]byte(content)), Pin: testutil.PinBlob(t, e.store, d)}); err != nil { //nolint:gosec // As above.
			t.Fatal(err)
		}
	}
	put("@acme/pad", "1.3.0", "pad-<1.3.0>.tgz", "pad")
	for i := range 55 {
		put("many", fmt.Sprintf("1.0.%02d", i), "many.tgz", fmt.Sprint("many ", i))
	}
	h1 := sha1.Sum([]byte("pad")) //nolint:gosec // As above.
	sum1, sum256 := hex.EncodeToString(h1[:]), blob.Sum([]byte("pad"))
	want := []string{`href="/ui/repositories/npm/versions?package=%40acme%2Fpad">@acme/pad</a>`, "1.3.0", "pad-&lt;1.3.0&gt;.tgz", "2.0 KiB", sum256.String(), sum1,
		`<table class="search" role="table">`, `<th scope="col" role="columnheader" class="num">Size</th>`, `<a class="button quiet clear-link" href="/ui/search/assets">Clear</a>`}
	for _, q := range []string{"checksum=" + sum1, "checksum=" + sum256.Hex(), "checksum=+" + sum256.String() + "+", "name=pad&group=@acme&version=1.*&format=npm&repo=npm&sort=-size"} {
		r := e.get(t, "/ui/search/assets?"+q, viewer)
		expect(t, q, r, http.StatusOK, want...)
		if strings.Contains(r.body, `class="pager"`) {
			t.Errorf("%s: one page of files has page links", q)
		}
	}
	expect(t, "what was asked", e.get(t, "/ui/search/assets?name=PAD&format=npm&repo=npm&sort=-size", viewer), http.StatusOK, `value="PAD"`,
		`<option value="npm" selected>`, `<option value="-size" selected>`)
	expect(t, "no match", e.get(t, "/ui/search/assets?checksum="+strings.Repeat("a", 40), viewer), http.StatusOK, "No file matches", "try the SHA-256")

	r = e.get(t, "/ui/search/assets?name=many&sort=version", viewer)
	expect(t, "first page", r, http.StatusOK, "1.0.00", "1.0.49", "More files")
	_, next, _ := strings.Cut(r.body, `<nav class="pager" aria-label="File pages">`)
	_, next, _ = strings.Cut(next, `<a href="`)
	next, _, _ = strings.Cut(next, `"`)
	r = e.get(t, strings.ReplaceAll(next, "&amp;", "&"), viewer)
	expect(t, "second page", r, http.StatusOK, "1.0.50", "1.0.54", `href="/ui/search/assets?name=many&amp;sort=version">First page`)
	if strings.Contains(r.body, "1.0.49<") || strings.Contains(r.body, "More files") {
		t.Error("the second page repeats the first or promises a third")
	}

	expect(t, "version alone", e.get(t, "/ui/search/assets?version=1", viewer), http.StatusBadRequest)
	expect(t, "bad checksum", e.get(t, "/ui/search/assets?checksum=abc", viewer), http.StatusBadRequest)
	expect(t, "bad cursor", e.get(t, "/ui/search/assets?name=many&after=x", viewer), http.StatusBadRequest)
	expect(t, "unknown repository", e.get(t, "/ui/search/assets?name=many&repo=nope", viewer), http.StatusNotFound)
	if r := e.get(t, "/ui/search/assets?name=many", nil); r.code == http.StatusOK || strings.Contains(r.body, "many.tgz") {
		t.Errorf("signed out = %d", r.code)
	}
	fs.err = meta.ErrAssetSearchTimeout
	expect(t, "timeout", e.get(t, "/ui/search/assets?name=many", viewer), http.StatusBadRequest, "took too long")
	fs.err = errors.New(faultText + ": SearchAssets")
	expectInternal(t, "SearchAssets", e.get(t, "/ui/search/assets?name=many", viewer))
}
