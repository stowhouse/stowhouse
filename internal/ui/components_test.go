package ui_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// componentFaultStore is the in-memory store whose component search fails
// on demand.
type componentFaultStore struct {
	*testutil.Store
	err error
}

func (s *componentFaultStore) ListRepositoryComponents(ctx context.Context, f meta.RepositoryComponentFilter) ([]meta.RepositoryComponent, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.Store.ListRepositoryComponents(ctx, f)
}

// TestComponentsPage finds the versions that contain a component from the
// SBOM page's search box, links each to its package, and says that only
// versions with an SBOM were searched.
func TestComponentsPage(t *testing.T) {
	var fs *componentFaultStore
	e := newEnvWith(t, true, func(s *testutil.Store) meta.Store {
		fs = &componentFaultStore{Store: s}
		return fs
	})
	ctx := t.Context()
	viewer, _ := e.signIn(t, "victor", "viewers")
	const caveat = "Only versions with a stored SBOM are searched"
	expect(t, "search box", e.get(t, "/ui/sboms", viewer), http.StatusOK, `action="/ui/sboms/components"`, `name="version"`)
	r := e.get(t, "/ui/sboms/components", viewer)
	expect(t, "form", r, http.StatusOK, caveat, `href="/ui/sboms" aria-current="page"`, `name="purl"`)
	if strings.Contains(r.body, "Versions that contain it") {
		t.Error("the form alone shows a result")
	}

	comps := []meta.SBOMComponent{{Name: "<lodash>", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20"}, {Name: "core", PURL: "pkg:npm/%40babel/core"}}
	for range 60 {
		comps = append(comps, meta.SBOMComponent{Name: "many", Version: time.Duration(len(comps)).String()})
	}
	for _, held := range []bool{true, false} {
		c := coord.Coordinates{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0"}
		d := blob.Sum([]byte("held"))
		if held {
			if err := e.store.PutArtifact(ctx, meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "npm", Coordinates: c, Filename: "left-pad-1.3.0.tgz"},
				Digest: d, Size: 2048, Pin: testutil.PinBlob(t, e.store, d)}); err != nil {
				t.Fatal(err)
			}
		} else {
			d, comps = blob.Sum([]byte("not held")), []meta.SBOMComponent{{Name: "<lodash>", Version: "6.6.6"}}
		}
		row := meta.SBOM{Coordinates: c, ArtifactDigest: d, Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.6", DocumentDigest: d,
			DocumentSize: 10, Components: len(comps), Source: meta.SBOMSourceUpload, CreatedAt: time.Now(), CreatedBy: "ci"}
		row.Pin = testutil.PinBlob(t, e.store, d)
		if _, _, err := e.store.PutSBOM(ctx, row, comps); err != nil {
			t.Fatal(err)
		}
	}

	r = e.get(t, "/ui/sboms/components?name=%3CLODASH%3E", viewer)
	expect(t, "by name", r, http.StatusOK, caveat, "&lt;lodash&gt;", "4.17.20", "left-pad-1.3.0.tgz", "pkg:npm/lodash@4.17.20",
		`href="/ui/repositories/npm/versions?package=left-pad"`, `value="&lt;LODASH&gt;"`)
	if strings.Contains(r.body, "6.6.6") {
		t.Error("the page lists a component of bytes no repository holds")
	}
	if strings.Contains(r.body, "First page") || strings.Contains(r.body, "More versions") {
		t.Error("a single page has pager links")
	}
	expect(t, "by purl", e.get(t, "/ui/sboms/components?purl=pkg:npm/@babel/core&repo=npm", viewer), http.StatusOK, "left-pad", "not stated",
		`<option value="npm" selected>`, `href="/ui/sboms?repo=npm"`)
	expect(t, "no match", e.get(t, "/ui/sboms/components?name=nope", viewer), http.StatusOK, "No stored SBOM lists this component.",
		"Versions without an SBOM were not searched.", caveat)
	expect(t, "first page", e.get(t, "/ui/sboms/components?name=man*", viewer), http.StatusOK, `href="/ui/sboms/components?name=man%2A&amp;offset=50"`)
	expect(t, "second page", e.get(t, "/ui/sboms/components?name=man*&offset=50", viewer), http.StatusOK, "First page")

	expect(t, "version alone", e.get(t, "/ui/sboms/components?version=1", viewer), http.StatusBadRequest)
	expect(t, "bad purl", e.get(t, "/ui/sboms/components?purl=lodash", viewer), http.StatusBadRequest)
	expect(t, "bad offset", e.get(t, "/ui/sboms/components?name=many&offset=x", viewer), http.StatusBadRequest)
	expect(t, "unknown repository", e.get(t, "/ui/sboms/components?name=many&repo=nope", viewer), http.StatusNotFound)
	if r := e.get(t, "/ui/sboms/components?name=many", nil); r.code == http.StatusOK || strings.Contains(r.body, "left-pad") {
		t.Errorf("signed out = %d", r.code)
	}
	fs.err = meta.ErrComponentSearchTimeout
	expect(t, "timeout", e.get(t, "/ui/sboms/components?name=many", viewer), http.StatusBadRequest, "took too long")
	fs.err = errors.New(faultText + ": ListRepositoryComponents")
	expectInternal(t, "ListRepositoryComponents", e.get(t, "/ui/sboms/components?name=many", viewer))
}
