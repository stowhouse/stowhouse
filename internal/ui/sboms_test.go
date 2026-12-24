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

// sbomIndexFaultStore is the in-memory store whose SBOM index fails on
// demand.
type sbomIndexFaultStore struct {
	*testutil.Store
	failList, failCoverage bool
}

func (s *sbomIndexFaultStore) ListRepositorySBOMs(ctx context.Context, f meta.RepositorySBOMFilter) ([]meta.RepositorySBOM, error) {
	if s.failList {
		return nil, errors.New(faultText + ": ListRepositorySBOMs")
	}
	return s.Store.ListRepositorySBOMs(ctx, f)
}

func (s *sbomIndexFaultStore) SBOMCoverage(ctx context.Context, repos []meta.SBOMRepo) ([]meta.SBOMCoverage, error) {
	if s.failCoverage {
		return nil, errors.New(faultText + ": SBOMCoverage")
	}
	return s.Store.SBOMCoverage(ctx, repos)
}

// TestSBOMsPage shows coverage by repository and the stored SBOMs of the
// bytes repositories hold, linking to each package's versions page and
// its components as JSON, filtered by GET parameters and paged.
func TestSBOMsPage(t *testing.T) {
	var fs *sbomIndexFaultStore
	e := newEnvWith(t, true, func(s *testutil.Store) meta.Store {
		fs = &sbomIndexFaultStore{Store: s}
		return fs
	})
	ctx := t.Context()
	viewer, _ := e.signIn(t, "victor", "viewers")
	r := e.get(t, "/ui/sboms", viewer)
	expect(t, "empty", r, http.StatusOK, "Coverage by repository", "No SBOM is stored yet.", `href="/ui/sboms" aria-current="page"`)

	// Two cached versions of left-pad in the npm proxy; one has two SBOMs,
	// and a third SBOM describes bytes the proxy does not hold.
	for _, v := range []string{"1.3.0", "1.4.0"} {
		c := coord.Coordinates{Ecosystem: "npm", Name: "left-pad", Version: v}
		d := blob.Sum([]byte("left-pad " + v))
		if err := e.store.PutArtifact(ctx, meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "npm", Coordinates: c, Filename: "left-pad-" + v + ".tgz"},
			Digest: d, Size: 2048, Pin: testutil.PinBlob(t, e.store, d)}); err != nil {
			t.Fatal(err)
		}
	}
	c := coord.Coordinates{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0"}
	for _, tt := range []struct{ artifact, format, spec, tool, source string }{
		{"left-pad 1.3.0", meta.SBOMFormatCycloneDX, "1.6", "syft 1.18.0", meta.SBOMSourceReferrer},
		{"left-pad 1.3.0", meta.SBOMFormatSPDX, "2.3", "trivy <0.58>", meta.SBOMSourceUpload},
		{"other bytes", meta.SBOMFormatSPDX, "2.3", "evil-tool", meta.SBOMSourceUpload},
	} {
		row := meta.SBOM{Coordinates: c, ArtifactDigest: blob.Sum([]byte(tt.artifact)), Format: tt.format, SpecVersion: tt.spec,
			Tool: tt.tool, DocumentDigest: blob.Sum([]byte("doc " + tt.artifact + tt.format)), DocumentSize: 10, Components: 2, Source: tt.source,
			CreatedAt: time.Now(), CreatedBy: "ci"}
		row.Pin = testutil.PinBlob(t, e.store, row.DocumentDigest)
		if _, _, err := e.store.PutSBOM(ctx, row, []meta.SBOMComponent{{Name: "a"}, {Name: "b"}}); err != nil {
			t.Fatal(err)
		}
	}

	r = e.get(t, "/ui/sboms", viewer)
	expect(t, "list", r, http.StatusOK, "CycloneDX 1.6", "SPDX 2.3", "syft 1.18.0", "trivy &lt;0.58&gt;", "oci-referrer", "left-pad-1.3.0.tgz",
		`href="/ui/repositories/npm/versions?package=left-pad"`, `href="/api/v1/packages/npm/left-pad/1.3.0/sbom"`,
		`<meter aria-label="SBOM coverage of npm" min="0" max="2" low="2" optimum="2" value="1">50%</meter> 50%`, `href="/ui/sboms?repo=npm"`)
	if strings.Contains(r.body, "evil-tool") {
		t.Error("the page lists an SBOM of bytes no repository holds")
	}
	if strings.Contains(r.body, "Older SBOMs") || strings.Contains(r.body, "First page") {
		t.Error("a single page has pager links")
	}

	r = e.get(t, "/ui/sboms?format=spdx&source=upload&repo=npm", viewer)
	expect(t, "filtered", r, http.StatusOK, "SPDX 2.3", `<option value="spdx" selected>`, `<option value="upload" selected>`,
		`<option value="npm" selected>`, "Clear")
	if strings.Contains(r.body, "CycloneDX 1.6") {
		t.Error("the format filter lists a CycloneDX SBOM")
	}
	expect(t, "no match", e.get(t, "/ui/sboms?source=attestation", viewer), http.StatusOK, "No stored SBOM matches.")
	expect(t, "second page", e.get(t, "/ui/sboms?offset=1", viewer), http.StatusOK, "CycloneDX 1.6", "First page")
	expect(t, "bad format", e.get(t, "/ui/sboms?format=xml", viewer), http.StatusBadRequest)
	expect(t, "bad offset", e.get(t, "/ui/sboms?offset=x", viewer), http.StatusBadRequest)
	expect(t, "unknown repository", e.get(t, "/ui/sboms?repo=nope", viewer), http.StatusNotFound)
	if r := e.get(t, "/ui/sboms", nil); r.code == http.StatusOK {
		t.Errorf("signed out = %d", r.code)
	}

	fs.failCoverage = true
	expectInternal(t, "SBOMCoverage", e.get(t, "/ui/sboms", viewer))
	fs.failCoverage = false
	fs.failList = true
	expectInternal(t, "ListRepositorySBOMs", e.get(t, "/ui/sboms", viewer))
}

// TestSBOMsPageHostedLink links an SBOM of a hosted repository to the
// hosted package page, which shows the published versions, and the page
// it links to lists the SBOM.
func TestSBOMsPageHostedLink(t *testing.T) {
	e, _ := hpEnv(t)
	ctx := t.Context()
	row := meta.SBOM{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "@acme/widget", Version: "1.0.0"},
		ArtifactDigest: blob.Sum([]byte("a")), Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.6", Tool: "syft 1.18.0",
		DocumentDigest: blob.Sum([]byte("doc")), DocumentSize: 3, Source: meta.SBOMSourceUpload, CreatedAt: time.Now(), CreatedBy: "ci"}
	row.Pin = testutil.PinBlob(t, e.store, row.DocumentDigest)
	if _, _, err := e.store.PutSBOM(ctx, row, nil); err != nil {
		t.Fatal(err)
	}
	viewer, _ := e.signIn(t, "victor", "viewers")
	const link = "/ui/hosted/npm-int/packages/@acme%2Fwidget"
	r := e.get(t, "/ui/sboms", viewer)
	expect(t, "list", r, http.StatusOK, `href="`+link+`"`, `aria-label="SBOM coverage of npm-int"`)
	if strings.Contains(r.body, "/ui/repositories/npm-int/versions") {
		t.Error("a hosted package links to the cached versions page")
	}
	expect(t, "hosted package page", e.get(t, link, viewer), http.StatusOK, "@acme/widget", "1.0.0", "syft 1.18.0")
}
