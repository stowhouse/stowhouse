package api_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

func sbomFixture(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../sbom/testdata/syft-cyclonedx.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type sbomReply struct {
	Repository, Package, Version string
	SBOMs                        []struct {
		ID             int64
		Format         string
		File           string
		ArtifactDigest string `json:"artifact_digest"`
		MediaType      string `json:"media_type"`
		ComponentCount int    `json:"component_count"`
		Components     []struct {
			Name, Version, PURL string
			Licences            []string
		}
	}
}

// TestSBOMAPI uploads an SBOM for a hosted npm version through the upload
// route (repository token auth, mounted beside the admin API), reads it
// back through the admin API, and checks that only SBOMs of bytes the
// repository holds are listed.
func TestSBOMAPI(t *testing.T) {
	e := hostedEnv(t)
	const upload = "/api/v1/hosted/npm-int/sboms/%40acme%2Fwidget/1.0.0"
	r := e.do(t, http.MethodPut, upload, with(admin(), "Content-Type", sbom.MediaTypeCycloneDX), sbomFixture(t))
	expect(t, "upload", r, http.StatusCreated, "")

	const read = "/api/v1/packages/npm-int/%40acme%2Fwidget/1.0.0/sbom"
	var got sbomReply
	r = e.do(t, http.MethodGet, read, admin(), nil)
	expect(t, "read", r, http.StatusOK, "")
	if decode(t, r, &got) != nil || got.Repository != "npm-int" || got.Package != "@acme/widget" || got.Version != "1.0.0" || len(got.SBOMs) != 1 {
		t.Fatalf("read = %s", body(r))
	}
	s := got.SBOMs[0]
	if s.Format != "cyclonedx" || s.File != "@acme/widget/-/widget-1.0.0.tgz" || s.ArtifactDigest != blob.Sum([]byte("a")).String() ||
		s.MediaType != sbom.MediaTypeCycloneDX || s.ComponentCount != 4 || len(s.Components) != 4 ||
		s.Components[2].Name != "left-pad" || !slices.Equal(s.Components[2].Licences, []string{"WTFPL"}) {
		t.Errorf("sbom = %+v", s)
	}

	// Another version has none, and so has the same version in another
	// repository that does not hold these bytes.
	got = sbomReply{}
	r = e.do(t, http.MethodGet, "/api/v1/packages/npm-int/%40acme%2Fwidget/1.1.0/sbom", admin(), nil)
	if expect(t, "other version", r, http.StatusOK, ""); decode(t, r, &got) != nil || got.SBOMs == nil || len(got.SBOMs) != 0 {
		t.Errorf("other version = %s", body(r))
	}

	// A proxy's cached artifact: the SBOM of its digest is listed, one of
	// other bytes under the same coordinates is not.
	ctx := t.Context()
	c := coord.Coordinates{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0"}
	if err := e.store.PutArtifact(ctx, meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "npm", Coordinates: c, Filename: "left-pad-1.3.0.tgz"},
		Digest: blob.Sum([]byte("lp")), Size: 2, Pin: testutil.PinBlob(t, e.store, blob.Sum([]byte("lp")))}); err != nil {
		t.Fatal(err)
	}
	for _, art := range []string{"lp", "other bytes"} {
		row := meta.SBOM{Coordinates: c, ArtifactDigest: blob.Sum([]byte(art)), Format: meta.SBOMFormatSPDX, SpecVersion: "2.3",
			DocumentDigest: blob.Sum([]byte("doc " + art)), DocumentSize: 9, Source: meta.SBOMSourceReferrer, CreatedAt: time.Now(), CreatedBy: "test"}
		row.Pin = testutil.PinBlob(t, e.store, row.DocumentDigest)
		if _, _, err := e.store.PutSBOM(ctx, row, nil); err != nil {
			t.Fatal(err)
		}
	}
	got = sbomReply{}
	r = e.do(t, http.MethodGet, "/api/v1/packages/npm/left-pad/1.3.0/sbom", admin(), nil)
	if expect(t, "proxy", r, http.StatusOK, ""); decode(t, r, &got) != nil || len(got.SBOMs) != 1 ||
		got.SBOMs[0].File != "left-pad-1.3.0.tgz" || got.SBOMs[0].Components == nil {
		t.Errorf("proxy = %s", body(r))
	}

	expect(t, "unknown repository", e.do(t, http.MethodGet, "/api/v1/packages/nope/a/1/sbom", admin(), nil), http.StatusNotFound, "")
	expect(t, "group", e.do(t, http.MethodPost, "/api/v1/repositories", admin(),
		map[string]any{"name": "all", "format": "npm", "type": "group", "group": map[string]any{"members": []string{"npm", "npm-int"}}}), http.StatusCreated, "")
	expect(t, "group read", e.do(t, http.MethodGet, "/api/v1/packages/all/left-pad/1.3.0/sbom", admin(), nil), http.StatusBadRequest, "repo")

	// The package-wide listing the web UI shows: none for a group, a
	// validation error without a package, refused without a role.
	svc := e.srv.API()
	adminID := session.Identity{Principal: "a", Role: "admin"}
	if held, err := svc.PackageSBOMs(ctx, adminID, "npm-int", "@acme/widget"); err != nil || len(held) != 1 || held[0].Path == "" {
		t.Errorf("PackageSBOMs = %+v, %v", held, err)
	}
	if held, err := svc.PackageSBOMs(ctx, adminID, "all", "left-pad"); err != nil || held == nil || len(held) != 0 {
		t.Errorf("PackageSBOMs(group) = %+v, %v", held, err)
	}
	if _, err := svc.PackageSBOMs(ctx, adminID, "npm", ""); api.Status(err).Field != "package" {
		t.Errorf("PackageSBOMs without a package: %v", err)
	}
	if _, err := svc.VersionSBOMs(ctx, session.Identity{}, "npm", "left-pad", "1.3.0"); api.Status(err).Status != http.StatusForbidden {
		t.Errorf("VersionSBOMs without a role: %v", err)
	}
}

// TestSBOMAPIOCIScoped stores an SBOM for an image that only oci
// repository b holds: b's read lists it, a's (same image name and digest,
// not held) lists nothing.
func TestSBOMAPIOCIScoped(t *testing.T) {
	e := newEnv(t, true)
	for _, name := range []string{"a", "b"} {
		expect(t, "create "+name, e.do(t, http.MethodPost, "/api/v1/repositories", admin(),
			map[string]any{"name": name, "format": "oci", "type": "hosted"}), http.StatusCreated, "")
	}
	ctx := t.Context()
	cfgBlob := blob.Sum([]byte("{}"))
	if err := e.store.LinkOCIBlob(ctx, meta.OCIBlobLink{Repo: "b", Name: "acme/app", Digest: cfgBlob, CreatedAt: time.Now(), CreatedBy: "ci",
		Pin: testutil.PinBlob(t, e.store, cfgBlob)}); err != nil {
		t.Fatal(err)
	}
	d := blob.Sum([]byte(`{"schemaVersion":2}`))
	if _, err := e.store.PutOCIManifest(ctx, meta.OCIManifestPut{
		Manifest: meta.OCIManifest{Repo: "b", Name: "acme/app", Digest: d, MediaType: "application/vnd.oci.image.manifest.v1+json", Size: 19},
		Refs:     []meta.OCIRef{{Kind: meta.OCIRefBlob, Digest: cfgBlob}}, Actor: "ci", Time: time.Now(),
		Pin: testutil.PinBlob(t, e.store, d),
	}); err != nil {
		t.Fatal(err)
	}
	row := meta.SBOM{Coordinates: coord.Coordinates{Ecosystem: "oci", Name: "acme/app", Version: d.String()}, ArtifactDigest: d,
		Format: meta.SBOMFormatSPDX, SpecVersion: "2.3", DocumentDigest: blob.Sum([]byte("doc")), DocumentSize: 3,
		Source: meta.SBOMSourceUpload, CreatedAt: time.Now(), CreatedBy: "ci"}
	row.Pin = testutil.PinBlob(t, e.store, row.DocumentDigest)
	if _, _, err := e.store.PutSBOM(ctx, row, nil); err != nil {
		t.Fatal(err)
	}
	for repo, want := range map[string]int{"a": 0, "b": 1} {
		var got sbomReply
		r := e.do(t, http.MethodGet, "/api/v1/packages/"+repo+"/acme%2Fapp/"+d.String()+"/sbom", admin(), nil)
		if expect(t, repo, r, http.StatusOK, ""); decode(t, r, &got) != nil || len(got.SBOMs) != want {
			t.Errorf("%s: %s; want %d SBOMs", repo, body(r), want)
		}
	}
}

// TestSBOMAPIScans: the version SBOM endpoint returns each SBOM's latest
// scans (ADR 0042), a failed first attempt without findings or scan time.
func TestSBOMAPIScans(t *testing.T) {
	e := hostedEnv(t)
	const upload = "/api/v1/hosted/npm-int/sboms/%40acme%2Fwidget/1.0.0"
	expect(t, "upload", e.do(t, http.MethodPut, upload, with(admin(), "Content-Type", sbom.MediaTypeCycloneDX), sbomFixture(t)), http.StatusCreated, "")
	ctx := t.Context()
	rows, err := e.store.ListSBOMs(ctx, meta.SBOMFilter{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "@acme/widget", Version: "1.0.0"}})
	if err != nil || len(rows) != 1 {
		t.Fatalf("sboms = %+v, %v", rows, err)
	}
	id := rows[0].ID
	if _, err := e.store.PutScanResult(ctx, meta.ScanResult{SBOMID: id, Scanner: "trivy", Driver: "trivy", DBVersion: "2@x", ScannedAt: time.Now(),
		Findings: []meta.ScanFinding{{ID: "CVE-1", Package: "left-pad", Severity: meta.SeverityHigh}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.RecordScanFailure(ctx, meta.ScanFailure{SBOMID: id, Scanner: "grype", Driver: "grype", At: time.Now(), Error: "no database"}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		SBOMs []struct {
			Scans []struct {
				Scanner   string     `json:"scanner"`
				DBVersion string     `json:"db_version"`
				ScannedAt *time.Time `json:"scanned_at"`
				Error     string     `json:"error"`
				Findings  []meta.ScanFinding
			}
		}
	}
	r := e.do(t, http.MethodGet, "/api/v1/packages/npm-int/%40acme%2Fwidget/1.0.0/sbom", admin(), nil)
	expect(t, "read", r, http.StatusOK, "")
	if decode(t, r, &got) != nil || len(got.SBOMs) != 1 || len(got.SBOMs[0].Scans) != 2 {
		t.Fatalf("read = %s", body(r))
	}
	g, tv := got.SBOMs[0].Scans[0], got.SBOMs[0].Scans[1]
	if g.Scanner != "grype" || g.ScannedAt != nil || g.Error != "no database" || g.Findings == nil || len(g.Findings) != 0 {
		t.Errorf("grype = %+v", g)
	}
	if tv.Scanner != "trivy" || tv.ScannedAt == nil || tv.DBVersion != "2@x" || len(tv.Findings) != 1 || tv.Findings[0].ID != "CVE-1" {
		t.Errorf("trivy = %+v", tv)
	}
	// A viewer does not see the scanner's error, which may name hosts.
	byID, err := e.srv.API().SBOMScans(ctx, session.Identity{Principal: "v", Role: "viewer"}, "npm", []int64{id})
	if err != nil || len(byID[id]) != 2 || byID[id][0].Error != api.ScanErrorRedacted || byID[id][1].Error != "" {
		t.Errorf("viewer scans = %+v, %v", byID, err)
	}
	if _, err := e.srv.API().SBOMScans(ctx, session.Identity{}, "npm", []int64{id}); api.Status(err).Status != http.StatusForbidden {
		t.Errorf("SBOMScans without a role: %v", err)
	}
	svc, err := api.NewService(&config.Config{}, e.srv.Admin(), failingScansStore{e.store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.VersionSBOMs(ctx, session.Identity{Principal: "a", Role: "admin"}, "npm-int", "@acme/widget", "1.0.0"); err == nil ||
		!strings.Contains(err.Error(), "database down") {
		t.Errorf("VersionSBOMs with a failing store: %v", err)
	}
}

// failingScansStore fails ListScanResults.
type failingScansStore struct{ *testutil.Store }

func (failingScansStore) ListScanResults(context.Context, []int64) ([]meta.ScanResult, error) {
	return nil, errors.New("database down")
}

// TestSBOMIndexAPI lists stored SBOMs across repositories with filters and
// paging, and reads coverage by repository.
func TestSBOMIndexAPI(t *testing.T) {
	e := hostedEnv(t)
	ctx := t.Context()
	expect(t, "upload", e.do(t, http.MethodPut, "/api/v1/hosted/npm-int/sboms/%40acme%2Fwidget/1.0.0",
		with(admin(), "Content-Type", sbom.MediaTypeCycloneDX), sbomFixture(t)), http.StatusCreated, "")
	c := coord.Coordinates{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0"}
	if err := e.store.PutArtifact(ctx, meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "npm", Coordinates: c, Filename: "left-pad-1.3.0.tgz"},
		Digest: blob.Sum([]byte("lp")), Size: 2, Pin: testutil.PinBlob(t, e.store, blob.Sum([]byte("lp")))}); err != nil {
		t.Fatal(err)
	}
	for _, art := range []string{"lp", "other bytes"} {
		row := meta.SBOM{Coordinates: c, ArtifactDigest: blob.Sum([]byte(art)), Format: meta.SBOMFormatSPDX, SpecVersion: "2.3", Tool: "syft",
			DocumentDigest: blob.Sum([]byte("doc " + art)), DocumentSize: 9, Source: meta.SBOMSourceReferrer, CreatedAt: time.Now(), CreatedBy: "test"}
		row.Pin = testutil.PinBlob(t, e.store, row.DocumentDigest)
		if _, _, err := e.store.PutSBOM(ctx, row, nil); err != nil {
			t.Fatal(err)
		}
	}
	expect(t, "group", e.do(t, http.MethodPost, "/api/v1/repositories", admin(),
		map[string]any{"name": "all", "format": "npm", "type": "group", "group": map[string]any{"members": []string{"npm", "npm-int"}}}), http.StatusCreated, "")

	type page struct {
		SBOMs []struct {
			Repository, Package, Version, Format, Tool, File, Source string
			ComponentCount                                           int `json:"component_count"`
		}
		NextOffset int `json:"next_offset"`
	}
	list := func(name, query string, want ...string) page {
		t.Helper()
		var p page
		r := e.do(t, http.MethodGet, "/api/v1/sboms"+query, viewerToken(), nil)
		expect(t, name, r, http.StatusOK, "")
		if err := decode(t, r, &p); err != nil || p.SBOMs == nil {
			t.Fatalf("%s = %s", name, body(r))
		}
		got := []string{}
		for _, s := range p.SBOMs {
			got = append(got, s.Repository+" "+s.Package+"@"+s.Version)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
		return p
	}
	const proxied, hosted = "npm left-pad@1.3.0", "npm-int @acme/widget@1.0.0"
	p := list("all", "", proxied, hosted)
	if s := p.SBOMs[0]; s.Format != "spdx" || s.Source != "oci-referrer" || s.File != "left-pad-1.3.0.tgz" || s.Tool != "syft" {
		t.Errorf("proxied = %+v", s)
	}
	if s := p.SBOMs[1]; s.Format != "cyclonedx" || s.Source != "upload" || s.ComponentCount != 4 || s.File != "@acme/widget/-/widget-1.0.0.tgz" {
		t.Errorf("hosted = %+v", s)
	}
	list("repo", "?repo=npm-int", hosted)
	list("group", "?repo=all", proxied, hosted)
	list("empty repo", "?repo=py")
	list("format", "?format=spdx", proxied)
	list("source", "?source=upload", hosted)
	list("format and source", "?format=spdx&source=upload")
	if p := list("first page", "?limit=1", proxied); p.NextOffset != 1 {
		t.Errorf("next_offset = %d, want 1", p.NextOffset)
	}
	if p := list("second page", "?limit=1&offset=1", hosted); p.NextOffset != 0 {
		t.Errorf("last page next_offset = %d", p.NextOffset)
	}
	list("sorted by name", "?sort=name", hosted, proxied)
	list("reversed", "?sort=-name", proxied, hosted)
	list("second page sorted", "?sort=name&limit=1&offset=1", proxied)
	expect(t, "bad sort", e.do(t, http.MethodGet, "/api/v1/sboms?sort=--name", admin(), nil), http.StatusBadRequest, "sort")
	expect(t, "bad format", e.do(t, http.MethodGet, "/api/v1/sboms?format=xml", admin(), nil), http.StatusBadRequest, "format")
	expect(t, "bad source", e.do(t, http.MethodGet, "/api/v1/sboms?source=mail", admin(), nil), http.StatusBadRequest, "source")
	expect(t, "bad limit", e.do(t, http.MethodGet, "/api/v1/sboms?limit=0", admin(), nil), http.StatusBadRequest, "limit")
	expect(t, "bad offset", e.do(t, http.MethodGet, "/api/v1/sboms?offset=-1", admin(), nil), http.StatusBadRequest, "offset")
	expect(t, "unknown repository", e.do(t, http.MethodGet, "/api/v1/sboms?repo=nope", admin(), nil), http.StatusNotFound, "")

	var cov struct {
		Repositories []struct {
			Repository, Format, Type string
			Versions                 int64
			WithSBOM                 int64 `json:"versions_with_sbom"`
			Percent                  int
		}
	}
	r := e.do(t, http.MethodGet, "/api/v1/sboms/coverage", viewerToken(), nil)
	expect(t, "coverage", r, http.StatusOK, "")
	if err := decode(t, r, &cov); err != nil {
		t.Fatal(err)
	}
	got := map[string][3]int64{}
	for _, c := range cov.Repositories {
		got[c.Repository] = [3]int64{c.Versions, c.WithSBOM, int64(c.Percent)}
		if c.Format == "" || c.Type == "" || c.Type == "group" {
			t.Errorf("coverage entry %+v", c)
		}
	}
	for repo, want := range map[string][3]int64{"npm": {1, 1, 100}, "npm-int": {3, 1, 33}, "py": {1, 0, 0}, "files": {0, 0, 0}} {
		if got[repo] != want {
			t.Errorf("coverage of %s = %v, want %v (%s)", repo, got[repo], want, body(r))
		}
	}
	if _, ok := got["all"]; ok {
		t.Error("a group has coverage of its own")
	}
	cov.Repositories = nil
	r = e.do(t, http.MethodGet, "/api/v1/sboms/coverage?repo=all", admin(), nil)
	if expect(t, "group coverage", r, http.StatusOK, ""); decode(t, r, &cov) != nil || len(cov.Repositories) != 2 {
		t.Errorf("group coverage = %s", body(r))
	}
	expect(t, "coverage of unknown", e.do(t, http.MethodGet, "/api/v1/sboms/coverage?repo=nope", admin(), nil), http.StatusNotFound, "")

	// A runtime repository whose name the file also defines is shadowed
	// (the file's is the one served): it adds no second entry, and the
	// file's type decides where the index looks.
	if _, err := e.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm",
		Spec: []byte(`{"name": "npm", "format": "npm", "type": "hosted"}`), Actor: "db", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	list("shadowed runtime repository", "", proxied, hosted)
	list("shadowed runtime repository, by name", "?repo=npm", proxied)
	cov.Repositories = nil
	r = e.do(t, http.MethodGet, "/api/v1/sboms/coverage", admin(), nil)
	expect(t, "coverage, shadowed", r, http.StatusOK, "")
	if err := decode(t, r, &cov); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range cov.Repositories {
		if c.Repository == "npm" {
			n++
			if c.Type != config.TypeProxy || c.Versions != 1 || c.WithSBOM != 1 {
				t.Errorf("coverage of the file's npm = %+v", c)
			}
		}
	}
	if n != 1 {
		t.Errorf("npm has %d coverage entries, want 1: %s", n, body(r))
	}

	if _, err := e.srv.API().SBOMs(ctx, session.Identity{}, api.SBOMQuery{}); api.Status(err).Status != http.StatusForbidden {
		t.Errorf("SBOMs without a role: %v", err)
	}
	if _, err := e.srv.API().SBOMCoverage(ctx, session.Identity{}, ""); api.Status(err).Status != http.StatusForbidden {
		t.Errorf("SBOMCoverage without a role: %v", err)
	}
}

// TestSBOMIndexOCIProxy counts the manifests an oci proxy cached, not its
// blobs, as its stored versions, and lists the SBOM of one of them with a
// version read that returns it.
func TestSBOMIndexOCIProxy(t *testing.T) {
	e := newEnv(t, true)
	expect(t, "create", e.do(t, http.MethodPost, "/api/v1/repositories", admin(),
		map[string]any{"name": "hub", "format": "oci", "type": "proxy", "upstream": map[string]any{"url": publicUpstream}}), http.StatusCreated, "")
	ctx := t.Context()
	d := blob.Sum([]byte("manifest"))
	c := coord.Coordinates{Ecosystem: "oci", Name: "library/app", Version: d.String()}
	for content, file := range map[string]string{"manifest": meta.OCICachedManifestFilename, "second": meta.OCICachedManifestFilename, "layer": "blob"} {
		ad := blob.Sum([]byte(content))
		if err := e.store.PutArtifact(ctx, meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "hub",
			Coordinates: coord.Coordinates{Ecosystem: "oci", Name: "library/app", Version: ad.String()}, Filename: file},
			Digest: ad, Size: 1, Pin: testutil.PinBlob(t, e.store, ad)}); err != nil {
			t.Fatal(err)
		}
	}
	row := meta.SBOM{Coordinates: c, ArtifactDigest: d, Format: meta.SBOMFormatSPDX, SpecVersion: "2.3",
		DocumentDigest: blob.Sum([]byte("doc")), DocumentSize: 3, Source: meta.SBOMSourceReferrer, CreatedAt: time.Now(), CreatedBy: "test"}
	row.Pin = testutil.PinBlob(t, e.store, row.DocumentDigest)
	if _, _, err := e.store.PutSBOM(ctx, row, nil); err != nil {
		t.Fatal(err)
	}

	var cov struct {
		Repositories []struct {
			Repository string
			Versions   int64
			WithSBOM   int64 `json:"versions_with_sbom"`
		}
	}
	r := e.do(t, http.MethodGet, "/api/v1/sboms/coverage?repo=hub", admin(), nil)
	if expect(t, "coverage", r, http.StatusOK, ""); decode(t, r, &cov) != nil || len(cov.Repositories) != 1 ||
		cov.Repositories[0].Versions != 2 || cov.Repositories[0].WithSBOM != 1 {
		t.Errorf("coverage = %s", body(r))
	}
	var page struct {
		SBOMs []struct{ Repository, Package, Version string }
	}
	r = e.do(t, http.MethodGet, "/api/v1/sboms?repo=hub", admin(), nil)
	if expect(t, "list", r, http.StatusOK, ""); decode(t, r, &page) != nil || len(page.SBOMs) != 1 || page.SBOMs[0].Version != d.String() {
		t.Fatalf("list = %s", body(r))
	}
	var got sbomReply
	r = e.do(t, http.MethodGet, "/api/v1/packages/hub/library%2Fapp/"+d.String()+"/sbom", admin(), nil)
	if expect(t, "version read", r, http.StatusOK, ""); decode(t, r, &got) != nil || len(got.SBOMs) != 1 {
		t.Errorf("version read = %s", body(r))
	}
}
