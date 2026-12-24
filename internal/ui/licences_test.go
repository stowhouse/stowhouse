package ui_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// licenceFaultStore is the in-memory store whose licence report fails on
// demand.
type licenceFaultStore struct {
	*testutil.Store
	groups, versions error
}

func (s *licenceFaultStore) ListLicenceGroups(ctx context.Context, repos []meta.SBOMRepo) ([]meta.LicenceGroup, error) {
	if s.groups != nil {
		return nil, s.groups
	}
	return s.Store.ListLicenceGroups(ctx, repos)
}

func (s *licenceFaultStore) ListLicensedVersions(ctx context.Context, f meta.LicensedVersionFilter) ([]meta.LicensedVersion, error) {
	if s.versions != nil {
		return nil, s.versions
	}
	return s.Store.ListLicensedVersions(ctx, f)
}

// TestLicencePages shows the licences by repository, what the licence rule
// makes of each, and what has one, with links between them and to the
// exports.
func TestLicencePages(t *testing.T) {
	var fs *licenceFaultStore
	e := newEnvConfig(t, true, func(s *testutil.Store) meta.Store {
		fs = &licenceFaultStore{Store: s}
		return fs
	}, func(c *config.Config) {
		c.Policy.Rules = append(c.Policy.Rules, config.Rule{Name: "copyleft", Type: config.RuleLicence, OnError: config.FailClosed,
			Params: &config.LicenceParams{Deny: []string{"GPL-3.0-only"}, OnUnknown: config.OnUnknownWarn}})
		for i := range c.Repositories {
			if c.Repositories[i].Name == "npm" {
				c.Repositories[i].Policy = append(c.Repositories[i].Policy, "copyleft")
			}
		}
	})
	viewer, _ := e.signIn(t, "victor", "viewers")
	expect(t, "empty", e.get(t, "/ui/licences", viewer), http.StatusOK, "No package here declares a licence", `href="/ui/licences" aria-current="page"`)
	expect(t, "empty list", e.get(t, "/ui/licences/components", viewer), http.StatusOK, "No package here declares a licence")

	for name, licences := range map[string][]string{"gpl": {"GPL-3.0"}, "dual": {"MIT OR Apache-2.0"}, "hostile": {"<script>alert(1)</script>"}, "none": {}, "old": nil} {
		c := coord.Coordinates{Ecosystem: "npm", Name: name, Version: "1.3.0"}
		d := blob.Sum([]byte(name))
		if err := e.store.PutArtifact(t.Context(), meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "npm", Coordinates: c, Filename: name + ".tgz"},
			Digest: d, Size: 2048, Licences: licences, Pin: testutil.PinBlob(t, e.store, d)}); err != nil {
			t.Fatal(err)
		}
	}
	comps := []meta.SBOMComponent{{Name: "<lodash>", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", Licences: []string{"MIT"}}}
	for i := range 60 {
		comps = append(comps, meta.SBOMComponent{Name: fmt.Sprintf("part-%02d", i), Licences: []string{fmt.Sprintf("LicenseRef-%02d", i)}})
	}
	row := meta.SBOM{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "dual", Version: "1.3.0"}, ArtifactDigest: blob.Sum([]byte("dual")),
		Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.6", DocumentDigest: blob.Sum([]byte("doc")), DocumentSize: 10, Components: len(comps),
		Source: meta.SBOMSourceUpload, CreatedAt: time.Now(), CreatedBy: "ci"}
	row.Pin = testutil.PinBlob(t, e.store, row.DocumentDigest)
	if _, _, err := e.store.PutSBOM(t.Context(), row, comps); err != nil {
		t.Fatal(err)
	}

	first := e.get(t, "/ui/licences", viewer)
	expect(t, "licences", first, http.StatusOK, "Apache-2.0 OR MIT", "GPL-3.0-only", `<span class="badge bad">Refused</span>`, `<a href="/ui/rules/copyleft">copyleft</a>`,
		`<span class="badge good">Allowed</span>`, "not judged", `href="/api/v1/licences?format=csv" download>Export CSV`, "More licences",
		`<a href="/ui/licences/components?licence=GPL-3.0-only&amp;repo=npm&amp;source=declared&amp;status=recognised">1</a>`,
		`<a href="/ui/licences/components?licence=LicenseRef-07&amp;repo=npm&amp;source=sbom&amp;status=recognised">1</a>`)
	_, next, ok := strings.Cut(first.body, `<a href="/ui/licences?after=`)
	next, _, _ = strings.Cut(next, `"`)
	if !ok || strings.Contains(first.body, "First page") {
		t.Fatalf("the pager of the first page: %q", next)
	}
	expect(t, "second page", e.get(t, "/ui/licences?after="+next, viewer), http.StatusOK, "First page", "&lt;script&gt;alert(1)&lt;/script&gt;",
		"not an SPDX expression", "Allowed as unknown", "none declared", "not recorded yet", `status=unrecorded">1</a>`)
	expect(t, "filtered", e.get(t, "/ui/licences?identifier=MIT&repo=npm", viewer), http.StatusOK, "Apache-2.0 OR MIT", `<option value="npm" selected>`,
		`value="MIT"`, `href="/api/v1/licences?identifier=MIT&amp;repo=npm&amp;format=csv"`, `href="/ui/licences/components?identifier=MIT&amp;repo=npm"`, ">Clear</a>")
	expect(t, "nothing", e.get(t, "/ui/licences?identifier=ISC", viewer), http.StatusOK, "No licence matches.")

	r := e.get(t, "/ui/licences/components?identifier=MIT", viewer)
	expect(t, "packages", r, http.StatusOK, `<a href="/ui/repositories/npm/versions?package=dual">dual</a>`, "the version itself", "&lt;lodash&gt;",
		"pkg:npm/lodash@4.17.20", "Allowed", "not judged", `href="/api/v1/licences/components?identifier=MIT&amp;format=csv" download`)
	if strings.Contains(r.body, "gpl") || strings.Contains(r.body, "part-") {
		t.Error("the filter lets others through")
	}
	expect(t, "more", e.get(t, "/ui/licences/components", viewer), http.StatusOK, `rel="next">More</a>`)
	expect(t, "nothing listed", e.get(t, "/ui/licences/components?repo=npm&licence=ISC", viewer), http.StatusOK, "Nothing in npm matches.")

	for _, p := range []string{"/ui/licences", "/ui/licences/components"} {
		expect(t, "bad status", e.get(t, p+"?status=x", viewer), http.StatusBadRequest)
		expect(t, "bad identifier", e.get(t, p+"?identifier=x+y", viewer), http.StatusBadRequest)
		expect(t, "bad cursor", e.get(t, p+"?after=x", viewer), http.StatusBadRequest)
		expect(t, "unknown repository", e.get(t, p+"?repo=nope", viewer), http.StatusNotFound)
		if r := e.get(t, p, nil); r.code == http.StatusOK || strings.Contains(r.body, "GPL") {
			t.Errorf("%s signed out = %d", p, r.code)
		}
	}
	fs.groups, fs.versions = meta.ErrLicenceReportTimeout, errors.New(faultText+": ListLicensedVersions")
	expect(t, "timeout", e.get(t, "/ui/licences", viewer), http.StatusBadRequest, "took too long")
	expectInternal(t, "ListLicensedVersions", e.get(t, "/ui/licences/components", viewer))
}
