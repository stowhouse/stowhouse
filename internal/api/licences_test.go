package api_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

type licencePolicy struct {
	Outcome, Rule string
	DryRun        bool `json:"dry_run"`
	Exceptions    bool
}

type licencesReply struct {
	Licences []struct {
		Repository, Format, Licence, Status string
		Identifiers                         []string
		Versions, Components                int64
		Policy                              *licencePolicy
	}
	Next string
}

type licensedReply struct {
	Components []struct {
		Repository, Format, Package, Version, Source, Licence, Status, File string
		Identifiers, Declared                                               []string
		Component                                                           *struct{ Name, Version, PURL string }
		SBOMID                                                              int64 `json:"sbom_id"`
		Policy                                                              *licencePolicy
	}
	Next string
}

// rows shows the reply as "repository licence (status) versions+components
// [policy]".
func (r licencesReply) rows() []string {
	out := []string{}
	for _, l := range r.Licences {
		s := fmt.Sprintf("%s %s(%s) %d+%d", l.Repository, l.Licence, l.Status, l.Versions, l.Components)
		if p := l.Policy; p != nil {
			s += fmt.Sprintf(" %s %s", p.Outcome, p.Rule)
		}
		out = append(out, strings.TrimSpace(s))
	}
	return out
}

func (r licensedReply) rows() []string {
	out := []string{}
	for _, c := range r.Components {
		s := fmt.Sprintf("%s %s@%s", c.Repository, c.Package, c.Version)
		if c.Component != nil {
			s += " > " + c.Component.Name
		}
		s += " " + c.Licence + "(" + c.Status + ")"
		if p := c.Policy; p != nil {
			s += " " + p.Outcome
		}
		out = append(out, s)
	}
	return out
}

func (e *env) licences(t *testing.T, query string) licencesReply {
	t.Helper()
	var got licencesReply
	r := e.do(t, http.MethodGet, "/api/v1/licences"+query, viewerToken(), nil)
	if expect(t, "licences"+query, r, http.StatusOK, ""); decode(t, r, &got) != nil {
		t.Fatalf("licences%s = %s", query, r.Body)
	}
	return got
}

func (e *env) licensed(t *testing.T, query string) licensedReply {
	t.Helper()
	var got licensedReply
	r := e.do(t, http.MethodGet, "/api/v1/licences/components"+query, viewerToken(), nil)
	if expect(t, "licences/components"+query, r, http.StatusOK, ""); decode(t, r, &got) != nil {
		t.Fatalf("licences/components%s = %s", query, r.Body)
	}
	return got
}

func (e *env) publishManifest(t *testing.T, repo, name, metadata string) {
	const version = "1.0.0"
	t.Helper()
	p := meta.HostedPublish{Repo: repo, Name: name, Version: &meta.HostedVersion{Version: version, Metadata: []byte(metadata)},
		Files: []meta.HostedFile{hostedFile(name+"/-/"+version+".tgz", repo+name+version)}, Actor: "ci", Time: time.Now()}
	testutil.PinFiles(t, e.store, p.Files)
	if _, err := e.store.PutHosted(t.Context(), p); err != nil {
		t.Fatal(err)
	}
}

func (e *env) bom(t *testing.T, repo, name, version string, comps ...meta.SBOMComponent) {
	t.Helper()
	row := meta.SBOM{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: name, Version: version}, ArtifactDigest: blob.Sum([]byte(repo + name + version)),
		Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.6", DocumentDigest: blob.Sum([]byte("doc" + repo + name + version)), DocumentSize: 3,
		Components: len(comps), Source: meta.SBOMSourceUpload, CreatedAt: time.Now(), CreatedBy: "ci"}
	row.Pin = testutil.PinBlob(t, e.store, row.DocumentDigest)
	if _, _, err := e.store.PutSBOM(t.Context(), row, comps); err != nil {
		t.Fatal(err)
	}
}

func (e *env) cacheLicensed(t *testing.T, name string, licences []string) {
	t.Helper()
	d := blob.Sum([]byte(name))
	if err := e.store.PutArtifact(t.Context(), meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "npm",
		Coordinates: coord.Coordinates{Ecosystem: "npm", Name: name, Version: "1.0.0"}, Filename: name + ".tgz"},
		Digest: d, Size: 9, UpstreamURL: "https://registry.npmjs.org/" + name, Licences: licences, Pin: testutil.PinBlob(t, e.store, d)}); err != nil {
		t.Fatal(err)
	}
}

const longLicence = "Do what you like, "

// licenceEnv is an environment with hosted repositories npm-int, under a
// licence rule that allows MIT and Apache-2.0 and grants gpl-tool more, and
// npm-dry, under one in dry-run that denies unknown licences.
func licenceEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t, true)
	fillLicences(t, e)
	return e
}

func fillLicences(t *testing.T, e *env) {
	t.Helper()
	for _, r := range []map[string]any{
		{"name": "permissive", "type": "licence", "licence": map[string]any{"allow": []string{"MIT", "Apache-2.0"},
			"exceptions": []map[string]any{{"packages": []string{"gpl-tool"}, "licences": []string{"GPL-3.0-only"}}}}},
		{"name": "known", "type": "licence", "licence": map[string]any{"deny": []string{"AGPL-3.0-only"}, "on_unknown": "deny"}, "dry_run": true},
	} {
		expect(t, "create rule", e.do(t, http.MethodPost, "/api/v1/rules", admin(), r), http.StatusCreated, "")
	}
	e.repository(t, map[string]any{"name": "npm-int", "format": "npm", "type": "hosted", "policy": []string{"permissive"}})
	e.repository(t, map[string]any{"name": "npm-dry", "format": "npm", "type": "hosted", "policy": []string{"week", "known"}})
	e.publishManifest(t, "npm-int", "a", `{"license":"MIT OR Apache-2.0"}`)
	e.publishManifest(t, "npm-int", "b", `{"license":"(apache-2.0 OR MIT)"}`)
	e.publishManifest(t, "npm-int", "c", `{"license":"SEE LICENSE IN LICENSE"}`)
	e.publishManifest(t, "npm-int", "gpl-lib", `{"license":"GPL-3.0"}`)
	e.publishManifest(t, "npm-int", "gpl-tool", `{"license":"GPL-3.0"}`)
	e.publishManifest(t, "npm-dry", "=cmd", `{}`)
	e.publishManifest(t, "npm-dry", "@long/x", `{"license":"`+strings.Repeat(longLicence, 100)+`"}`)
	e.cacheLicensed(t, "left-pad", []string{"WTFPL"})
	e.cacheLicensed(t, "both", []string{"mit", "=1+1"})
	e.cacheLicensed(t, "old", nil)
	e.bom(t, "npm-int", "a", "1.0.0",
		meta.SBOMComponent{Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", Licences: []string{"MIT"}},
		meta.SBOMComponent{Name: "classpath", Version: "1", Licences: []string{"GPL-2.0-only WITH Classpath-exception-2.0", "MIT"}},
		meta.SBOMComponent{Name: "nothing"})
}

func label(s string) string {
	sum := blob.Sum([]byte(s)).Hex()
	return s[:256] + "… (sha256 " + sum[:16] + ")"
}

func TestLicencesAPI(t *testing.T) {
	e := licenceEnv(t)
	long := label(strings.TrimSpace(strings.Repeat(longLicence, 100)))
	all := []string{
		"npm-int Apache-2.0 OR MIT(recognised) 2+0 allowed",
		"npm-int GPL-2.0-only WITH Classpath-exception-2.0 AND MIT(recognised) 0+1",
		"npm-int GPL-3.0-only(recognised) 2+0 refused permissive",
		"npm-int MIT(recognised) 0+1",
		"npm WTFPL(recognised) 1+0",
		`npm "=1+1", "mit"(unrecognised) 1+0`,
		"npm-dry " + long + "(unrecognised) 1+0 refused known",
		"npm-int SEE LICENSE IN LICENSE(unrecognised) 1+0 allowed",
		"npm-dry (none) 1+0 refused known",
		"npm-int (none) 0+1",
		"npm (unrecorded) 1+0",
	}
	page := e.licences(t, "")
	if got := page.rows(); !slices.Equal(got, all) || page.Next != "" {
		t.Fatalf("licences\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(all, "\n"))
	}
	if l := page.Licences[2]; l.Policy == nil || !l.Policy.Exceptions || l.Policy.DryRun || !slices.Equal(l.Identifiers, []string{"GPL-3.0-only"}) {
		t.Errorf("the GPL row: %+v %+v", l, l.Policy)
	}
	if l := page.Licences[5]; !slices.Equal(l.Identifiers, []string{"MIT"}) {
		t.Errorf("a licence known in part names %q", l.Identifiers)
	}
	if l := page.Licences[8]; l.Policy == nil || !l.Policy.DryRun || l.Policy.Exceptions {
		t.Errorf("the dry-run row: %+v", l.Policy)
	}
	everything := []string{
		"npm both@1.0.0 " + `"=1+1", "mit"(unrecognised)`, "npm left-pad@1.0.0 WTFPL(recognised)", "npm old@1.0.0 (unrecorded)",
		"npm-dry =cmd@1.0.0 (none) refused", "npm-dry @long/x@1.0.0 " + long + "(unrecognised) refused",
		"npm-int a@1.0.0 Apache-2.0 OR MIT(recognised) allowed", "npm-int b@1.0.0 Apache-2.0 OR MIT(recognised) allowed",
		"npm-int c@1.0.0 SEE LICENSE IN LICENSE(unrecognised) allowed", "npm-int gpl-lib@1.0.0 GPL-3.0-only(recognised) refused",
		// By the exception for its name.
		"npm-int gpl-tool@1.0.0 GPL-3.0-only(recognised) allowed",
		"npm-int a@1.0.0 > lodash MIT(recognised)", "npm-int a@1.0.0 > classpath GPL-2.0-only WITH Classpath-exception-2.0 AND MIT(recognised)",
		"npm-int a@1.0.0 > nothing (none)",
	}
	items := e.licensed(t, "")
	if got := items.rows(); !slices.Equal(got, everything) || items.Next != "" {
		t.Fatalf("licensed\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(everything, "\n"))
	}
	if c := items.Components[10]; c.Source != "sbom" || c.SBOMID == 0 || c.File != "a/-/1.0.0.tgz" || c.Component.PURL != "pkg:npm/lodash@4.17.20" {
		t.Errorf("a component: %+v", c)
	}
	if c := items.Components[2]; c.Declared != nil || c.Source != "declared" || items.Components[3].Declared == nil {
		t.Errorf("an unrecorded one: %+v", c)
	}

	// The listing alone takes a package and a version.
	c := items.Components[10]
	for _, query := range []string{"?package=" + url.QueryEscape(c.Package), "?package=" + url.QueryEscape(c.Package) + "&version=" + url.QueryEscape(c.Version)} {
		var want []string
		for i, x := range items.Components {
			if x.Package == c.Package {
				want = append(want, everything[i])
			}
		}
		if got := e.licensed(t, query).rows(); !slices.Equal(got, want) || len(want) == 0 || len(want) == len(everything) {
			t.Errorf("components%s: %q, want %q", query, got, want)
		}
	}
	if got := e.licensed(t, "?package="+url.QueryEscape(c.Package)+"&version=0.0.1").rows(); len(got) != 0 {
		t.Errorf("a version that is not there: %q", got)
	}
	expect(t, "a long version", e.do(t, http.MethodGet, "/api/v1/licences/components?version="+strings.Repeat("1", 4097), viewerToken(), nil), http.StatusBadRequest, "version")

	// Both listings take the same filters: the sum of the counts is the
	// length of the listing.
	pick := func(from []string, at ...int) []string {
		out := []string{}
		for _, i := range at {
			out = append(out, from[i])
		}
		return out
	}
	for _, tt := range []struct {
		query           string
		counts, listing []string
	}{
		{"licence=mit+OR+apache-2.0", pick(all, 0), pick(everything, 5, 6)},
		{"licence=MIT", pick(all, 3), pick(everything, 10)},
		{"licence=GPL-3.0", pick(all, 2), pick(everything, 8, 9)},
		{"licence=" + url.QueryEscape(long), pick(all, 6), pick(everything, 4)},
		{"licence=ISC", []string{}, []string{}},
		{"identifier=MIT", pick(all, 0, 1, 3, 5), pick(everything, 0, 5, 6, 10, 11)},
		{"identifier=GPL-2.0", pick(all, 1), pick(everything, 11)},
		{"identifier=MIT&source=declared&repo=npm-int", pick(all, 0), pick(everything, 5, 6)},
		{"status=none", pick(all, 8, 9), pick(everything, 3, 12)},
		{"status=unrecorded", pick(all, 10), pick(everything, 2)},
		{"status=unrecognised&repo=npm", pick(all, 5), pick(everything, 0)},
		{"source=sbom", pick(all, 1, 3, 9), pick(everything, 10, 11, 12)},
		{"repo=npm-dry", pick(all, 6, 8), pick(everything, 3, 4)},
	} {
		if got := e.licences(t, "?"+tt.query).rows(); !slices.Equal(got, tt.counts) {
			t.Errorf("%s: %q, want %q", tt.query, got, tt.counts)
		}
		if got := e.licensed(t, "?"+tt.query).rows(); !slices.Equal(got, tt.listing) {
			t.Errorf("components %s: %q, want %q", tt.query, got, tt.listing)
		}
		for _, limit := range []int{1, 2} {
			var counts, listing []string
			for after, n := "", 0; n == 0 || after != ""; n++ {
				p := e.licences(t, fmt.Sprintf("?%s&limit=%d&after=%s", tt.query, limit, after))
				counts, after = append(counts, p.rows()...), p.Next
			}
			for after, n := "", 0; n == 0 || after != ""; n++ {
				p := e.licensed(t, fmt.Sprintf("?%s&limit=%d&after=%s", tt.query, limit, after))
				listing, after = append(listing, p.rows()...), p.Next
			}
			if strings.Join(counts, "\n") != strings.Join(tt.counts, "\n") || strings.Join(listing, "\n") != strings.Join(tt.listing, "\n") {
				t.Errorf("%s, %d at a time: %q and %q", tt.query, limit, counts, listing)
			}
		}
	}
	for q, field := range map[string]string{"status=bad": "status", "source=x": "source", "identifier=nope": "identifier", "identifier=MIT+OR+ISC": "identifier",
		"limit=0": "limit", "limit=501": "limit", "after=xx!": "after", "after=e30": "after", "format=xml": "format", "format=csv&limit=5": "format",
		"format=csv&after=": "format", "licence=" + strings.Repeat("x", 5000): "licence"} {
		for _, p := range []string{"", "/components"} {
			expect(t, p+q, e.do(t, http.MethodGet, "/api/v1/licences"+p+"?"+q, viewerToken(), nil), http.StatusBadRequest, field)
		}
	}
	expect(t, "missing", e.do(t, http.MethodGet, "/api/v1/licences?repo=nope", viewerToken(), nil), http.StatusNotFound, "")
	expect(t, "reader", e.do(t, http.MethodGet, "/api/v1/licences", map[string]string{"Authorization": "Bearer " + tokenRead}, nil), http.StatusForbidden, "")
	// A cursor of one listing with text no column can hold.
	bad := "eyJyIjoibnBtIiwibiI6Ilx1MDAwMCJ9" // {"r":"npm","n":"\u0000"}
	expect(t, "NUL", e.do(t, http.MethodGet, "/api/v1/licences/components?after="+bad, viewerToken(), nil), http.StatusBadRequest, "after")
}

// TestLicencesRuleScope: the report leaves out rules that judge no download,
// and applies one for some packages to those alone; the summary, which has
// no package, says that there is such a rule (ADR 0113).
func TestLicencesRuleScope(t *testing.T) {
	e := newEnv(t, true)
	for _, r := range []map[string]any{
		{"name": "acme-mit", "type": "licence", "packages": []string{"acme-*"}, "licence": map[string]any{"allow": []string{"MIT"}}},
		{"name": "at-promotion", "type": "licence", "stages": []string{"promote"}, "licence": map[string]any{"allow": []string{"MIT"}}},
	} {
		expect(t, "create rule", e.do(t, http.MethodPost, "/api/v1/rules", admin(), r), http.StatusCreated, "")
	}
	e.repository(t, map[string]any{"name": "npm-acme", "format": "npm", "type": "hosted", "policy": []string{"acme-mit", "at-promotion"}})
	e.repository(t, map[string]any{"name": "npm-gate", "format": "npm", "type": "hosted", "policy": []string{"at-promotion"}})
	for _, r := range []string{"npm-acme", "npm-gate"} {
		e.publishManifest(t, r, "acme-ui", `{"license":"ISC"}`)
		e.publishManifest(t, r, "other", `{"license":"ISC"}`)
	}
	rows := e.licensed(t, "?licence=ISC").rows()
	want := []string{"npm-acme acme-ui@1.0.0 ISC(recognised) refused", "npm-acme other@1.0.0 ISC(recognised)",
		"npm-gate acme-ui@1.0.0 ISC(recognised)", "npm-gate other@1.0.0 ISC(recognised)"}
	if slices.Sort(rows); !slices.Equal(rows, want) {
		t.Errorf("by package\n%s\nwant\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	for _, l := range e.licences(t, "?repo=npm-acme").Licences {
		if l.Policy == nil || !l.Policy.Exceptions || l.Policy.Outcome == "refused" {
			t.Errorf("summary of npm-acme: %+v", l.Policy)
		}
	}
	for _, l := range e.licences(t, "?repo=npm-gate").Licences {
		if l.Policy != nil {
			t.Errorf("summary of npm-gate: %+v", l.Policy)
		}
	}
}

func TestLicencesCSV(t *testing.T) {
	e := licenceEnv(t)
	r := e.do(t, http.MethodGet, "/api/v1/licences?format=csv", viewerToken(), nil)
	rows := csvRows(t, r)
	if ct, cd := r.Header.Get("Content-Type"), r.Header.Get("Content-Disposition"); !strings.HasPrefix(ct, "text/csv; charset=utf-8") ||
		cd != `attachment; filename="stowhouse-licences.csv"` {
		t.Errorf("headers %v", r.Header)
	}
	if len(rows) != 12 || !slices.Equal(rows[0], []string{"repository", "format", "licence", "status", "identifiers", "versions", "components", "policy", "policy_rule", "policy_dry_run"}) ||
		!slices.Equal(rows[1], []string{"npm-int", "npm", "Apache-2.0 OR MIT", "recognised", "Apache-2.0, MIT", "2", "0", "allowed", "", "false"}) ||
		!slices.Equal(rows[9], []string{"npm-dry", "npm", "", "none", "", "1", "0", "refused", "known", "true"}) {
		t.Errorf("licences\n%q", rows)
	}
	rows = csvRows(t, e.do(t, http.MethodGet, "/api/v1/licences/components?format=csv", viewerToken(), nil))
	header := []string{"repository", "format", "package", "version", "source", "component", "component_version", "component_purl",
		"licence", "status", "identifiers", "declared", "file", "sbom_id", "policy", "policy_rule", "policy_dry_run"}
	if len(rows) != 14 || !slices.Equal(rows[0], header) {
		t.Fatalf("components\n%q", rows)
	}
	for i, want := range map[int][]string{
		4: {"npm-dry", "npm", "'=cmd", "1.0.0", "declared", "", "", "", "", "none", "", "", "", "", "refused", "known", "true"},
		1: {"npm", "npm", "both", "1.0.0", "declared", "", "", "", `"=1+1", "mit"`, "unrecognised", "MIT", "mit, =1+1", "", "", "", "", ""},
	} {
		if !slices.Equal(rows[i], want) {
			t.Errorf("row %d\n%q\nwant\n%q", i, rows[i], want)
		}
	}
	if got := rows[5][2]; got != "'@long/x" {
		t.Errorf("a scoped name is %q", got)
	}
	if got := rows[11]; got[5] != "lodash" || got[7] != "pkg:npm/lodash@4.17.20" || got[13] == "" {
		t.Errorf("a component is %q", got)
	}
	// The filters apply, and nothing selected is a header alone.
	if rows := csvRows(t, e.do(t, http.MethodGet, "/api/v1/licences/components?format=csv&licence=GPL-3.0-only&repo=npm-int", viewerToken(), nil)); len(rows) != 3 {
		t.Errorf("filtered: %q", rows)
	}
	if rows := csvRows(t, e.do(t, http.MethodGet, "/api/v1/licences?format=csv&licence=Zlib", viewerToken(), nil)); len(rows) != 1 {
		t.Errorf("nothing: %q", rows)
	}
}

// TestLicencesAccess: who has roles on single repositories gets those, in
// the counts and the exports too.
func TestLicencesAccess(t *testing.T) {
	e := newRolesEnv(t)
	fillLicences(t, e)
	bob := e.member(t, "bob", meta.UserRoleNone, "npm reader")
	for _, p := range []string{"/api/v1/licences", "/api/v1/licences/components"} {
		all := csvRows(t, e.do(t, http.MethodGet, p+"?format=csv", viewerToken(), nil))
		rows := csvRows(t, e.as(t, bob, http.MethodGet, p+"?format=csv", nil))
		if len(rows) != 4 || len(all) <= len(rows) {
			t.Errorf("%s: %d rows of %d", p, len(rows), len(all))
		}
		for _, r := range rows[1:] {
			if r[0] != "npm" {
				t.Errorf("%s shows %q", p, r)
			}
		}
		expect(t, "another's", e.as(t, bob, http.MethodGet, p+"?format=csv&repo=npm-int", nil), http.StatusNotFound, "")
		// A cursor that names a repository of others leads nowhere.
		var got licencesReply
		r := e.as(t, bob, http.MethodGet, p+"?after=eyJzIjoicmVjb2duaXNlZCIsInIiOiJucG0taW50In0", nil) // {"s":"recognised","r":"npm-int"}
		if decode(t, r, &got) != nil || strings.Contains(string(r.Body), "npm-int") {
			t.Errorf("%s: %s", p, r.Body)
		}
		expect(t, "anonymous", e.do(t, http.MethodGet, p+"?format=csv", nil, nil), http.StatusUnauthorized, "")
	}
}

// licenceFailures is a store whose licence reads fail with err, the
// listings only after failAfter calls.
type licenceFailures struct {
	*testutil.Store
	mu               sync.Mutex
	groups, versions error
	failAfter        int
}

func (f *licenceFailures) fail(groups, versions error, failAfter int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.groups, f.versions, f.failAfter = groups, versions, failAfter
}

func (f *licenceFailures) ListLicenceGroups(ctx context.Context, repos []meta.SBOMRepo) ([]meta.LicenceGroup, error) {
	f.mu.Lock()
	err := f.groups
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return f.Store.ListLicenceGroups(ctx, repos)
}

func (f *licenceFailures) ListLicensedVersions(ctx context.Context, q meta.LicensedVersionFilter) ([]meta.LicensedVersion, error) {
	f.mu.Lock()
	f.failAfter--
	err := f.versions
	if f.failAfter >= 0 {
		err = nil
	}
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return f.Store.ListLicensedVersions(ctx, q)
}

// TestLicencesFailures: too much for one report is the caller's to narrow,
// and an export that fails half way does not end like a whole one.
func TestLicencesFailures(t *testing.T) {
	fs := &licenceFailures{}
	e := newEnvStore(t, true, func(c string) string { return c }, func(s *testutil.Store) meta.Store {
		fs.Store = s
		return fs
	})
	for i := range 2300 {
		e.cacheLicensed(t, fmt.Sprintf("p%04d", i), []string{"MIT"})
	}
	rows := csvRows(t, e.do(t, http.MethodGet, "/api/v1/licences/components?format=csv&licence=MIT", viewerToken(), nil))
	if len(rows) != 2301 || rows[1][2] != "p0000" || rows[2300][2] != "p2299" {
		t.Fatalf("%d rows", len(rows))
	}
	for _, err := range []error{meta.ErrLicenceReportTimeout, meta.ErrTooManyLicences} {
		fs.fail(fmt.Errorf("meta: %w", err), nil, 0)
		for _, p := range []string{"", "?format=csv", "/components?licence=MIT", "/components?licence=MIT&format=csv"} {
			expect(t, err.Error()+p, e.do(t, http.MethodGet, "/api/v1/licences"+p, viewerToken(), nil), http.StatusBadRequest, "repo")
		}
	}
	fs.fail(nil, errors.New("database gone"), 2)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.url+"/api/v1/licences/components?format=csv", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", viewerToken()["Authorization"])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if n, err := io.Copy(io.Discard, resp.Body); resp.StatusCode != http.StatusOK || err == nil || n == 0 {
		t.Errorf("cut off after %d bytes: %d, %v; want a broken body", n, resp.StatusCode, err)
	}
	expect(t, "failure", e.do(t, http.MethodGet, "/api/v1/licences/components", viewerToken(), nil), http.StatusInternalServerError, "")
}

// TestFindingsCSV exports the findings of scans and those of proxied
// versions: all of what the listings page through.
func TestFindingsCSV(t *testing.T) {
	e, sb := vulnEnv(t)
	rows := csvRows(t, e.do(t, http.MethodGet, "/api/v1/vulnerabilities?format=csv", viewerToken(), nil))
	list := e.findings(t, "").Findings
	if len(rows) != len(list)+1 || rows[0][11] != "id" {
		t.Fatalf("rows %q", rows)
	}
	for i, f := range list {
		if r := rows[i+1]; r[0] != f.Repository || r[2] != "'@acme/widget" || r[7] != f.Scanner || r[11] != f.ID || r[13] != f.Severity || r[19] != f.Gate.Status {
			t.Errorf("row %d = %q, want %+v", i, r, f)
		}
	}
	if r := rows[1]; r[4] != "'@acme/widget/-/widget-1.0.0.tgz" || r[5] != sb.ArtifactDigest.String() || r[12] != "GHSA-aaaa-bbbb-cccc" || r[17] != "4.17.21" || r[21] != "" {
		t.Errorf("first row %q", r)
	}
	if rows := csvRows(t, e.do(t, http.MethodGet, "/api/v1/vulnerabilities?format=csv&severity=low", viewerToken(), nil)); len(rows) != 2 {
		t.Errorf("filtered %q", rows)
	}
	for _, p := range []string{"/api/v1/vulnerabilities", "/api/v1/vulnerabilities/proxied"} {
		for _, q := range []string{"format=xml", "format=csv&limit=5", "format=csv&offset=0"} {
			expect(t, p+q, e.do(t, http.MethodGet, p+"?"+q, viewerToken(), nil), http.StatusBadRequest, "format")
		}
	}
	// An empty file would say that there is nothing to find.
	expect(t, "no records", e.do(t, http.MethodGet, "/api/v1/vulnerabilities/proxied?format=csv", viewerToken(), nil), http.StatusBadRequest, "format")

	e = proxiedEnv(t)
	expect(t, "no scanning", e.do(t, http.MethodGet, "/api/v1/vulnerabilities?format=csv", viewerToken(), nil), http.StatusBadRequest, "format")
	want := [][]string{
		{"npm", "npm", "lodash", "4.17.20", "", "GHSA-aaaa-bbbb-cccc", "CVE-2024-0001", "critical", "4.17.21", "false", "blocked", "no-known-cves", ""},
		{"npm", "npm", "lodash", "4.17.20", "", "GHSA-dddd-eeee-ffff", "", "low", "5.0.0", "false", "open", "", ""},
		{"npm", "npm", "lodash", "4.17.21", "", "GHSA-dddd-eeee-ffff", "", "low", "5.0.0", "false", "open", "", ""},
		{"npm", "npm", "oddball", "1.0.0", "", "GHSA-gggg-hhhh-jjjj", "", "high", "5.0.0", "true", "open", "", ""},
	}
	for i := range 1100 { // Past one page of versions examined, none of which has the low one.
		cacheVersion(t, e, "oddball", fmt.Sprintf("9.0.%d", i))
	}
	rows = csvRows(t, e.do(t, http.MethodGet, "/api/v1/vulnerabilities/proxied?format=csv", viewerToken(), nil))
	if len(rows) != 5+1100 || !slices.Equal(rows[0], []string{"repository", "format", "package", "version", "cached_at", "id", "aliases", "severity",
		"fixed_versions", "undetermined", "gate", "gate_rule", "gate_decided_at", "cvss", "cvss_version", "kev", "kev_added", "epss", "known_since",
		"waived", "waiver", "waiver_reason", "waiver_expires"}) {
		t.Fatalf("%d rows, %q", len(rows), rows[0])
	}
	for i, w := range want {
		r := slices.Clone(rows[i+1])
		if _, err := time.Parse(time.RFC3339Nano, r[4]); err != nil || (r[12] == "") != (r[10] == "open") {
			t.Errorf("times of %q: %v", r, err)
		}
		// No score, no exploit feed; since when it is known is the sync's time.
		if _, err := time.Parse(time.RFC3339Nano, r[18]); err != nil || !slices.Equal(r[13:18], []string{"", "", "false", "", ""}) {
			t.Errorf("risk columns of %q: %v", r, err)
		}
		if r[4], r[12] = "", ""; !slices.Equal(r[:13], w) {
			t.Errorf("row %d = %q, want %q", i, r, w)
		}
	}
	seen := map[string]bool{}
	for _, r := range rows[1:] {
		k := strings.Join(r[:6], " ")
		if seen[k] {
			t.Errorf("%s is there twice", k)
		}
		seen[k] = true
	}
}
