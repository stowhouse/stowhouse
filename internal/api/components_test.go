package api_test

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestComponentSearchAPI finds stored versions by a component of their
// SBOM, with paging, repository narrowing and the refusals.
func TestComponentSearchAPI(t *testing.T) {
	e := hostedEnv(t)
	ctx := t.Context()
	put := func(version, artifact string, held bool, comps ...meta.SBOMComponent) {
		t.Helper()
		c := coord.Coordinates{Ecosystem: "npm", Name: "left-pad", Version: version}
		d := blob.Sum([]byte(artifact))
		if held {
			if err := e.store.PutArtifact(ctx, meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "npm", Coordinates: c, Filename: "left-pad-" + version + ".tgz"},
				Digest: d, Size: 2, Pin: testutil.PinBlob(t, e.store, d)}); err != nil {
				t.Fatal(err)
			}
		}
		row := meta.SBOM{Coordinates: c, ArtifactDigest: d, Format: meta.SBOMFormatSPDX, SpecVersion: "2.3", DocumentDigest: blob.Sum([]byte("doc " + artifact)),
			DocumentSize: 9, Components: len(comps), Source: meta.SBOMSourceUpload, CreatedAt: time.Now(), CreatedBy: "test"}
		row.Pin = testutil.PinBlob(t, e.store, row.DocumentDigest)
		if _, _, err := e.store.PutSBOM(ctx, row, comps); err != nil {
			t.Fatal(err)
		}
	}
	put("1.0.0", "one", true, meta.SBOMComponent{Name: "log4j-core", Version: "2.14.1", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", Licences: []string{"Apache-2.0"}})
	put("2.0.0", "two", true, meta.SBOMComponent{Name: "log4j-core", Version: "2.17.1", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1?type=jar"},
		meta.SBOMComponent{Name: "log4j-api", Version: "2.17.1"})
	put("3.0.0", "nobody holds this", false, meta.SBOMComponent{Name: "log4j-core", Version: "2.14.1"})
	expect(t, "group", e.do(t, http.MethodPost, "/api/v1/repositories", admin(),
		map[string]any{"name": "all", "format": "npm", "type": "group", "group": map[string]any{"members": []string{"npm", "npm-int"}}}), http.StatusCreated, "")

	type page struct {
		Components []struct {
			Repository, Format, Package, Version, File string
			ArtifactDigest                             string `json:"artifact_digest"`
			SBOMID                                     int64  `json:"sbom_id"`
			Component                                  struct {
				Name, Version, PURL string
				Licences            []string
			}
		}
		NextOffset int `json:"next_offset"`
	}
	search := func(name string, q url.Values, want ...string) page {
		t.Helper()
		r := e.do(t, http.MethodGet, "/api/v1/components?"+q.Encode(), viewerToken(), nil)
		expect(t, name, r, http.StatusOK, "")
		var p page
		if err := decode(t, r, &p); err != nil || p.Components == nil {
			t.Fatalf("%s = %s", name, body(r))
		}
		var got []string
		for _, c := range p.Components {
			got = append(got, c.Repository+" "+c.Version+" "+c.Component.Name+"@"+c.Component.Version)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
		return p
	}
	const one, two, api2 = "npm 1.0.0 log4j-core@2.14.1", "npm 2.0.0 log4j-core@2.17.1", "npm 2.0.0 log4j-api@2.17.1"
	purl := "pkg:maven/org.apache.logging.log4j/log4j-core"
	p := search("name", url.Values{"name": {" Log4j-Core "}}, two, one)
	if c := p.Components[1]; c.Format != "npm" || c.Package != "left-pad" || c.File != "left-pad-1.0.0.tgz" || c.SBOMID == 0 ||
		c.ArtifactDigest != blob.Sum([]byte("one")).String() || c.Component.PURL != purl+"@2.14.1" || !slices.Equal(c.Component.Licences, []string{"Apache-2.0"}) {
		t.Errorf("entry = %+v", c)
	}
	search("name and version", url.Values{"name": {"log4j-core"}, "version": {"2.14.1"}}, one)
	search("whole names only", url.Values{"name": {"log4j"}})
	search("prefix", url.Values{"name": {"log4j*"}}, two, api2, one)
	search("purl", url.Values{"purl": {purl}}, two, one)
	search("purl with a version", url.Values{"purl": {purl + "@2.17.1"}}, two)
	search("part of a purl", url.Values{"purl": {"pkg:maven/log4j-core"}})
	search("group", url.Values{"name": {"log4j-core"}, "repo": {"all"}}, two, one)
	search("another repository", url.Values{"name": {"log4j-core"}, "repo": {"npm-int"}})
	if p := search("first page", url.Values{"name": {"log4j-core"}, "limit": {"1"}}, two); p.NextOffset != 1 {
		t.Errorf("next_offset = %d, want 1", p.NextOffset)
	}
	// The SBOM of bytes no repository holds is not counted either.
	if p := search("last page", url.Values{"name": {"log4j-core"}, "limit": {"1"}, "offset": {"1"}}, one); p.NextOffset != 0 {
		t.Errorf("last page next_offset = %d", p.NextOffset)
	}

	prefix := func(sort, offset string) url.Values {
		return url.Values{"name": {"log4j*"}, "sort": {sort}, "offset": {offset}, "limit": {"2"}}
	}
	search("sorted by version", prefix("version", "0"), one, two)
	search("sorted by version, second page", prefix("version", "2"), api2)
	search("reversed", prefix("-version", "0"), two, api2)

	for _, tt := range []struct{ name, query, field string }{
		{"bad sort", "?name=abc&sort=licence", "sort"},
		{"nothing asked", "", "name"},
		{"version alone", "?version=1", "name"},
		{"short prefix", "?name=lo*", "name"},
		{"star alone", "?name=*", "name"},
		{"long name", "?name=" + strings.Repeat("a", 501), "name"},
		{"long version", "?name=abc&version=" + strings.Repeat("a", 501), "version"},
		{"long purl", "?purl=pkg:npm/" + strings.Repeat("a", 501), "purl"},
		{"not a purl", "?purl=log4j", "purl"},
		{"broken encoding", "?purl=pkg:npm/a%25zz", "purl"},
		{"NUL", "?name=abc%00", "name"},
		{"invalid UTF-8", "?name=abc&version=%ff", "name"},
		{"bad limit", "?name=abc&limit=0", "limit"},
		{"large limit", "?name=abc&limit=100000", "limit"},
		{"bad offset", "?name=abc&offset=-1", "offset"},
		{"deep offset", "?name=abc&offset=100001", "offset"},
	} {
		expect(t, tt.name, e.do(t, http.MethodGet, "/api/v1/components"+tt.query, admin(), nil), http.StatusBadRequest, tt.field)
	}
	expect(t, "unknown repository", e.do(t, http.MethodGet, "/api/v1/components?name=abc&repo=nope", admin(), nil), http.StatusNotFound, "")
	expect(t, "anonymous", e.do(t, http.MethodGet, "/api/v1/components?name=log4j-core", nil, nil), http.StatusUnauthorized, "")
	if _, err := e.srv.API().Components(ctx, session.Identity{}, api.ComponentQuery{Name: "log4j-core"}); api.Status(err).Status != http.StatusForbidden {
		t.Errorf("Components without a role: %v", err)
	}
}
