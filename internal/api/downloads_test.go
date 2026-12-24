package api_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

func countDownloads(t *testing.T, s *testutil.Store, repo, name, version string, n int64, at time.Time) {
	t.Helper()
	if _, err := s.TouchAccess(t.Context(), []meta.AccessTouch{{Repo: repo, Name: name, Version: version, At: at, Downloads: n, DownloadedAt: at}}, time.Hour); err != nil {
		t.Fatal(err)
	}
}

type countReply struct {
	Version, Path  string
	Downloads      *int64
	LastDownloaded *time.Time `json:"last_downloaded"`
	Files          []countReply
}

type countsReply struct {
	Since     *time.Time `json:"downloads_since"`
	Versions  []countReply
	Files     []countReply
	Truncated bool
}

// is checks that c has n downloads, n < 0 for no count at all.
func (c countReply) is(t *testing.T, what string, n int64, last time.Time) {
	t.Helper()
	switch {
	case n < 0:
		if c.Downloads != nil || c.LastDownloaded != nil {
			t.Errorf("%s: a count where none is kept: %+v", what, c)
		}
	case c.Downloads == nil || *c.Downloads != n:
		t.Errorf("%s: downloads = %v, want %d", what, c.Downloads, n)
	case n == 0 && c.LastDownloaded != nil, n > 0 && (c.LastDownloaded == nil || !c.LastDownloaded.Equal(last)):
		t.Errorf("%s: last_downloaded = %v, want %v", what, c.LastDownloaded, last)
	}
}

func (e *env) counts(t *testing.T, path string) countsReply {
	t.Helper()
	r := e.do(t, http.MethodGet, path, admin(), nil)
	expect(t, path, r, http.StatusOK, "")
	var out countsReply
	if err := decode(t, r, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestDownloadCountsAPI checks the counts of every listing that has them
// and of the downloads listing, for hosted, generic and cached content.
func TestDownloadCountsAPI(t *testing.T) {
	e := hostedEnv(t)
	at := time.Now().Add(-time.Hour).UTC().Truncate(time.Microsecond)
	putArtifact(t, e.store, "npm", "lodash", "4.17.21", at)
	putArtifact(t, e.store, "npm", "lodash", "4.17.20", at)
	if _, err := e.store.AppendAudit(t.Context(), meta.AuditEvent{Time: at, Repo: "npm", Action: meta.ActionDecision,
		Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "lodash", Version: "4.18.0"}, Decision: "deny"}); err != nil {
		t.Fatal(err)
	}
	countDownloads(t, e.store, "npm-int", "@acme/widget", "1.0.0", 3, at)
	countDownloads(t, e.store, "files", "dist/a.txt", "", 2, at)
	countDownloads(t, e.store, "npm", "lodash", "4.17.21", 5, at)
	countDownloads(t, e.store, "npm", "lodash", "4.17.20", 1, at.Add(time.Minute))

	const widget = "/api/v1/hosted/npm-int/packages/@acme%2Fwidget/versions"
	p := e.counts(t, widget)
	if p.Since == nil || p.Since.IsZero() || len(p.Versions) != 2 {
		t.Fatalf("hosted versions = %+v", p)
	}
	p.Versions[0].is(t, "hosted, downloaded", 3, at)
	p.Versions[1].is(t, "hosted, never downloaded", 0, at)
	p.Versions[0].Files[0].is(t, "a version's file", -1, at)

	for _, path := range []string{"/api/v1/hosted/files/packages/dist%2Fa.txt/versions", "/api/v1/hosted/files/files"} {
		p = e.counts(t, path)
		if p.Since == nil || len(p.Files) == 0 || p.Files[0].Path != "dist/a.txt" {
			t.Fatalf("%s = %+v", path, p)
		}
		p.Files[0].is(t, path, 2, at)
		if len(p.Files) > 1 {
			p.Files[1].is(t, path+", never downloaded", 0, at)
		}
	}
	e.counts(t, "/api/v1/hosted/npm-int/files").Files[0].is(t, "an npm tarball in the files listing", -1, at)

	p = e.counts(t, "/api/v1/repositories/npm/versions?package=lodash")
	if p.Since == nil || len(p.Versions) != 3 {
		t.Fatalf("cached versions = %+v", p)
	}
	for _, v := range p.Versions {
		switch v.Version {
		case "4.17.21":
			v.is(t, "cached", 5, at)
		case "4.17.20":
			v.is(t, "cached", 1, at.Add(time.Minute))
		default:
			v.is(t, "refused, not cached", -1, at)
		}
	}

	const lodash = "/api/v1/repositories/npm/downloads?package=lodash"
	p = e.counts(t, lodash)
	if p.Since == nil || p.Truncated || len(p.Versions) != 2 || p.Versions[0].Version != "4.17.20" {
		t.Fatalf("downloads = %+v", p)
	}
	p.Versions[1].is(t, "downloads", 5, at)
	if p = e.counts(t, lodash+"&limit=1"); !p.Truncated || len(p.Versions) != 1 {
		t.Errorf("downloads, limit 1 = %+v", p)
	}
	if p = e.counts(t, "/api/v1/repositories/npm/downloads?package=none"); p.Since == nil || p.Versions == nil || len(p.Versions) != 0 {
		t.Errorf("downloads of nothing = %+v", p)
	}
	for query, field := range map[string]string{"": "package", "?package=lodash&limit=0": "limit", "?package=lodash&limit=501": "limit"} {
		expect(t, "downloads"+query, e.do(t, http.MethodGet, "/api/v1/repositories/npm/downloads"+query, admin(), nil), http.StatusBadRequest, field)
	}
	expect(t, "unknown repository", e.do(t, http.MethodGet, "/api/v1/repositories/none/downloads?package=a", admin(), nil), http.StatusNotFound, "")
	expect(t, "anonymous", e.do(t, http.MethodGet, lodash, nil, nil), http.StatusUnauthorized, "")
	expect(t, "create a group", e.do(t, http.MethodPost, "/api/v1/repositories", admin(), map[string]any{
		"name": "all", "format": "npm", "type": "group", "group": map[string]any{"members": []string{"npm-int", "npm"}}}), http.StatusCreated, "")
	r := e.do(t, http.MethodGet, "/api/v1/repositories/all/downloads?package=lodash", admin(), nil)
	if expect(t, "a group", r, http.StatusBadRequest, "name"); !strings.Contains(body(r), "member that served it") {
		t.Errorf("a group = %s", body(r))
	}
}

// TestDownloadCountsOff turns access tracking off: no listing says
// anything of downloads, stored counts included.
func TestDownloadCountsOff(t *testing.T) {
	e := newEnvWith(t, true, "\naccess: {enabled: false}\n")
	at := time.Now()
	putArtifact(t, e.store, "npm", "lodash", "4.17.21", at)
	countDownloads(t, e.store, "npm", "lodash", "4.17.21", 5, at)
	p := e.counts(t, "/api/v1/repositories/npm/versions?package=lodash")
	if p.Since != nil || len(p.Versions) != 1 {
		t.Fatalf("versions = %+v", p)
	}
	p.Versions[0].is(t, "off", -1, at)
	if p = e.counts(t, "/api/v1/repositories/npm/downloads?package=lodash"); p.Since != nil || len(p.Versions) != 0 {
		t.Errorf("downloads = %+v", p)
	}
}
