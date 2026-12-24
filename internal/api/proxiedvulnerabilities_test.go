package api_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

type proxiedReply struct {
	Enabled bool
	Feeds   []struct {
		Ecosystem string
		Records   int
		SyncedAt  *time.Time `json:"synced_at"`
	}
	Versions []struct {
		Repository, Format, Package, Version string
		Findings                             []struct {
			ID            string
			Aliases       []string
			Severity      string
			FixedVersions []string `json:"fixed_versions"`
			Undetermined  bool
			Gate          struct{ Status, Rule string }
		}
	}
	NextOffset int `json:"next_offset"`
}

// found lists the reply's findings as "package@version id status".
func (r proxiedReply) found() []string {
	out := []string{}
	for _, v := range r.Versions {
		for _, f := range v.Findings {
			out = append(out, v.Package+"@"+v.Version+" "+f.ID+" "+f.Gate.Status)
		}
	}
	return out
}

// proxiedEnv is an environment that keeps vulnerability records, in which
// proxy "npm" has cached lodash 4.17.20 and 4.17.21, clean 1.0.0 and
// oddball 1.0.0. A critical and a low record cover the first, a record that
// cannot be evaluated the last. Rule no-known-cves (nothing above medium)
// has refused lodash 4.17.20.
func proxiedEnv(t *testing.T) *env {
	t.Helper()
	e := newEnvEdit(t, true, func(c string) string {
		return strings.Replace(c, "osv: {enabled: true,", "osv: {enabled: true, vulnerabilities: true,", 1)
	})
	expect(t, "create rule", e.do(t, http.MethodPost, "/api/v1/rules", admin(), map[string]any{"name": "no-known-cves", "type": "osv-vulnerability",
		"osv_vulnerability": map[string]any{"max_severity": "medium"}}), http.StatusCreated, "")
	for _, c := range []string{"lodash 4.17.20", "lodash 4.17.21", "clean 1.0.0", "oddball 1.0.0"} {
		name, version, _ := strings.Cut(c, " ")
		cacheVersion(t, e, name, version)
	}
	semver := func(introduced, fixed string) []meta.Range {
		return []meta.Range{{Type: "SEMVER", Events: []meta.Event{{Introduced: introduced}, {Fixed: fixed}}}}
	}
	at := time.Now().Add(-time.Hour)
	if err := e.store.ReplaceVulnerabilities(t.Context(), "npm", []meta.VulnerabilityRecord{
		{Ecosystem: "npm", Name: "lodash", ID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"CVE-2024-0001"}, Severity: meta.SeverityCritical, Ranges: semver("0", "4.17.21")},
		{Ecosystem: "npm", Name: "lodash", ID: "GHSA-dddd-eeee-ffff", Severity: meta.SeverityLow, Ranges: semver("4.0.0", "5.0.0")},
		{Ecosystem: "npm", Name: "oddball", ID: "GHSA-gggg-hhhh-jjjj", Severity: meta.SeverityHigh, Ranges: semver("not a version", "5.0.0")},
	}, meta.FeedState{Ecosystem: "npm", LastSuccess: at, LastAttempt: at, Records: 3, LastError: "dial internal.example"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.AppendAudit(t.Context(), meta.AuditEvent{Time: at, Repo: "npm", Action: meta.ActionDecision,
		Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"}, Decision: "deny", Rule: "no-known-cves"}); err != nil {
		t.Fatal(err)
	}
	return e
}

func cacheVersion(t *testing.T, e *env, name, version string) {
	t.Helper()
	c := coord.Coordinates{Ecosystem: "npm", Name: name, Version: version}
	d := blob.Sum([]byte(c.String()))
	if err := e.store.PutArtifact(t.Context(), meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "npm", Coordinates: c, Filename: name + "-" + version + ".tgz"},
		Digest: d, Size: 9, UpstreamURL: "https://registry.npmjs.org/" + name, CreatedAt: time.Now(), Pin: testutil.PinBlob(t, e.store, d)}); err != nil {
		t.Fatal(err)
	}
}

func (e *env) proxied(t *testing.T, query string) proxiedReply {
	t.Helper()
	r := e.do(t, http.MethodGet, "/api/v1/vulnerabilities/proxied"+query, viewerToken(), nil)
	expect(t, "proxied"+query, r, http.StatusOK, "")
	var out proxiedReply
	if err := decode(t, r, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestProxiedVulnerabilities(t *testing.T) {
	e := proxiedEnv(t)
	all := e.proxied(t, "")
	critical, low := "lodash@4.17.20 GHSA-aaaa-bbbb-cccc blocked", "lodash@4.17.20 GHSA-dddd-eeee-ffff open"
	low21, odd := "lodash@4.17.21 GHSA-dddd-eeee-ffff open", "oddball@1.0.0 GHSA-gggg-hhhh-jjjj open"
	if got := all.found(); !slices.Equal(got, []string{critical, low, low21, odd}) {
		t.Fatalf("found %q", got)
	}
	f := all.Versions[0].Findings[0]
	if !slices.Equal(f.Aliases, []string{"CVE-2024-0001"}) || f.Severity != "critical" || !slices.Equal(f.FixedVersions, []string{"4.17.21"}) ||
		f.Undetermined || f.Gate.Rule != "no-known-cves" {
		t.Errorf("finding = %+v", f)
	}
	if !all.Versions[2].Findings[0].Undetermined {
		t.Error("a record that cannot be evaluated is not marked undetermined")
	}
	if !all.Enabled || all.NextOffset != 0 || len(all.Feeds) != 2 || all.Feeds[0].Records != 3 || all.Feeds[0].SyncedAt == nil ||
		all.Feeds[1].Ecosystem != "PyPI" || all.Feeds[1].SyncedAt != nil {
		t.Errorf("page = %+v", all)
	}
	for query, want := range map[string][]string{
		"?repo=npm&package=lodash":        {critical, low, low21},
		"?severity=critical":              {critical},
		"?package=lodash&version=4.17.21": {low21},
		"?package=lodash&version=4":       {},
		"?severity=low":                   {low, low21},
		"?advisory=cve-2024-0001":         {critical},
		"?advisory=CVE-1999-0001":         {},
		"?package=clean":                  {},
		"?fixable=true&severity=low":      {low, low21},
	} {
		if got := e.proxied(t, query).found(); !slices.Equal(got, want) {
			t.Errorf("%s found %q, want %q", query, got, want)
		}
	}
	// Page by page, whatever a page holds.
	var got []string
	for offset, pages := 0, 0; ; pages++ {
		p := e.proxied(t, fmt.Sprintf("?limit=1&offset=%d", offset))
		got = append(got, p.found()...)
		if offset = p.NextOffset; offset == 0 {
			break
		}
		if pages > 5 {
			t.Fatal("the pages do not end")
		}
	}
	if !slices.Equal(got, []string{critical, low, low21, odd}) {
		t.Errorf("paged %q", got)
	}
	for query, status := range map[string]int{
		"?repo=nope": http.StatusNotFound, "?severity=awful": http.StatusBadRequest, "?offset=-1": http.StatusBadRequest,
		"?offset=100001": http.StatusBadRequest, "?limit=0": http.StatusBadRequest, "?fixable=maybe": http.StatusBadRequest,
	} {
		if r := e.do(t, http.MethodGet, "/api/v1/vulnerabilities/proxied"+query, viewerToken(), nil); r.StatusCode != status {
			t.Errorf("%s = %d %s, want %d", query, r.StatusCode, r.Body, status)
		}
	}
	if r := e.do(t, http.MethodGet, "/api/v1/vulnerabilities/proxied", viewerToken(), nil); strings.Contains(string(r.Body), "internal.example") {
		t.Error("the page shows a sync error")
	}
	if r := e.do(t, http.MethodGet, "/api/v1/osv", viewerToken(), nil); !strings.Contains(string(r.Body), `"vulnerability_feeds":[{"ecosystem":"npm"`) ||
		!strings.Contains(string(r.Body), "internal.example") {
		t.Errorf("osv = %s; want the state of the vulnerability feeds", r.Body)
	}
}

// TestProxiedVulnerabilitiesBudget: a page stops after 1000 versions
// examined and says where to go on.
func TestProxiedVulnerabilitiesBudget(t *testing.T) {
	e := proxiedEnv(t)
	for i := range 1005 {
		cacheVersion(t, e, "lodash", fmt.Sprintf("9.0.%d", i))
	}
	p := e.proxied(t, "?package=lodash&severity=critical&offset=2")
	if len(p.Versions) != 0 || p.NextOffset != 1002 {
		t.Errorf("%d versions, next %d", len(p.Versions), p.NextOffset)
	}
	if p = e.proxied(t, "?package=lodash&severity=critical&offset=1002"); p.NextOffset != 0 {
		t.Errorf("last page has next %d", p.NextOffset)
	}
}

// TestProxiedVulnerabilitiesOff: without osv.vulnerabilities the page says
// so, and no repository can use a rule that needs the records.
func TestProxiedVulnerabilitiesOff(t *testing.T) {
	e := newEnv(t, true)
	if p := e.proxied(t, ""); p.Enabled || len(p.Versions) != 0 || len(p.Feeds) != 0 {
		t.Errorf("page = %+v", p)
	}
	expect(t, "create rule", e.do(t, http.MethodPost, "/api/v1/rules", admin(), map[string]any{"name": "no-known-cves", "type": "osv-vulnerability",
		"osv_vulnerability": map[string]any{"max_severity": "medium"}}), http.StatusCreated, "")
	r := e.do(t, http.MethodPost, "/api/v1/repositories", admin(), map[string]any{"name": "gated", "format": "npm", "type": "proxy",
		"policy": []string{"no-known-cves"}, "upstream": map[string]any{"url": publicUpstream, "artifact_hosts": []string{}}})
	if r.StatusCode != http.StatusBadRequest || !strings.Contains(string(r.Body), "osv.vulnerabilities") {
		t.Errorf("a repository with the rule = %d %s", r.StatusCode, r.Body)
	}
	expect(t, "create hosted", e.do(t, http.MethodPost, "/api/v1/repositories", admin(),
		map[string]any{"name": "npm-int", "format": "npm", "type": "hosted"}), http.StatusCreated, "")
	expect(t, "a hosted repository", e.do(t, http.MethodGet, "/api/v1/vulnerabilities/proxied?repo=npm-int", viewerToken(), nil), http.StatusBadRequest, "repo")
}
