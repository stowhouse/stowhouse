package server

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/evaluate"
	"github.com/stowhouse/stowhouse/internal/meta"
)

type refusedRow struct {
	ID                             int64
	Package, Cause                 string
	Rules                          []string
	Requests, Listings, Unrecorded int64
}

type refusalAnswer struct {
	Package, Asked string
	Now            struct {
		Outcome string
		Rules   []string
	}
	Proposals []map[string]any
	Note      string
}

// refusedList reads GET /api/v1/refused as an admin, by package.
func (r *running) refusedList(t *testing.T, query string) map[string]refusedRow {
	t.Helper()
	code, body := r.get(t, "/api/v1/refused?"+query, bearer(tokenCacheAdmin)...)
	var page struct{ Versions []refusedRow }
	if err := json.Unmarshal([]byte(body), &page); code != http.StatusOK || err != nil {
		t.Fatalf("refused = %d %s", code, body)
	}
	out := map[string]refusedRow{}
	for _, v := range page.Versions {
		out[v.Package] = v
	}
	return out
}

func (r *running) refusal(t *testing.T, id int64) refusalAnswer {
	t.Helper()
	code, body := r.get(t, fmt.Sprintf("/api/v1/refused/%d", id), bearer(tokenCacheAdmin)...)
	var a refusalAnswer
	if err := json.Unmarshal([]byte(body), &a); code != http.StatusOK || err != nil {
		t.Fatalf("refusal %d = %d %s", id, code, body)
	}
	return a
}

// TestRefusedVersions refuses versions for one advisory, for two, for their
// age and for both an advisory and the age: the view tells the ones asked
// for from the ones only listed, and each proposal it makes, sent back as it
// is with a reason and an expiry, serves the version. Looking records nothing.
func TestRefusedVersions(t *testing.T) {
	w := newWorld(t)
	old, now := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC), time.Now()
	for name, at := range map[string]time.Time{"leaky": old, "worse": old, "young": now, "youngleaky": now, "onlylisted": now} {
		w.npm.Add(t, name, "1.0.0", nil, at)
	}
	cfg := w.adminConfig(t, runtimeBlock(true))
	cfg.OSV.Vulnerabilities, cfg.OSV.SyncInterval = true, config.Duration(time.Hour)
	store := newFakeStore()
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	ctx := t.Context()
	var records []meta.VulnerabilityRecord
	for name, ids := range map[string][]string{"leaky": {"GHSA-1"}, "worse": {"GHSA-1", "GHSA-2"}, "youngleaky": {"GHSA-1"}} {
		for _, id := range ids {
			records = append(records, meta.VulnerabilityRecord{Ecosystem: "npm", Name: name, ID: id, Severity: "critical", Versions: []string{"1.0.0"}})
		}
	}
	if err := store.ReplaceVulnerabilities(ctx, "npm", records, meta.FeedState{Ecosystem: "npm", ETag: "test", LastSuccess: now, LastAttempt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.srv.Admin().CreateRule(ctx, "alice", vulnRule("cves", config.OSVVulnerabilityParams{MaxSeverity: "high"})); err != nil {
		t.Fatal(err)
	}
	if _, err := r.srv.Admin().Create(ctx, "alice", w.npm2("cves", "min-age")); err != nil {
		t.Fatal(err)
	}
	tarball := func(name string) int {
		code, _ := r.get(t, "/repository/npm2/"+name+"/-/"+name+"-1.0.0.tgz")
		return code
	}
	waitFor(t, "the repository to refuse", func() bool { return tarball("leaky") == http.StatusForbidden })
	asked := []string{"leaky", "worse", "young", "youngleaky"}
	for _, name := range asked {
		r.get(t, "/repository/npm2/"+name) // As a client: the listing, then the file.
		if code := tarball(name); code != http.StatusForbidden {
			t.Fatalf("%s = %d", name, code)
		}
	}
	r.get(t, "/repository/npm2/onlylisted")
	var rows map[string]refusedRow
	waitFor(t, "the refusals to be recorded", func() bool {
		rows = r.refusedList(t, "repo=npm2&listings=true")
		return len(rows) == len(asked)+1 && rows["young"].Requests == 1 && rows["onlylisted"].Listings > 0
	})
	if v := rows["onlylisted"]; v.Requests != 0 || v.Unrecorded != 0 {
		t.Errorf("a version only listed = %+v", v)
	}
	rows = r.refusedList(t, "repo=npm2")
	if got := slices.Sorted(maps.Keys(rows)); !slices.Equal(got, asked) {
		t.Fatalf("versions asked for = %v, want %v", got, asked)
	}
	if v := rows["young"]; v.Listings != 1 || v.Cause != "rule" || !slices.Equal(v.Rules, []string{"min-age"}) {
		t.Errorf("young = %+v", v)
	}

	before, audited := store.Snapshot(true), r.audit.String()
	proposal := func(kind, name string, more map[string]any) map[string]any {
		p := map[string]any{"kind": kind, "repository": "npm2", "ecosystem": "npm", "package": name, "versions": []any{"1.0.0"}}
		maps.Copy(p, more)
		return p
	}
	want := map[string][]map[string]any{
		"leaky": {proposal("waiver", "leaky", map[string]any{"advisory": "GHSA-1"}),
			proposal("approval", "leaky", map[string]any{"rules": []any{"cves"}})},
		"worse":      {proposal("approval", "worse", map[string]any{"rules": []any{"cves"}})},
		"young":      {proposal("approval", "young", map[string]any{"rules": []any{"min-age"}})},
		"youngleaky": {proposal("approval", "youngleaky", map[string]any{"rules": []any{"cves", "min-age"}})},
	}
	proposed := map[string][]map[string]any{}
	for _, name := range asked {
		a := r.refusal(t, rows[name].ID)
		if a.Package != name || a.Asked != "version" || a.Now.Outcome != "refused" || a.Note != "" || fmt.Sprint(a.Proposals) != fmt.Sprint(want[name]) {
			t.Errorf("%s = %+v, want the proposals %v", name, a, want[name])
		}
		proposed[name] = a.Proposals
	}
	if after := store.Snapshot(true); after != before {
		t.Errorf("looking at refusals wrote:\n%s", changedLines(before, after))
	}
	if after := r.audit.String(); after != audited {
		t.Errorf("looking at refusals was audited:\n%s", strings.TrimPrefix(after, audited))
	}

	for i, name := range asked {
		if t.Failed() {
			return
		}
		p := proposed[name][0]
		delete(p, "kind")
		p["id"] = fmt.Sprintf("from-refusal-%d", i)
		send := func() (int, string) {
			b, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			return r.send(t, http.MethodPost, "/api/v1/approvals", string(b), append(bearer(tokenCacheAdmin), "Content-Type", "application/json")...)
		}
		if code, body := send(); code == http.StatusCreated {
			t.Errorf("%s was approved without a reason or an expiry: %s", name, body)
		}
		p["reason"], p["expires_in"] = "needed by the build", "1h"
		if code, body := send(); code != http.StatusCreated {
			t.Fatalf("approve %s = %d %s", name, code, body)
		}
		if code := tarball(name); code != http.StatusOK {
			t.Errorf("%s with the proposal = %d", name, code)
		}
		if a := r.refusal(t, rows[name].ID); a.Now.Outcome != "allowed" || len(a.Proposals) != 0 || !strings.Contains(a.Note, "nothing is needed") {
			t.Errorf("%s with the proposal = %+v", name, a)
		}
	}
}

// TestRefusalsSayWhatWasAsked refuses a version of every format in a
// download and in each document that lists a package's versions, and in the
// documents about the one version: the audit log tells them apart.
func TestRefusalsSayWhatWasAsked(t *testing.T) {
	cases := evaluateCases(t)
	r, store := evaluateServer(t, cases)
	lists := map[string][]string{
		"npm": {"/denied-lib"}, "pypi": {"/simple/denied-lib/", "/simple/fresh-lib/"}, "cargo": {"/de/ni/denied-lib"},
		"go":    {"/example.com/denied/!lib/@v/list", "/example.com/denied/!lib/@latest"},
		"maven": {"/com/denied/lib/maven-metadata.xml"}, "nuget": {"/v3/registration/denied-lib/index.json", "/v3/flatcontainer/denied-lib/index.json"}, "helm": {"/index.yaml"}, "conda": {"/linux-64/repodata.json"}, "apk": {"/x86_64/APKINDEX.tar.gz"},
		"rubygems": {"/info/denied-lib"}, "composer": {"/p2/acme/denied-lib.json"}, "conan": {"/v2/conans/search?q=denied-lib/*"}, "terraform": {"/v1/providers/acme/denied-lib/versions", "/HOST/acme/denied-lib/index.json"},
	}
	about := map[string][]string{
		"rubygems": {"/quick/Marshal.4.8/denied-lib-1.0-java.gemspec.rz"}, "go": {"/example.com/denied/!lib/@v/v1.0.0.info"},
		"terraform": {"/HOST/acme/denied-lib/1.0.0.json"}, "conan": {"/v2/conans/denied-lib/1.0/_/_/revisions"},
		"nuget": {"/v3/registration/denied-lib/1.0.0.json", "/v3/flatcontainer/denied-lib/1.0.0/denied-lib.nuspec"},
	}
	for _, c := range cases {
		t.Run(c.format, func(t *testing.T) {
			check := func(path, want string) {
				t.Helper()
				var last int64
				if newest, err := store.ListAudit(t.Context(), meta.AuditFilter{Newest: true, Limit: 1}); err != nil {
					t.Fatal(err)
				} else if len(newest) > 0 {
					last = newest[0].ID
				}
				// The mirror protocol names the registry.
				path = strings.Replace(path, "HOST", strings.TrimPrefix(c.repo.Upstream.URL, "http://"), 1)
				code, body := r.get(t, mount(c.format, c.repo.Name)+path)
				// Every row of it, or a late one counts for the next path.
				if err := r.srv.Audit().Flush(t.Context()); err != nil {
					t.Fatal(err)
				}
				var es []meta.AuditEvent
				waitFor(t, "the refusal of "+path, func() bool {
					all, err := store.ListAudit(t.Context(), meta.AuditFilter{AfterID: last, Repo: c.repo.Name, Action: meta.ActionDecision})
					if err != nil {
						t.Fatal(err)
					}
					es = slices.DeleteFunc(all, func(e meta.AuditEvent) bool { return e.Decision == "allow" })
					return len(es) > 0
				})
				for _, e := range es {
					if e.Asked != want {
						t.Errorf("GET %s = %d %.100q recorded %s as asked for a %q, want %q", path, code, body, e.Coordinates, e.Asked, want)
					}
				}
			}
			for _, v := range c.versions {
				if v.want == evaluate.Refused {
					check(v.path, meta.AskedVersion)
				}
			}
			for _, p := range lists[c.format] {
				check(p, meta.AskedListing)
			}
			for _, p := range about[c.format] {
				check(p, meta.AskedVersion)
			}
		})
	}
}
