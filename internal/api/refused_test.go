package api_test

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestRefusedList filters and pages the refused versions, says what kind of
// refusal each is, and refuses requests it does not understand.
func TestRefusedList(t *testing.T) {
	e := newEnv(t, true)
	now := time.Now()
	add := func(name, rule, reason, asked string, age time.Duration) int64 {
		t.Helper()
		id, err := e.store.AppendAudit(t.Context(), meta.AuditEvent{Time: now.Add(-age), Repo: "npm", Action: meta.ActionDecision, Decision: "deny",
			Rule: rule, Reason: reason, Coordinates: coord.Coordinates{Ecosystem: "npm", Name: name, Version: "1.0.0"}, Asked: asked,
			Principal: "secret-robot", ClientIP: "192.0.2.77"})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	add("ancient", "min-age", "young", meta.AskedVersion, 8*24*time.Hour)
	add("broken", "min-age", "rule min-age could not decide, denied (fail-closed): no time", meta.AskedVersion, time.Hour)
	add("tampered", "generic:checksum", "differs", meta.AskedVersion, time.Hour)
	add("excluded", config.RuleUpstreamPatterns, "no pattern", meta.AskedVersion, time.Hour)
	add("listed", "min-age", "young", meta.AskedListing, time.Hour)
	before := add("legacy", "min-age", "young", "", time.Hour)

	type row struct {
		Package, Cause                 string
		Requests, Listings, Unrecorded int
	}
	type page struct {
		Versions  []row
		Truncated bool
		NextAfter string `json:"next_after"`
	}
	list := func(query string) (names string, p page) {
		t.Helper()
		r := e.do(t, http.MethodGet, "/api/v1/refused?"+query, admin(), nil)
		if r.StatusCode != http.StatusOK || strings.Contains(string(r.Body), "secret-robot") || strings.Contains(string(r.Body), "192.0.2.77") {
			t.Fatalf("%s = %d %s", query, r.StatusCode, r.Body)
		}
		if err := decode(t, r, &p); err != nil {
			t.Fatal(err)
		}
		for _, v := range p.Versions {
			names += v.Package + " "
		}
		return names, p
	}
	for query, want := range map[string]string{
		"":                                 "tampered broken ",
		"listings=true":                    "legacy listed tampered broken ",
		"package=broken":                   "broken ",
		"rule=min-age":                     "broken ",
		"rule=upstream:patterns":           "excluded ",
		"repo=pypi":                        "",
		"since=2020-01-01&package=ancient": "ancient ",
	} {
		if got, _ := list(query); got != want {
			t.Errorf("%q = %q, want %q", query, got, want)
		}
	}
	if _, p := list(""); p.Versions[0].Cause != "built_in" || p.Versions[1].Cause != "error" {
		t.Errorf("causes = %+v", p.Versions)
	}
	got, query := "", "listings=true&limit=3"
	for range 3 {
		names, p := list(query)
		got += names + "| "
		if p.NextAfter == "" {
			break
		}
		query = "listings=true&limit=3&after=" + p.NextAfter
	}
	if got != "legacy listed tampered | broken | " {
		t.Errorf("pages = %q", got)
	}
	for _, query := range []string{"after=1", "after=1.2", "after=x.1", "after=5.0", "limit=0", "since=yesterday", "listings=maybe"} {
		if r := e.do(t, http.MethodGet, "/api/v1/refused?"+query, admin(), nil); r.StatusCode != http.StatusBadRequest {
			t.Errorf("%s = %d %s", query, r.StatusCode, r.Body)
		}
	}
	// What is no refusal has no detail.
	served, err := e.store.AppendAudit(t.Context(), meta.AuditEvent{Time: now, Repo: "npm", Action: meta.ActionServe,
		Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "legacy", Version: "1.0.0"}, Decision: "allow"})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{idPath(before): 200, idPath(served): 404, idPath(served + 1): 404, "/api/v1/refused/0": 404, "/api/v1/refused/x": 404} {
		if r := e.do(t, http.MethodGet, path, admin(), nil); r.StatusCode != want {
			t.Errorf("%s = %d %s, want %d", path, r.StatusCode, r.Body, want)
		}
	}
}

func idPath(id int64) string { return "/api/v1/refused/" + strconv.FormatInt(id, 10) }
