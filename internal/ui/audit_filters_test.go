package ui_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestAuditPageFilters: every filter narrows the page, stays in its form,
// its pager and its export link, and is refused when it is no date.
func TestAuditPageFilters(t *testing.T) {
	e := newEnv(t, true)
	viewer, _ := e.signIn(t, "victor", "viewers")
	at := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	add := func(name, version, principal string, at time.Time) {
		if _, err := e.store.AppendAudit(t.Context(), meta.AuditEvent{Time: at, Repo: "npm", Action: meta.ActionServe, Principal: principal,
			Coordinates: coord.Coordinates{Ecosystem: "npm", Name: name, Version: version}}); err != nil {
			t.Fatal(err)
		}
	}
	add("other", "1.0.0", "c&i", at)
	add("other", "2.0.0", "ada", at)
	add("early", "2.0.0", "c&i", at.AddDate(0, 0, -5))
	for i := range 60 {
		add(fmt.Sprintf("wanted%d", i), "2.0.0", "c&i", at)
	}
	r := e.get(t, "/ui/audit", viewer)
	expect(t, "unfiltered", r, http.StatusOK, `href="/api/v1/audit?format=csv" download>Export CSV</a>`)
	if strings.Contains(r.body, "are deleted") {
		t.Error("the page speaks of a retention that is off")
	}
	const q = "principal=c%26i&since=2026-11-01&until=2026-11-03&version=2.0.0"
	r = e.get(t, "/ui/audit?"+q, viewer)
	expect(t, "filtered", r, http.StatusOK, "wanted59", `name="principal" value="c&amp;i"`, `name="version" value="2.0.0"`,
		`type="date" value="2026-11-01"`, `type="date" value="2026-11-03"`,
		`href="/api/v1/audit?format=csv&amp;principal=c%26i&amp;since=2026-11-01&amp;until=2026-11-03&amp;version=2.0.0"`, `href="/ui/audit?before=`)
	if strings.Contains(r.body, "early") || strings.Contains(r.body, "other") {
		t.Error("the page has events the filters exclude")
	}
	i := strings.Index(r.body, `href="/ui/audit?before=`)
	next, _, _ := strings.Cut(r.body[i+len(`href="`):], `"`)
	r = e.get(t, strings.ReplaceAll(next, "&amp;", "&"), viewer)
	expect(t, "next page", r, http.StatusOK, "wanted0", `href="/ui/audit?`+strings.ReplaceAll(q, "&", "&amp;")+`">Newest</a>`)
	if strings.Contains(r.body, "early") || strings.Contains(r.body, "wanted59") {
		t.Error("the next page lost the filters or its place")
	}
	expect(t, "no date", e.get(t, "/ui/audit?since=soon", viewer), http.StatusBadRequest, "since")
}
