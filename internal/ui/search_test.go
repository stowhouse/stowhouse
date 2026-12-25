package ui_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

func (f *faultStore) SearchPackages(ctx context.Context, q meta.SearchQuery) ([]meta.SearchEntry, error) {
	if err := f.fault("SearchPackages"); err != nil {
		return nil, err
	}
	return f.Store.SearchPackages(ctx, q)
}

func seedSearch(t *testing.T, s *testutil.Store) {
	t.Helper()
	now := time.Now()
	for _, e := range []meta.SearchEntry{
		{Repo: "npm", Ecosystem: "npm", Name: "left-pad", Version: "1.3.0", Description: "String padding <b>", Keywords: []string{"pad", "string"}},
		{Repo: "npm", Ecosystem: "npm", Name: "evil-pad", Version: "1.0.0", Description: "Refused"},
		{Repo: "gone", Ecosystem: "npm", Name: "ghost-pad"},
	} {
		e.UpdatedAt = now
		if err := s.PutSearchEntry(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	_, err := s.AppendAudit(t.Context(), meta.AuditEvent{Time: now, Repo: "npm", Action: meta.ActionDecision,
		Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "evil-pad", Version: "1.0.0"}, Decision: "deny", Rule: "mal", Reason: "MAL-9"})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 55 {
		err := s.PutSearchEntry(t.Context(), meta.SearchEntry{Repo: "npm", Ecosystem: "npm", Name: "bulk-" + string(rune('a'+i/26)) + string(rune('a'+i%26)), UpdatedAt: now})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestSearchPage(t *testing.T) {
	e := newEnv(t, true)
	seedSearch(t, e.store)
	sc, _ := e.signIn(t, "vera", "viewers")

	r := e.get(t, "/ui/search", sc)
	wantHeaders(t, "search form", r)
	if r.code != http.StatusOK || !strings.Contains(r.body, `name="q"`) || strings.Contains(r.body, "<table") || !strings.Contains(r.body, `aria-current="page">Search`) {
		t.Fatalf("form = %d:\n%s", r.code, r.body)
	}
	if strings.Contains(r.body, `class="pager"`) {
		t.Error("the form alone has page links")
	}

	r = e.get(t, "/ui/search?q=pad", sc)
	if r.code != http.StatusOK {
		t.Fatalf("search = %d:\n%s", r.code, r.body)
	}
	for _, want := range []string{
		`/ui/repositories/npm/versions?package=left-pad`, "1.3.0", "String padding &lt;b&gt;", "pad, string",
		"evil-pad", `class="badge bad">refused`, "MAL-9", "no decision recorded",
		`<span class="plate" title="npm format">npm</span> <a href="/ui/repositories/npm">npm</a>`,
		// A long description is cut to its first lines, and whole in the
		// title. The roles keep it a table when its rows stack.
		`<div class="clamp" title="String padding &lt;b&gt;">`,
		`<table class="search" role="table">`, `role="columnheader">Latest decision`, `<th scope="row" role="rowheader" class="pkg">`,
		`<a class="button quiet clear-link" href="/ui/search">Clear</a>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("results lack %q", want)
		}
	}
	if strings.Contains(r.body, "ghost-pad") {
		t.Error("a deleted repository's package is shown")
	}
	if strings.Contains(r.body, `class="pager"`) {
		t.Error("one page of results has page links")
	}

	r = e.get(t, "/ui/search?q=nothing-matches", sc)
	if !strings.Contains(r.body, "No package matches") {
		t.Errorf("no-match page:\n%s", r.body)
	}

	// Paging: 50 results a page, then a link to the rest.
	r = e.get(t, "/ui/search?q=bulk&format=npm", sc)
	if !strings.Contains(r.body, `href="/ui/search?format=npm&amp;offset=50&amp;q=bulk"`) {
		t.Fatalf("first page has no next link:\n%s", r.body)
	}
	r = e.get(t, "/ui/search?q=bulk&format=npm&offset=50", sc)
	if r.code != http.StatusOK || !strings.Contains(r.body, "bulk-cc") || strings.Contains(r.body, `rel="next"`) || !strings.Contains(r.body, "First page") {
		t.Errorf("second page = %d:\n%s", r.code, r.body)
	}

	if r := e.get(t, "/ui/search?q=pad&offset=x", sc); r.code != http.StatusBadRequest {
		t.Errorf("bad offset = %d", r.code)
	}
	if r := e.get(t, "/ui/search?q="+strings.Repeat("a", meta.MaxSearchTextBytes+1), sc); r.code != http.StatusBadRequest {
		t.Errorf("oversized query = %d", r.code)
	}
	if r := e.get(t, "/ui/search?q="+strings.Repeat("w+", meta.MaxSearchTerms+1), sc); r.code != http.StatusBadRequest {
		t.Errorf("query with too many words = %d", r.code)
	}
	if r := e.get(t, "/ui/search?repo=nope", sc); r.code != http.StatusNotFound {
		t.Errorf("unknown repository = %d", r.code)
	}
	if r := e.get(t, "/ui/search?q=pad", nil); r.code == http.StatusOK {
		t.Errorf("signed-out search = %d", r.code)
	}
}

func TestSearchPageStoreFault(t *testing.T) {
	var fs *faultStore
	e := newEnvWith(t, true, func(s *testutil.Store) meta.Store { fs = newFaultStore(s); return fs })
	seedSearch(t, e.store)
	sc, _ := e.signIn(t, "vera", "viewers")
	fs.set(true, "SearchPackages")
	r := e.get(t, "/ui/search?q=pad", sc)
	if r.code != http.StatusInternalServerError || strings.Contains(r.body, faultText) {
		t.Errorf("search fault = %d:\n%s", r.code, r.body)
	}
	fs.set(false, "SearchPackages")
	fs.set(true, "ListAudit")
	if r := e.get(t, "/ui/search?q=pad", sc); r.code != http.StatusInternalServerError || strings.Contains(r.body, faultText) {
		t.Errorf("decision lookup fault = %d", r.code)
	}
}
