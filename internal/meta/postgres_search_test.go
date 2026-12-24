package meta

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// TestPostgresSearchStemsDescriptions checks what only Postgres does: a
// description is also matched stemmed as English, so another form of a
// word finds it, and an English stop word alone still finds names.
func TestPostgresSearchStemsDescriptions(t *testing.T) {
	s := newTestPostgres(t)
	putSearch(t, s,
		SearchEntry{Repo: "r", Name: "fastjson", Description: "A fast parser for JSON documents"},
		SearchEntry{Repo: "r", Name: "the", Description: "A package named after a stop word"},
	)
	// "documents" and "parsers" stem to the description's "document" and
	// "parser" ("parsing" would not: English stems it to "pars").
	for _, text := range []string{"parsers", "parser document", "documents parsers"} {
		if got := searchNames(search(t, s, SearchQuery{Text: text, Repos: []string{"r"}})); len(got) != 1 || got[0] != "r:fastjson" {
			t.Errorf("%q found %q, want [r:fastjson]", text, got)
		}
	}
	if got := searchNames(search(t, s, SearchQuery{Text: "the", Repos: []string{"r"}})); len(got) != 1 || got[0] != "r:the" {
		t.Errorf("stop word found %q, want [r:the]", got)
	}
}

// TestPostgresSearchTrigram checks what Postgres does only where the
// operator installed pg_trgm (ADR 0026): a misspelt name is found, after
// the matches of the words, most similar first. Without the extension it
// checks that the same queries find nothing and none fails. The tests
// never install the extension themselves: it is database-wide, not part of
// a test's schema.
func TestPostgresSearchTrigram(t *testing.T) {
	s := newTestPostgres(t)
	repos := []string{"r"}
	putSearch(t, s,
		SearchEntry{Repo: "r", Name: "widget", Description: "The widget library"},
		SearchEntry{Repo: "r", Name: "@acme/widget-core", Description: "Core of it"},
		SearchEntry{Repo: "r", Name: "requests", Description: "HTTP for humans"},
		SearchEntry{Repo: "r", Name: "gizmo", Description: "Mentions a widgit by its misspelt name"},
		SearchEntry{Repo: "r", Name: "left-pad", Description: "Pads on the left", Keywords: []string{"legacy"}},
		SearchEntry{Repo: "other", Name: "widget"},
	)
	trgm, err := s.trgmSchema(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		q    SearchQuery
		want []string // with pg_trgm
		bare []string // without
	}{
		// The word match comes first, then the names by similarity: the
		// whole name before a part of a longer one.
		{"typo", SearchQuery{Text: "widgit", Repos: repos},
			[]string{"r:gizmo", "r:widget", "r:@acme/widget-core"}, []string{"r:gizmo"}},
		{"transposition", SearchQuery{Text: "reqeusts", Repos: repos}, []string{"r:requests"}, nil},
		{"case", SearchQuery{Text: "WIDGIT-CORE", Repos: repos}, []string{"r:@acme/widget-core"}, nil},
		// Exact and prefix matches stay ahead of similar names.
		{"exact first", SearchQuery{Text: "widget", Repos: repos}, []string{"r:widget", "r:@acme/widget-core"}, []string{"r:widget", "r:@acme/widget-core"}},
		{"excluded word", SearchQuery{Text: "lefft-pad -legacy", Repos: repos}, nil, nil},
		// A similar name need not hold every word; it orders last.
		{"words", SearchQuery{Text: "left pad", Repos: repos}, []string{"r:left-pad"}, []string{"r:left-pad"}},
		{"too short", SearchQuery{Text: "wi", Repos: repos}, nil, nil},
		{"unrelated", SearchQuery{Text: "kubernetes", Repos: repos}, nil, nil},
		{"wildcards are literal", SearchQuery{Text: "w%dg_t", Repos: repos}, nil, nil},
		{"ecosystem", SearchQuery{Text: "widgit", Repos: repos, Ecosystem: "pypi"}, nil, nil},
		{"no repositories", SearchQuery{Text: "widgit"}, nil, nil},
		{"paged", SearchQuery{Text: "widgit", Repos: repos, Offset: 1, Limit: 1}, []string{"r:widget"}, nil},
		{"group", SearchQuery{Text: "widgit", Groups: []SearchGroup{{Name: "g", Members: repos}}},
			[]string{"g:gizmo", "g:widget", "g:@acme/widget-core"}, []string{"g:gizmo"}},
	}
	for _, tt := range tests {
		want := tt.want
		if trgm == "" {
			want = tt.bare
		}
		if got := searchNames(search(t, s, tt.q)); !slices.Equal(got, want) {
			t.Errorf("%s (pg_trgm in %q): found %q, want %q", tt.name, trgm, got, want)
		}
	}
	if trgm == "" {
		t.Skip("pg_trgm is not installed in the test database; the trigram ranking was not exercised")
	}

	// A stale answer of trgmSchema, as after DROP EXTENSION, falls back to
	// the search without it rather than failing.
	s.trgmMu.Lock()
	s.trgm = `"no such schema"`
	s.trgmMu.Unlock()
	if got := searchNames(search(t, s, SearchQuery{Text: "widgit", Repos: repos})); !slices.Equal(got, []string{"r:gizmo"}) {
		t.Errorf("with the extension gone: found %q, want [r:gizmo]", got)
	}
	if got := searchNames(search(t, s, SearchQuery{Text: "reqeusts", Repos: repos})); !slices.Equal(got, []string{"r:requests"}) {
		t.Errorf("after looking for the extension again: found %q", got)
	}

	// The thresholds are the store's, whatever the database's are set to.
	if _, err := s.pool.Exec(context.Background(), `SELECT set_config('pg_trgm.similarity_threshold', '0.9', false)`); err != nil {
		t.Fatal(err)
	}
	for range 16 { // every pooled connection, whichever ran the set_config
		if got := searchNames(search(t, s, SearchQuery{Text: "reqeusts", Repos: repos})); !slices.Equal(got, []string{"r:requests"}) {
			t.Fatalf("with a session threshold of 0.9: found %q", got)
		}
	}
}

// TestSearchSQL checks that the query is the one of every earlier release
// where pg_trgm is absent, and names the extension's schema where it is
// present, since the schema need not be on the search path.
func TestSearchSQL(t *testing.T) {
	if bare := searchSQL("", false, ""); strings.Contains(bare, "similarity") || strings.Contains(bare, "OPERATOR") {
		t.Errorf("query without pg_trgm uses it:\n%s", bare)
	}
	with := searchSQL(`"my ext"`, false, "")
	for _, want := range []string{`OPERATOR("my ext".%)`, `OPERATOR("my ext".<%)`, `"my ext".similarity(`, `"my ext".word_similarity(`} {
		if !strings.Contains(with, want) {
			t.Errorf("query with pg_trgm lacks %s:\n%s", want, with)
		}
	}
}
