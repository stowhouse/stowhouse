package meta

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func searchNames(es []SearchEntry) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.Repo + ":" + e.Name
	}
	return out
}

func putSearch(t *testing.T, s Store, es ...SearchEntry) {
	t.Helper()
	for _, e := range es {
		if e.UpdatedAt.IsZero() {
			e.UpdatedAt = t0
		}
		if e.Ecosystem == "" {
			e.Ecosystem = "npm"
		}
		if err := s.PutSearchEntry(context.Background(), e); err != nil {
			t.Fatalf("PutSearchEntry(%s %s): %v", e.Repo, e.Name, err)
		}
	}
}

func search(t *testing.T, s Store, q SearchQuery) []SearchEntry {
	t.Helper()
	got, err := s.SearchPackages(context.Background(), q)
	if err != nil {
		t.Fatalf("SearchPackages(%+v): %v", q, err)
	}
	return got
}

// testSearch covers writing, reading back and replacing entries.
func testSearch(t *testing.T, s Store) {
	ctx := context.Background()
	want := SearchEntry{
		Repo: "npm-internal", Ecosystem: "npm", Name: "@acme/widget-core", Version: "1.2.0",
		Description: "Core widgets for the Acme dashboard", Keywords: []string{"widgets", "ui"}, UpdatedAt: t0,
	}
	putSearch(t, s, want)
	got := search(t, s, SearchQuery{Text: "widget", Repos: []string{"npm-internal"}})
	want.UpdatedAt = us(t0)
	if len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		t.Fatalf("read back %+v, want [%+v]", got, want)
	}

	// Replacing keeps the version when the new entry has none, and
	// replaces everything else.
	putSearch(t, s, SearchEntry{Repo: "npm-internal", Name: "@acme/widget-core", Description: "Gadgets", UpdatedAt: t0.Add(1)})
	got = search(t, s, SearchQuery{Text: "gadgets", Repos: []string{"npm-internal"}})
	if len(got) != 1 || got[0].Version != "1.2.0" || got[0].Keywords != nil || got[0].Description != "Gadgets" {
		t.Fatalf("after replace: %+v", got)
	}
	if got := search(t, s, SearchQuery{Text: "dashboard", Repos: []string{"npm-internal"}}); len(got) != 0 {
		t.Errorf("old description still matches: %+v", got)
	}
	putSearch(t, s, SearchEntry{Repo: "npm-internal", Name: "@acme/widget-core", Version: "2.0.0"})
	if got := search(t, s, SearchQuery{Repos: []string{"npm-internal"}}); len(got) != 1 || got[0].Version != "2.0.0" {
		t.Fatalf("version not replaced: %+v", got)
	}

	if err := s.DeleteSearchEntry(ctx, "npm-internal", "@acme/widget-core"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSearchEntry(ctx, "npm-internal", "@acme/widget-core"); err != nil {
		t.Fatalf("deleting a missing entry: %v", err)
	}
	if err := s.DeleteSearchEntry(ctx, "npm-internal", "bad\x00name"); err != nil {
		t.Fatalf("deleting an unstorable name: %v", err)
	}
	if got := search(t, s, SearchQuery{Repos: []string{"npm-internal"}}); len(got) != 0 {
		t.Fatalf("after delete: %+v", got)
	}
}

// testSearchMatch covers what a query matches and the order of results.
func testSearchMatch(t *testing.T, s Store) {
	repos := []string{"a", "b"}
	putSearch(t, s,
		SearchEntry{Repo: "a", Name: "widget", Description: "The widget library"},
		SearchEntry{Repo: "a", Name: "widget-extras", Description: "More for widget users"},
		SearchEntry{Repo: "a", Name: "gizmo", Description: "Unrelated", Keywords: []string{"widget"}},
		SearchEntry{Repo: "b", Name: "Widget", Ecosystem: "pypi", Description: "A Python widget"},
		SearchEntry{Repo: "b", Name: "github.com/acme/tool", Ecosystem: "go"},
		SearchEntry{Repo: "b", Name: "json-parser", Description: "Parse JSON quickly", Keywords: []string{"json", "fast"}},
		SearchEntry{Repo: "c", Name: "widget", Description: "Elsewhere"},
	)
	tests := []struct {
		name string
		q    SearchQuery
		// want is the exact order when ordered, else the set.
		want    []string
		ordered bool
	}{
		{"exact name first, then prefix, then the rest", SearchQuery{Text: "widget", Repos: repos},
			[]string{"a:widget", "b:Widget", "a:widget-extras", "a:gizmo"}, false},
		{"exact names lead", SearchQuery{Text: "WIDGET", Repos: repos, Limit: 2},
			[]string{"a:widget", "b:Widget"}, false},
		{"name word", SearchQuery{Text: "acme", Repos: repos}, []string{"b:github.com/acme/tool"}, true},
		{"partial name", SearchQuery{Text: "hub.com/ac", Repos: repos}, []string{"b:github.com/acme/tool"}, true},
		{"keyword", SearchQuery{Text: "fast", Repos: repos}, []string{"b:json-parser"}, true},
		{"description word", SearchQuery{Text: "quickly", Repos: repos}, []string{"b:json-parser"}, true},
		{"all words must match", SearchQuery{Text: "json quickly", Repos: repos}, []string{"b:json-parser"}, true},
		{"one word missing", SearchQuery{Text: "json slowly", Repos: repos}, nil, true},
		{"excluded word", SearchQuery{Text: "widget -python", Repos: repos},
			[]string{"a:widget", "a:widget-extras", "a:gizmo"}, false},
		{"quoted words", SearchQuery{Text: `"quickly json"`, Repos: repos}, []string{"b:json-parser"}, true},
		{"ecosystem", SearchQuery{Text: "widget", Repos: repos, Ecosystem: "pypi"}, []string{"b:Widget"}, true},
		{"empty text lists by name", SearchQuery{Repos: []string{"b"}},
			[]string{"b:Widget", "b:github.com/acme/tool", "b:json-parser"}, true},
		{"spaces are empty", SearchQuery{Text: "  ", Repos: []string{"b"}, Limit: 1}, []string{"b:Widget"}, true},
		{"offset", SearchQuery{Repos: []string{"b"}, Offset: 1, Limit: 1}, []string{"b:github.com/acme/tool"}, true},
		{"offset past the end", SearchQuery{Repos: []string{"b"}, Offset: 10}, nil, true},
		{"negative offset is zero", SearchQuery{Repos: []string{"b"}, Offset: -1, Limit: 1}, []string{"b:Widget"}, true},
		{"only the repositories asked", SearchQuery{Text: "widget", Repos: []string{"c"}}, []string{"c:widget"}, true},
		{"no repositories, no results", SearchQuery{Text: "widget"}, nil, true},
		{"unknown repository", SearchQuery{Text: "widget", Repos: []string{"zzz"}}, nil, true},
		{"punctuation only", SearchQuery{Text: "@/", Repos: repos}, nil, true},
		{"like wildcards are literal", SearchQuery{Text: "%dg", Repos: repos}, nil, true},
		{"short text is no substring", SearchQuery{Text: "dg", Repos: repos}, nil, true},
		{"three bytes are a substring", SearchQuery{Text: "dge", Repos: repos},
			[]string{"a:widget", "a:widget-extras", "b:Widget"}, false},
		{"short text still matches words", SearchQuery{Text: "go", Repos: repos}, nil, true},
		// Not "n_parser": with pg_trgm that is similar to "json-parser".
		{"underscore is literal", SearchQuery{Text: "w_dg_t", Repos: repos}, nil, true},
		{"unstorable text", SearchQuery{Text: "bad\x00", Repos: repos}, nil, true},
		{"unstorable repository", SearchQuery{Repos: []string{"a", "\xff"}}, nil, true},
		{"unstorable ecosystem", SearchQuery{Repos: repos, Ecosystem: "\xff"}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := searchNames(search(t, s, tt.q))
			want := tt.want
			if want == nil {
				want = []string{}
			}
			if !tt.ordered {
				slices.Sort(got)
				want = slices.Sorted(slices.Values(want))
			}
			if !slices.Equal(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
	// Queries over the bounds are refused, not run.
	for _, text := range []string{strings.Repeat("a", MaxSearchTextBytes+1), strings.Repeat("w ", MaxSearchTerms+1)} {
		if _, err := s.SearchPackages(context.Background(), SearchQuery{Text: text, Repos: repos}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%d-byte query: %v, want ErrInvalid", len(text), err)
		}
	}
	// The first default page is DefaultSearchLimit long.
	for i := range DefaultSearchLimit + 5 {
		putSearch(t, s, SearchEntry{Repo: "d", Name: string(rune('a'+i%26)) + string(rune('a'+i/26))})
	}
	if got := search(t, s, SearchQuery{Repos: []string{"d"}}); len(got) != DefaultSearchLimit {
		t.Errorf("default page has %d entries, want %d", len(got), DefaultSearchLimit)
	}
}

// testSearchValidation covers the entries PutSearchEntry refuses.
func testSearchValidation(t *testing.T, s Store) {
	ok := SearchEntry{Repo: "r", Ecosystem: "npm", Name: "n", UpdatedAt: t0}
	bad := map[string]func(e *SearchEntry){
		"no repo":        func(e *SearchEntry) { e.Repo = "" },
		"no ecosystem":   func(e *SearchEntry) { e.Ecosystem = "" },
		"no name":        func(e *SearchEntry) { e.Name = "" },
		"no time":        func(e *SearchEntry) { e.UpdatedAt = time.Time{} },
		"NUL in name":    func(e *SearchEntry) { e.Name = "a\x00" },
		"bad UTF-8 desc": func(e *SearchEntry) { e.Description = "\xff" },
		"bad keyword":    func(e *SearchEntry) { e.Keywords = []string{"ok", "\x00"} },
		"bad version":    func(e *SearchEntry) { e.Version = "\xfe" },
		"bad ecosystem":  func(e *SearchEntry) { e.Ecosystem = "\xfe" },
		"bad repository": func(e *SearchEntry) { e.Repo = "\xfe" },
	}
	for name, mutate := range bad {
		t.Run(name, func(t *testing.T) {
			e := ok
			mutate(&e)
			if err := s.PutSearchEntry(context.Background(), e); !errors.Is(err, ErrInvalid) {
				t.Errorf("PutSearchEntry = %v, want ErrInvalid", err)
			}
		})
	}
	if got := search(t, s, SearchQuery{Repos: []string{"r"}}); len(got) != 0 {
		t.Errorf("refused entries were stored: %+v", got)
	}
}

func TestSearchTerms(t *testing.T) {
	tests := map[string]string{
		"@acme/widget-core":    "acme widget core",
		"github.com/Acme/Tool": "github com acme tool",
		"requests":             "requests",
		"__init__":             "init",
		"v2.0":                 "v2 0",
		"Ünïcode-名前":           "ünïcode 名前",
		"":                     "",
		"-/@":                  "",
	}
	for in, want := range tests {
		if got := SearchTerms(in); got != want {
			t.Errorf("SearchTerms(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseSearchText(t *testing.T) {
	tests := []struct {
		text             string
		include, exclude []string
	}{
		{"", nil, nil},
		{"widget", []string{"widget"}, nil},
		{"  JSON   Parser ", []string{"json", "parser"}, nil},
		{"widget -python", []string{"widget"}, []string{"python"}},
		{`"fast json" -slow-thing`, []string{"fast", "json"}, []string{"slow", "thing"}},
		{"@acme/widget", []string{"acme", "widget"}, nil},
		{"- -- @/", nil, nil},
	}
	for _, tt := range tests {
		inc, exc := ParseSearchText(tt.text)
		if !slices.Equal(inc, tt.include) || !slices.Equal(exc, tt.exclude) {
			t.Errorf("ParseSearchText(%q) = %q, %q; want %q, %q", tt.text, inc, exc, tt.include, tt.exclude)
		}
	}
}

func TestSearchFoldAndLikePattern(t *testing.T) {
	if got := SearchFold("WiDGet-Ü"); got != "widget-Ü" {
		t.Errorf("SearchFold = %q", got)
	}
	if got := likePattern(`a%b_c\d`); got != `a\%b\_c\\d` {
		t.Errorf("likePattern = %q", got)
	}
}

func TestTSQuery(t *testing.T) {
	tests := []struct {
		words []string
		op    string
		want  string
	}{
		{nil, "&", ""},
		{[]string{"a"}, "&", "'a'"},
		{[]string{"a", "b"}, "&", "'a' & 'b'"},
		{[]string{"a", "b"}, "|", "'a' | 'b'"},
		{[]string{"it's"}, "&", "'it''s'"},
	}
	for _, tt := range tests {
		if got := tsQuery(tt.words, tt.op); got != tt.want {
			t.Errorf("tsQuery(%q, %q) = %q, want %q", tt.words, tt.op, got, tt.want)
		}
	}
}

func TestValidateSearchText(t *testing.T) {
	ok := []string{"", strings.Repeat("a", MaxSearchTextBytes), strings.TrimSpace(strings.Repeat("w ", MaxSearchTerms))}
	for _, text := range ok {
		if err := ValidateSearchText(text); err != nil {
			t.Errorf("%d bytes: %v", len(text), err)
		}
	}
	bad := []string{strings.Repeat("a", MaxSearchTextBytes+1), strings.TrimSpace(strings.Repeat("w ", MaxSearchTerms+1)), strings.Repeat("a-", MaxSearchTerms+1)}
	for _, text := range bad {
		if err := ValidateSearchText(text); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v, want ErrInvalid", text, err)
		}
	}
}

// testSearchExclude checks that an excluded word matches the plain words
// only, in both stores: "-parsers" leaves a package described with
// "parser" in, though English stemming makes the two one lexeme.
func testSearchExclude(t *testing.T, s Store) {
	repos := []string{"r"}
	putSearch(t, s,
		SearchEntry{Repo: "r", Name: "one-parser", Description: "A JSON parser"},
		SearchEntry{Repo: "r", Name: "many-parsers", Description: "Many JSON parsers"},
		SearchEntry{Repo: "r", Name: "plain", Description: "JSON only"},
	)
	for _, tt := range []struct {
		text string
		want []string
	}{
		{"json -parsers", []string{"r:one-parser", "r:plain"}},
		{"json -parser", []string{"r:many-parsers", "r:plain"}},
		{"-json", nil},
		{"json -parser -parsers", []string{"r:plain"}},
	} {
		got := searchNames(search(t, s, SearchQuery{Text: tt.text, Repos: repos}))
		slices.Sort(got)
		want := tt.want
		if want == nil {
			want = []string{}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q found %q, want %q", tt.text, got, want)
		}
	}
}

// testSearchDeleteRepo checks DeleteSearchEntries removes one
// repository's entries and no other's.
func testSearchDeleteRepo(t *testing.T, s Store) {
	putSearch(t, s, SearchEntry{Repo: "a", Name: "x"}, SearchEntry{Repo: "a", Name: "y"}, SearchEntry{Repo: "b", Name: "x"})
	if err := s.DeleteSearchEntries(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSearchEntries(context.Background(), "bad\x00"); err != nil {
		t.Fatalf("unstorable repository: %v", err)
	}
	if got := searchNames(search(t, s, SearchQuery{Repos: []string{"a", "b"}})); !slices.Equal(got, []string{"b:x"}) {
		t.Errorf("after deleting a: %q", got)
	}
}

// testSearchGroups checks that a group's members are found under the
// group's name, each package once, before the page is cut (ADR 0063).
func testSearchGroups(t *testing.T, s Store) {
	putSearch(t, s,
		SearchEntry{Repo: "own", Name: "widget", Version: "1"},
		SearchEntry{Repo: "m1", Name: "widget", Version: "2"},
		SearchEntry{Repo: "m2", Name: "widget", Version: "3", Description: "special"},
		SearchEntry{Repo: "m2", Name: "widget-extras", Version: "4"},
		SearchEntry{Repo: "m2", Name: "zlib", Ecosystem: "pypi", Version: "5"},
		SearchEntry{Repo: "hidden", Name: "widget", Version: "9"},
	)
	all := SearchGroup{Name: "all", Members: []string{"m2", "m1"}}
	for _, tt := range []struct {
		name string
		q    SearchQuery
		want []string
	}{
		{"a group alone", SearchQuery{Groups: []SearchGroup{all}},
			[]string{"all:widget@3 of m2", "all:widget-extras@4 of m2", "all:zlib@5 of m2"}},
		{"with a repository", SearchQuery{Text: "widget", Repos: []string{"own"}, Groups: []SearchGroup{all}},
			[]string{"all:widget@3 of m2", "own:widget@1 of ", "all:widget-extras@4 of m2"}},
		{"a duplicate is not counted", SearchQuery{Text: "widget", Repos: []string{"own"}, Groups: []SearchGroup{all}, Offset: 1, Limit: 2},
			[]string{"own:widget@1 of ", "all:widget-extras@4 of m2"}},
		{"the first member that matches", SearchQuery{Text: "special", Groups: []SearchGroup{{Name: "all", Members: []string{"m1", "m2"}}}},
			[]string{"all:widget@3 of m2"}},
		{"a member on its own too", SearchQuery{Text: "widget", Repos: []string{"m1"}, Groups: []SearchGroup{{Name: "all", Members: []string{"m1"}}}},
			[]string{"all:widget@2 of m1", "m1:widget@2 of "}},
		{"two groups", SearchQuery{Text: "zlib", Groups: []SearchGroup{all, {Name: "b", Members: []string{"m2"}}}},
			[]string{"all:zlib@5 of m2", "b:zlib@5 of m2"}},
		{"ecosystem", SearchQuery{Ecosystem: "pypi", Groups: []SearchGroup{all}}, []string{"all:zlib@5 of m2"}},
		{"no members", SearchQuery{Groups: []SearchGroup{{Name: "all"}}}, nil},
		{"unstorable member", SearchQuery{Groups: []SearchGroup{{Name: "all", Members: []string{"m1", "\xff"}}}}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, e := range search(t, s, tt.q) {
				got = append(got, e.Repo+":"+e.Name+"@"+e.Version+" of "+e.Member)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
