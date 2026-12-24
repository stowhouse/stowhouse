package meta

import (
	"cmp"
	"errors"
	"reflect"
	"slices"
	"testing"
)

// checkListSorts checks a list in every order it takes, both ways: the rows
// of its own order, sorted by the key with ties left as they are, whole and
// cut into pages of two. list reads limit rows of the order after offset;
// keys compare two rows. It fails too when a key has no ties, or orders
// nothing, in the rows given: the test would prove little.
func checkListSorts[R any](t *testing.T, sorts []ListSort, keys map[ListSort]func(a, b R) int,
	list func(s ListSort, desc bool, offset, limit int) ([]R, error)) {
	t.Helper()
	read := func(s ListSort, desc bool, offset, limit int) []R {
		t.Helper()
		rows, err := list(s, desc, offset, limit)
		if err != nil {
			t.Fatalf("sort %q desc %v: %v", s, desc, err)
		}
		return rows
	}
	own := read("", false, 0, 100)
	for _, s := range sorts {
		key := keys[s]
		if key == nil {
			t.Fatalf("no key for the sort %q", s)
		}
		ties, order := false, false
		for _, r := range own[1:] {
			order = order || key(own[0], r) != 0
		}
		for i, a := range own {
			ties = ties || slices.ContainsFunc(own[i+1:], func(b R) bool { return key(a, b) == 0 })
		}
		if !ties || !order {
			t.Errorf("sort %q: the rows have ties %v and an order %v, want both", s, ties, order)
		}
		for _, desc := range []bool{false, true} {
			want := slices.Clone(own)
			slices.SortStableFunc(want, func(a, b R) int {
				if desc {
					a, b = b, a
				}
				return key(a, b)
			})
			if got := read(s, desc, 0, 100); !reflect.DeepEqual(got, want) {
				t.Errorf("sort %q desc %v:\ngot  %+v\nwant %+v", s, desc, got, want)
			}
			var paged []R
			for len(paged) < len(want) {
				p := read(s, desc, len(paged), 2)
				if len(p) == 0 {
					break
				}
				paged = append(paged, p...)
			}
			if !reflect.DeepEqual(paged, want) {
				t.Errorf("sort %q desc %v in pages:\ngot  %+v\nwant %+v", s, desc, paged, want)
			}
		}
	}
	if _, err := list("size; DROP", false, 0, 1); !errors.Is(err, ErrInvalid) {
		t.Errorf("an unknown sort: %v, want ErrInvalid", err)
	}
}

func TestSortSQL(t *testing.T) {
	cols := map[ListSort]string{SortName: "n"}
	for _, tt := range []struct {
		sort ListSort
		desc bool
		want string
	}{{"", false, "id"}, {"", true, "id"}, {SortName, false, "n, id"}, {SortName, true, "n DESC, id"}} {
		if got := sortSQL(tt.sort, tt.desc, cols, "id"); got != tt.want {
			t.Errorf("sortSQL(%q, %v) = %q, want %q", tt.sort, tt.desc, got, tt.want)
		}
	}
	for s, m := range map[string]struct {
		sorts []ListSort
		cols  map[ListSort]string
	}{"sboms": {SBOMSorts, sbomSortColumns}, "components": {ComponentSorts, componentSortColumns}} {
		for _, k := range m.sorts {
			if m.cols[k] == "" {
				t.Errorf("%s: no column for %q", s, k)
			}
		}
	}
}

// testSearchSort sorts search results, of repositories alone and with a
// group, whose results are labelled with its name.
func testSearchSort(t *testing.T, s Store) {
	putSearch(t, s,
		SearchEntry{Repo: "a", Name: "widget", UpdatedAt: t0.Add(3e9)},
		SearchEntry{Repo: "b", Name: "widget", UpdatedAt: t0.Add(1e9)},
		SearchEntry{Repo: "a", Name: "Widget", UpdatedAt: t0.Add(2e9)},
		SearchEntry{Repo: "b", Name: "widget-10", UpdatedAt: t0.Add(1e9)},
		SearchEntry{Repo: "c", Name: "a-widget", UpdatedAt: t0.Add(3e9)},
		SearchEntry{Repo: "c", Name: "widget", UpdatedAt: t0.Add(4e9)},
	)
	keys := map[ListSort]func(a, b SearchEntry) int{
		SortName:       func(a, b SearchEntry) int { return cmp.Compare(a.Name, b.Name) },
		SortRepository: func(a, b SearchEntry) int { return cmp.Compare(a.Repo, b.Repo) },
		SortUpdated:    func(a, b SearchEntry) int { return a.UpdatedAt.Compare(b.UpdatedAt) },
	}
	for name, q := range map[string]SearchQuery{
		"repositories": {Repos: []string{"a", "b", "c"}},
		"group":        {Repos: []string{"a"}, Groups: []SearchGroup{{Name: "all", Members: []string{"b", "c"}}, {Name: "Z", Members: []string{"c"}}}},
	} {
		t.Run(name, func(t *testing.T) {
			// Without a text the list's own order is that of the ties: name,
			// then repository.
			checkListSorts(t, SearchSorts, keys, func(s2 ListSort, desc bool, offset, limit int) ([]SearchEntry, error) {
				q := q
				q.Sort, q.Desc, q.Offset, q.Limit = s2, desc, offset, limit
				return s.SearchPackages(t.Context(), q)
			})
		})
	}
	// A sort takes the place of the best match first.
	q := SearchQuery{Text: "widget", Repos: []string{"a", "b", "c"}, Sort: SortUpdated, Desc: true, Limit: 2}
	if got := searchNames(search(t, s, q)); !slices.Equal(got, []string{"c:widget", "c:a-widget"}) {
		t.Errorf("sorted with a text: %q", got)
	}
}
