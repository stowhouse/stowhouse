package testutil

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// searchIndex is the in-memory meta.Search of Store. It matches the words
// of meta.ParseSearchText against the words meta.SearchTerms gives the
// name, keywords and description, exactly as Postgres does, without its
// English stemming; meta's search conformance suite holds both to the same
// results.
type searchIndex struct {
	mu      sync.Mutex
	entries map[string]meta.SearchEntry
}

func searchKey(repo, name string) string { return repo + "\x00" + name }

// PutSearchEntry implements meta.Search.
func (s *Store) PutSearchEntry(_ context.Context, e meta.SearchEntry) error {
	if err := e.Validate(); err != nil {
		return err
	}
	x := &s.search
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.entries == nil {
		x.entries = map[string]meta.SearchEntry{}
	}
	k := searchKey(e.Repo, e.Name)
	if old, ok := x.entries[k]; ok && e.Version == "" {
		e.Version = old.Version
	}
	e.Keywords = slices.Clone(e.Keywords)
	if len(e.Keywords) == 0 {
		e.Keywords = nil
	}
	e.UpdatedAt = dbTime(e.UpdatedAt)
	x.entries[k] = e
	return nil
}

// DeleteSearchEntry implements meta.Search.
func (s *Store) DeleteSearchEntry(_ context.Context, repo, name string) error {
	x := &s.search
	x.mu.Lock()
	defer x.mu.Unlock()
	delete(x.entries, searchKey(repo, name))
	return nil
}

// DeleteSearchEntries implements meta.Search.
func (s *Store) DeleteSearchEntries(_ context.Context, repo string) error {
	x := &s.search
	x.mu.Lock()
	defer x.mu.Unlock()
	for k, e := range x.entries {
		if e.Repo == repo {
			delete(x.entries, k)
		}
	}
	return nil
}

// SearchPackages implements meta.Search.
func (s *Store) SearchPackages(_ context.Context, q meta.SearchQuery) ([]meta.SearchEntry, error) {
	out := []meta.SearchEntry{}
	text := strings.TrimSpace(q.Text)
	if len(q.Repos) == 0 && len(q.Groups) == 0 || !storableAll(append([]string{text, q.Ecosystem}, q.Repos...)...) {
		return out, nil
	}
	for _, g := range q.Groups {
		if !storableAll(append([]string{g.Name}, g.Members...)...) {
			return out, nil
		}
	}
	if err := meta.ValidateSearchText(text); err != nil {
		return nil, err
	}
	if err := checkSort(q.Sort, meta.SearchSorts); err != nil {
		return nil, err
	}
	limit := q.Limit
	if limit <= 0 {
		limit = meta.DefaultSearchLimit
	}
	folded := meta.SearchFold(text)
	substring := len(folded) >= meta.MinSubstringBytes
	include, exclude := meta.ParseSearchText(text)
	matched, names := map[string]meta.SearchEntry{}, map[string]bool{}
	x := &s.search
	x.mu.Lock()
	for _, e := range x.entries {
		if (q.Ecosystem == "" || e.Ecosystem == q.Ecosystem) &&
			(text == "" || wordsMatch(e, include, exclude) || (substring && strings.Contains(meta.SearchFold(e.Name), folded))) {
			e.Keywords = slices.Clone(e.Keywords)
			matched[searchKey(e.Repo, e.Name)] = e
			names[e.Name] = true
		}
	}
	x.mu.Unlock()
	for name := range names {
		for _, r := range slices.Compact(slices.Sorted(slices.Values(q.Repos))) {
			if e, ok := matched[searchKey(r, name)]; ok {
				out = append(out, e)
			}
		}
		for _, g := range q.Groups {
			for _, m := range g.Members {
				if e, ok := matched[searchKey(m, name)]; ok {
					e.Repo, e.Member = g.Name, m
					out = append(out, e)
					break
				}
			}
		}
	}
	tier := func(e meta.SearchEntry) int {
		switch n := meta.SearchFold(e.Name); {
		case text == "":
			return 0
		case n == folded:
			return 0
		case strings.HasPrefix(n, folded):
			return 1
		}
		return 2
	}
	slices.SortFunc(out, func(a, b meta.SearchEntry) int {
		first := cmp.Compare(tier(a), tier(b))
		switch q.Sort {
		case meta.SortName:
			first = strings.Compare(a.Name, b.Name)
		case meta.SortRepository:
			first = strings.Compare(a.Repo, b.Repo)
		case meta.SortUpdated:
			first = a.UpdatedAt.Compare(b.UpdatedAt)
		}
		return cmp.Or(reversed(first, q.Desc), strings.Compare(a.Name, b.Name), strings.Compare(a.Repo, b.Repo))
	})
	offset := min(max(q.Offset, 0), len(out))
	out = out[offset:]
	return out[:min(len(out), limit)], nil
}

// checkSort refuses a sort the list does not take, as the Postgres store
// does.
func checkSort(s meta.ListSort, allowed []meta.ListSort) error {
	if s != "" && !slices.Contains(allowed, s) {
		return fmt.Errorf("testutil: sort %q: %w", s, meta.ErrInvalid)
	}
	return nil
}

// reversed is the comparison c, the other way round with desc.
func reversed(c int, desc bool) int {
	if desc {
		return -c
	}
	return c
}

// wordsMatch reports whether e has every word of include and none of
// exclude, with at least one word given.
func wordsMatch(e meta.SearchEntry, include, exclude []string) bool {
	if len(include)+len(exclude) == 0 {
		return false
	}
	words := map[string]bool{}
	for _, s := range []string{e.Name, strings.Join(e.Keywords, " "), e.Description} {
		for _, w := range strings.Fields(meta.SearchTerms(s)) {
			words[w] = true
		}
	}
	for _, w := range include {
		if !words[w] {
			return false
		}
	}
	for _, w := range exclude {
		if words[w] {
			return false
		}
	}
	return true
}
