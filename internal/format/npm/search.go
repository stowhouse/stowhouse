package npm

// npm search (GET /-/v1/search?text=&size=&from=) answers from the package search index (ADR 0026), in the
// registry's response shape, so `npm search` works against them. It finds
// what the repositories have published or seen, never asking an upstream.
//
// Authorization is per result: the guard has authorized a read of the
// repository, and each package is then shown only if the principal may
// read it (a token's path patterns, ADR 0020); a group decides as a read
// of the group, as for every read through it. A group also applies its
// dependency confusion rule to search: a package a proxy member has seen
// is left out when the name exists in a hosted member (published or
// claimed) or matches the group's exclusive patterns, so search never
// shows the public package of an internal name. One row is shown per
// name, from the first hosted member that has it, else the first proxy.
//
// A proxy lists only names it would serve: not one its upstream patterns
// refuse, nor an internal one. Its search needs credentials even where
// anonymous reads are on, because the index says what others have fetched,
// which reading a package does not.
//
// Policy is not applied to search: a package whose versions a rule
// refuses is found, and installing it shows the refusal and its reason
// (ADR 0003's rewrite hides refused versions from resolvers; it does not
// hide that the package exists).

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Search page sizes: npm asks for 20 by default; the registry caps a page
// at 250.
const (
	defaultSearchSize = 20
	maxSearchSize     = 250
	// searchScanMax is how many index entries a search reads, in one
	// query, before it filters them: matches past that many are not
	// found, whatever the principal may read.
	searchScanMax = 2000
)

// searchMember is a repository a search covers.
type searchMember struct {
	name   string
	hosted bool
	// patterns are a proxy's upstream patterns: an entry they refuse,
	// indexed before they were set, is left out.
	patterns format.UpstreamFilter
}

// searcher answers npm search over members, showing an entry only if
// canRead allows its name. exclusive and claimed are the group's
// dependency confusion rules; nil for a hosted repository.
type searcher struct {
	index     meta.Search
	members   []searchMember
	canRead   func(name string) bool
	exclusive func(name string) bool
	claimed   func(ctx context.Context, member, name string) (bool, error)
	// internalNames says which names a proxy searched on its own does not
	// serve because they are internal; nil for the others.
	internalNames func(ctx context.Context, names []string) (map[string]bool, error)
}

// searchResult is the npm registry's search response.
type searchResult struct {
	Objects []searchObject `json:"objects"`
	Total   int            `json:"total"`
	Time    string         `json:"time"`
}

type searchObject struct {
	Package     searchPackage `json:"package"`
	Score       searchScore   `json:"score"`
	SearchScore float64       `json:"searchScore"`
}

type searchPackage struct {
	Name        string            `json:"name"`
	Scope       string            `json:"scope"`
	Version     string            `json:"version"`
	Description string            `json:"description"`
	Keywords    []string          `json:"keywords"`
	Date        string            `json:"date"`
	Links       map[string]string `json:"links"`
	Maintainers []struct{}        `json:"maintainers"`
}

type searchScore struct {
	Final  float64            `json:"final"`
	Detail map[string]float64 `json:"detail"`
}

// searchParams reads text, size and from, answering 400 itself for a
// malformed one.
func searchParams(w http.ResponseWriter, r *http.Request) (text string, size, from int, ok bool) {
	q := r.URL.Query()
	size, from = defaultSearchSize, 0
	for _, p := range []struct {
		name     string
		dst      *int
		min, max int
	}{{"size", &size, 1, maxSearchSize}, {"from", &from, 0, searchScanMax}} {
		v := q.Get(p.name)
		if v == "" {
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < p.min || n > p.max {
			writeJSONBody(w, http.StatusBadRequest, errorBody(fmt.Sprintf("search parameter %s must be a number from %d to %d", p.name, p.min, p.max)))
			return "", 0, 0, false
		}
		*p.dst = n
	}
	text = q.Get("text")
	if err := meta.ValidateSearchText(text); err != nil {
		writeJSONBody(w, http.StatusBadRequest, errorBody(fmt.Sprintf("search text must be at most %d bytes and %d words", meta.MaxSearchTextBytes, meta.MaxSearchTerms)))
		return "", 0, 0, false
	}
	return text, size, from, true
}

func errorBody(msg string) any {
	return struct {
		Error string `json:"error"`
	}{msg}
}

// serve answers the search request r.
func (s *searcher) serve(w http.ResponseWriter, r *http.Request, log func(ctx context.Context, msg string, args ...any)) {
	text, size, from, ok := searchParams(w, r)
	if !ok {
		return
	}
	entries, err := s.search(r.Context(), text)
	if err != nil {
		log(r.Context(), "npm: search failed", "err", err)
		writeJSONBody(w, http.StatusServiceUnavailable, errorBody("search is unavailable; the server log has the details"))
		return
	}
	res := searchResult{Objects: []searchObject{}, Total: len(entries), Time: time.Now().UTC().Format(time.RFC3339)}
	for i, e := range entries[min(from, len(entries)):min(from+size, len(entries))] {
		score := 1 / float64(from+i+1)
		scope := "unscoped"
		if s, _, ok := strings.Cut(strings.TrimPrefix(e.Name, "@"), "/"); ok && strings.HasPrefix(e.Name, "@") {
			scope = s
		}
		kw := e.Keywords
		if kw == nil {
			kw = []string{}
		}
		res.Objects = append(res.Objects, searchObject{
			Package: searchPackage{
				Name: e.Name, Scope: scope, Version: e.Version, Description: e.Description, Keywords: kw,
				Date: e.UpdatedAt.UTC().Format(time.RFC3339), Links: map[string]string{}, Maintainers: []struct{}{},
			},
			Score:       searchScore{Final: score, Detail: map[string]float64{"quality": score, "popularity": score, "maintenance": score}},
			SearchScore: score,
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSONBody(w, http.StatusOK, res)
}

// search returns the entries text finds that the principal may see, best
// first, one per name.
func (s *searcher) search(ctx context.Context, text string) ([]meta.SearchEntry, error) {
	if s.index == nil || len(s.members) == 0 {
		return nil, nil
	}
	repos := make([]string, len(s.members))
	hosted := map[string]bool{}
	order := map[string]int{}
	patterns := map[string]format.UpstreamFilter{}
	for i, m := range s.members {
		repos[i], hosted[m.name], order[m.name] = m.name, m.hosted, i
		patterns[m.name] = m.patterns
	}
	// Read the matches, then keep per name the entry of the first hosted
	// member that has it, else of the first member.
	var names []string
	best := map[string]meta.SearchEntry{}
	matches, err := s.index.SearchPackages(ctx, meta.SearchQuery{Text: text, Repos: repos, Ecosystem: config.FormatNPM, Limit: searchScanMax})
	if err != nil {
		return nil, err
	}
	for _, e := range matches {
		if _, refused := patterns[e.Repo].Refusal(e.Name); refused {
			continue
		}
		b, seen := best[e.Name]
		if !seen {
			names = append(names, e.Name)
		}
		if !seen || (hosted[e.Repo] && !hosted[b.Repo]) || (hosted[e.Repo] == hosted[b.Repo] && order[e.Repo] < order[b.Repo]) {
			best[e.Name] = e
		}
	}
	var internal map[string]bool
	if s.internalNames != nil {
		if internal, err = s.internalNames(ctx, names); err != nil {
			return nil, err
		}
	}
	out := make([]meta.SearchEntry, 0, len(names))
	for _, n := range names {
		e := best[n]
		if internal[n] || !s.canRead(n) {
			continue
		}
		if !hosted[e.Repo] && s.exclusive != nil {
			internal, err := s.internal(ctx, n)
			if err != nil {
				return nil, err
			}
			if internal {
				continue
			}
		}
		out = append(out, e)
	}
	return out, nil
}

// internal reports whether a group's hosted members own name, which no
// hosted member has an entry for (that entry would have been chosen): the
// name matches the group's exclusive patterns or is claimed. No proxy
// member's package of that name may show.
func (s *searcher) internal(ctx context.Context, name string) (bool, error) {
	if s.exclusive(name) {
		return true, nil
	}
	for _, m := range s.members {
		if !m.hosted || s.claimed == nil {
			continue
		}
		ok, err := s.claimed(ctx, m.name, name)
		if err != nil || ok {
			return ok, err
		}
	}
	return false, nil
}
