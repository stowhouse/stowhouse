package nuget

// NuGet search answers from the package search index (ADR 0026): what the
// repositories have published or fetched, never asking an upstream. As in
// npm's (internal/format/npm/search.go), a package is shown only to a
// principal that may read it, a group leaves out a proxy's package whose
// name is internal, and a proxy leaves out names it would not serve.
// Policy is not applied: a refused package is found, and restoring it
// shows the reason.

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	defaultTake = 20
	// maxTake is the protocol's cap on a page, and maxSkip on where one
	// starts.
	maxTake = 1000
	maxSkip = 3000
	// searchScanMax is how many index entries a search reads, in one
	// query, before it filters them.
	searchScanMax = 2000
)

// searchMember is a repository a search covers.
type searchMember struct {
	name   string
	hosted bool
	// patterns are a proxy's upstream patterns.
	patterns format.UpstreamFilter
}

// searcher answers search over members, showing an entry only if canRead
// allows its name.
type searcher struct {
	index   meta.Search
	members []searchMember
	canRead func(id string) bool
	// internal says which of the names only proxies have are internal, and
	// so not theirs to show; nil when none can be.
	internal func(ctx context.Context, ids []string) (map[string]bool, error)
}

type searchResponse struct {
	TotalHits int            `json:"totalHits"`
	Data      []searchResult `json:"data"`
}

type searchResult struct {
	URL          string          `json:"@id"`
	Type         string          `json:"@type"`
	Registration string          `json:"registration"`
	ID           string          `json:"id"`
	Version      string          `json:"version"`
	Description  string          `json:"description"`
	Tags         []string        `json:"tags"`
	Authors      []string        `json:"authors"`
	Downloads    int             `json:"totalDownloads"`
	Verified     bool            `json:"verified"`
	Versions     []searchVersion `json:"versions"`
}

type searchVersion struct {
	URL       string `json:"@id"`
	Version   string `json:"version"`
	Downloads int    `json:"downloads"`
}

// serve answers the search request r with URLs below base.
func (s *searcher) serve(w http.ResponseWriter, r *http.Request, base string, log *slog.Logger) {
	q := r.URL.Query()
	number := func(name string, def, most int) (int, bool) {
		v := q.Get(name)
		if v == "" {
			return def, true
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "search parameter "+name+" must be a number from 0")
			return 0, false
		}
		return min(n, most), true
	}
	skip, ok := number("skip", 0, maxSkip)
	if !ok {
		return
	}
	take, ok := number("take", defaultTake, maxTake)
	if !ok {
		return
	}
	text := q.Get("q")
	if err := meta.ValidateSearchText(text); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("search text must be at most %d bytes and %d words", meta.MaxSearchTextBytes, meta.MaxSearchTerms))
		return
	}
	prerelease, _ := strconv.ParseBool(q.Get("prerelease"))
	entries, err := s.search(r.Context(), text, prerelease)
	if err != nil {
		log.ErrorContext(r.Context(), "nuget: search failed", "err", err)
		writeError(w, http.StatusServiceUnavailable, "search is unavailable; the server log has the details")
		return
	}
	res := searchResponse{TotalHits: len(entries), Data: []searchResult{}}
	u := urls{base}
	for _, e := range entries[min(skip, len(entries)):min(skip+take, len(entries))] {
		id := NormalizeID(e.Name)
		out := searchResult{URL: u.index(id), Type: "Package", Registration: u.index(id), ID: e.Name, Version: e.Version,
			Description: e.Description, Tags: append([]string{}, e.Keywords...), Authors: []string{}}
		out.Versions = []searchVersion{{URL: joinURL(base+registrationDir, id, NormalizeVersion(e.Version)+".json"), Version: e.Version}}
		res.Data = append(res.Data, out)
	}
	b, err := json.Marshal(res)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	hdr := w.Header()
	hdr.Set("Content-Type", jsonContentType)
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(b)
	}
}

// search returns the entries text finds that the principal may see, best
// first, one per package: that of the first hosted member that has it,
// else of the first proxy. A package whose newest version is a
// pre-release, having no other, is found only with prerelease.
func (s *searcher) search(ctx context.Context, text string, prerelease bool) ([]meta.SearchEntry, error) {
	if s.index == nil || len(s.members) == 0 {
		return nil, nil
	}
	repos := make([]string, len(s.members))
	rank := map[string]int{} // hosted members before proxies, each in order
	members := map[string]searchMember{}
	for i, m := range s.members {
		repos[i], members[m.name], rank[m.name] = m.name, m, i
		if !m.hosted {
			rank[m.name] += len(s.members)
		}
	}
	matches, err := s.index.SearchPackages(ctx, meta.SearchQuery{Text: text, Repos: repos, Ecosystem: ecosystem, Limit: searchScanMax})
	if err != nil {
		return nil, err
	}
	var ids, foreign []string
	best := map[string]meta.SearchEntry{}
	for _, e := range matches {
		id := NormalizeID(e.Name)
		if _, refused := members[e.Repo].patterns.Refusal(id); refused || !s.canRead(id) {
			continue
		}
		b, seen := best[id]
		if !seen {
			ids = append(ids, id)
		}
		if !seen || rank[e.Repo] < rank[b.Repo] {
			best[id] = e
		}
	}
	for _, id := range ids {
		if !members[best[id].Repo].hosted {
			foreign = append(foreign, id)
		}
	}
	var internal map[string]bool
	if s.internal != nil && len(foreign) > 0 {
		if internal, err = s.internal(ctx, foreign); err != nil {
			return nil, err
		}
	}
	out := make([]meta.SearchEntry, 0, len(ids))
	for _, id := range ids {
		if v, ok := parseVersion(best[id].Version); internal[id] || ok && v.Prerelease() && !prerelease {
			continue
		}
		out = append(out, best[id])
	}
	return out, nil
}

// searcher is the search of the proxy: the packages it has fetched that it
// would serve now.
func (h *Handler) searcher() *searcher {
	return &searcher{
		index:   h.deps.Search,
		members: []searchMember{{name: h.repo, patterns: h.patterns}},
		canRead: func(string) bool { return true },
		internal: func(ctx context.Context, ids []string) (map[string]bool, error) {
			return h.deps.Policy.InternalNames(ctx, ecosystem, ids)
		},
	}
}
