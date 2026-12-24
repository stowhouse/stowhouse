package cargo

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/version"
)

// `cargo search` on a hosted repository (ADR 0132): the web API's
// GET api/v1/crates?q=&per_page=, answered from the package search index
// (ADR 0026). It says no more than the sparse index would: only crates the
// principal may read, with a version the rules allow now, and a total of
// just those.

const (
	// defaultSearchSize is the web API's page size without per_page, and
	// maxSearchSize the largest, which is cargo's own limit too. No more
	// crates than that are looked for, so it also bounds the total.
	defaultSearchSize = 10
	maxSearchSize     = 100
	// searchScanMax is how many index entries a search reads, in one
	// query, before it leaves out those the principal may not read.
	searchScanMax = 2000
	// maxSearchJudged is how many versions one search asks policy about. A
	// crate it did not get to is left out.
	maxSearchJudged = 1000
)

// searchCrate is one crate of a search response.
type searchCrate struct {
	Name        string  `json:"name"`
	MaxVersion  string  `json:"max_version"`
	Description *string `json:"description"`
}

type searchMeta struct {
	Total int `json:"total"`
}

type searchResponse struct {
	Crates []searchCrate `json:"crates"`
	Meta   searchMeta    `json:"meta"`
}

// searchHit is a crate a search found.
type searchHit struct {
	entry meta.SearchEntry
	// left are the versions not judged yet, without the yanked ones, the
	// highest first.
	left []string
	// version is the highest that is allowed, or "".
	version string
	// described is whether the version the description is of is stored.
	described bool
}

// serveSearch answers `cargo search`.
func (h *HostedHandler) serveSearch(w http.ResponseWriter, r *http.Request) {
	ctx, q := r.Context(), r.URL.Query()
	size := defaultSearchSize
	if s := q.Get("per_page"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > maxSearchSize {
			h.hosted.WriteError(w, http.StatusBadRequest, fmt.Sprintf("per_page must be a number from 1 to %d", maxSearchSize))
			return
		}
		size = n
	}
	text := q.Get("q")
	if meta.ValidateSearchText(text) != nil {
		h.hosted.WriteError(w, http.StatusBadRequest,
			fmt.Sprintf("search text must be at most %d bytes and %d words", meta.MaxSearchTextBytes, meta.MaxSearchTerms))
		return
	}
	hits, err := h.search(ctx, text, func(name string) bool { return h.hosted.CanRead(r, name) })
	res := searchResponse{Crates: []searchCrate{}, Meta: searchMeta{Total: len(hits)}}
	if err == nil {
		res.Crates, err = h.describeHits(ctx, hits[:min(size, len(hits))])
	}
	if err != nil {
		if ctx.Err() == nil {
			h.log.ErrorContext(ctx, "cargo: search failed", "repo", h.repo, "err", err)
		}
		h.hosted.WriteError(w, http.StatusServiceUnavailable, "search is unavailable; the server log has the details")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	writeJSON(w, res)
}

// search returns the crates text finds that the index would show the
// principal, best first, at most maxSearchSize.
func (h *HostedHandler) search(ctx context.Context, text string, canRead func(name string) bool) ([]searchHit, error) {
	if h.deps.Search == nil {
		return nil, nil
	}
	entries, err := h.deps.Search.SearchPackages(ctx, meta.SearchQuery{Text: text, Repos: []string{h.repo}, Ecosystem: config.FormatCargo, Limit: searchScanMax})
	if err != nil {
		return nil, err
	}
	entries = slices.DeleteFunc(entries, func(e meta.SearchEntry) bool { return !canRead(e.Name) })
	var out []searchHit
	budget := maxSearchJudged
	for part := range slices.Chunk(entries, maxSearchSize) {
		hits, err := h.visible(ctx, part, &budget)
		if err != nil {
			return nil, err
		}
		if out = append(out, hits...); len(out) >= maxSearchSize {
			return out[:maxSearchSize], nil
		}
		if budget == 0 {
			break
		}
	}
	return out, nil
}

// visible returns the crates of entries that have an allowed version which
// is not yanked, each with the highest one. It judges the highest version of
// every crate first, and more only of a crate whose are all refused, taking
// what it judges from budget.
func (h *HostedHandler) visible(ctx context.Context, entries []meta.SearchEntry, budget *int) ([]searchHit, error) {
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name
	}
	stored, err := h.deps.Hosted.ListHostedVersionSummariesOf(ctx, h.repo, names)
	if err != nil {
		return nil, err
	}
	hits := make([]searchHit, len(entries))
	for i, e := range entries {
		hits[i] = searchHit{entry: e, left: highestFirst(stored[e.Name]),
			described: slices.ContainsFunc(stored[e.Name], func(v meta.HostedVersionSummary) bool { return v.Version == e.Version })}
	}
	for n := 1; ; n *= 4 {
		var ask []coord.Coordinates
		taken := make([]int, len(hits))
		for i, hit := range hits {
			if hit.version != "" {
				continue
			}
			taken[i] = min(n, len(hit.left), *budget)
			*budget -= taken[i]
			for _, v := range hit.left[:taken[i]] {
				ask = append(ask, coords(hit.entry.Name, v))
			}
		}
		if len(ask) == 0 {
			break
		}
		allowed, err := h.allowed(ctx, ask)
		if err != nil {
			return nil, err
		}
		for i := range hits {
			hit := &hits[i]
			for _, v := range hit.left[:taken[i]] {
				if allowed[coords(hit.entry.Name, v)] {
					hit.version = v
					break
				}
			}
			hit.left = hit.left[taken[i]:]
		}
	}
	return slices.DeleteFunc(hits, func(hit searchHit) bool { return hit.version == "" }), nil
}

// highestFirst returns the versions that are not yanked in SemVer order,
// the highest first.
func highestFirst(sums []meta.HostedVersionSummary) []string {
	var vs []version.SemVer
	for _, s := range sums {
		if s.Deprecated != "" {
			continue
		}
		if v, err := version.ParseSemVer(s.Version); err == nil {
			vs = append(vs, v)
		}
	}
	slices.SortFunc(vs, func(a, b version.SemVer) int { return b.Compare(a) })
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.String()
	}
	return out
}

// allowed judges stored versions as the index does and returns those the
// rules allow. Refusals are not audited: nobody asked for these versions.
func (h *HostedHandler) allowed(ctx context.Context, cs []coord.Coordinates) (map[coord.Coordinates]bool, error) {
	results, err := h.deps.Policy.EvaluateMany(ctx, cs, policy.ProviderFunc(func(ctx context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		v, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, c.Name, c.Version)
		if err != nil {
			return policy.VersionInfo{}, err
		}
		return versionInfo(v), nil
	}))
	if err != nil {
		return nil, fmt.Errorf("policy evaluation: %w", err)
	}
	out := make(map[coord.Coordinates]bool, len(results))
	for _, res := range results {
		out[res.Coordinates] = !res.Refused()
	}
	return out, nil
}

// describeHits returns hits as the response lists them. The index entry has
// the description of the version published last, which is left out when that
// version is gone or refused: it may be what the refusal is about.
func (h *HostedHandler) describeHits(ctx context.Context, hits []searchHit) ([]searchCrate, error) {
	var ask []coord.Coordinates
	for _, hit := range hits {
		if hit.described && hit.entry.Version != hit.version {
			ask = append(ask, coords(hit.entry.Name, hit.entry.Version))
		}
	}
	allowed, err := h.allowed(ctx, ask)
	if err != nil {
		return nil, err
	}
	out := make([]searchCrate, 0, len(hits))
	for _, hit := range hits {
		c := searchCrate{Name: hit.entry.Name, MaxVersion: hit.version}
		if hit.entry.Version == hit.version || allowed[coords(hit.entry.Name, hit.entry.Version)] {
			if d := terminalText(hit.entry.Description); d != "" {
				c.Description = &d
			}
		}
		out = append(out, c)
	}
	return out, nil
}

// terminalText returns s, a publisher's text that cargo prints to a
// terminal, on one line and without what could drive the terminal or reorder
// the line: control characters (C1 too) and bidirectional marks. The index
// has bounded its length (format.MaxDescriptionBytes).
func terminalText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, strings.Join(strings.Fields(s), " "))
}
