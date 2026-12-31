package api

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// MaxSearchLimit is the largest search page a caller may ask for. Each
// result costs a lookup of its latest policy decision.
const MaxSearchLimit = 100

// SearchQuery is a package search (ADR 0026).
type SearchQuery struct {
	// Text is the query (meta.SearchQuery.Text).
	Text string
	// Format, when set, returns only packages of that format.
	Format string
	// Repo, when set, searches only that repository; a group searches its
	// members (Search says under which name).
	Repo string
	// Sort is one of meta.SearchSorts, or one with "-" before it for the
	// reverse; "" is the best match first.
	Sort string
	// Offset skips that many results; Limit is the page size, 0 meaning
	// DefaultPageLimit.
	Offset, Limit int
}

// SearchResult is one package search found.
type SearchResult struct {
	meta.SearchEntry
	// Decision is the package's most recent policy decision event in its
	// repository, or nil: search shows a package policy refuses, with the
	// refusal, rather than hiding it (ADR 0003 hides refused versions from
	// resolvers, not from people asking what exists).
	Decision *meta.AuditEvent
}

// SearchPage is one page of search results.
type SearchPage struct {
	Results []SearchResult
	// Next is the Offset of the next page, or 0 on the last page.
	Next int
}

// Search finds packages in the repositories id may read: what hosted
// repositories hold and what proxies have seen upstream, never what only
// an upstream has. Results from repositories id may not read are never
// returned, nor those of repositories that no longer exist. A Limited
// caller finds what a group it may read serves under the group's name,
// each package once, and never learns the member.
func (s *Service) Search(ctx context.Context, id session.Identity, q SearchQuery) (SearchPage, error) {
	if err := authorizeSome(id); err != nil {
		return SearchPage{}, err
	}
	if q.Limit > MaxSearchLimit {
		return SearchPage{}, &InvalidError{Field: "limit", Msg: fmt.Sprintf("must be between 1 and %d", MaxSearchLimit)}
	}
	limit, err := pageLimit(q.Limit)
	if err != nil {
		return SearchPage{}, err
	}
	if q.Offset < 0 {
		return SearchPage{}, &InvalidError{Field: "offset", Msg: "must not be negative"}
	}
	if err := meta.ValidateSearchText(q.Text); err != nil {
		return SearchPage{}, &InvalidError{Field: "q", Msg: fmt.Sprintf("must be at most %d bytes and %d words", meta.MaxSearchTextBytes, meta.MaxSearchTerms)}
	}
	sort, desc, err := parseSort(q.Sort, meta.SearchSorts)
	if err != nil {
		return SearchPage{}, err
	}
	repos, groups, _, err := s.searchRepositories(ctx, id, q.Repo)
	if err != nil {
		return SearchPage{}, err
	}
	entries, err := s.store.SearchPackages(ctx, meta.SearchQuery{Text: q.Text, Repos: repos, Groups: groups, Ecosystem: q.Format,
		Sort: sort, Desc: desc, Offset: q.Offset, Limit: limit + 1})
	if err != nil {
		return SearchPage{}, fmt.Errorf("api: search: %w", err)
	}
	page := SearchPage{Results: make([]SearchResult, 0, min(len(entries), limit))}
	if len(entries) > limit {
		entries, page.Next = entries[:limit], q.Offset+limit
	}
	for _, e := range entries {
		// What a group serves is judged in the member that holds it.
		member := e.Member
		e.Member = ""
		r := SearchResult{SearchEntry: e}
		events, err := s.store.ListAudit(ctx, meta.AuditFilter{Repo: cmp.Or(member, e.Repo), Name: e.Name, Action: meta.ActionDecision, Newest: true, Limit: 1})
		if err != nil {
			return SearchPage{}, fmt.Errorf("api: decision on %q in %q: %w", e.Name, e.Repo, err)
		}
		if len(events) > 0 {
			d := events[0]
			if member != "" {
				d = groupDecision(e.Repo, d)
			}
			d = visibleEvent(id, d)
			r.Decision = &d
		}
		page.Results = append(page.Results, r)
	}
	return page, nil
}

// searchRepositories returns the repositories a search by id covers: the
// hosted and proxy repositories that exist now and id may read, or only
// repo (a group: its members) when it is set. Groups hold no entries of
// their own.
//
// A role on a group reads its members through it and gives nothing on them
// (ADR 0063). For a Limited caller the groups it may read therefore come
// back in groups, to be searched under their own names, and repos has only
// what it may read directly.
//
// byName has every repository, those id may not read too, as
// repositoriesByName returns them.
func (s *Service) searchRepositories(ctx context.Context, id session.Identity, repo string) (repos []string, groups []meta.SearchGroup, byName map[string]admin.Repository, err error) {
	if err := authorizeSome(id); err != nil {
		return nil, nil, nil, err
	}
	if repo != "" {
		if err := AuthorizeRepository(id, ActionRead, repo); err != nil {
			return nil, nil, nil, err
		}
	}
	all, err := s.admin.List(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("api: search: %w", err)
	}
	byName = repositoriesByName(all)
	limited := Limited(id)
	covered := map[string]bool{}
	add := func(r admin.Repository) {
		if covered[r.Name] || !mayReadRepository(id, r.Name) {
			return
		}
		covered[r.Name] = true
		if r.Config.Type != config.TypeGroup {
			repos = append(repos, r.Name)
			return
		}
		if limited && r.Config.Group != nil {
			g := meta.SearchGroup{Name: r.Name}
			for _, m := range r.Config.Group.Members {
				if mr, ok := byName[m]; ok && mr.Config.Type != config.TypeGroup {
					g.Members = append(g.Members, m)
				}
			}
			groups = append(groups, g)
		}
	}
	switch r, ok := byName[repo]; {
	case repo == "":
		for _, r := range all {
			add(byName[r.Name])
		}
	case !ok:
		return nil, nil, nil, fmt.Errorf("api: search: %w: %q", admin.ErrNotFound, repo)
	default:
		add(r)
		if r.Config.Type == config.TypeGroup && r.Config.Group != nil && !limited {
			for _, m := range r.Config.Group.Members {
				if mr, ok := byName[m]; ok {
					add(mr)
				}
			}
		}
	}
	slices.Sort(repos)
	return repos, groups, byName, nil
}

// repositoriesByName indexes all (admin.Service.List: the file's
// repositories, then the runtime ones) by name. The first of a name wins,
// as in admin.Service.Get: a repository of the file shadows a runtime one
// of the same name, which is stored but not served.
func repositoriesByName(all []admin.Repository) map[string]admin.Repository {
	byName := make(map[string]admin.Repository, len(all))
	for _, r := range all {
		if _, ok := byName[r.Name]; !ok {
			byName[r.Name] = r
		}
	}
	return byName
}

type searchResultJSON struct {
	Repository  string     `json:"repository"`
	Format      string     `json:"format"`
	Name        string     `json:"name"`
	Version     string     `json:"version,omitempty"`
	Description string     `json:"description,omitempty"`
	Keywords    []string   `json:"keywords"`
	UpdatedAt   time.Time  `json:"updated_at"`
	Decision    *eventJSON `json:"decision"`
}

func (h *Handler) search(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q := r.URL.Query()
	limit, err := queryInt(q, "limit")
	if err == nil && limit == 0 && q.Has("limit") {
		err = &InvalidError{Field: "limit", Msg: "must be between 1 and " + strconv.Itoa(MaxSearchLimit)}
	}
	var offset int64
	if err == nil {
		offset, err = queryInt(q, "offset")
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	page, err := h.svc.Search(r.Context(), id, SearchQuery{
		Text: q.Get("q"), Format: q.Get("format"), Repo: q.Get("repo"), Sort: q.Get("sort"),
		Offset: clampInt(offset, maxSearchOffset), Limit: clampInt(limit, MaxSearchLimit+1),
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Results    []searchResultJSON `json:"results"`
		NextOffset int                `json:"next_offset,omitempty"`
	}{Results: make([]searchResultJSON, 0, len(page.Results)), NextOffset: page.Next}
	for _, res := range page.Results {
		rj := searchResultJSON{Repository: res.Repo, Format: res.Ecosystem, Name: res.Name, Version: res.Version,
			Description: res.Description, Keywords: res.Keywords, UpdatedAt: res.UpdatedAt}
		if rj.Keywords == nil {
			rj.Keywords = []string{}
		}
		if res.Decision != nil {
			e := toEventJSON(*res.Decision)
			rj.Decision = &e
		}
		out.Results = append(out.Results, rj)
	}
	writeJSON(w, http.StatusOK, out)
}

// maxSearchOffset caps the offset a request may send, so that converting
// it to an int never overflows; no search has that many results.
const maxSearchOffset = 1 << 30
