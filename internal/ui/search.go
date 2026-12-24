package ui

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/session"
)

// SearchPath is package search (ADR 0026).
const SearchPath = "/ui/search"

type searchPage struct {
	Query   api.SearchQuery
	Results []api.SearchResult
	// Searched is whether a search ran: the form alone shows none.
	Searched bool
	NextURL  string
	Repos    []string
	Formats  []string
	// Groups are the group repositories: a result found through one links
	// to its page, for a group has no versions of its own.
	Groups map[string]bool
}

// search finds packages in the repositories the caller may read, with
// each package's latest policy decision: a refused package is shown with
// its refusal, not left out.
func (h *Handler) search(w http.ResponseWriter, r *http.Request, id session.Identity) {
	ctx := r.Context()
	q := r.URL.Query()
	sq := api.SearchQuery{Text: strings.TrimSpace(q.Get("q")), Format: q.Get("format"), Repo: strings.TrimSpace(q.Get("repo"))}
	if o := q.Get("offset"); o != "" {
		n, err := strconv.Atoi(o)
		if err != nil || n < 0 {
			h.fail(w, r, id, &api.InvalidError{Field: "offset", Msg: "must be a non-negative integer"})
			return
		}
		sq.Offset = n
	}
	repos, err := h.svc.ListRepositories(ctx, id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	p := searchPage{Query: sq, Formats: api.AssetFormats,
		Groups: map[string]bool{}}
	for _, x := range repos {
		if x.Config.Type == config.TypeGroup {
			p.Groups[x.Name] = true
		}
		p.Repos = append(p.Repos, x.Name)
	}
	if sq.Text != "" || sq.Format != "" || sq.Repo != "" {
		page, err := h.svc.Search(ctx, id, sq)
		if err != nil {
			h.fail(w, r, id, err)
			return
		}
		p.Searched, p.Results = true, page.Results
		if page.Next != 0 {
			nq := url.Values{"offset": {strconv.Itoa(page.Next)}}
			for k, v := range map[string]string{"q": sq.Text, "format": sq.Format, "repo": sq.Repo} {
				if v != "" {
					nq.Set(k, v)
				}
			}
			p.NextURL = SearchPath + "?" + nq.Encode()
		}
	}
	h.render(w, r, http.StatusOK, "search.html", view{Title: "Search", Nav: "search", ID: id, Page: p})
}
