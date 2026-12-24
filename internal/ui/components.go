package ui

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// ComponentsPath is the component search (ADR 0036, amendment "component
// search"): the stored versions whose SBOM lists a component, by the GET
// parameters name, version, purl and repo. Without a name or a purl it
// shows the form alone.
const ComponentsPath = SBOMsPath + "/components"

type componentsPage struct {
	Query api.ComponentQuery
	// Searched is whether a name or a purl was given.
	Searched bool
	Matches  []componentRow
	// CoverageURL is the coverage table of the repositories searched.
	CoverageURL string
	// NextURL is the link to the next page and FirstURL to the first (set
	// past it), or "".
	NextURL, FirstURL string
	Repos             []string
}

// componentRow is one match of the list.
type componentRow struct {
	meta.RepositoryComponent
	// PackageURL is the page of the package's versions in Repo.
	PackageURL string
}

// componentsURL returns the link to the page of q at offset.
func componentsURL(q api.ComponentQuery, offset int) string {
	v := url.Values{}
	for k, s := range map[string]string{"name": q.Name, "version": q.Version, "purl": q.PURL, "repo": q.Repo} {
		if s != "" {
			v.Set(k, s)
		}
	}
	if offset > 0 {
		v.Set("offset", strconv.Itoa(offset))
	}
	return ComponentsPath + "?" + v.Encode()
}

func (h *Handler) components(w http.ResponseWriter, r *http.Request, id session.Identity) {
	// The service checks a search; this refuses the empty form too.
	if err := api.Authorize(id, api.ActionRead); err != nil {
		h.fail(w, r, id, err)
		return
	}
	ctx := r.Context()
	q := r.URL.Query()
	cq := api.ComponentQuery{Name: strings.TrimSpace(q.Get("name")), Version: strings.TrimSpace(q.Get("version")),
		PURL: strings.TrimSpace(q.Get("purl")), Repo: strings.TrimSpace(q.Get("repo"))}
	if o := q.Get("offset"); o != "" {
		n, err := strconv.Atoi(o)
		if err != nil || n < 0 {
			h.fail(w, r, id, &api.InvalidError{Field: "offset", Msg: "must be a non-negative integer"})
			return
		}
		cq.Offset = n
	}
	repos, err := h.svc.ListRepositories(ctx, id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	p := componentsPage{Query: cq, CoverageURL: SBOMsPath}
	if cq.Repo != "" {
		p.CoverageURL += "?" + url.Values{"repo": {cq.Repo}}.Encode()
	}
	// The first of a name is the one served (the file's shadows a runtime
	// repository of the same name).
	byName := map[string]config.Repository{}
	for _, x := range repos {
		if _, ok := byName[x.Name]; !ok {
			byName[x.Name] = x.Config
			p.Repos = append(p.Repos, x.Name)
		}
	}
	// A version alone is a search the service refuses, with the reason.
	if p.Searched = cq.Name != "" || cq.PURL != "" || cq.Version != ""; p.Searched {
		page, err := h.svc.Components(ctx, id, cq)
		if err != nil {
			h.fail(w, r, id, err)
			return
		}
		for _, c := range page.Components {
			cfg, ok := byName[c.Repo]
			if !ok {
				cfg = config.Repository{Name: c.Repo}
			}
			p.Matches = append(p.Matches, componentRow{c, sbomPackageURL(cfg, c.Coordinates.Name)})
		}
		if page.Next != 0 {
			p.NextURL = componentsURL(cq, page.Next)
		}
		if cq.Offset > 0 {
			p.FirstURL = componentsURL(cq, 0)
		}
	}
	h.render(w, r, http.StatusOK, "components.html", view{Title: "Component search", Nav: "sboms", ID: id, Page: p})
}
