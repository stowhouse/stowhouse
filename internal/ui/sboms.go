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

// SBOMsPath is the SBOM index (ADR 0036, "The index"): coverage by
// repository, then the stored SBOMs of every repository the caller may
// read, filtered by the GET parameters repo, format and source.
const SBOMsPath = "/ui/sboms"

type sbomsPage struct {
	// Coverage is the coverage of the repositories the filter covers.
	Coverage []api.SBOMCoverage
	SBOMs    []sbomRow
	Query    api.SBOMQuery
	// Filtered is whether any filter is set.
	Filtered bool
	// NextURL is the link to the next page, or "".
	NextURL string
	Repos   []string
	Formats []string
	Sources []string
}

// sbomRow is one SBOM of the list.
type sbomRow struct {
	meta.RepositorySBOM
	// PackageURL is the page that shows the package's versions in Repo:
	// the hosted package page for a hosted repository, which is where its
	// published versions are, and the cached versions page otherwise (an
	// oci repository's images have no hosted package page).
	PackageURL string
}

// sbomPackageURL returns the page of package name in repository repo.
func sbomPackageURL(repo config.Repository, name string) string {
	if repo.Type == config.TypeHosted && repo.Format != config.FormatOCI {
		return packagePath(repo.Name, name)
	}
	return RepositoriesPath + "/" + url.PathEscape(repo.Name) + "/versions?" + url.Values{"package": {name}}.Encode()
}

func (h *Handler) sbomRoutes() []route {
	return []route{{"GET " + SBOMsPath, h.sboms}, {"GET " + ComponentsPath, h.components}}
}

func (h *Handler) sboms(w http.ResponseWriter, r *http.Request, id session.Identity) {
	ctx := r.Context()
	q := r.URL.Query()
	sq := api.SBOMQuery{Repo: strings.TrimSpace(q.Get("repo")), Format: q.Get("format"), Source: q.Get("source")}
	if o := q.Get("offset"); o != "" {
		n, err := strconv.Atoi(o)
		if err != nil || n < 0 {
			h.fail(w, r, id, &api.InvalidError{Field: "offset", Msg: "must be a non-negative integer"})
			return
		}
		sq.Offset = n
	}
	page, err := h.svc.SBOMs(ctx, id, sq)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	cov, err := h.svc.SBOMCoverage(ctx, id, sq.Repo)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	repos, err := h.svc.ListRepositories(ctx, id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	p := sbomsPage{Coverage: cov, Query: sq, Filtered: sq.Repo != "" || sq.Format != "" || sq.Source != "",
		Formats: api.SBOMFormats, Sources: api.SBOMSources}
	// The first of a name is the one served (the file's shadows a runtime
	// repository of the same name).
	byName := map[string]config.Repository{}
	for _, x := range repos {
		if _, ok := byName[x.Name]; !ok {
			byName[x.Name] = x.Config
			if x.Config.Type == config.TypeGroup && api.Limited(id) {
				continue // Its members are not the caller's to list.
			}
			p.Repos = append(p.Repos, x.Name)
		}
	}
	for _, s := range page.SBOMs {
		cfg, ok := byName[s.Repo]
		if !ok {
			cfg = config.Repository{Name: s.Repo}
		}
		p.SBOMs = append(p.SBOMs, sbomRow{s, sbomPackageURL(cfg, s.Coordinates.Name)})
	}
	if page.Next != 0 {
		nq := url.Values{"offset": {strconv.Itoa(page.Next)}}
		for k, v := range map[string]string{"repo": sq.Repo, "format": sq.Format, "source": sq.Source} {
			if v != "" {
				nq.Set(k, v)
			}
		}
		p.NextURL = SBOMsPath + "?" + nq.Encode()
	}
	h.render(w, r, http.StatusOK, "sboms.html", view{Title: "SBOMs", Nav: "sboms", ID: id, Page: p})
}
