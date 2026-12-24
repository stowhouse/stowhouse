package ui

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/session"
)

// LicencesPath is the licence report (ADR 0089): the licences declared in
// the repositories the user may read, by the GET parameters of GET
// /api/v1/licences. LicensedPath below it lists what has them.
const (
	LicencesPath = Prefix + "licences"
	LicensedPath = LicencesPath + "/components"
)

type licencesPage struct {
	Query    api.LicenceQuery
	Filtered bool
	Rows     []licenceRow
	// ListURL lists everything the filters select, and CSVURL exports the
	// table.
	ListURL, CSVURL   string
	NextURL, FirstURL string
	Statuses          []string
	Repos             []string
}

// licenceRow is one licence in one repository.
type licenceRow struct {
	api.LicenceCount
	// VersionsURL and ComponentsURL list what is counted.
	VersionsURL, ComponentsURL string
}

type licensedPage struct {
	Query    api.LicenceQuery
	Filtered bool
	Rows     []licensedRow
	// SummaryURL is the report of the repository.
	SummaryURL, CSVURL string
	NextURL, FirstURL  string
	Statuses           []string
	Repos              []string
}

// licensedRow is one version or component.
type licensedRow struct {
	api.Licensed
	// PackageURL is the page of the package's versions in Repo.
	PackageURL string
}

func (h *Handler) licenceRoutes() []route {
	return []route{{"GET " + LicencesPath, h.licences}, {"GET " + LicensedPath, h.licensed}}
}

// licencesURL returns the URL of path with q's filters, after q.After.
func licencesURL(path string, q api.LicenceQuery) string {
	v := url.Values{}
	for k, s := range map[string]string{"repo": q.Repo, "licence": q.Licence, "identifier": q.Identifier, "status": q.Status, "source": q.Source, "after": q.After} {
		if s != "" {
			v.Set(k, s)
		}
	}
	if len(v) == 0 {
		return path
	}
	return path + "?" + v.Encode()
}

// licencesCSV returns the URL of the export of q at the API's path.
func licencesCSV(path string, q api.LicenceQuery) string {
	q.After = ""
	u := licencesURL(api.Prefix+path, q)
	if strings.Contains(u, "?") {
		return u + "&format=csv"
	}
	return u + "?format=csv"
}

// licenceFilter reads the filters of a licence page. An empty licence
// field is no filter: what declares none is a status.
func licenceFilter(q url.Values) api.LicenceQuery {
	get := func(name string) string { return strings.TrimSpace(q.Get(name)) }
	return api.LicenceQuery{Repo: get("repo"), Licence: get("licence"), Identifier: get("identifier"), Status: get("status"), Source: get("source"), After: get("after")}
}

func licencesFiltered(q api.LicenceQuery) bool {
	return q.Repo != "" || q.Licence != "" || q.Identifier != "" || q.Status != "" || q.Source != ""
}

// licenceRepositories returns the names of the repositories id may choose
// from, and each's configuration.
func (h *Handler) licenceRepositories(r *http.Request, id session.Identity) ([]string, map[string]config.Repository, error) {
	repos, err := h.svc.ListRepositories(r.Context(), id)
	if err != nil {
		return nil, nil, err
	}
	// The first of a name is the one served (the file's shadows a runtime
	// repository of the same name).
	var names []string
	byName := map[string]config.Repository{}
	for _, x := range repos {
		if _, ok := byName[x.Name]; ok {
			continue
		}
		byName[x.Name] = x.Config
		if x.Config.Type == config.TypeGroup && api.Limited(id) {
			continue // Its members are not theirs to list.
		}
		names = append(names, x.Name)
	}
	return names, byName, nil
}

func (h *Handler) licences(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q := licenceFilter(r.URL.Query())
	page, err := h.svc.Licences(r.Context(), id, q)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	names, _, err := h.licenceRepositories(r, id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	first := q
	first.After = ""
	p := licencesPage{Query: q, Filtered: licencesFiltered(q), Statuses: api.LicenceStatuses, Repos: names,
		ListURL: licencesURL(LicensedPath, first), CSVURL: licencesCSV("licences", q)}
	for _, c := range page.Licences {
		of := api.LicenceQuery{Repo: c.Repo, Licence: c.Name, Status: c.Status, Source: api.LicenceDeclared}
		row := licenceRow{LicenceCount: c, VersionsURL: licencesURL(LicensedPath, of)}
		of.Source = api.LicenceSBOM
		row.ComponentsURL = licencesURL(LicensedPath, of)
		p.Rows = append(p.Rows, row)
	}
	if page.Next != "" {
		next := q
		next.After = page.Next
		p.NextURL = licencesURL(LicencesPath, next)
	}
	if q.After != "" {
		p.FirstURL = licencesURL(LicencesPath, first)
	}
	h.render(w, r, http.StatusOK, "licences.html", view{Title: "Licences", Nav: "licences", ID: id, Page: p})
}

func (h *Handler) licensed(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q := licenceFilter(r.URL.Query())
	page, err := h.svc.Licensed(r.Context(), id, q)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	names, byName, err := h.licenceRepositories(r, id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	p := licensedPage{Query: q, Filtered: licencesFiltered(q), Statuses: api.LicenceStatuses, Repos: names,
		SummaryURL: licencesURL(LicencesPath, api.LicenceQuery{Repo: q.Repo}), CSVURL: licencesCSV("licences/components", q)}
	for _, it := range page.Items {
		cfg, ok := byName[it.Repo]
		if !ok {
			cfg = config.Repository{Name: it.Repo}
		}
		p.Rows = append(p.Rows, licensedRow{it, sbomPackageURL(cfg, it.Package)})
	}
	if page.Next != "" {
		next := q
		next.After = page.Next
		p.NextURL = licencesURL(LicensedPath, next)
	}
	if q.After != "" {
		first := q
		first.After = ""
		p.FirstURL = licencesURL(LicensedPath, first)
	}
	h.render(w, r, http.StatusOK, "licensed.html", view{Title: "Packages by licence", Nav: "licences", ID: id, Page: p})
}
