package ui

import (
	"net/http"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// ProxiedVulnerabilitiesPath is the page of the cached versions of proxy
// repositories that OSV's vulnerability records cover (ADR 0072), filtered
// by the GET parameters of VulnerabilitiesPath.
const ProxiedVulnerabilitiesPath = VulnerabilitiesPath + "/proxied"

type proxiedVulnerabilitiesPage struct {
	// Enabled is whether this server keeps the records; without them the
	// page says so and lists nothing.
	Enabled    bool
	Feeds      []meta.FeedState
	Findings   []proxiedRow
	Query      api.FindingQuery
	Filtered   bool
	Severities []string
	// Repos are the repositories to choose from: proxies of a format OSV
	// has records for.
	Repos []string
	// NextURL is the link to the next page and FirstURL to the first (set
	// past it), and CSVURL the export of the filtered set.
	NextURL, FirstURL, CSVURL string
	// VEXURL is as on the findings page.
	VEXURL string
}

// proxiedRow is one known vulnerability of one cached version.
type proxiedRow struct {
	meta.CachedVersion
	F api.ProxiedFinding
	// PackageURL is the page of the package's versions in the repository.
	PackageURL string
}

func (h *Handler) proxiedVulnerabilities(w http.ResponseWriter, r *http.Request, id session.Identity) {
	fq, err := findingFilter(r.URL.Query())
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	page, err := h.svc.ProxiedVulnerabilities(r.Context(), id, fq)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	repos, err := h.svc.ListRepositories(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	p := proxiedVulnerabilitiesPage{Enabled: page.Enabled, Feeds: page.Feeds, Query: fq, Filtered: filtered(fq),
		CSVURL: findingsCSV("vulnerabilities/proxied", fq)}
	for i := len(meta.Severities) - 1; i >= 0; i-- {
		p.Severities = append(p.Severities, meta.Severities[i])
	}
	// The first of a name is the one served, as on the findings page.
	byName := map[string]config.Repository{}
	for _, x := range repos {
		if _, ok := byName[x.Name]; ok {
			continue
		}
		byName[x.Name] = x.Config
		if x.Config.Type == config.TypeProxy && x.Config.OSVEcosystem() != "" {
			p.Repos = append(p.Repos, x.Name)
		}
	}
	for _, v := range page.Versions {
		cfg, ok := byName[v.Repo]
		if !ok {
			cfg = config.Repository{Name: v.Repo}
		}
		for _, f := range v.Findings {
			if f.Waiver != nil && v.Repo == fq.Repo {
				p.VEXURL = vexURL(fq)
			}
			p.Findings = append(p.Findings, proxiedRow{v.CachedVersion, f, sbomPackageURL(cfg, v.Coordinates.Name)})
		}
	}
	if page.Next != 0 {
		p.NextURL = findingsURL(ProxiedVulnerabilitiesPath, fq, page.Next)
	}
	if fq.Offset > 0 {
		p.FirstURL = findingsURL(ProxiedVulnerabilitiesPath, fq, 0)
	}
	h.render(w, r, http.StatusOK, "proxiedvulnerabilities.html", view{Title: "Proxied vulnerabilities", Nav: "vulnerabilities", ID: id, Page: p})
}
