package ui

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// VulnerabilitiesPath is the fleet-wide findings page (ADR 0055): summary
// cards, the severity distribution, and the findings of the latest scans
// of every repository the caller may read, filtered by the GET parameters
// repo, severity, package, advisory and fixable.
const VulnerabilitiesPath = "/ui/vulnerabilities"

type vulnerabilitiesPage struct {
	// ScanEnabled is whether this server scans; without it the page says
	// so and lists nothing.
	ScanEnabled bool
	Scanners    []string
	// SecretsEnabled is whether content inspection looks for secrets (ADR
	// 0140), which are then listed with the scanners' findings; SecretsURL
	// lists them alone.
	SecretsEnabled bool
	SecretsURL     string
	Summary        api.VulnerabilitySummary
	// Critical and High are the summary's counts of those severities.
	Critical, High meta.SeverityCount
	// Bars are the severities with findings, most severe first, for the
	// distribution bar; Chips every severity, for the filter links.
	Bars  []severityBar
	Chips []severityChip
	// Versions and WithSBOM add up SBOM coverage over the repositories;
	// CoveragePercent is their share, rounded down.
	Versions, WithSBOM int64
	CoveragePercent    int
	Findings           []findingRow
	Query              api.FindingQuery
	// Filtered is whether any filter is set.
	Filtered bool
	// NextURL is the link to the next page, FirstURL to the first (set
	// past it), and SARIFURL and CSVURL the exports of the filtered set.
	NextURL, FirstURL, SARIFURL, CSVURL string
	// VEXURL is the VEX document of the repository chosen, or "" when none of
	// the findings shown is waived or stated on by a document that counts.
	VEXURL string
	Repos  []string
	// CanRescan is whether to show the "Run full scan" form.
	CanRescan bool
	// Alert is why a rescan request was not taken, or "".
	Alert string
}

// severityBar is one segment of the distribution bar.
type severityBar struct {
	meta.SeverityCount
	// Grow is the segment's share of the bar in whole percent, at least 1.
	Grow int
}

// severityChip is one severity filter link.
type severityChip struct {
	// Severity is "" for the link that clears the filter.
	Severity string
	Findings int64
	URL      string
	Current  bool
}

// findingRow is one finding of the list.
type findingRow struct {
	api.Finding
	// F is what the scanner reported.
	F meta.ScanFinding
	// PackageURL is the page of the package's versions in the repository.
	PackageURL string
}

func (h *Handler) vulnerabilityRoutes() []route {
	return []route{
		{"GET " + VulnerabilitiesPath, h.vulnerabilities},
		{"GET " + ProxiedVulnerabilitiesPath, h.proxiedVulnerabilities},
		{"POST " + VulnerabilitiesPath + "/rescan", h.requestRescan},
	}
}

// findingsURL returns the URL of path with q's filters and offset.
func findingsURL(path string, q api.FindingQuery, offset int) string {
	v := url.Values{}
	for k, s := range map[string]string{"repo": q.Repo, "severity": q.Severity, "package": q.Package, "advisory": q.Advisory, "kind": q.Kind} {
		if s != "" {
			v.Set(k, s)
		}
	}
	if q.Fixable {
		v.Set("fixable", "true")
	}
	if offset > 0 {
		v.Set("offset", strconv.Itoa(offset))
	}
	if len(v) == 0 {
		return path
	}
	return path + "?" + v.Encode()
}

// vexURL is the VEX document of the repository and package q names.
func vexURL(q api.FindingQuery) string {
	return findingsURL(api.Prefix+"vulnerabilities.vex", api.FindingQuery{Repo: q.Repo, Package: q.Package}, 0)
}

// findingFilter reads the filters and offset of a findings page's URL.
func findingFilter(q url.Values) (api.FindingQuery, error) {
	fq := api.FindingQuery{Repo: strings.TrimSpace(q.Get("repo")), Severity: q.Get("severity"), Package: strings.TrimSpace(q.Get("package")),
		Advisory: strings.TrimSpace(q.Get("advisory")), Kind: q.Get("kind")}
	switch q.Get("fixable") {
	case "", "false":
	case "true":
		fq.Fixable = true
	default:
		return fq, &api.InvalidError{Field: "fixable", Msg: `must be "true" or "false"`}
	}
	if o := q.Get("offset"); o != "" {
		n, err := strconv.Atoi(o)
		if err != nil || n < 0 {
			return fq, &api.InvalidError{Field: "offset", Msg: "must be a non-negative integer"}
		}
		fq.Offset = n
	}
	return fq, nil
}

// findingsCSV returns the URL of the CSV export of q at the API's path.
func findingsCSV(path string, q api.FindingQuery) string {
	u := findingsURL(api.Prefix+path, q, 0)
	if filtered(q) {
		return u + "&format=csv"
	}
	return u + "?format=csv"
}

// filtered reports whether q has any filter.
func filtered(q api.FindingQuery) bool {
	return q.Repo != "" || q.Severity != "" || q.Package != "" || q.Advisory != "" || q.Fixable || q.Kind != ""
}

func (h *Handler) vulnerabilities(w http.ResponseWriter, r *http.Request, id session.Identity) {
	v := view{Title: "Vulnerabilities", Nav: "vulnerabilities", ID: id}
	if r.URL.Query().Get("done") == "rescan" {
		v.Notice = "Full scan requested. The rescan loop starts it within its poll interval."
	}
	h.vulnerabilitiesPage(w, r, http.StatusOK, v, "")
}

// vulnerabilitiesPage renders the findings page with status, and alert
// above the summary.
func (h *Handler) vulnerabilitiesPage(w http.ResponseWriter, r *http.Request, status int, v view, alert string) {
	ctx, id := r.Context(), v.ID
	fq, err := findingFilter(r.URL.Query())
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	page, err := h.svc.Vulnerabilities(ctx, id, fq)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	sum, err := h.svc.VulnerabilitySummary(ctx, id, fq.Repo)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	cov, err := h.svc.SBOMCoverage(ctx, id, fq.Repo)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	repos, err := h.svc.ListRepositories(ctx, id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	p := vulnerabilitiesPage{ScanEnabled: page.ScanEnabled, Scanners: page.Scanners, SecretsEnabled: page.SecretsEnabled, Summary: sum, Query: fq, Alert: alert,
		SecretsURL: findingsURL(VulnerabilitiesPath, api.FindingQuery{Repo: fq.Repo, Kind: api.FindingKindSecret}, 0),
		Filtered:   filtered(fq),
		SARIFURL:   findingsURL(api.Prefix+"vulnerabilities.sarif", fq, 0),
		CSVURL:     findingsCSV("vulnerabilities", fq),
		CanRescan:  h.svc.CanRescan(id)}
	for _, c := range cov {
		p.Versions += c.Versions
		p.WithSBOM += c.WithSBOM
	}
	if p.Versions > 0 {
		p.CoveragePercent = int(p.WithSBOM * 100 / p.Versions)
	}
	total := sum.Findings()
	all := fq
	all.Severity = ""
	p.Chips = append(p.Chips, severityChip{Findings: total, URL: findingsURL(VulnerabilitiesPath, all, 0), Current: fq.Severity == ""})
	for _, c := range sum.Severities {
		switch c.Severity {
		case meta.SeverityCritical:
			p.Critical = c
		case meta.SeverityHigh:
			p.High = c
		}
		one := fq
		one.Severity = c.Severity
		p.Chips = append(p.Chips, severityChip{Severity: c.Severity, Findings: c.Findings, URL: findingsURL(VulnerabilitiesPath, one, 0),
			Current: fq.Severity == c.Severity})
		if c.Findings > 0 {
			p.Bars = append(p.Bars, severityBar{SeverityCount: c, Grow: int(max(1, min(100, c.Findings*100/total)))})
		}
	}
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
	for _, f := range page.Findings {
		if (f.Waiver != nil || f.VEX != nil) && f.Repo == fq.Repo { // Not a group's member's.
			p.VEXURL = vexURL(fq)
		}
		cfg, ok := byName[f.Repo]
		if !ok {
			cfg = config.Repository{Name: f.Repo}
		}
		p.Findings = append(p.Findings, findingRow{f, f.Finding, sbomPackageURL(cfg, f.SBOM.Coordinates.Name)})
	}
	if page.Next != 0 {
		p.NextURL = findingsURL(VulnerabilitiesPath, fq, page.Next)
	}
	if fq.Offset > 0 {
		p.FirstURL = findingsURL(VulnerabilitiesPath, fq, 0)
	}
	v.Page = p
	h.render(w, r, status, "vulnerabilities.html", v)
}

func (h *Handler) requestRescan(w http.ResponseWriter, r *http.Request, id session.Identity) {
	_, err := h.svc.RequestRescan(r.Context(), id)
	v := view{Title: "Vulnerabilities", Nav: "vulnerabilities", ID: id}
	switch {
	case errors.Is(err, admin.ErrRescanPending):
		h.vulnerabilitiesPage(w, r, http.StatusConflict, v, "A full scan is already pending. Wait for it to finish; this page shows when it has.")
	case errors.Is(err, admin.ErrScanDisabled):
		h.notEnabled(w, r, id, "Vulnerability scanning")
	case err != nil:
		h.fail(w, r, id, err)
	default:
		http.Redirect(w, r, VulnerabilitiesPath+"?done=rescan", http.StatusSeeOther)
	}
}
