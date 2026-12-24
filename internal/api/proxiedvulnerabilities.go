package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/osv"
	"github.com/stowhouse/stowhouse/internal/session"
)

// maxAdvisedVersions is how many cached versions of packages with an OSV
// record one page of ProxiedVulnerabilities examines at most: most are not
// covered by any, and a page must not match a whole cache to fill itself.
const maxAdvisedVersions = 1000

// ProxiedFinding is a known vulnerability of a cached version.
type ProxiedFinding struct {
	meta.ScanFinding
	// Undetermined means that the records do not say whether the version is
	// affected: one of them could not be evaluated.
	Undetermined bool
	Exploit      Exploit
	Gate         Gate
	// Waiver is the waiver under which the finding is accepted, or nil.
	Waiver *Waiver
}

// ProxiedVersion is a version a proxy repository has cached, with its
// known vulnerabilities, most severe first.
type ProxiedVersion struct {
	meta.CachedVersion
	Findings []ProxiedFinding
}

// ProxiedVulnerabilityPage is one page of cached versions with known
// vulnerabilities, by repository, package and version.
type ProxiedVulnerabilityPage struct {
	// Enabled is whether this server keeps OSV's vulnerability records
	// (osv.enabled and osv.vulnerabilities); without them nothing is known.
	Enabled bool
	// Feeds are the sync states of those records, in configuration order,
	// without their last error.
	Feeds    []meta.FeedState
	Versions []ProxiedVersion
	// Next is the Offset of the next page, or 0 on the last page. A page
	// may hold fewer versions than asked for, even none, and still have a
	// next one: it ends when it has examined maxAdvisedVersions.
	Next int
}

// ProxiedVulnerabilities returns a page of the versions the proxy
// repositories id may read have cached that OSV's vulnerability records
// cover (ADR 0072), judged now by the versions' own coordinates; what they
// depend on is not looked at. Each finding has its gate status. The filters
// of q select findings, and a version without a selected one is left out;
// q.Offset counts the versions examined, so only a page's Next is a
// meaningful one.
func (s *Service) ProxiedVulnerabilities(ctx context.Context, id session.Identity, q FindingQuery) (ProxiedVulnerabilityPage, error) {
	page, _, err := s.proxiedVulnerabilities(ctx, id, q, nil)
	return page, err
}

// ExportProxiedVulnerabilities passes every version q selects to page, as
// ProxiedVulnerabilities lists them, in slices of bounded length, which may
// be empty. q's Offset and Limit are not used.
func (s *Service) ExportProxiedVulnerabilities(ctx context.Context, id session.Identity, q FindingQuery, page func([]ProxiedVersion) error) error {
	if !s.cfg.OSV.Enabled || !s.cfg.OSV.Vulnerabilities {
		// A file has nowhere to say so, and would read as "nothing found".
		return &InvalidError{Field: "format", Msg: "there is nothing to export: this server keeps no vulnerability records (osv.vulnerabilities)"}
	}
	q.Offset, q.Limit = 0, MaxPageLimit
	for after := (*meta.CachedVersion)(nil); ; {
		p, last, err := s.proxiedVulnerabilities(ctx, id, q, after)
		if err != nil {
			return err
		}
		if err := page(p.Versions); err != nil || p.Next == 0 {
			return err
		}
		after = last
	}
}

// proxiedVulnerabilities is ProxiedVulnerabilities for the versions after
// after, when it is set. It also returns the last version examined, unless
// the page is the last.
func (s *Service) proxiedVulnerabilities(ctx context.Context, id session.Identity, q FindingQuery, after *meta.CachedVersion) (ProxiedVulnerabilityPage, *meta.CachedVersion, error) {
	page, last, err := s.advisedVersions(ctx, id, q, after)
	if err != nil {
		return page, nil, err
	}
	return page, last, s.gateProxied(ctx, id, page.Versions)
}

// advisedVersions is proxiedVulnerabilities with nothing known of the
// findings but what the records say.
func (s *Service) advisedVersions(ctx context.Context, id session.Identity, q FindingQuery, after *meta.CachedVersion) (ProxiedVulnerabilityPage, *meta.CachedVersion, error) {
	page := ProxiedVulnerabilityPage{Enabled: s.cfg.OSV.Enabled && s.cfg.OSV.Vulnerabilities, Feeds: []meta.FeedState{}, Versions: []ProxiedVersion{}}
	limit, err := pageLimit(q.Limit)
	if err != nil {
		return page, nil, err
	}
	if err := authorizeSome(id); err != nil {
		return page, nil, err
	}
	if err := checkFindingQuery(q, meta.MaxCachedVersionOffset); err != nil {
		return page, nil, err
	}
	repos, err := s.advisedRepositories(ctx, id, q.Repo)
	if err != nil || !page.Enabled {
		return page, nil, err
	}
	if page.Feeds, err = s.vulnerabilityFeeds(ctx); err != nil {
		return page, nil, err
	}
	for i := range page.Feeds {
		// It may name internal hosts, and not every reader is told those.
		page.Feeds[i].LastError = ""
	}
	candidates, err := s.store.ListAdvisedCachedVersions(ctx, meta.AdvisedVersionFilter{Repos: repos, Package: q.Package, Version: q.Version, Advisory: q.Advisory,
		Severity: q.Severity, After: after, Offset: q.Offset, Limit: maxAdvisedVersions + 1})
	if err != nil {
		return page, nil, fmt.Errorf("api: proxied vulnerabilities: %w", err)
	}
	ecosystems := map[string]string{}
	for _, r := range repos {
		ecosystems[r.Name] = r.OSVEcosystem
	}
	// Candidates come by package, so its records are read once and dropped.
	var adv *osv.Advisories
	var of struct{ eco, name string }
	var last *meta.CachedVersion
	for i, v := range candidates {
		if i == maxAdvisedVersions || len(page.Versions) == limit {
			page.Next, last = q.Offset+i, &candidates[i-1]
			break
		}
		eco := ecosystems[v.Repo]
		if name := osv.NormalizeName(eco, v.Coordinates.Name); adv == nil || of.eco != eco || of.name != name {
			recs, err := s.store.VulnerabilitiesFor(ctx, eco, name)
			if err != nil {
				return page, nil, fmt.Errorf("api: proxied vulnerabilities: %w", err)
			}
			adv, of.eco, of.name = osv.NewAdvisories(eco, name, recs), eco, name
		}
		if found := selectFindings(adv.Match(v.Coordinates.Version), q); len(found) > 0 {
			page.Versions = append(page.Versions, ProxiedVersion{CachedVersion: v, Findings: found})
		}
	}
	return page, last, nil
}

// checkFindingQuery checks the filters of q and that its Offset is at most
// maxOffset.
func checkFindingQuery(q FindingQuery, maxOffset int) error {
	switch {
	case q.Offset < 0:
		return &InvalidError{Field: "offset", Msg: "must not be negative"}
	case q.Offset > maxOffset:
		return &InvalidError{Field: "offset", Msg: fmt.Sprintf("must be at most %d; narrow the filters to read further", maxOffset)}
	}
	if err := oneOf("severity", q.Severity, meta.Severities); err != nil {
		return err
	}
	for field, v := range map[string]string{"package": q.Package, "version": q.Version, "advisory": q.Advisory} {
		if len(v) > meta.MaxScanStringBytes {
			return &InvalidError{Field: field, Msg: fmt.Sprintf("must be at most %d bytes", meta.MaxScanStringBytes)}
		}
	}
	return nil
}

// advisedRepositories returns the proxy repositories id may read of the
// formats OSV covers, repo alone when it is set.
func (s *Service) advisedRepositories(ctx context.Context, id session.Identity, repo string) ([]meta.AdvisedRepo, error) {
	readable, byName, err := s.sbomRepositories(ctx, id, repo)
	if err != nil {
		return nil, err
	}
	var out []meta.AdvisedRepo
	for _, r := range readable {
		c := byName[r.Name].Config
		if eco := c.OSVEcosystem(); c.Type == config.TypeProxy && eco != "" {
			out = append(out, meta.AdvisedRepo{Name: r.Name, OSVEcosystem: eco})
		}
	}
	if repo != "" && len(out) == 0 {
		// Not an empty answer, which would read as "nothing found".
		return nil, &InvalidError{Field: "repo", Msg: fmt.Sprintf("%q is not a proxy repository of a format OSV has records for", repo)}
	}
	return out, nil
}

// VulnerabilityFeeds is Feeds for the vulnerability records; empty without
// osv.vulnerabilities.
func (s *Service) VulnerabilityFeeds(ctx context.Context, id session.Identity) ([]meta.FeedState, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return nil, err
	}
	if !s.cfg.OSV.Enabled || !s.cfg.OSV.Vulnerabilities {
		return []meta.FeedState{}, nil
	}
	return s.vulnerabilityFeeds(ctx)
}

func (s *Service) vulnerabilityFeeds(ctx context.Context) ([]meta.FeedState, error) {
	out := make([]meta.FeedState, 0, len(s.cfg.OSV.Ecosystems))
	for _, eco := range s.cfg.OSV.Ecosystems {
		st, err := s.store.GetVulnerabilityFeed(ctx, eco)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			st = meta.FeedState{Ecosystem: eco}
		case err != nil:
			return nil, fmt.Errorf("api: vulnerability feed state %s: %w", eco, err)
		}
		out = append(out, st)
	}
	return out, nil
}

// selectFindings returns the findings of m that q's filters select, most
// severe first.
func selectFindings(m osv.Match, q FindingQuery) []ProxiedFinding {
	var out []ProxiedFinding
	add := func(fs []meta.ScanFinding, undetermined bool) {
		for _, f := range fs {
			if q.Severity != "" && f.Severity != q.Severity || q.Fixable && !f.Fixable() || q.Advisory != "" && !names(f, q.Advisory) {
				continue
			}
			out = append(out, ProxiedFinding{ScanFinding: f, Undetermined: undetermined})
		}
	}
	add(m.Findings, false)
	add(m.Undetermined, true)
	slices.SortStableFunc(out, func(a, b ProxiedFinding) int { return meta.SeverityRank(b.Severity) - meta.SeverityRank(a.Severity) })
	return out
}

// names reports whether advisory is f's ID or an alias, ignoring case.
func names(f meta.ScanFinding, advisory string) bool {
	return strings.EqualFold(f.ID, advisory) || slices.ContainsFunc(f.Aliases, func(a string) bool { return strings.EqualFold(a, advisory) })
}

// gateProxied sets what is known about the exploitation, the gate status and
// the waiver, as id may see it, of every finding of versions.
func (s *Service) gateProxied(ctx context.Context, id session.Identity, versions []ProxiedVersion) error {
	if len(versions) == 0 {
		return nil
	}
	var fs []meta.ScanFinding
	for _, v := range versions {
		for _, f := range v.Findings {
			fs = append(fs, f.ScanFinding)
		}
	}
	x, err := s.loadExploits(ctx, fs)
	if err != nil {
		return err
	}
	gates, err := s.ruleGates(ctx, config.RuleOSVVulnerability)
	if err != nil {
		return err
	}
	waivers, err := s.liveWaivers(ctx)
	if err != nil {
		return err
	}
	var latest map[repoVersion]*meta.AuditEvent
	if len(gates) > 0 {
		of := make([]repoVersion, len(versions))
		for i, v := range versions {
			of[i] = repoVersion{v.Repo, v.Coordinates}
		}
		if latest, err = s.latestDecisions(ctx, of); err != nil {
			return err
		}
	}
	for _, v := range versions {
		ws := waivers.of(repoVersion{v.Repo, v.Coordinates})
		for i := range v.Findings {
			f := &v.Findings[i]
			f.Exploit = exploitOf(x, f.ScanFinding)
			f.Gate = gateOf(latest[repoVersion{v.Repo, v.Coordinates}], gates, f.ScanFinding, x, ws)
			f.Waiver = waiverOf(id, ws, f.ScanFinding, x)
		}
	}
	return nil
}

// proxiedFindingJSON is one known vulnerability of a cached version.
type proxiedFindingJSON struct {
	ID            string   `json:"id"`
	Aliases       []string `json:"aliases"`
	Severity      string   `json:"severity"`
	FixedVersions []string `json:"fixed_versions"`
	Undetermined  bool     `json:"undetermined,omitempty"`
	riskJSON
	Gate   gateJSON    `json:"gate"`
	Waiver *waiverJSON `json:"waiver,omitempty"`
}

// proxiedVersionJSON is one cached version with known vulnerabilities.
type proxiedVersionJSON struct {
	Repository string               `json:"repository"`
	Format     string               `json:"format"`
	Package    string               `json:"package"`
	Version    string               `json:"version"`
	CachedAt   time.Time            `json:"cached_at"`
	Findings   []proxiedFindingJSON `json:"findings"`
}

// vulnerabilityFeedJSON is how current an ecosystem's records are.
type vulnerabilityFeedJSON struct {
	Ecosystem string     `json:"ecosystem"`
	Records   int        `json:"records"`
	SyncedAt  *time.Time `json:"synced_at,omitempty"`
}

// proxiedPageJSON is one page of the listing.
type proxiedPageJSON struct {
	Enabled    bool                    `json:"enabled"`
	Feeds      []vulnerabilityFeedJSON `json:"feeds"`
	Versions   []proxiedVersionJSON    `json:"versions"`
	NextOffset int                     `json:"next_offset,omitempty"`
}

func toGateJSON(g Gate) gateJSON {
	j := gateJSON{Status: g.Status, Rule: g.Rule}
	if !g.DecidedAt.IsZero() {
		at := g.DecidedAt
		j.DecidedAt = &at
	}
	return j
}

// listProxiedVulnerabilities answers GET /api/v1/vulnerabilities/proxied.
func (h *Handler) listProxiedVulnerabilities(w http.ResponseWriter, r *http.Request, id session.Identity) {
	fq, err := findingQuery(r.URL.Query(), MaxPageLimit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if asCSV, err := csvFormat(r.URL.Query(), "limit", "offset"); err != nil {
		h.fail(w, r, err)
		return
	} else if asCSV {
		h.exportProxied(w, r, id, fq)
		return
	}
	page, err := h.svc.ProxiedVulnerabilities(r.Context(), id, fq)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := proxiedPageJSON{Enabled: page.Enabled, Feeds: make([]vulnerabilityFeedJSON, len(page.Feeds)),
		Versions: make([]proxiedVersionJSON, len(page.Versions)), NextOffset: page.Next}
	for i, f := range page.Feeds {
		out.Feeds[i] = vulnerabilityFeedJSON{Ecosystem: f.Ecosystem, Records: f.Records}
		if !f.LastSuccess.IsZero() {
			at := f.LastSuccess
			out.Feeds[i].SyncedAt = &at
		}
	}
	for i, v := range page.Versions {
		j := proxiedVersionJSON{Repository: v.Repo, Format: v.Coordinates.Ecosystem, Package: v.Coordinates.Name, Version: v.Coordinates.Version,
			CachedAt: v.CachedAt, Findings: make([]proxiedFindingJSON, len(v.Findings))}
		for k, f := range v.Findings {
			j.Findings[k] = proxiedFindingJSON{ID: f.ID, Aliases: emptyIfNil(f.Aliases), Severity: f.Severity, FixedVersions: emptyIfNil(f.FixedVersions),
				Undetermined: f.Undetermined, riskJSON: toRiskJSON(f.ScanFinding, f.Exploit), Gate: toGateJSON(f.Gate), Waiver: toWaiverJSON(f.Waiver)}
		}
		out.Versions[i] = j
	}
	writeJSON(w, http.StatusOK, out)
}

// proxiedCSVHeader are the columns of an export of the proxied findings:
// a row is one vulnerability of one version.
var proxiedCSVHeader = slices.Concat([]string{"repository", "format", "package", "version", "cached_at", "id", "aliases", "severity", "fixed_versions",
	"undetermined", "gate", "gate_rule", "gate_decided_at"}, riskCSVHeader, waiverCSVHeader)

// exportProxied answers GET /api/v1/vulnerabilities/proxied?format=csv.
func (h *Handler) exportProxied(w http.ResponseWriter, r *http.Request, id session.Identity, q FindingQuery) {
	h.exportCSV(w, r, h.reportCSV("proxied-vulnerabilities", proxiedCSVHeader), func(page func([][]string) error) error {
		return h.svc.ExportProxiedVulnerabilities(r.Context(), id, q, func(versions []ProxiedVersion) error {
			var rows [][]string
			for _, v := range versions {
				c := v.Coordinates
				for _, f := range v.Findings {
					rows = append(rows, slices.Concat([]string{csvText(v.Repo), csvText(c.Ecosystem), csvText(c.Name), csvText(c.Version), csvTime(v.CachedAt),
						csvText(f.ID), csvList(f.Aliases), csvText(f.Severity), csvList(f.FixedVersions), strconv.FormatBool(f.Undetermined),
						f.Gate.Status, csvText(f.Gate.Rule), csvTime(f.Gate.DecidedAt)}, riskCSVRow(f.ScanFinding, f.Exploit), waiverCSVRow(f.Waiver)))
				}
			}
			return page(rows)
		})
	})
}

// emptyIfNil returns s, or an empty list for nil, which JSON writes as null.
func emptyIfNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
