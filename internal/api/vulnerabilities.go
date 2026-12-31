package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/scan"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Gate statuses of a finding (ADR 0055).
const (
	// GateBlocked: the repository's latest decision on the finding's
	// version is a refusal by a vulnerability rule, and that rule, as it
	// is configured now, refuses this finding.
	GateBlocked = "blocked"
	// GateOpen: no such refusal is on record. A rule may still refuse the
	// version the next time it is asked for: decisions are made when a
	// version is requested, published or promoted, not when it is scanned.
	GateOpen = "open"
)

const (
	// BlockedPromotionsWindow is how far back the summary counts the
	// promotions a vulnerability rule refused.
	BlockedPromotionsWindow = 30 * 24 * time.Hour
	// DefaultSARIFResults is how many results one SARIF export holds when
	// the request names no limit.
	DefaultSARIFResults = 5000
	// MaxSARIFResults is the most one SARIF export holds; a larger set is
	// read in pages with offset.
	MaxSARIFResults = 25000
)

// FindingQuery selects findings across repositories (ADR 0055).
type FindingQuery struct {
	// Repo, when set, lists only that repository; a group lists its
	// members.
	Repo string
	// Severity, when set, is one of meta.Severities.
	Severity string
	// Package, when set, is the name of a stored package, exactly.
	Package string
	// Version, when set, is a version as it is stored, exactly.
	Version string
	// Advisory, when set, is an advisory identifier or alias, in any case.
	Advisory string
	// Fixable lists only findings with a fixed version.
	Fixable bool
	// Kind, when set, is one of FindingKinds: only vulnerabilities, or
	// only the secrets content inspection found (ADR 0140).
	Kind string
	// Offset skips that many findings; Limit is the page size, 0 meaning
	// DefaultPageLimit.
	Offset, Limit int
}

// The kinds a findings listing can be narrowed to.
const (
	FindingKindVulnerability = "vulnerability"
	FindingKindSecret        = meta.FindingKindSecret
)

// FindingKinds are the values of FindingQuery.Kind.
var FindingKinds = []string{FindingKindVulnerability, FindingKindSecret}

// Gate is what the repository's vulnerability rules make of a finding.
type Gate struct {
	// Status is GateBlocked or GateOpen.
	Status string
	// Rule is the refusing rule; "" when open.
	Rule string
	// DecidedAt is when the refusal was recorded; zero unless blocked.
	DecidedAt time.Time
}

// Finding is one finding of the listing.
type Finding struct {
	meta.RepositoryFinding
	Exploit Exploit
	Gate    Gate
	// Waiver is the waiver under which the finding is accepted, or nil.
	Waiver *Waiver
	// VEX is what a VEX document that counts says about it, or nil.
	VEX *FindingVEX
}

// FindingPage is one page of findings, most severe first.
type FindingPage struct {
	// ScanEnabled is whether this server scans; without it there are no
	// findings to list. Scanners are the configured scanners' names.
	ScanEnabled bool
	Scanners    []string
	// SecretsEnabled is whether this server looks for secrets in what it
	// stores (inspect.enabled and inspect.secrets); their findings are
	// listed with the scanners', by the scanner config.ScannerSecrets.
	SecretsEnabled bool
	Findings       []Finding
	// Next is the Offset of the next page, or 0 on the last page.
	Next int
}

// VulnerabilitySummary adds up the findings of the repositories a caller
// may read.
type VulnerabilitySummary struct {
	ScanEnabled bool
	Scanners    []string
	meta.FindingSummary
	// SecretsEnabled is FindingPage's, and Secrets how many secrets
	// content inspection has found in what the repositories hold. They
	// are not among the counts by severity.
	SecretsEnabled bool
	Secrets        int64
	// BlockedPromotions is how many promotions a vulnerability or
	// osv-vulnerability rule refused into those repositories since BlockedSince.
	BlockedPromotions int64
	BlockedSince      time.Time
	// Rescan is the latest request for a full rescan.
	Rescan meta.Rescan
}

// scanners returns the configured scanners' names; none without scanning.
func (s *Service) scanners() []string {
	if !s.cfg.Scan.Enabled {
		return []string{}
	}
	names := make([]string, len(s.cfg.Scan.Scanners))
	for i, sc := range s.cfg.Scan.Scanners {
		names[i] = sc.Name
	}
	return names
}

// secretsEnabled reports whether content inspection looks for secrets.
func (s *Service) secretsEnabled() bool { return s.cfg.Inspect.Enabled && s.cfg.Inspect.Secrets }

// findingScanners returns the scanners whose findings a listing of kind
// (one of FindingKinds, or "" for both) reads: the configured scanners
// for vulnerabilities, and content inspection's for secrets.
func (s *Service) findingScanners(kind string) []string {
	var names []string
	if kind != FindingKindSecret {
		names = s.scanners()
	}
	if kind != FindingKindVulnerability && s.secretsEnabled() {
		names = append(names, config.ScannerSecrets)
	}
	if names == nil {
		names = []string{}
	}
	return names
}

// Vulnerabilities returns a page of the findings of the latest successful
// scans by the configured scanners, of the SBOMs that describe bytes the
// repositories id may read hold, most severe first, each with its gate
// status. A finding in an SBOM whose bytes several repositories hold is
// listed once for each.
func (s *Service) Vulnerabilities(ctx context.Context, id session.Identity, q FindingQuery) (FindingPage, error) {
	limit, err := pageLimit(q.Limit)
	if err != nil {
		return FindingPage{}, err
	}
	rows, next, err := s.findings(ctx, id, q, limit, nil)
	if err != nil {
		return FindingPage{}, err
	}
	page := FindingPage{ScanEnabled: s.cfg.Scan.Enabled, Scanners: s.scanners(), SecretsEnabled: s.secretsEnabled(), Next: next}
	if page.Findings, err = s.judged(ctx, id, rows); err != nil {
		return FindingPage{}, err
	}
	return page, nil
}

// ExportVulnerabilities passes every finding q selects to page, as
// Vulnerabilities lists them, in slices of bounded length. q's Offset and
// Limit are not used. It holds no transaction open: findings of a scan
// that is replaced meanwhile may be missing from the rest, or be there
// twice when they changed severity.
func (s *Service) ExportVulnerabilities(ctx context.Context, id session.Identity, q FindingQuery, page func([]Finding) error) error {
	if !s.cfg.Scan.Enabled && !s.secretsEnabled() {
		// A file has nowhere to say so, and would read as "nothing found".
		return &InvalidError{Field: "format", Msg: "there are no findings to export: scanning is off (scan.enabled)"}
	}
	q.Offset = 0
	for after := (*meta.RepositoryFindingCursor)(nil); ; {
		rows, next, err := s.findings(ctx, id, q, reportExportPage, after)
		if err != nil {
			return err
		}
		out, err := s.judged(ctx, id, rows)
		if err != nil {
			return err
		}
		if err := page(out); err != nil || next == 0 {
			return err
		}
		after = rows[len(rows)-1].Cursor()
	}
}

// findings reads one page of at most limit findings, those after after
// when it is set, and the next offset.
func (s *Service) findings(ctx context.Context, id session.Identity, q FindingQuery, limit int, after *meta.RepositoryFindingCursor) ([]meta.RepositoryFinding, int, error) {
	if err := authorizeSome(id); err != nil {
		return nil, 0, err
	}
	if err := checkFindingQuery(q, meta.MaxFindingOffset); err != nil {
		return nil, 0, err
	}
	if err := oneOf("kind", q.Kind, FindingKinds); err != nil {
		return nil, 0, err
	}
	repos, _, err := s.sbomRepositories(ctx, id, q.Repo)
	if err != nil {
		return nil, 0, err
	}
	rows, err := s.store.ListRepositoryFindings(ctx, meta.RepositoryFindingFilter{Repos: repos, Scanners: s.findingScanners(q.Kind), Severity: q.Severity,
		Package: q.Package, Version: q.Version, Advisory: q.Advisory, Fixable: q.Fixable, After: after, Offset: q.Offset, Limit: limit + 1})
	if err != nil {
		return nil, 0, fmt.Errorf("api: vulnerabilities: %w", err)
	}
	next := 0
	if len(rows) > limit {
		rows, next = rows[:limit], q.Offset+limit
	}
	return rows, next, nil
}

// ruleGate is the gate of a rule.
type ruleGate struct {
	policy.VulnerabilityGate
	rule config.Rule
}

// judges reports whether the rule, as it is configured now, judges a
// download of c. An official image's short name counts on every proxy: this
// is asked of a version the rule has refused.
func (g ruleGate) judges(c coord.Coordinates) bool {
	return g.rule.JudgesAt(config.RuleStageDownload) && policy.RuleCovers(g.rule, true, c.Ecosystem, c.Name)
}

// ruleGates returns the gate of every rule of type ruleType, one of the
// two that judge vulnerabilities, by the rule's name.
func (s *Service) ruleGates(ctx context.Context, ruleType string) (map[string]ruleGate, error) {
	rules, err := s.admin.ListRuleConfigs(ctx)
	if err != nil {
		return nil, fmt.Errorf("api: vulnerabilities: %w", err)
	}
	gates := map[string]ruleGate{}
	for _, r := range rules {
		if _, seen := gates[r.Name]; seen || r.Config.Type != ruleType {
			continue
		}
		var g policy.VulnerabilityGate
		var err error
		switch p := r.Config.Params.(type) {
		case *config.VulnerabilityParams:
			g, err = scan.NewGate(p)
		case *config.OSVVulnerabilityParams:
			g, err = policy.NewOSVVulnerabilityGate(p)
		default:
			continue
		}
		if err != nil {
			// A stored rule that no longer validates refuses nothing.
			continue
		}
		gates[r.Name] = ruleGate{g, r.Config}
	}
	return gates, nil
}

// repoVersion is one version in one repository.
type repoVersion struct {
	repo string
	c    coord.Coordinates
}

// latestDecisions returns the latest decision event of each of versions
// that has one among its package's most recent ones in the repository.
// They come from the decision log, as the versions view reads them.
func (s *Service) latestDecisions(ctx context.Context, versions []repoVersion) (map[repoVersion]*meta.AuditEvent, error) {
	type pkg struct{ repo, name string }
	latest := map[repoVersion]*meta.AuditEvent{}
	read := map[pkg]bool{}
	for _, v := range versions {
		k := pkg{v.repo, v.c.Name}
		if read[k] {
			continue
		}
		read[k] = true
		events, err := s.store.ListAudit(ctx, meta.AuditFilter{Repo: k.repo, Name: k.name, Action: meta.ActionDecision, Newest: true, Limit: recentDecisions})
		if err != nil {
			return nil, fmt.Errorf("api: decisions on %q in %q: %w", k.name, k.repo, err)
		}
		for i := range events {
			e := &events[i]
			v := repoVersion{k.repo, e.Coordinates}
			if latest[v] == nil { // newest first: the first seen is the latest
				latest[v] = e
			}
		}
	}
	return latest, nil
}

// exploitFeedTTL is how long the listings reuse the state of an exploit feed
// they read, as the rules do.
const exploitFeedTTL = policy.DefaultFeedStateTTL

// Exploit is what the exploit feeds this server syncs say about a finding.
type Exploit struct {
	// Known is whether CISA's catalog lists its CVE, and KnownSince the day
	// it was added; zero when the catalog does not say.
	Known      bool
	KnownSince time.Time
	// EPSS is the EPSS score of its CVE, and HasEPSS whether there is one.
	EPSS    float64
	HasEPSS bool
}

func exploitOf(x policy.Exploits, f meta.ScanFinding) Exploit {
	var e Exploit
	ids := f.Identifiers()
	e.KnownSince, e.Known = x.Listed(ids)
	e.EPSS, e.HasEPSS = x.Score(ids)
	return e
}

// loadExploits returns what the exploit feeds this server syncs say about
// fs, whichever conditions the rules have.
func (s *Service) loadExploits(ctx context.Context, fs []meta.ScanFinding) (policy.Exploits, error) {
	c := config.VulnerabilityConditions{MaxSeverity: config.SeverityNone, KEV: s.cfg.ExploitFeeds.KEV.Enabled}
	if s.cfg.ExploitFeeds.EPSS.Enabled {
		score := 0.5 // Any will do: only what the feed says is read.
		c.EPSSAbove = &score
	}
	g, err := policy.NewVulnerabilityGate(c)
	if err != nil {
		return policy.Exploits{}, fmt.Errorf("api: exploits: %w", err)
	}
	x, err := s.exploits.Load(ctx, g, fs)
	if err != nil {
		return policy.Exploits{}, fmt.Errorf("api: exploits: %w", err)
	}
	return x, nil
}

// gateOf returns the gate status of a finding on a version whose latest
// decision is e, nil for none (see the Gate constants), and which the waivers
// ws cover.
func gateOf(e *meta.AuditEvent, gates map[string]ruleGate, f meta.ScanFinding, x policy.Exploits, ws policy.Waivers) Gate {
	if e != nil && e.Decision == string(policy.Deny) && !e.DryRun {
		if g, ok := gates[e.Rule]; ok && g.judges(e.Coordinates) && g.Judge(f, x, ws, time.Now()).Refused {
			return Gate{Status: GateBlocked, Rule: e.Rule, DecidedAt: e.Time}
		}
	}
	return Gate{Status: GateOpen}
}

// judged returns rows, each with what is known about its exploitation, its
// gate status (see the Gate constants) and its waiver, as id may see it.
func (s *Service) judged(ctx context.Context, id session.Identity, rows []meta.RepositoryFinding) ([]Finding, error) {
	out := make([]Finding, len(rows))
	if len(rows) == 0 {
		return out, nil
	}
	fs := make([]meta.ScanFinding, len(rows))
	for i, r := range rows {
		fs[i] = r.Finding
	}
	x, err := s.loadExploits(ctx, fs)
	if err != nil {
		return nil, err
	}
	gates, err := s.ruleGates(ctx, config.RuleVulnerability)
	if err != nil {
		return nil, err
	}
	waivers, err := s.liveWaivers(ctx)
	if err != nil {
		return nil, err
	}
	trust, err := s.vexTrust(ctx)
	if err != nil {
		return nil, err
	}
	var latest map[repoVersion]*meta.AuditEvent
	if len(gates) > 0 {
		versions := make([]repoVersion, len(rows))
		for i, r := range rows {
			versions[i] = repoVersion{r.Repo, r.SBOM.Coordinates}
		}
		if latest, err = s.latestDecisions(ctx, versions); err != nil {
			return nil, err
		}
	}
	for i, r := range rows {
		v := repoVersion{r.Repo, r.SBOM.Coordinates}
		ws := waivers.of(v)
		docs, err := trust.of(ctx, v)
		if err != nil {
			return nil, err
		}
		out[i] = Finding{RepositoryFinding: r, Exploit: exploitOf(x, r.Finding),
			Gate: gateOf(latest[v], gates, r.Finding, x, ws), Waiver: waiverOf(id, ws, r.Finding, x), VEX: findingVEX(id, docs, r)}
		if g := &out[i].Gate; g.Status == GateBlocked && (r.Finding.Kind == meta.FindingKindSecret || trust.clearedFor(g.Rule, docs, r)) {
			// No rule judges a secret (ADR 0140): the vulnerability rule
			// reads the configured scanners' results only.
			*g = Gate{Status: GateOpen}
		}
	}
	return out, nil
}

// VulnerabilitySummary adds up the findings of the repositories id may
// read (repo alone when it is set; a group: its members): counts by
// severity, the repositories affected, how many SBOMs every configured
// scanner has scanned, and the promotions a vulnerability or
// osv-vulnerability rule refused in the last BlockedPromotionsWindow.
func (s *Service) VulnerabilitySummary(ctx context.Context, id session.Identity, repo string) (VulnerabilitySummary, error) {
	if err := authorizeSome(id); err != nil {
		return VulnerabilitySummary{}, err
	}
	repos, _, err := s.sbomRepositories(ctx, id, repo)
	if err != nil {
		return VulnerabilitySummary{}, err
	}
	out := VulnerabilitySummary{ScanEnabled: s.cfg.Scan.Enabled, Scanners: s.scanners(), BlockedSince: time.Now().UTC().Add(-BlockedPromotionsWindow)}
	if out.FindingSummary, err = s.store.SummarizeFindings(ctx, repos, out.Scanners); err != nil {
		return VulnerabilitySummary{}, fmt.Errorf("api: vulnerability summary: %w", err)
	}
	if out.SecretsEnabled = s.secretsEnabled(); out.SecretsEnabled {
		secrets, err := s.store.SummarizeFindings(ctx, repos, []string{config.ScannerSecrets})
		if err != nil {
			return VulnerabilitySummary{}, fmt.Errorf("api: vulnerability summary: %w", err)
		}
		out.Secrets = secrets.Findings()
	}
	var rules []string
	for _, t := range []string{config.RuleVulnerability, config.RuleOSVVulnerability} {
		gates, err := s.ruleGates(ctx, t)
		if err != nil {
			return VulnerabilitySummary{}, err
		}
		for name := range gates {
			rules = append(rules, name)
		}
	}
	slices.Sort(rules)
	names := make([]string, len(repos))
	for i, r := range repos {
		names[i] = r.Name
	}
	if out.BlockedPromotions, err = s.store.CountPromoteRefusals(ctx, names, rules, out.BlockedSince); err != nil {
		return VulnerabilitySummary{}, fmt.Errorf("api: vulnerability summary: %w", err)
	}
	if s.admin.ScanEnabled() {
		if out.Rescan, err = s.admin.RescanState(ctx); err != nil {
			return VulnerabilitySummary{}, err
		}
		if Limited(id) {
			out.Rescan.RequestedBy = ""
		}
	}
	return out, nil
}

// RequestRescan asks for a full rescan of every stored SBOM (ADR 0055).
func (s *Service) RequestRescan(ctx context.Context, id session.Identity) (meta.Rescan, error) {
	if err := Authorize(id, ActionScan); err != nil {
		return meta.Rescan{}, err
	}
	return s.admin.RequestRescan(ctx, id.Principal)
}

// CanRescan reports whether id may ask for a full rescan on this server,
// for a front end deciding whether to show the control.
func (s *Service) CanRescan(id session.Identity) bool {
	return s.admin.ScanEnabled() && Authorize(id, ActionScan) == nil
}

// gateJSON is a finding's gate status.
type gateJSON struct {
	Status    string     `json:"status"`
	Rule      string     `json:"rule,omitempty"`
	DecidedAt *time.Time `json:"decided_at,omitempty"`
}

// findingComponentJSON is the component a finding affects.
type findingComponentJSON struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl,omitempty"`
}

// findingJSON is one finding of the listing.
type findingJSON struct {
	Repository     string               `json:"repository"`
	Format         string               `json:"format"`
	Package        string               `json:"package"`
	Version        string               `json:"version"`
	File           string               `json:"file,omitempty"`
	ArtifactDigest string               `json:"artifact_digest"`
	SBOMID         int64                `json:"sbom_id"`
	Scanner        string               `json:"scanner"`
	ScannerVersion string               `json:"scanner_version,omitempty"`
	DBVersion      string               `json:"db_version,omitempty"`
	ScannedAt      time.Time            `json:"scanned_at"`
	ID             string               `json:"id"`
	Aliases        []string             `json:"aliases"`
	Severity       string               `json:"severity"`
	Component      findingComponentJSON `json:"component"`
	FixedVersions  []string             `json:"fixed_versions"`
	DetectedAt     time.Time            `json:"detected_at"`
	// Kind is "secret" for a secret content inspection found, and absent
	// for a vulnerability. A secret's id is "secret:" and the rule, its
	// component the file; layer, line and excerpt say where it is. The
	// excerpt never holds the secret.
	Kind    string `json:"kind,omitempty"`
	Layer   string `json:"layer,omitempty"`
	Line    int    `json:"line,omitempty"`
	Excerpt string `json:"excerpt,omitempty"`
	riskJSON
	Gate   gateJSON    `json:"gate"`
	Waiver *waiverJSON `json:"waiver,omitempty"`
	VEX    *vexJSON    `json:"vex,omitempty"`
}

// riskJSON is what a finding is judged by besides its severity (ADR 0099).
type riskJSON struct {
	CVSS       *meta.CVSS `json:"cvss,omitempty"`
	KEV        *kevJSON   `json:"kev,omitempty"`
	EPSS       *float64   `json:"epss,omitempty"`
	KnownSince *time.Time `json:"known_since,omitempty"`
}

// kevJSON is a CVE's entry in the catalog of known exploited
// vulnerabilities; Added is a date.
type kevJSON struct {
	Added string `json:"added,omitempty"`
}

func toRiskJSON(f meta.ScanFinding, e Exploit) riskJSON {
	j := riskJSON{CVSS: f.CVSS}
	if e.Known {
		j.KEV = &kevJSON{Added: csvDate(e.KnownSince)}
	}
	if e.HasEPSS {
		j.EPSS = &e.EPSS
	}
	if !f.KnownSince.IsZero() {
		j.KnownSince = &f.KnownSince
	}
	return j
}

// riskCSVHeader are the columns of riskJSON in an export, after all others.
var riskCSVHeader = []string{"cvss", "cvss_version", "kev", "kev_added", "epss", "known_since"}

func riskCSVRow(f meta.ScanFinding, e Exploit) []string {
	var score, version, epss string
	if f.CVSS != nil {
		score, version = strconv.FormatFloat(f.CVSS.Score, 'f', 1, 64), f.CVSS.Version
	}
	if e.HasEPSS {
		epss = strconv.FormatFloat(e.EPSS, 'f', -1, 64)
	}
	return []string{score, version, strconv.FormatBool(e.Known), csvDate(e.KnownSince), epss, csvTime(f.KnownSince)}
}

// csvDate is t's day, or "" for a zero time.
func csvDate(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.DateOnly)
}

func toFindingJSON(f Finding) findingJSON {
	c, fd := f.SBOM.Coordinates, f.Finding
	return findingJSON{Repository: f.Repo, Format: c.Ecosystem, Package: c.Name, Version: c.Version, File: f.Path,
		ArtifactDigest: f.SBOM.ArtifactDigest.String(), SBOMID: f.SBOM.ID, Scanner: f.Scanner, ScannerVersion: f.ScannerVersion,
		DBVersion: f.DBVersion, ScannedAt: f.ScannedAt, ID: fd.ID, Aliases: emptyIfNil(fd.Aliases), Severity: fd.Severity,
		Component:     findingComponentJSON{Name: fd.Package, Version: fd.Version, PURL: fd.PURL},
		FixedVersions: emptyIfNil(fd.FixedVersions), DetectedAt: f.DetectedAt,
		Kind: fd.Kind, Layer: fd.Layer, Line: fd.Line, Excerpt: fd.Excerpt, riskJSON: toRiskJSON(fd, f.Exploit), Gate: toGateJSON(f.Gate), Waiver: toWaiverJSON(f.Waiver),
		VEX: toVEXJSON(f.VEX)}
}

// findingsPageJSON is one page of the findings listing.
type findingsPageJSON struct {
	ScanEnabled bool     `json:"scan_enabled"`
	Scanners    []string `json:"scanners"`
	// SecretsEnabled is whether content inspection looks for secrets,
	// whose findings are then listed too (ADR 0140).
	SecretsEnabled bool          `json:"secrets_enabled"`
	Findings       []findingJSON `json:"findings"`
	NextOffset     int           `json:"next_offset,omitempty"`
}

// severityCountJSON is how many findings have one severity.
type severityCountJSON struct {
	Severity string `json:"severity"`
	Findings int64  `json:"findings"`
	Fixable  int64  `json:"fixable"`
}

// blockedPromotionsJSON counts the promotions a vulnerability rule
// refused since a time.
type blockedPromotionsJSON struct {
	Count int64     `json:"count"`
	Since time.Time `json:"since"`
}

// vulnerabilitySummaryJSON is the findings summary.
type vulnerabilitySummaryJSON struct {
	ScanEnabled       bool                  `json:"scan_enabled"`
	Scanners          []string              `json:"scanners"`
	SecretsEnabled    bool                  `json:"secrets_enabled"`
	Secrets           int64                 `json:"secrets"`
	Findings          int64                 `json:"findings"`
	Severities        []severityCountJSON   `json:"severities"`
	Repositories      int                   `json:"affected_repositories"`
	SBOMs             int64                 `json:"sboms"`
	Scanned           int64                 `json:"sboms_scanned"`
	BlockedPromotions blockedPromotionsJSON `json:"blocked_promotions"`
	Rescan            rescanJSON            `json:"rescan"`
}

// rescanJSON is the latest request for a full rescan.
type rescanJSON struct {
	RequestedAt *time.Time `json:"requested_at,omitempty"`
	RequestedBy string     `json:"requested_by,omitempty"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	Pending     bool       `json:"pending"`
}

func toRescanJSON(r meta.Rescan) rescanJSON {
	j := rescanJSON{RequestedBy: r.RequestedBy, Pending: r.Pending()}
	if !r.RequestedAt.IsZero() {
		at := r.RequestedAt
		j.RequestedAt = &at
	}
	if !r.FinishedAt.IsZero() && !r.Pending() {
		at := r.FinishedAt
		j.FinishedAt = &at
	}
	return j
}

// findingQuery reads the filters of a findings request. maxLimit is the
// largest limit the route takes.
func findingQuery(q url.Values, maxLimit int) (FindingQuery, error) {
	limit, err := queryInt(q, "limit")
	if err == nil && (limit > int64(maxLimit) || limit == 0 && q.Has("limit")) {
		err = &InvalidError{Field: "limit", Msg: fmt.Sprintf("must be between 1 and %d", maxLimit)}
	}
	var offset int64
	if err == nil {
		offset, err = queryInt(q, "offset")
	}
	if err != nil {
		return FindingQuery{}, err
	}
	fq := FindingQuery{Repo: q.Get("repo"), Severity: q.Get("severity"), Package: q.Get("package"), Version: q.Get("version"), Advisory: q.Get("advisory"), Kind: q.Get("kind"),
		Offset: clampInt(offset, maxSearchOffset), Limit: clampInt(limit, maxLimit)}
	switch v := q.Get("fixable"); v {
	case "", "false":
	case "true":
		fq.Fixable = true
	default:
		return FindingQuery{}, &InvalidError{Field: "fixable", Msg: `must be "true" or "false"`}
	}
	return fq, nil
}

// listVulnerabilities answers GET /api/v1/vulnerabilities.
func (h *Handler) listVulnerabilities(w http.ResponseWriter, r *http.Request, id session.Identity) {
	fq, err := findingQuery(r.URL.Query(), MaxPageLimit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if asCSV, err := csvFormat(r.URL.Query(), "limit", "offset"); err != nil {
		h.fail(w, r, err)
		return
	} else if asCSV {
		h.exportFindings(w, r, id, fq)
		return
	}
	page, err := h.svc.Vulnerabilities(r.Context(), id, fq)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := findingsPageJSON{ScanEnabled: page.ScanEnabled, Scanners: page.Scanners, SecretsEnabled: page.SecretsEnabled, Findings: make([]findingJSON, len(page.Findings)), NextOffset: page.Next}
	for i, f := range page.Findings {
		out.Findings[i] = toFindingJSON(f)
	}
	writeJSON(w, http.StatusOK, out)
}

// findingCSVHeader are the columns of an export of the findings: the
// fields of the JSON ones.
var findingCSVHeader = slices.Concat([]string{"repository", "format", "package", "version", "file", "artifact_digest", "sbom_id", "scanner", "scanner_version",
	"db_version", "scanned_at", "id", "aliases", "severity", "component", "component_version", "component_purl", "fixed_versions", "detected_at",
	"gate", "gate_rule", "gate_decided_at"}, riskCSVHeader, waiverCSVHeader, vexCSVHeader, secretCSVHeader)

// secretCSVHeader are the columns only a secret has (ADR 0140), after all
// others; kind is "vulnerability" or "secret".
var secretCSVHeader = []string{"kind", "layer", "line", "excerpt"}

func secretCSVRow(f meta.ScanFinding) []string {
	if f.Kind != meta.FindingKindSecret {
		return []string{FindingKindVulnerability, "", "", ""}
	}
	return []string{f.Kind, csvText(f.Layer), strconv.Itoa(f.Line), csvText(f.Excerpt)}
}

func findingCSVRow(f Finding) []string {
	c, fd := f.SBOM.Coordinates, f.Finding
	return slices.Concat([]string{csvText(f.Repo), csvText(c.Ecosystem), csvText(c.Name), csvText(c.Version), csvText(f.Path), f.SBOM.ArtifactDigest.String(),
		strconv.FormatInt(f.SBOM.ID, 10), csvText(f.Scanner), csvText(f.ScannerVersion), csvText(f.DBVersion), csvTime(f.ScannedAt), csvText(fd.ID),
		csvList(fd.Aliases), csvText(fd.Severity), csvText(fd.Package), csvText(fd.Version), csvText(fd.PURL), csvList(fd.FixedVersions),
		csvTime(f.DetectedAt), f.Gate.Status, csvText(f.Gate.Rule), csvTime(f.Gate.DecidedAt)}, riskCSVRow(fd, f.Exploit), waiverCSVRow(f.Waiver), vexCSVRow(f.VEX), secretCSVRow(fd))
}

// exportFindings answers GET /api/v1/vulnerabilities?format=csv.
func (h *Handler) exportFindings(w http.ResponseWriter, r *http.Request, id session.Identity, q FindingQuery) {
	h.exportCSV(w, r, h.reportCSV("vulnerabilities", findingCSVHeader), func(page func([][]string) error) error {
		return h.svc.ExportVulnerabilities(r.Context(), id, q, func(found []Finding) error {
			rows := make([][]string, len(found))
			for i, f := range found {
				rows[i] = findingCSVRow(f)
			}
			return page(rows)
		})
	})
}

// vulnerabilitySummary answers GET /api/v1/vulnerabilities/summary.
func (h *Handler) vulnerabilitySummary(w http.ResponseWriter, r *http.Request, id session.Identity) {
	sum, err := h.svc.VulnerabilitySummary(r.Context(), id, r.URL.Query().Get("repo"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := vulnerabilitySummaryJSON{ScanEnabled: sum.ScanEnabled, Scanners: sum.Scanners, SecretsEnabled: sum.SecretsEnabled, Secrets: sum.Secrets, Findings: sum.Findings(),
		Severities: make([]severityCountJSON, len(sum.Severities)), Repositories: sum.Repositories, SBOMs: sum.SBOMs, Scanned: sum.Scanned,
		BlockedPromotions: blockedPromotionsJSON{Count: sum.BlockedPromotions, Since: sum.BlockedSince}, Rescan: toRescanJSON(sum.Rescan)}
	for i, c := range sum.Severities {
		out.Severities[i] = severityCountJSON(c)
	}
	writeJSON(w, http.StatusOK, out)
}

// requestRescan answers POST /api/v1/vulnerabilities/rescan: 202 with the
// request, which the rescan loop works through.
func (h *Handler) requestRescan(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rs, err := h.svc.RequestRescan(r.Context(), id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, toRescanJSON(rs))
}

// exportSARIF answers GET /api/v1/vulnerabilities.sarif: the findings the
// same filters select, as one SARIF 2.1.0 log.
func (h *Handler) exportSARIF(w http.ResponseWriter, r *http.Request, id session.Identity) {
	fq, err := findingQuery(r.URL.Query(), MaxSARIFResults)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	limit := fq.Limit
	if limit == 0 {
		limit = DefaultSARIFResults
	}
	rows, next, err := h.svc.findings(r.Context(), id, fq, limit, nil)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	waivers, err := h.svc.rowWaivers(r.Context(), id, rows)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	stated, err := h.svc.rowVEX(r.Context(), id, rows)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="stowhouse-vulnerabilities.sarif"`)
	if next != 0 {
		w.Header().Set(HeaderNextOffset, strconv.Itoa(next))
	}
	writeJSONAs(w, http.StatusOK, SARIFMediaType, SARIF(rows, waivers, stated, h.svc.findingScanners(fq.Kind), fq.Offset, limit, next))
}
