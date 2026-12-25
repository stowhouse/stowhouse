package ui

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/upstream"
	"github.com/stowhouse/stowhouse/internal/usage"
)

// historyLimit is how many changes a repository page shows.
const historyLimit = 50

// feedRow is one OSV feed on the overview.
type feedRow struct {
	meta.FeedState
	// Stale is set when the feed has never synced or not for two sync
	// intervals.
	Stale bool
}

type overviewPage struct {
	// ReadyKnown is false when the handler has no readiness check.
	ReadyKnown      bool
	Ready           bool
	Problems        []string
	RepositoryCount int
	Preview         []admin.Repository
	Runtime         int
	Broken          int
	OSV             bool
	Feeds           []feedRow
	// VulnerabilityFeeds is whether Feeds has OSV's vulnerability records
	// too, as "npm vulnerabilities".
	VulnerabilityFeeds bool
	// StaleFeeds counts the feeds that are stale or never synced, for
	// the health summary at the top.
	StaleFeeds int
	// RuntimeEnabled is whether remotes can be created.
	RuntimeEnabled bool
	PolicyDryRun   bool
	SyncInterval   time.Duration
	// ExploitFeeds are the exploit feeds the server syncs (ADR 0099);
	// StaleExploitFeeds counts those that are stale or never synced.
	ExploitFeeds      []exploitFeedRow
	StaleExploitFeeds int
}

// exploitFeedRow is one exploit feed on the overview.
type exploitFeedRow struct {
	feedRow
	SyncInterval time.Duration
}

// isStale says whether a feed synced every interval and last successfully at
// last is behind: never synced, or not for two intervals.
func isStale(now, last time.Time, interval time.Duration) bool {
	return last.IsZero() || now.Sub(last) > 2*interval
}

func (h *Handler) overview(w http.ResponseWriter, r *http.Request, id session.Identity) {
	ctx := r.Context()
	repos, err := h.svc.ListRepositories(ctx, id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	// The feeds, the default policy mode and what is wrong with the replica
	// are the registry's: a caller limited to some repositories is not
	// shown them.
	limited := api.Limited(id)
	var feeds, exploits []meta.FeedState
	if !limited {
		if exploits, err = h.svc.ExploitFeeds(ctx, id); err != nil {
			h.fail(w, r, id, err)
			return
		}
		if feeds, err = h.svc.Feeds(ctx, id); err != nil {
			h.fail(w, r, id, err)
			return
		}
		vulnerabilities, err := h.svc.VulnerabilityFeeds(ctx, id)
		if err != nil {
			h.fail(w, r, id, err)
			return
		}
		for _, f := range vulnerabilities {
			f.Ecosystem += " vulnerabilities"
			feeds = append(feeds, f)
		}
	}
	p := overviewPage{RepositoryCount: len(repos), OSV: h.cfg.OSV.Enabled, VulnerabilityFeeds: h.cfg.OSV.Vulnerabilities, RuntimeEnabled: h.cfg.RuntimeRepositories.Enabled,
		PolicyDryRun: h.cfg.Policy.DryRun, SyncInterval: h.cfg.OSV.SyncInterval.Std()}
	const previewLimit = 10
	for _, x := range repos {
		if x.Source == admin.SourceRuntime {
			p.Runtime++
		}
		if x.Problem != "" {
			p.Broken++
			if len(p.Preview) < previewLimit {
				p.Preview = append(p.Preview, x)
			}
		}
	}
	// Fill the remaining preview slots after listing unavailable repositories.
	for _, repo := range repos {
		if len(p.Preview) == previewLimit {
			break
		}
		if repo.Problem == "" {
			p.Preview = append(p.Preview, repo)
		}
	}
	now := h.now()
	for _, f := range feeds {
		row := feedRow{FeedState: f, Stale: isStale(now, f.LastSuccess, p.SyncInterval)}
		if row.Stale {
			p.StaleFeeds++
		}
		p.Feeds = append(p.Feeds, row)
	}
	for _, f := range exploits {
		interval := h.cfg.ExploitFeeds.KEV.SyncInterval.Std()
		if f.Ecosystem == meta.FeedEPSS {
			interval = h.cfg.ExploitFeeds.EPSS.SyncInterval.Std()
		}
		row := exploitFeedRow{feedRow{FeedState: f, Stale: isStale(now, f.LastSuccess, interval)}, interval}
		if row.Stale {
			p.StaleExploitFeeds++
		}
		p.ExploitFeeds = append(p.ExploitFeeds, row)
	}
	if h.ready != nil {
		p.ReadyKnown = true
		p.Ready, p.Problems = h.ready(ctx)
		if limited {
			p.Problems = nil
		}
	}
	h.render(w, r, http.StatusOK, "overview.html", view{Title: "Overview", Nav: "overview", ID: id, Page: p})
}

type repositoriesPage struct {
	Query          string
	Repos          []admin.Repository
	RuntimeEnabled bool
}

func (h *Handler) repositories(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repos, err := h.svc.ListRepositories(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if query != "" {
		needle := strings.ToLower(query)
		var matches []admin.Repository
		for _, repo := range repos {
			if strings.Contains(strings.ToLower(repo.Name), needle) {
				matches = append(matches, repo)
			}
		}
		repos = matches
	}
	v := view{Title: "Repositories", Nav: "repositories", ID: id,
		Page: repositoriesPage{Query: query, Repos: repos, RuntimeEnabled: h.cfg.RuntimeRepositories.Enabled}}
	if d := r.URL.Query().Get("deleted"); d != "" {
		v.Notice = fmt.Sprintf("Repository %s was deleted. Every replica stops serving it within %s.", d, h.cfg.RuntimeRepositories.PollInterval.Std())
	}
	h.render(w, r, http.StatusOK, "repositories.html", v)
}

// ruleView is a rule a repository applies, for display.
type ruleView struct {
	config.Rule
	// Source is admin.SourceFile or admin.SourceRuntime, or "" when
	// Missing.
	Source string
	// Missing is set for a name that is no longer a rule, in the file or
	// at runtime.
	Missing bool
}

type repositoryPage struct {
	Repo     admin.Repository
	Endpoint string
	Rules    []ruleView
	// DryRunInherited is whether the dry-run mode comes from
	// policy.dry_run.
	DryRunInherited bool
	// AnonymousInherited is whether anonymous read comes from
	// auth.anonymous_read; AnonymousByMember is whether a group open by its
	// setting is closed because a member is.
	AnonymousInherited, AnonymousByMember bool
	Prefix                                string
	Packages                              api.PackagePage
	// After is the cursor this page of packages started after.
	After    string
	NextURL  string
	History  []admin.Change
	Writable bool
	// PromoteTargets are the repositories the caller may promote a version
	// of this one into, for the promote form; none hides it. CanMove is
	// whether the promotion may also remove it from this one.
	PromoteTargets []string
	CanMove        bool
	// UploadPath is the upload form of the repository, or of a group's
	// writable member; "" for none.
	UploadPath string
	// AuditLog is whether to link the repository's audit log: for its
	// maintainer, who has no other way to it.
	AuditLog bool
	// PromotePackage and PromoteVersion, or for a generic repository
	// PromoteFile, pre-fill the promote form, from the Promote link on a
	// hosted package's or folder's page.
	PromotePackage, PromoteVersion, PromoteFile string
	// Retention is the repository's retention block and last report, nil
	// when it has none.
	Retention *retentionView
	// Usage is the repository's storage usage and limit (ADR 0044), nil
	// for a group or when the server has no usage reader; UsagePercent
	// is its share of the limit, when it has one.
	Usage        *usage.Entry
	UsagePercent int64
	// Namespaces are the namespaces of a hosted repository that hold
	// something or have a limit (quota.namespaces), those with a limit
	// first, then the largest, at most namespaceRows of them;
	// NamespacesMore counts the rest.
	Namespaces     []namespaceRow
	NamespacesMore int
	// Replication is the repository's replication state as a replica, or
	// its re-seed horizon as a source's repository; nil for neither.
	Replication *replicationView
	// Bound are the role bindings on the repository; nil for a caller who
	// may not see them.
	Bound *boundView
}

// namespaceRows is the most namespaces a repository page lists.
const namespaceRows = 50

// namespaceRow is one namespace on a repository's page or one namespace
// with a limit on the storage page.
type namespaceRow struct {
	usage.NamespaceEntry
	// Percent is Bytes of LimitBytes, High the meter's warning mark and
	// Over whether the namespace is at its limit; all zero without one.
	Percent, High int64
	Over          bool
}

// namespaceRowsOf orders ns for a page: namespaces with a limit first, by
// name, then the others, largest first.
func namespaceRowsOf(ns []usage.NamespaceEntry) []namespaceRow {
	rows := make([]namespaceRow, len(ns))
	for i, n := range ns {
		rows[i] = namespaceRow{NamespaceEntry: n}
		if n.LimitBytes > 0 {
			rows[i].Percent = n.Bytes * 100 / n.LimitBytes
			rows[i].High = n.LimitBytes * 9 / 10
			rows[i].Over = n.Bytes >= n.LimitBytes
		}
	}
	slices.SortStableFunc(rows, func(a, b namespaceRow) int {
		if al, bl := a.LimitBytes > 0, b.LimitBytes > 0; al != bl {
			if al {
				return -1
			}
			return 1
		} else if al {
			return strings.Compare(a.Namespace, b.Namespace)
		}
		return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), strings.Compare(a.Namespace, b.Namespace))
	})
	return rows
}

func (h *Handler) repository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	ctx := r.Context()
	name := r.PathValue("name")
	repo, err := h.svc.GetRepository(ctx, id, name)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	q := r.URL.Query()
	mount := "/repository/"
	if repo.Config.Format == config.FormatOCI {
		mount = config.OCIPrefix
	}
	p := repositoryPage{Repo: repo, Prefix: q.Get("prefix"), After: q.Get("after"),
		PromotePackage: q.Get("package"), PromoteVersion: q.Get("version"), PromoteFile: q.Get("path"),
		Endpoint:        strings.TrimSuffix(h.cfg.Server.BaseURL, "/") + mount + repo.Name + "/",
		DryRunInherited: repo.Config.DryRun == nil, AnonymousInherited: repo.Config.AnonymousRead == nil,
		Writable: repo.Source == admin.SourceRuntime && !repo.Replicated && h.cfg.RuntimeRepositories.Enabled,
		CanMove:  h.svc.Can(id, api.ActionDeleteContent, repo.Name), UploadPath: h.uploadPath(id, repo.Name),
		AuditLog: api.Limited(id) && h.svc.Can(id, api.ActionAudit, repo.Name)}
	// Settings a limited caller is not shown.
	set := h.cfg.Auth.AnonymousRead
	if !p.AnonymousInherited {
		set = *repo.Config.AnonymousRead
	}
	p.AnonymousByMember = repo.Problem == "" && set && !repo.AnonymousRead
	// A limited caller's repo has no configuration (GetRepository), so
	// what follows finds no rule, retention or replication to show.
	var rules []admin.Rule
	if !api.Limited(id) {
		if rules, err = h.svc.ListRules(ctx, id); err != nil {
			h.fail(w, r, id, err)
			return
		}
	}
	for _, n := range repo.Config.Policy {
		rv := ruleView{Rule: config.Rule{Name: n}, Missing: true}
		for _, x := range rules {
			if x.Name == n {
				rv = ruleView{Rule: x.Config, Source: x.Source}
			}
		}
		p.Rules = append(p.Rules, rv)
	}
	// A proxy lists what it cached, a hosted repository what was
	// published to it; a group stores nothing of its own.
	switch repo.Config.Type {
	case config.TypeGroup:
	case config.TypeHosted:
		p.Packages, err = h.svc.HostedPackages(ctx, id, name, p.Prefix, p.After, api.DefaultPageLimit)
		if err == nil {
			p.PromoteTargets, err = h.promoteTargets(ctx, id, repo)
		}
	default:
		p.Packages, err = h.svc.Packages(ctx, id, name, p.Prefix, p.After, api.DefaultPageLimit)
	}
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	if p.Packages.Next != "" {
		nq := url.Values{"after": {p.Packages.Next}}
		if p.Prefix != "" {
			nq.Set("prefix", p.Prefix)
		}
		p.NextURL = repoPath(name) + "?" + nq.Encode() + "#packages"
	}
	if p.Retention, err = h.retentionView(ctx, repo.Config); err != nil {
		h.fail(w, r, id, err)
		return
	}
	if h.usage != nil && repo.Config.Type != config.TypeGroup {
		// Usage is a detail of the page: a failure to read it leaves the
		// Storage row out rather than failing the page.
		if e, err := h.usage.Get(ctx, name); err != nil {
			h.log.LogAttrs(ctx, slog.LevelWarn, "ui: reading storage usage", slog.String("repo", name), slog.String("error", err.Error()))
		} else {
			p.Usage = &e
			if e.LimitBytes > 0 {
				p.UsagePercent = e.Bytes * 100 / e.LimitBytes
			}
			p.Namespaces = namespaceRowsOf(e.Namespaces)
			if len(p.Namespaces) > namespaceRows {
				p.NamespacesMore = len(p.Namespaces) - namespaceRows
				p.Namespaces = p.Namespaces[:namespaceRows]
			}
		}
	}
	p.Replication = h.replicationView(ctx, repo.Config)
	if p.Bound, err = h.boundView(ctx, id, repo); err != nil {
		h.fail(w, r, id, err)
		return
	}
	if repo.Source == admin.SourceRuntime {
		if p.History, err = h.svc.History(ctx, id, name, historyLimit); err != nil {
			h.fail(w, r, id, err)
			return
		}
	}
	v := view{Title: repo.Name, Nav: "repositories", ID: id, Page: p}
	switch q.Get("done") {
	case "created":
		v.Notice = fmt.Sprintf("Repository created. This replica serves it now; every other replica within %s.", h.cfg.RuntimeRepositories.PollInterval.Std())
	case "updated":
		v.Notice = fmt.Sprintf("Changes saved. This replica applies them now; every other replica within %s.", h.cfg.RuntimeRepositories.PollInterval.Std())
	case "restored":
		v.Notice = fmt.Sprintf("Version restored. This replica applies it now; every other replica within %s.", h.cfg.RuntimeRepositories.PollInterval.Std())
	}
	h.render(w, r, http.StatusOK, "repository.html", v)
}

type versionsPage struct {
	api.PackageVersions
	// SBOMs are those of the package's versions that describe bytes the
	// repository holds (ADR 0036).
	SBOMs []sbom.HeldSBOM
	// Scans summarize each SBOM's latest vulnerability scans by SBOM ID
	// (ADR 0042).
	Scans map[int64][]scanLine
	// Clients is whether to show who each decision was made for.
	Clients bool
}

// scanLine is one scanner's latest scan of an SBOM, for its cell.
type scanLine struct {
	Scanner string
	// Text counts the findings by severity, highest first ("1 critical,
	// 2 high"), or says "none found" or "not scanned yet".
	Text string
	// Title is the database version, or the last attempt's error.
	Title string
}

// scanLines summarizes rs.
func scanLines(rs []meta.ScanResult) []scanLine {
	out := make([]scanLine, len(rs))
	for i, r := range rs {
		l := scanLine{Scanner: r.Scanner, Title: r.Error}
		switch {
		case !r.Scanned():
			l.Text = "not scanned yet"
		case len(r.Findings) == 0:
			l.Text = "none found"
		default:
			counts := map[string]int{}
			for _, f := range r.Findings {
				counts[f.Severity]++
			}
			var parts []string
			for i := len(meta.Severities) - 1; i >= 0; i-- {
				if n := counts[meta.Severities[i]]; n > 0 {
					parts = append(parts, fmt.Sprintf("%d %s", n, meta.Severities[i]))
				}
			}
			l.Text = strings.Join(parts, ", ")
		}
		if l.Title == "" && r.DBVersion != "" {
			l.Title = "database " + r.DBVersion
		}
		out[i] = l
	}
	return out
}

func (h *Handler) versions(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repo, pkg := r.PathValue("name"), r.URL.Query().Get("package")
	pv, err := h.svc.Versions(r.Context(), id, repo, pkg)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	sboms, err := h.svc.PackageSBOMs(r.Context(), id, repo, pkg)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	ids := make([]int64, len(sboms))
	for i, s := range sboms {
		ids[i] = s.ID
	}
	scans, err := h.svc.SBOMScans(r.Context(), id, repo, ids)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	lines := make(map[int64][]scanLine, len(scans))
	for sid, rs := range scans {
		lines[sid] = scanLines(rs)
	}
	h.render(w, r, http.StatusOK, "versions.html", view{Title: pv.Package, Nav: "repositories", ID: id,
		Page: versionsPage{pv, sboms, lines, h.svc.Can(id, api.ActionAudit, repo)}})
}

type auditPage struct {
	Query api.AuditQuery
	// Since and Until are the date filters as typed.
	Since, Until string
	Events       []meta.AuditEvent
	// NextURL is the next page, FirstURL the first and CSVURL every event
	// of the filtered log.
	NextURL, FirstURL, CSVURL string
	Repos                     []string
	Decisions                 []string
	// Retention is how long events are kept, or "" for ever.
	Retention string
	// AgentRuns is whether to offer the filters of agent runs (ADR 0134).
	AgentRuns bool
	// Filtered is whether any filter is set, and ClearURL the log without
	// them: a maintainer's stays on the repository, the only log they
	// have.
	Filtered bool
	ClearURL string
}

func (h *Handler) audit(w http.ResponseWriter, r *http.Request, id session.Identity) {
	ctx := r.Context()
	q := r.URL.Query()
	since, until := strings.TrimSpace(q.Get("since")), strings.TrimSpace(q.Get("until"))
	aq := api.AuditQuery{Repo: strings.TrimSpace(q.Get("repo")), Package: strings.TrimSpace(q.Get("package")), Decision: q.Get("decision"),
		Version: strings.TrimSpace(q.Get("version")), Principal: strings.TrimSpace(q.Get("principal")),
		AgentName: strings.TrimSpace(q.Get("agent_name")), RunID: strings.TrimSpace(q.Get("run_id"))}
	var err error
	if aq.Since, err = api.ParseAuditTime("since", since); err == nil {
		aq.Until, err = api.ParseAuditTime("until", until)
	}
	if err == nil {
		aq.AgentRun, err = api.ParseAgentRun(q.Get("agent_run"))
	}
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	if b := q.Get("before"); b != "" {
		n, err := strconv.ParseInt(b, 10, 64)
		if err != nil || n <= 0 {
			h.fail(w, r, id, &api.InvalidError{Field: "before", Msg: "must be a positive event ID"})
			return
		}
		aq.Before = n
	}
	page, err := h.svc.Audit(ctx, id, aq)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	repos, err := h.svc.ListRepositories(ctx, id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	filters := url.Values{}
	for k, v := range map[string]string{"repo": aq.Repo, "package": aq.Package, "version": aq.Version, "principal": aq.Principal,
		"decision": aq.Decision, "since": since, "until": until, "agent_name": aq.AgentName, "run_id": aq.RunID} {
		if v != "" {
			filters.Set(k, v)
		}
	}
	if aq.AgentRun != 0 {
		filters.Set("agent_run", strconv.FormatInt(aq.AgentRun, 10))
	}
	link := func(path, key, value string) string {
		if key != "" {
			filters.Set(key, value)
			defer filters.Del(key)
		}
		if len(filters) == 0 {
			return path
		}
		return path + "?" + filters.Encode()
	}
	p := auditPage{Query: aq, Since: since, Until: until, Events: page.Events, Decisions: []string{"allow", "deny", "hold"},
		FirstURL: link(AuditPath, "", ""), CSVURL: link(api.Prefix+"audit", "format", "csv"),
		AgentRuns: h.cfg.Auth.AgentRuns.Enabled || aq.AgentRun != 0 || aq.AgentName != "" || aq.RunID != "",
		Filtered:  len(filters) > 0, ClearURL: AuditPath}
	if d := h.cfg.Audit.Retention.Std(); d%(24*time.Hour) != 0 {
		p.Retention = shortDuration(d)
	} else if d > 0 {
		p.Retention = fmt.Sprintf("%d days", d/(24*time.Hour))
	}
	if api.Limited(id) {
		p.Filtered = len(filters) > 1
		p.ClearURL += "?" + url.Values{"repo": {aq.Repo}}.Encode()
	}
	for _, x := range repos {
		if h.svc.Can(id, api.ActionAudit, x.Name) {
			p.Repos = append(p.Repos, x.Name)
		}
	}
	if page.Next != 0 {
		p.NextURL = link(AuditPath, "before", strconv.FormatInt(page.Next, 10))
	}
	h.render(w, r, http.StatusOK, "audit.html", view{Title: "Audit log", Nav: "audit", ID: id, Page: p})
}

type exportPage struct {
	// YAML is the runtime repositories, RulesYAML the runtime rules.
	YAML, RulesYAML string
}

func (h *Handler) export(w http.ResponseWriter, r *http.Request, id session.Identity) {
	b, err := h.svc.Export(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	rb, err := h.svc.ExportRules(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	h.render(w, r, http.StatusOK, "export.html", view{Title: "Export", Nav: "export", ID: id,
		Page: exportPage{YAML: string(b), RulesYAML: string(rb)}})
}

// exportDownload serves the export page's YAML as a file to save. The
// attachment disposition and the YAML media type (with nosniff from the UI
// headers) keep a browser from rendering it as a page.
func (h *Handler) exportDownload(w http.ResponseWriter, r *http.Request, id session.Identity) {
	b, err := h.svc.Export(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	writeYAML(w, "repositories.yaml", b)
}

// exportRulesDownload serves the runtime rules' YAML as a file to save, as
// exportDownload does the repositories'.
func (h *Handler) exportRulesDownload(w http.ResponseWriter, r *http.Request, id session.Identity) {
	b, err := h.svc.ExportRules(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	writeYAML(w, "rules.yaml", b)
}

// writeYAML answers with b as a YAML attachment named file.
func writeYAML(w http.ResponseWriter, file string, b []byte) {
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+file+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

// formatOption is a format of the new-remote form.
type formatOption struct {
	Value string
	// Default is the upstream URL the format defaults to, or "".
	Default string
}

// formats are the formats a remote may have, with their upstream defaults.
var formats = []formatOption{
	{config.FormatNPM, ""}, {config.FormatPyPI, ""},
	{config.FormatGo, config.DefaultGoProxyURL}, {config.FormatCargo, config.DefaultCargoIndexURL},
	{config.FormatMaven, config.DefaultMavenCentralURL}, {config.FormatOCI, ""}, {config.FormatGeneric, ""},
	{config.FormatHelm, ""}, {config.FormatNuGet, config.DefaultNuGetURL}, {config.FormatConda, ""}, {config.FormatRubyGems, config.DefaultRubyGemsURL}, {config.FormatTerraform, ""}, {config.FormatComposer, config.DefaultPackagistURL}, {config.FormatConan, config.DefaultConanCenterURL}, {config.FormatAnsible, config.DefaultAnsibleURL}, {config.FormatCRAN, config.DefaultCRANURL}, {config.FormatHex, config.DefaultHexURL}, {config.FormatPub, config.DefaultPubURL}, {config.FormatSwift, ""},
}

// ruleOption is a policy rule checkbox.
type ruleOption struct {
	config.Rule
	// Source is admin.SourceFile or admin.SourceRuntime.
	Source string
	// Problem is a runtime rule's Problem: a repository naming it does not
	// validate.
	Problem string
	Checked bool
}

// formPage is the data of remote.html, the new and edit forms.
type formPage struct {
	// Edit is set for the edit form, which shows Repo's name and format
	// without letting them change.
	Edit    bool
	Repo    admin.Repository
	Action  string
	Form    remoteForm
	Formats []formatOption
	Rules   []ruleOption
	// Errors are field errors by field name; General the others.
	Errors  map[string]string
	General []string
	// Conflict is set when the repository changed since the form was
	// rendered.
	Conflict     bool
	AdvancedOpen bool
	PolicyDryRun bool
	// AnonymousRead is auth.anonymous_read.
	AnonymousRead bool
	Defaults      config.Upstream
	// ShowCredential is whether the form has the upstream credential
	// field, and Credentials its choices.
	ShowCredential bool
	Credentials    []credentialOption
}

// credentialOption is a choice of the upstream credential field.
type credentialOption struct {
	upstream.CredentialInfo
	Selected bool
}

// credentialOptions are the credentials of upstream_credentials.dir the
// form offers, with selected among them even when it is not there (any
// more), and whether the form has the field at all: not on a server
// without the directory, nor for a repository with credentials from the
// environment.
func (h *Handler) credentialOptions(id session.Identity, repo admin.Repository, selected string) ([]credentialOption, bool) {
	uc, err := h.svc.UpstreamCredentials(id)
	c := repo.Config.Upstream.Credentials
	if err != nil || c != nil && c.Name == "" || !uc.Configured && selected == "" {
		return nil, false
	}
	var out []credentialOption
	found := selected == ""
	for _, info := range uc.Credentials {
		if info.Kind == "" && info.Name != selected {
			continue // never usable
		}
		found = found || info.Name == selected
		out = append(out, credentialOption{info, info.Name == selected})
	}
	if !found {
		out = append(out, credentialOption{upstream.CredentialInfo{Name: selected}, true})
	}
	return out, true
}

// formView builds the form page for f, offering rules (the file's, then the
// runtime ones) in the rule picker.
func (h *Handler) formView(id session.Identity, rules []admin.Rule, edit bool, repo admin.Repository, f remoteForm, errs map[string]string, general []string) view {
	p := formPage{Edit: edit, Repo: repo, Form: f, Formats: formats, Errors: errs, General: general,
		PolicyDryRun: h.cfg.Policy.DryRun, AnonymousRead: h.cfg.Auth.AnonymousRead, Defaults: config.DefaultUpstream(), Action: NewRemotePath}
	title := "New remote"
	if edit {
		p.Action = repoPath(repo.Name, "edit")
		title = "Edit " + repo.Name
	}
	for _, rule := range rules {
		p.Rules = append(p.Rules, ruleOption{Rule: rule.Config, Source: rule.Source, Problem: rule.Problem,
			Checked: slices.Contains(f.Policy, rule.Name)})
	}
	p.Credentials, p.ShowCredential = h.credentialOptions(id, repo, f.Credential)
	for _, k := range advancedFields {
		if errs[k] != "" {
			p.AdvancedOpen = true
		}
	}
	return view{Title: title, Nav: "repositories", ID: id, Page: p}
}

func (h *Handler) newForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.forbidden(w, r, id) {
		return
	}
	if !h.cfg.RuntimeRepositories.Enabled {
		h.fail(w, r, id, admin.ErrDisabled)
		return
	}
	f := remoteForm{Format: config.FormatNPM, DryRun: dryInherit}
	if want := r.URL.Query().Get("format"); want != "" {
		f.Format = want
	}
	for _, o := range formats {
		if o.Value == f.Format {
			f.URL = o.Default
		}
	}
	rules, err := h.svc.ListRules(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	h.render(w, r, http.StatusOK, "remote.html", h.formView(id, rules, false, admin.Repository{}, f, map[string]string{}, nil))
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.forbidden(w, r, id) {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	rules, err := h.svc.ListRules(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	f := readRemoteForm(r.PostForm)
	spec, errs := f.spec(rules, nil)
	if len(errs) > 0 {
		h.render(w, r, http.StatusBadRequest, "remote.html", h.formView(id, rules, false, admin.Repository{}, f, errs, nil))
		return
	}
	repo, err := h.svc.CreateRepository(r.Context(), id, spec)
	if err != nil {
		h.formFailed(w, r, id, rules, false, admin.Repository{}, f, err)
		return
	}
	http.Redirect(w, r, repoPath(repo.Name)+"?done=created", http.StatusSeeOther)
}

// formFailed shows the form again after a refused write: field errors next
// to their fields, a lost version race as a conflict. An error that is not
// about the request (a 500) gets the error page.
func (h *Handler) formFailed(w http.ResponseWriter, r *http.Request, id session.Identity, rules []admin.Rule, edit bool, repo admin.Repository, f remoteForm, err error) {
	p := api.Status(err)
	if p.Status == http.StatusInternalServerError || p.Status == http.StatusForbidden || p.Status == http.StatusNotFound {
		h.fail(w, r, id, err)
		return
	}
	errs, general := formErrors(err)
	v := h.formView(id, rules, edit, repo, f, errs, general)
	if errors.Is(err, api.ErrStale) || errors.Is(err, api.ErrPreconditionRequired) {
		fp := v.Page.(formPage)
		fp.Conflict, fp.General = true, nil
		v.Page = fp
	}
	h.render(w, r, p.Status, "remote.html", v)
}

// runtimeRepository returns the runtime repository name for an edit or
// delete page, or answers why there is none to edit.
func (h *Handler) runtimeRepository(w http.ResponseWriter, r *http.Request, id session.Identity) (admin.Repository, bool) {
	if h.forbidden(w, r, id) {
		return admin.Repository{}, false
	}
	repo, err := h.svc.GetRepository(r.Context(), id, r.PathValue("name"))
	switch {
	case err != nil:
		h.fail(w, r, id, err)
		return admin.Repository{}, false
	case repo.Source != admin.SourceRuntime:
		h.fail(w, r, id, fmt.Errorf("ui: %q: %w", repo.Name, admin.ErrReadOnly))
		return admin.Repository{}, false
	case repo.Replicated:
		h.fail(w, r, id, fmt.Errorf("ui: %q: %w", repo.Name, admin.ErrReplicated))
		return admin.Repository{}, false
	case !h.cfg.RuntimeRepositories.Enabled:
		h.fail(w, r, id, admin.ErrDisabled)
		return admin.Repository{}, false
	}
	return repo, true
}

// notRemote answers a request for the remote form of a hosted or group
// repository, which the form (a proxy's settings) cannot edit: a GET is
// sent to the JSON editor, a POST refused, so that a stale form never turns
// the repository into a proxy.
func (h *Handler) notRemote(w http.ResponseWriter, r *http.Request, id session.Identity, repo admin.Repository) bool {
	if repo.Config.Type == config.TypeProxy || repo.Config.Type == "" {
		return false
	}
	if r.Method == http.MethodGet {
		http.Redirect(w, r, repoPath(repo.Name)+"/edit/json", http.StatusSeeOther)
		return true
	}
	h.problem(w, r, id, api.Problem{Status: http.StatusConflict,
		Message: fmt.Sprintf("%s is a %s repository; edit it as JSON.", repo.Name, repo.Config.Type)})
	return true
}

func (h *Handler) editForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repo, ok := h.runtimeRepository(w, r, id)
	if !ok || h.notRemote(w, r, id, repo) {
		return
	}
	rules, err := h.svc.ListRules(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	h.render(w, r, http.StatusOK, "remote.html", h.formView(id, rules, true, repo, formFromRepository(repo), map[string]string{}, nil))
}

// formVersion reads the version field; anything but a positive number is 0,
// which the service refuses as a missing precondition.
func formVersion(v url.Values) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(v.Get("version")), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func (h *Handler) update(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repo, ok := h.runtimeRepository(w, r, id)
	if !ok || h.notRemote(w, r, id, repo) {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	rules, err := h.svc.ListRules(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	f := readRemoteForm(r.PostForm)
	f.Name, f.Format = repo.Name, repo.Config.Format
	spec, errs := f.spec(rules, &repo)
	if len(errs) > 0 {
		h.render(w, r, http.StatusBadRequest, "remote.html", h.formView(id, rules, true, repo, f, errs, nil))
		return
	}
	if _, err := h.svc.UpdateRepository(r.Context(), id, repo.Name, formVersion(r.PostForm), spec); err != nil {
		h.formFailed(w, r, id, rules, true, repo, f, err)
		return
	}
	http.Redirect(w, r, repoPath(repo.Name)+"?done=updated", http.StatusSeeOther)
}

type deletePage struct {
	Repo admin.Repository
	// Version is the version the confirmation was rendered from.
	Version  int64
	Conflict bool
	// Bound says how many role bindings go with the repository.
	Bound *boundView
}

func (h *Handler) deleteForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repo, ok := h.runtimeRepository(w, r, id)
	if !ok {
		return
	}
	bound, err := h.boundView(r.Context(), id, repo)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	h.render(w, r, http.StatusOK, "delete.html", view{Title: "Delete " + repo.Name, Nav: "repositories", ID: id,
		Page: deletePage{Repo: repo, Version: repo.Version, Bound: bound}})
}

func (h *Handler) remove(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repo, ok := h.runtimeRepository(w, r, id)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	err := h.svc.DeleteRepository(r.Context(), id, repo.Name, formVersion(r.PostForm))
	switch {
	case errors.Is(err, api.ErrStale), errors.Is(err, api.ErrPreconditionRequired):
		bound, berr := h.boundView(r.Context(), id, repo)
		if berr != nil {
			h.fail(w, r, id, berr)
			return
		}
		h.render(w, r, api.Status(err).Status, "delete.html", view{Title: "Delete " + repo.Name, Nav: "repositories", ID: id,
			Page: deletePage{Repo: repo, Version: repo.Version, Conflict: true, Bound: bound}})
		return
	case err != nil:
		h.fail(w, r, id, err)
		return
	}
	http.Redirect(w, r, RepositoriesPath+"?"+url.Values{"deleted": {repo.Name}}.Encode(), http.StatusSeeOther)
}
