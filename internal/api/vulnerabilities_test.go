package api_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// scanConfig turns scanning on with two scanners. No test runs them: the
// rescan loop only runs under Serve.
const scanConfig = `scan:
  enabled: true
  scanners:
    - {name: trivy, driver: trivy, path: /usr/local/bin/trivy}
    - {name: grype, driver: grype, path: /usr/local/bin/grype}
`

type findingReply struct {
	Repository, Format, Package, Version, File string
	SBOMID                                     int64 `json:"sbom_id"`
	Scanner                                    string
	ID                                         string
	Aliases                                    []string
	Severity                                   string
	Component                                  struct{ Name, Version, PURL string }
	FixedVersions                              []string  `json:"fixed_versions"`
	DetectedAt                                 time.Time `json:"detected_at"`
	Gate                                       struct {
		Status, Rule string
		DecidedAt    *time.Time `json:"decided_at"`
	}
}

type findingsReply struct {
	ScanEnabled bool `json:"scan_enabled"`
	Scanners    []string
	Findings    []findingReply
	NextOffset  int `json:"next_offset"`
}

type summaryReply struct {
	ScanEnabled bool `json:"scan_enabled"`
	Findings    int64
	Severities  []struct {
		Severity          string
		Findings, Fixable int64
	}
	Repositories      int   `json:"affected_repositories"`
	SBOMs             int64 `json:"sboms"`
	Scanned           int64 `json:"sboms_scanned"`
	BlockedPromotions struct {
		Count int64
		Since time.Time
	} `json:"blocked_promotions"`
	Rescan struct {
		Pending     bool
		RequestedBy string     `json:"requested_by"`
		RequestedAt *time.Time `json:"requested_at"`
		FinishedAt  *time.Time `json:"finished_at"`
	}
}

var (
	vulnCritical = meta.ScanFinding{ID: "CVE-2024-0001", Aliases: []string{"GHSA-aaaa-bbbb-cccc"}, Package: "lodash", Version: "4.17.20",
		PURL: "pkg:npm/lodash@4.17.20", Severity: meta.SeverityCritical, FixedVersions: []string{"4.17.21"}}
	vulnHigh = meta.ScanFinding{ID: "CVE-2024-0002", Package: "minimist", Version: "1.2.0", Severity: meta.SeverityHigh}
	vulnLow  = meta.ScanFinding{ID: "CVE-2024-0003", Package: "debug", Version: "2.0.0", Severity: meta.SeverityLow}
)

// vulnEnv is an environment with scanning on: hosted npm repository
// npm-int under vulnerability rule no-high (nothing above medium, ignoring
// CVE-2024-0002) holds @acme/widget 1.0.0, whose SBOM trivy scanned (a
// critical finding with a fix, a high one the rule ignores, a low one) and
// grype scanned too (the critical one).
func vulnEnv(t *testing.T) (*env, meta.SBOM) {
	t.Helper()
	return vulnEnvWith(t, scanConfig)
}

// vulnEnvWith is vulnEnv on a server whose configuration file ends in more.
func vulnEnvWith(t *testing.T, more string) (*env, meta.SBOM) {
	t.Helper()
	e := newEnvWith(t, true, more)
	ctx := t.Context()
	expect(t, "create rule", e.do(t, http.MethodPost, "/api/v1/rules", admin(), map[string]any{"name": "no-high", "type": "vulnerability",
		"vulnerability": map[string]any{"max_severity": "medium", "ignore": []string{"CVE-2024-0002"}, "on_unscanned": "allow"}}), http.StatusCreated, "")
	expect(t, "create repository", e.do(t, http.MethodPost, "/api/v1/repositories", admin(),
		map[string]any{"name": "npm-int", "format": "npm", "type": "hosted", "policy": []string{"no-high"}}), http.StatusCreated, "")
	p := meta.HostedPublish{Repo: "npm-int", Name: "@acme/widget", Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{}`)},
		Files: []meta.HostedFile{hostedFile("@acme/widget/-/widget-1.0.0.tgz", "a")}, Actor: "ci", Time: time.Now()}
	testutil.PinFiles(t, e.store, p.Files)
	if _, err := e.store.PutHosted(ctx, p); err != nil {
		t.Fatal(err)
	}
	row := meta.SBOM{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "@acme/widget", Version: "1.0.0"}, ArtifactDigest: blob.Sum([]byte("a")),
		Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.6", DocumentDigest: blob.Sum([]byte("doc")), DocumentSize: 3,
		Source: meta.SBOMSourceUpload, CreatedAt: time.Now(), CreatedBy: "ci"}
	row.Pin = testutil.PinBlob(t, e.store, row.DocumentDigest)
	sb, _, err := e.store.PutSBOM(ctx, row, nil)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-time.Hour)
	for scanner, fs := range map[string][]meta.ScanFinding{"trivy": {vulnCritical, vulnHigh, vulnLow}, "grype": {vulnCritical}} {
		if _, err := e.store.PutScanResult(ctx, meta.ScanResult{SBOMID: sb.ID, Scanner: scanner, Driver: scanner, ScannerVersion: "1.0",
			DBVersion: "db1", Findings: fs, ScannedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	return e, sb
}

func (e *env) findings(t *testing.T, query string) findingsReply {
	t.Helper()
	var got findingsReply
	r := e.do(t, http.MethodGet, "/api/v1/vulnerabilities"+query, viewerToken(), nil)
	if expect(t, "vulnerabilities"+query, r, http.StatusOK, ""); decode(t, r, &got) != nil {
		t.Fatalf("vulnerabilities%s = %s", query, body(r))
	}
	return got
}

func findingKeys(fs []findingReply) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, f.Scanner+" "+f.ID+" "+f.Gate.Status)
	}
	return out
}

// TestVulnerabilitiesAPI lists findings across repositories with their
// gate status, filters and pages them, and holds the reads to the viewer
// scope.
func TestVulnerabilitiesAPI(t *testing.T) {
	e, sb := vulnEnv(t)
	ctx := t.Context()

	// Most severe first, then scanner. Nobody has asked for the version,
	// so no refusal is on record and nothing is blocked.
	got := e.findings(t, "")
	want := []string{"grype CVE-2024-0001 open", "trivy CVE-2024-0001 open", "trivy CVE-2024-0002 open", "trivy CVE-2024-0003 open"}
	if !got.ScanEnabled || !slices.Equal(got.Scanners, []string{"trivy", "grype"}) || !slices.Equal(findingKeys(got.Findings), want) || got.NextOffset != 0 {
		t.Fatalf("findings = %+v", got)
	}
	f := got.Findings[1]
	if f.Repository != "npm-int" || f.Format != "npm" || f.Package != "@acme/widget" || f.Version != "1.0.0" ||
		f.File != "@acme/widget/-/widget-1.0.0.tgz" || f.SBOMID != sb.ID || f.Severity != "critical" ||
		f.Component.Name != "lodash" || f.Component.Version != "4.17.20" || f.Component.PURL != "pkg:npm/lodash@4.17.20" ||
		!slices.Equal(f.Aliases, []string{"GHSA-aaaa-bbbb-cccc"}) || !slices.Equal(f.FixedVersions, []string{"4.17.21"}) ||
		f.DetectedAt.IsZero() || f.Gate.Rule != "" || f.Gate.DecidedAt != nil {
		t.Errorf("finding = %+v", f)
	}
	if low := got.Findings[3]; low.Aliases == nil || low.FixedVersions == nil || low.Gate.Rule != "" {
		t.Errorf("low finding = %+v, want empty lists and no rule", low)
	}

	// The rule's refusal of the version in the decision log makes the
	// findings it refuses blocked, and only those: the rule ignores the
	// high one and the low one is under its maximum.
	c := sb.Coordinates
	deniedAt := time.Now().Add(-time.Minute).UTC().Truncate(time.Microsecond)
	if _, err := e.store.AppendAudit(ctx, meta.AuditEvent{Time: deniedAt, Repo: "npm-int", Action: meta.ActionDecision, Coordinates: c,
		Decision: "deny", Rule: "no-high", Reason: "1 vulnerability above medium"}); err != nil {
		t.Fatal(err)
	}
	got = e.findings(t, "")
	want = []string{"grype CVE-2024-0001 blocked", "trivy CVE-2024-0001 blocked", "trivy CVE-2024-0002 open", "trivy CVE-2024-0003 open"}
	if !slices.Equal(findingKeys(got.Findings), want) || got.Findings[0].Gate.Rule != "no-high" ||
		got.Findings[0].Gate.DecidedAt == nil || !got.Findings[0].Gate.DecidedAt.Equal(deniedAt) {
		t.Errorf("after a refusal: %+v", got.Findings)
	}
	// A refusal of another version, by another rule, or a later allow
	// does not block.
	other := c
	other.Version = "2.0.0"
	for _, ev := range []meta.AuditEvent{
		{Repo: "npm-int", Action: meta.ActionDecision, Coordinates: other, Decision: "deny", Rule: "no-high", Reason: "other version"},
		{Repo: "npm-int", Action: meta.ActionDecision, Coordinates: c, Decision: "allow", Reason: "allowed"},
	} {
		ev.Time = time.Now()
		if _, err := e.store.AppendAudit(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	if got = e.findings(t, ""); got.Findings[0].Gate.Status != "open" || got.Findings[0].Gate.DecidedAt != nil || got.Findings[0].Gate.Rule != "" {
		t.Errorf("after a later allow: %+v", got.Findings[0])
	}
	if _, err := e.store.AppendAudit(ctx, meta.AuditEvent{Time: time.Now(), Repo: "npm-int", Action: meta.ActionDecision, Coordinates: c,
		Decision: "deny", Rule: "week", Reason: "too new"}); err != nil {
		t.Fatal(err)
	}
	if got = e.findings(t, ""); got.Findings[0].Gate.Status != "open" {
		t.Errorf("after another rule's refusal: %+v", got.Findings[0])
	}
	// A verdict a dry-run rule reached refused nothing.
	if _, err := e.store.AppendAudit(ctx, meta.AuditEvent{Time: time.Now(), Repo: "npm-int", Action: meta.ActionDecision, Coordinates: c,
		Decision: "deny", Rule: "no-high", Reason: "1 vulnerability above medium", DryRun: true}); err != nil {
		t.Fatal(err)
	}
	if got = e.findings(t, ""); got.Findings[0].Gate.Status != "open" {
		t.Errorf("after a dry-run verdict: %+v", got.Findings[0])
	}
	// The refusal again, and then the rule changed so that it no longer
	// refuses the finding: the record is no longer this finding's.
	if _, err := e.store.AppendAudit(ctx, meta.AuditEvent{Time: time.Now(), Repo: "npm-int", Action: meta.ActionDecision, Coordinates: c,
		Decision: "deny", Rule: "no-high", Reason: "1 vulnerability above medium"}); err != nil {
		t.Fatal(err)
	}
	if got = e.findings(t, ""); got.Findings[0].Gate.Status != "blocked" {
		t.Errorf("after the refusal again: %+v", got.Findings[0])
	}

	// The rule narrowed to promotions, or to other packages, refuses no
	// download of it any more, whatever is on record (ADR 0113).
	for _, tc := range []struct {
		key   string
		value []string
		want  string
	}{{"stages", []string{"promote"}, "open"}, {"packages", []string{"other-*"}, "open"}, {"packages", []string{"@acme/*"}, "blocked"}, {"", nil, "blocked"}} {
		spec := map[string]any{"name": "no-high", "type": "vulnerability",
			"vulnerability": map[string]any{"max_severity": "medium", "ignore": []string{"CVE-2024-0002"}, "on_unscanned": "allow"}}
		if tc.key != "" {
			spec[tc.key] = tc.value
		}
		cur := e.do(t, http.MethodGet, "/api/v1/rules/no-high", admin(), nil)
		expect(t, "get rule", cur, http.StatusOK, "")
		expect(t, "narrow rule", e.do(t, http.MethodPut, "/api/v1/rules/no-high", with(admin(), "If-Match", cur.Header.Get("ETag")), spec), http.StatusOK, "")
		if got = e.findings(t, ""); got.Findings[0].Gate.Status != tc.want {
			t.Errorf("rule with %s %v: %+v, want %s", tc.key, tc.value, got.Findings[0].Gate, tc.want)
		}
	}

	// The rule now ignores the critical advisory (by an alias) and no
	// longer the high one: the recorded refusal is the high finding's.
	r := e.do(t, http.MethodGet, "/api/v1/rules/no-high", admin(), nil)
	expect(t, "get rule", r, http.StatusOK, "")
	expect(t, "relax rule", e.do(t, http.MethodPut, "/api/v1/rules/no-high", with(admin(), "If-Match", r.Header.Get("ETag")),
		map[string]any{"name": "no-high", "type": "vulnerability",
			"vulnerability": map[string]any{"max_severity": "medium", "ignore": []string{"ghsa-aaaa-bbbb-cccc"}, "on_unscanned": "allow"}}), http.StatusOK, "")
	if got = e.findings(t, ""); !slices.Equal(findingKeys(got.Findings), []string{"grype CVE-2024-0001 open", "trivy CVE-2024-0001 open",
		"trivy CVE-2024-0002 blocked", "trivy CVE-2024-0003 open"}) {
		t.Errorf("with the rule relaxed: %v", findingKeys(got.Findings))
	}

	for query, want := range map[string][]string{
		"?severity=critical":                {"grype CVE-2024-0001", "trivy CVE-2024-0001"},
		"?severity=medium":                  {},
		"?repo=npm-int&severity=low":        {"trivy CVE-2024-0003"},
		"?repo=npm":                         {},
		"?package=%40acme%2Fwidget&limit=1": {"grype CVE-2024-0001"},
		"?package=lodash":                   {},
		"?version=0.0.1":                    {},
		"?severity=low&package=%40acme%2Fwidget&version=" + sb.Coordinates.Version: {"trivy CVE-2024-0003"},
		"?advisory=ghsa-AAAA-bbbb-cccc":                                            {"grype CVE-2024-0001", "trivy CVE-2024-0001"},
		"?advisory=CVE-2024-0002":                                                  {"trivy CVE-2024-0002"},
		"?fixable=true":                                                            {"grype CVE-2024-0001", "trivy CVE-2024-0001"},
		"?fixable=false&severity=high":                                             {"trivy CVE-2024-0002"},
		"?offset=3":                                                                {"trivy CVE-2024-0003"},
		"?offset=4":                                                                {},
		"?fixable=true&advisory=CVE-2024-03":                                       {},
	} {
		keys := []string{}
		for _, f := range e.findings(t, query).Findings {
			keys = append(keys, f.Scanner+" "+f.ID)
		}
		if !slices.Equal(keys, want) {
			t.Errorf("%s: %v, want %v", query, keys, want)
		}
	}
	if page := e.findings(t, "?limit=3"); len(page.Findings) != 3 || page.NextOffset != 3 {
		t.Errorf("first page of 3 = %d findings, next %d", len(page.Findings), page.NextOffset)
	}

	for query, field := range map[string]string{
		"?severity=severe": "severity", "?fixable=yes": "fixable", "?limit=0": "limit", "?limit=501": "limit",
		"?offset=-1": "offset", "?offset=100001": "offset", "?package=" + strings.Repeat("a", 4097): "package", "?version=" + strings.Repeat("1", 4097): "version",
	} {
		expect(t, query, e.do(t, http.MethodGet, "/api/v1/vulnerabilities"+query, admin(), nil), http.StatusBadRequest, field)
	}
	expect(t, "unknown repository", e.do(t, http.MethodGet, "/api/v1/vulnerabilities?repo=nope", admin(), nil), http.StatusNotFound, "")
	expect(t, "read scope alone", e.do(t, http.MethodGet, "/api/v1/vulnerabilities", map[string]string{"Authorization": "Bearer " + tokenRead}, nil),
		http.StatusForbidden, "")
	expect(t, "anonymous", e.do(t, http.MethodGet, "/api/v1/vulnerabilities", nil, nil), http.StatusUnauthorized, "")
	if _, err := e.srv.API().Vulnerabilities(ctx, session.Identity{}, api.FindingQuery{}); api.Status(err).Status != http.StatusForbidden {
		t.Errorf("Vulnerabilities without a role: %v", err)
	}
}

// TestVulnerabilitySummaryAPI adds up findings by severity and counts the
// promotions a vulnerability rule refused.
func TestVulnerabilitySummaryAPI(t *testing.T) {
	e, sb := vulnEnv(t)
	ctx := t.Context()
	for _, ev := range []meta.AuditEvent{
		{Time: time.Now(), Repo: "npm-int", Action: meta.ActionPromoteRefuse, Coordinates: sb.Coordinates, Rule: "no-high", Reason: "refused"},
		{Time: time.Now(), Repo: "npm-int", Action: meta.ActionPromoteRefuse, Coordinates: sb.Coordinates, Rule: "week", Reason: "another rule"},
		{Time: time.Now().Add(-31 * 24 * time.Hour), Repo: "npm-int", Action: meta.ActionPromoteRefuse, Coordinates: sb.Coordinates, Rule: "no-high", Reason: "long ago"},
	} {
		if _, err := e.store.AppendAudit(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	var got summaryReply
	r := e.do(t, http.MethodGet, "/api/v1/vulnerabilities/summary", viewerToken(), nil)
	if expect(t, "summary", r, http.StatusOK, ""); decode(t, r, &got) != nil {
		t.Fatal(body(r))
	}
	counts := map[string][2]int64{}
	order := []string{}
	for _, s := range got.Severities {
		counts[s.Severity] = [2]int64{s.Findings, s.Fixable}
		order = append(order, s.Severity)
	}
	if !got.ScanEnabled || got.Findings != 4 || !slices.Equal(order, []string{"critical", "high", "medium", "low", "negligible", "unknown"}) ||
		counts["critical"] != [2]int64{2, 2} || counts["high"] != [2]int64{1, 0} || counts["low"] != [2]int64{1, 0} || counts["medium"] != [2]int64{} ||
		got.Repositories != 1 || got.SBOMs != 1 || got.Scanned != 1 || got.BlockedPromotions.Count != 1 ||
		time.Since(got.BlockedPromotions.Since) < 29*24*time.Hour || got.Rescan.Pending || got.Rescan.RequestedAt != nil {
		t.Errorf("summary = %s", body(r))
	}
	got = summaryReply{}
	r = e.do(t, http.MethodGet, "/api/v1/vulnerabilities/summary?repo=npm", viewerToken(), nil)
	if expect(t, "summary of a repository without findings", r, http.StatusOK, ""); decode(t, r, &got) != nil || got.Findings != 0 ||
		got.Repositories != 0 || got.BlockedPromotions.Count != 0 || len(got.Severities) != 6 {
		t.Errorf("summary of npm = %s", body(r))
	}
	expect(t, "unknown repository", e.do(t, http.MethodGet, "/api/v1/vulnerabilities/summary?repo=nope", admin(), nil), http.StatusNotFound, "")
}

// TestVulnerabilityRescanAPI: an admin asks for a full rescan once at a
// time, audited; a viewer may not.
func TestVulnerabilityRescanAPI(t *testing.T) {
	e, _ := vulnEnv(t)
	ctx := t.Context()
	const route = "/api/v1/vulnerabilities/rescan"
	expect(t, "viewer", e.do(t, http.MethodPost, route, viewerToken(), nil), http.StatusForbidden, "")
	var got struct {
		Pending     bool
		RequestedBy string     `json:"requested_by"`
		RequestedAt *time.Time `json:"requested_at"`
		FinishedAt  *time.Time `json:"finished_at"`
	}
	r := e.do(t, http.MethodPost, route, admin(), nil)
	if expect(t, "request", r, http.StatusAccepted, ""); decode(t, r, &got) != nil || !got.Pending || got.RequestedBy != "automation" ||
		got.RequestedAt == nil || got.FinishedAt != nil {
		t.Fatalf("request = %s", body(r))
	}
	r = e.do(t, http.MethodPost, route, admin(), nil)
	expect(t, "second request", r, http.StatusConflict, "")
	var problem struct{ Code string }
	if decode(t, r, &problem) != nil || problem.Code != api.CodeBusy {
		t.Errorf("second request = %s, want code busy", body(r))
	}
	var sum summaryReply
	r = e.do(t, http.MethodGet, "/api/v1/vulnerabilities/summary", viewerToken(), nil)
	if expect(t, "summary", r, http.StatusOK, ""); decode(t, r, &sum) != nil || !sum.Rescan.Pending || sum.Rescan.RequestedBy != "automation" {
		t.Errorf("summary while pending = %s", body(r))
	}
	// Exactly one request is in the audit log.
	if err := e.srv.Audit().Flush(ctx); err != nil {
		t.Fatal(err)
	}
	events, err := e.store.ListAudit(ctx, meta.AuditFilter{Action: meta.ActionScanRescan})
	if err != nil || len(events) != 1 || events[0].Principal != "automation" || events[0].Coordinates.Ecosystem != meta.AuditEcosystemScan {
		t.Errorf("audit = %+v, %v", events, err)
	}
	// Once the rescan loop has worked through it, the next is accepted.
	state, err := e.store.RescanState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.FinishRescan(ctx, state.RequestedAt, time.Now()); err != nil {
		t.Fatal(err)
	}
	sum = summaryReply{}
	r = e.do(t, http.MethodGet, "/api/v1/vulnerabilities/summary", viewerToken(), nil)
	if expect(t, "summary", r, http.StatusOK, ""); decode(t, r, &sum) != nil || sum.Rescan.Pending || sum.Rescan.FinishedAt == nil {
		t.Errorf("summary after the rescan = %s", body(r))
	}
	expect(t, "next request", e.do(t, http.MethodPost, route, admin(), nil), http.StatusAccepted, "")
}

// TestVulnerabilitiesWithoutScanning: a server that does not scan lists
// nothing, even when results of an earlier configuration are stored, and
// takes no rescan request.
func TestVulnerabilitiesWithoutScanning(t *testing.T) {
	e := hostedEnv(t)
	ctx := t.Context()
	row := meta.SBOM{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "@acme/widget", Version: "1.0.0"}, ArtifactDigest: blob.Sum([]byte("a")),
		Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.6", DocumentDigest: blob.Sum([]byte("doc")), DocumentSize: 3,
		Source: meta.SBOMSourceUpload, CreatedAt: time.Now(), CreatedBy: "ci"}
	row.Pin = testutil.PinBlob(t, e.store, row.DocumentDigest)
	sb, _, err := e.store.PutSBOM(ctx, row, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.PutScanResult(ctx, meta.ScanResult{SBOMID: sb.ID, Scanner: "trivy", Driver: "trivy", Findings: []meta.ScanFinding{vulnCritical},
		ScannedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if got := e.findings(t, ""); got.ScanEnabled || got.Scanners == nil || len(got.Scanners) != 0 || got.Findings == nil || len(got.Findings) != 0 {
		t.Errorf("findings without scanning = %+v", got)
	}
	var sum summaryReply
	r := e.do(t, http.MethodGet, "/api/v1/vulnerabilities/summary", viewerToken(), nil)
	if expect(t, "summary", r, http.StatusOK, ""); decode(t, r, &sum) != nil || sum.ScanEnabled || sum.Findings != 0 || sum.SBOMs != 1 || sum.Scanned != 0 {
		t.Errorf("summary without scanning = %s", body(r))
	}
	r = e.do(t, http.MethodPost, "/api/v1/vulnerabilities/rescan", admin(), nil)
	expect(t, "rescan without scanning", r, http.StatusConflict, "")
	var problem struct{ Code string }
	if decode(t, r, &problem) != nil || problem.Code != api.CodeDisabled {
		t.Errorf("rescan without scanning = %s, want code disabled", body(r))
	}
}

// TestVulnerabilitiesSARIF exports the filtered findings as a SARIF 2.1.0
// log: one rule per advisory, one result per finding, with locations,
// levels and the page in the run's properties.
func TestVulnerabilitiesSARIF(t *testing.T) {
	e, sb := vulnEnv(t)
	type sarif struct {
		Schema  string `json:"$schema"`
		Version string
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string
					Rules []struct {
						ID         string
						Properties map[string]any
					}
				}
			}
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string
				Message   struct{ Text string }
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
					} `json:"physicalLocation"`
					LogicalLocations []struct{ Name, FullyQualifiedName, Kind string } `json:"logicalLocations"`
				}
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Properties          map[string]any
			}
			Properties map[string]any
		}
	}
	read := func(query string) (sarif, *reply) {
		t.Helper()
		r := e.do(t, http.MethodGet, "/api/v1/vulnerabilities.sarif"+query, viewerToken(), nil)
		if r.StatusCode != http.StatusOK || r.Header.Get("Content-Type") != api.SARIFMediaType || r.Header.Get("Cache-Control") != "no-store" ||
			!strings.Contains(r.Header.Get("Content-Disposition"), `filename="stowhouse-vulnerabilities.sarif"`) {
			t.Fatalf("sarif%s: %d %v: %s", query, r.StatusCode, r.Header, body(r))
		}
		var log sarif
		if err := json.Unmarshal(r.Body, &log); err != nil {
			t.Fatal(err)
		}
		return log, r
	}
	log, r := read("")
	if log.Schema != api.SARIFSchema || log.Version != "2.1.0" || len(log.Runs) != 1 || r.Header.Get(api.HeaderNextOffset) != "" {
		t.Fatalf("log = %s", body(r))
	}
	run := log.Runs[0]
	if run.Tool.Driver.Name != "stowhouse" || len(run.Tool.Driver.Rules) != 3 || len(run.Results) != 4 {
		t.Fatalf("run = %s", body(r))
	}
	rule := run.Tool.Driver.Rules[0]
	if rule.ID != "CVE-2024-0001" || rule.Properties["security-severity"] != "9.5" || !slices.Equal(anyStrings(rule.Properties["aliases"]), []string{"GHSA-aaaa-bbbb-cccc"}) {
		t.Errorf("rule = %+v", rule)
	}
	levels := []string{}
	fingerprints := map[string]bool{}
	for _, res := range run.Results {
		levels = append(levels, res.RuleID+" "+res.Level)
		fingerprints[res.PartialFingerprints["stowhouseFinding/v1"]] = true
		if run.Tool.Driver.Rules[res.RuleIndex].ID != res.RuleID {
			t.Errorf("result %s has ruleIndex %d", res.RuleID, res.RuleIndex)
		}
	}
	if !slices.Equal(levels, []string{"CVE-2024-0001 error", "CVE-2024-0001 error", "CVE-2024-0002 error", "CVE-2024-0003 note"}) || len(fingerprints) != 4 {
		t.Errorf("levels = %v, %d distinct fingerprints", levels, len(fingerprints))
	}
	res := run.Results[0]
	if len(res.Locations) != 1 || res.Locations[0].PhysicalLocation.ArtifactLocation.URI != "npm-int/@acme/widget/-/widget-1.0.0.tgz" ||
		len(res.Locations[0].LogicalLocations) != 1 || res.Locations[0].LogicalLocations[0].Name != "lodash@4.17.20" ||
		res.Locations[0].LogicalLocations[0].FullyQualifiedName != "pkg:npm/lodash@4.17.20" || res.Locations[0].LogicalLocations[0].Kind != "package" ||
		!strings.Contains(res.Message.Text, "fixed in 4.17.21") || res.Properties["repository"] != "npm-int" || res.Properties["scanner"] != "grype" ||
		res.Properties["package"] != "@acme/widget" || res.Properties["sbom_id"] != float64(sb.ID) || res.Properties["severity"] != "critical" {
		t.Errorf("result = %+v", res)
	}
	if run.Properties["offset"] != float64(0) || run.Properties["limit"] != float64(api.DefaultSARIFResults) || run.Properties["next_offset"] != nil {
		t.Errorf("run properties = %v", run.Properties)
	}

	// The filters apply, and a log that does not hold everything says
	// where the next starts.
	if log, _ := read("?severity=low"); len(log.Runs[0].Results) != 1 || len(log.Runs[0].Tool.Driver.Rules) != 1 || log.Runs[0].Results[0].RuleID != "CVE-2024-0003" {
		t.Errorf("severity=low = %+v", log.Runs[0].Results)
	}
	log, r = read("?limit=3")
	if len(log.Runs[0].Results) != 3 || r.Header.Get(api.HeaderNextOffset) != "3" || log.Runs[0].Properties["next_offset"] != float64(3) {
		t.Errorf("limit=3: %d results, header %q, properties %v", len(log.Runs[0].Results), r.Header.Get(api.HeaderNextOffset), log.Runs[0].Properties)
	}
	if log, r = read("?limit=3&offset=3"); len(log.Runs[0].Results) != 1 || r.Header.Get(api.HeaderNextOffset) != "" {
		t.Errorf("second log: %d results, header %q", len(log.Runs[0].Results), r.Header.Get(api.HeaderNextOffset))
	}
	if log, _ = read("?repo=npm"); log.Runs[0].Results == nil || len(log.Runs[0].Results) != 0 || log.Runs[0].Tool.Driver.Rules == nil {
		t.Errorf("empty log = %+v, want empty arrays", log.Runs[0])
	}
	expect(t, "limit", e.do(t, http.MethodGet, "/api/v1/vulnerabilities.sarif?limit=25001", admin(), nil), http.StatusBadRequest, "limit")
	expect(t, "severity", e.do(t, http.MethodGet, "/api/v1/vulnerabilities.sarif?severity=x", admin(), nil), http.StatusBadRequest, "severity")
	expect(t, "read scope alone", e.do(t, http.MethodGet, "/api/v1/vulnerabilities.sarif", map[string]string{"Authorization": "Bearer " + tokenRead}, nil),
		http.StatusForbidden, "")
}

func anyStrings(v any) []string {
	list, _ := v.([]any)
	out := []string{}
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}
