package ui_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// findingsFaultStore is the in-memory store whose findings index fails on
// demand.
type findingsFaultStore struct {
	*testutil.Store
	failList, failSummary bool
}

func (s *findingsFaultStore) ListRepositoryFindings(ctx context.Context, f meta.RepositoryFindingFilter) ([]meta.RepositoryFinding, error) {
	if s.failList {
		return nil, errors.New(faultText + ": ListRepositoryFindings")
	}
	return s.Store.ListRepositoryFindings(ctx, f)
}

func (s *findingsFaultStore) SummarizeFindings(ctx context.Context, repos []meta.SBOMRepo, scanners []string) (meta.FindingSummary, error) {
	if s.failSummary {
		return meta.FindingSummary{}, errors.New(faultText + ": SummarizeFindings")
	}
	return s.Store.SummarizeFindings(ctx, repos, scanners)
}

// withScanning turns scanning on with scanner trivy. No test runs it: the
// rescan loop only runs under Serve.
func withScanning(c *config.Config) {
	c.Scan.Enabled = true
	c.Scan.Scanners = []config.Scanner{{Name: "trivy", Driver: config.ScanDriverTrivy, Path: "/usr/local/bin/trivy"}}
}

// vulnEnv is an environment with scanning on in which hosted repository
// npm-int, under vulnerability rule no-high (nothing above medium), holds
// left-pad 1.3.0, whose SBOM trivy found three things in: a critical one
// with a fix, a high one without, and a low one. The rule has refused the
// version once.
func vulnEnv(t *testing.T, more ...func(*config.Config)) (*env, *findingsFaultStore, meta.SBOM) {
	t.Helper()
	var fs *findingsFaultStore
	e := newEnvConfig(t, true, func(s *testutil.Store) meta.Store {
		fs = &findingsFaultStore{Store: s}
		return fs
	}, func(c *config.Config) {
		withScanning(c)
		for _, edit := range more {
			edit(c)
		}
	})
	ctx := t.Context()
	if _, err := e.srv.Admin().CreateRule(ctx, "alice", config.Rule{Name: "no-high", Type: config.RuleVulnerability,
		Params: &config.VulnerabilityParams{MaxSeverity: meta.SeverityMedium, OnUnscanned: "allow"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.Admin().Create(ctx, "alice", config.Repository{Name: "npm-int", Format: "npm", Type: "hosted", Policy: []string{"no-high"}}); err != nil {
		t.Fatal(err)
	}
	c := coord.Coordinates{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0"}
	d := blob.Sum([]byte("left-pad 1.3.0"))
	p := meta.HostedPublish{Repo: "npm-int", Name: "left-pad", Version: &meta.HostedVersion{Version: "1.3.0", Metadata: []byte(`{}`)},
		Files: []meta.HostedFile{{Path: "left-pad/-/left-pad-1.3.0.tgz", Digest: d, Size: 14, SHA1: make([]byte, 20), ContentType: "application/octet-stream"}}, Actor: "ci", Time: time.Now()}
	testutil.PinFiles(t, e.store, p.Files)
	if _, err := e.store.PutHosted(ctx, p); err != nil {
		t.Fatal(err)
	}
	row := meta.SBOM{Coordinates: c, ArtifactDigest: d, Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.6", DocumentDigest: blob.Sum([]byte("doc")),
		DocumentSize: 3, Source: meta.SBOMSourceUpload, CreatedAt: time.Now(), CreatedBy: "ci"}
	row.Pin = testutil.PinBlob(t, e.store, row.DocumentDigest)
	sb, _, err := e.store.PutSBOM(ctx, row, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.PutScanResult(ctx, meta.ScanResult{SBOMID: sb.ID, Scanner: "trivy", Driver: "trivy", ScannerVersion: "1.0", DBVersion: "db1",
		ScannedAt: time.Now().Add(-2 * time.Hour), Findings: []meta.ScanFinding{
			{ID: "CVE-2024-0001", Aliases: []string{"GHSA-aaaa-bbbb-cccc"}, Package: "lodash", Version: "4.17.20", Severity: meta.SeverityCritical,
				FixedVersions: []string{"4.17.21"}},
			{ID: "CVE-2024-0002", Package: "minimist", Version: "1.2.0", Severity: meta.SeverityHigh},
			{ID: "CVE-2024-0003", Package: "<debug>", Version: "2.0.0", Severity: meta.SeverityLow},
		}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.AppendAudit(ctx, meta.AuditEvent{Time: time.Now().Add(-time.Hour), Repo: "npm-int", Action: meta.ActionDecision,
		Coordinates: c, Decision: "deny", Rule: "no-high", Reason: "2 vulnerabilities above medium"}); err != nil {
		t.Fatal(err)
	}
	return e, fs, sb
}

// TestVulnerabilitiesPage shows the summary cards, the severity
// distribution without an inline style, the severity chips as GET links
// that keep the other filters, and the findings with their gate status.
func TestVulnerabilitiesPage(t *testing.T) {
	e, fs, _ := vulnEnv(t)
	viewer, _ := e.signIn(t, "victor", "viewers")
	r := e.get(t, "/ui/vulnerabilities", viewer)
	expect(t, "page", r, http.StatusOK, `href="/ui/vulnerabilities" aria-current="page"`,
		// Cards.
		`<dt>Critical</dt>`, `<span class="num">1</span> finding</dd>`, `1 with a fix available`, `<dt>High</dt>`, `0 with a fix available`,
		`<dt>SBOM coverage</dt>`, `<span class="num">100%</span> of stored versions`, `1 of 1 SBOM scanned by the scanner`,
		`<dt>Blocked promotions</dt>`, `<span class="num">0</span> in the last 30 days`,
		// The bar: a third each, named for those who cannot see it.
		`<div class="sevbar" role="img" aria-label="1 critical, 1 high, 1 low">`, `<span class="sev-critical grow-33" title="1 critical"></span>`,
		`<span class="sev-low grow-33" title="1 low"></span>`,
		// Chips.
		`<a href="/ui/vulnerabilities" aria-current="true">All <span class="count">3</span></a>`,
		`<a href="/ui/vulnerabilities?severity=critical"><span class="swatch sev-critical" aria-hidden="true"></span>Critical <span class="count">1</span></a>`,
		`<a href="/ui/vulnerabilities?severity=medium"><span class="swatch sev-medium" aria-hidden="true"></span>Medium <span class="count">0</span></a>`,
		// Findings, most severe first, escaped.
		`<a class="advisory" href="/ui/vulnerabilities?advisory=CVE-2024-0001">CVE-2024-0001</a> <span class="reason advisory">GHSA-aaaa-bbbb-cccc</span>`,
		`<span class="filename">4.17.21</span>`, `no fix known`, `&lt;debug&gt;`, `href="/ui/repositories/npm-int"`,
		`href="/ui/hosted/npm-int/packages/left-pad"`,
		`>Blocked</span> <span class="reason">by <a href="/ui/rules/no-high">no-high</a></span>`, `>No refusal on record</span>`,
		`href="/api/v1/vulnerabilities.sarif" download>Export SARIF</a>`, `href="/api/v1/vulnerabilities?format=csv" download>Export CSV</a>`)
	if strings.Contains(r.body, "style=") {
		t.Error("the page carries an inline style, which the content security policy refuses")
	}
	if strings.Contains(r.body, "Run full scan") {
		t.Error("a viewer is offered the full scan")
	}
	if i, j := strings.Index(r.body, "CVE-2024-0001</a>"), strings.Index(r.body, "CVE-2024-0003</a>"); i < 0 || j < i {
		t.Errorf("critical at %d, low at %d: want the critical finding first", i, j)
	}
	if i, j := strings.Index(r.body, `href="/ui/vulnerabilities"`), strings.Index(r.body, `href="/ui/policies"`); i < 0 || j < i {
		t.Errorf("nav: vulnerabilities at %d, policies at %d: want vulnerabilities above policies", i, j)
	}

	// Filters: the chips keep them, and so does the export.
	r = e.get(t, "/ui/vulnerabilities?repo=npm-int&severity=high&fixable=false", viewer)
	expect(t, "high", r, http.StatusOK, "CVE-2024-0002", `<a href="/ui/vulnerabilities?repo=npm-int&amp;severity=high" aria-current="true">`,
		`<a href="/ui/vulnerabilities?repo=npm-int">All`, `href="/api/v1/vulnerabilities.sarif?repo=npm-int&amp;severity=high"`,
		`href="/api/v1/vulnerabilities?repo=npm-int&amp;severity=high&amp;format=csv"`,
		`<input type="hidden" name="severity" value="high">`, `<option value="npm-int" selected>`, `<a href="/ui/vulnerabilities">Clear</a>`)
	if strings.Contains(r.body, "CVE-2024-0001</a>") {
		t.Error("severity=high lists the critical finding")
	}
	r = e.get(t, "/ui/vulnerabilities?fixable=true&advisory=ghsa-AAAA-bbbb-cccc&package=left-pad", viewer)
	expect(t, "fixable by alias", r, http.StatusOK, "CVE-2024-0001</a>", `name="fixable" value="true" checked`, `value="ghsa-AAAA-bbbb-cccc"`)
	if strings.Contains(r.body, "CVE-2024-0002</a>") {
		t.Error("fixable=true lists a finding without a fix")
	}
	expect(t, "no match", e.get(t, "/ui/vulnerabilities?package=nothing", viewer), http.StatusOK, "No finding matches.")
	expect(t, "the proxy holds nothing", e.get(t, "/ui/vulnerabilities?repo=npm", viewer), http.StatusOK,
		"No SBOM is stored for npm yet", `<span class="badge muted">nothing stored</span>`)
	expect(t, "bad fixable", e.get(t, "/ui/vulnerabilities?fixable=maybe", viewer), http.StatusBadRequest, "fixable")
	expect(t, "bad offset", e.get(t, "/ui/vulnerabilities?offset=-1", viewer), http.StatusBadRequest, "offset")
	expect(t, "bad severity", e.get(t, "/ui/vulnerabilities?severity=awful", viewer), http.StatusBadRequest, "severity")
	expect(t, "unknown repository", e.get(t, "/ui/vulnerabilities?repo=nope", viewer), http.StatusNotFound)

	// A page past the first links back to it.
	expect(t, "second page", e.get(t, "/ui/vulnerabilities?offset=2", viewer), http.StatusOK, "CVE-2024-0003",
		`<a href="/ui/vulnerabilities">First page</a>`)

	if r := e.get(t, "/ui/vulnerabilities", nil); r.code != http.StatusSeeOther {
		t.Errorf("signed out: %d, want a redirect to sign in", r.code)
	}
	fs.failList = true
	expectInternal(t, "list fault", e.get(t, "/ui/vulnerabilities", viewer))
	fs.failList, fs.failSummary = false, true
	expectInternal(t, "summary fault", e.get(t, "/ui/vulnerabilities", viewer))
}

// TestVulnerabilitiesPaging links to the next page when there is one.
func TestVulnerabilitiesPaging(t *testing.T) {
	e, _, sb := vulnEnv(t)
	ctx := t.Context()
	var many []meta.ScanFinding
	for i := range meta.DefaultFindingLimit + 5 {
		many = append(many, meta.ScanFinding{ID: "CVE-2025-" + strings.Repeat("0", 3) + string(rune('a'+i%26)) + string(rune('a'+i/26)),
			Package: "p", Version: "1", Severity: meta.SeverityMedium})
	}
	if _, err := e.store.PutScanResult(ctx, meta.ScanResult{SBOMID: sb.ID, Scanner: "trivy", Driver: "trivy", ScannerVersion: "1.0",
		DBVersion: "db2", ScannedAt: time.Now(), Findings: many}); err != nil {
		t.Fatal(err)
	}
	viewer, _ := e.signIn(t, "victor", "viewers")
	expect(t, "first page", e.get(t, "/ui/vulnerabilities?severity=medium", viewer), http.StatusOK,
		`<a href="/ui/vulnerabilities?offset=50&amp;severity=medium" rel="next">More findings</a>`,
		`<span class="sev-medium grow-100" title="55 medium"></span>`)
}

// TestVulnerabilitiesRescan offers the full scan to administrators only,
// takes one request at a time and says who asked.
func TestVulnerabilitiesRescan(t *testing.T) {
	e, _, _ := vulnEnv(t)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, viewerCSRF := e.signIn(t, "victor", "viewers")
	expect(t, "admin page", e.get(t, "/ui/vulnerabilities", admin), http.StatusOK,
		`<form method="post" action="/ui/vulnerabilities/rescan">`, `<button type="submit" class="secondary">Run full scan</button>`)
	expect(t, "viewer", e.post(t, "/ui/vulnerabilities/rescan", url.Values{"csrf": {viewerCSRF}}, viewer), http.StatusForbidden)
	expect(t, "no csrf", e.post(t, "/ui/vulnerabilities/rescan", url.Values{}, admin), http.StatusForbidden)
	if got, err := e.store.RescanState(t.Context()); err != nil || got.Pending() {
		t.Fatalf("RescanState = %+v, %v: a refused request was stored", got, err)
	}
	r := e.post(t, "/ui/vulnerabilities/rescan", url.Values{"csrf": {csrf}}, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/vulnerabilities?done=rescan" {
		t.Fatalf("rescan: %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	expect(t, "requested", e.get(t, "/ui/vulnerabilities?done=rescan", admin), http.StatusOK, "Full scan requested.",
		`<span class="badge accent">full scan pending</span> asked for by alice`, `<button type="submit" class="secondary" disabled>Run full scan</button>`)
	expect(t, "again", e.post(t, "/ui/vulnerabilities/rescan", url.Values{"csrf": {csrf}}, admin), http.StatusConflict,
		"Full scan not requested.", "A full scan is already pending.")
	if !strings.Contains(e.audit.String(), `"action":"scan_rescan"`) {
		t.Errorf("audit log has no scan_rescan:\n%s", e.audit.String())
	}
	st, err := e.store.RescanState(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.FinishRescan(t.Context(), st.RequestedAt, st.RequestedAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	expect(t, "finished", e.get(t, "/ui/vulnerabilities", viewer), http.StatusOK, "Last full scan finished", "asked for by alice")
}

// TestVulnerabilitiesPageSecrets: with content inspection looking for
// secrets (ADR 0140) the page counts them, lists them beside the
// vulnerabilities as what they are, offers no waiver for them and never
// calls one blocked; an SBOM stowhouse generated is labelled so.
func TestVulnerabilitiesPageSecrets(t *testing.T) {
	e, _, sb := vulnEnv(t, func(c *config.Config) { c.Inspect.Enabled, c.Inspect.Secrets = true, true })
	ctx := t.Context()
	row := meta.SBOM{Coordinates: sb.Coordinates, ArtifactDigest: sb.ArtifactDigest, Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.5",
		Tool: "stowhouse 1", DocumentDigest: blob.Sum([]byte("generated")), DocumentSize: 9, Source: meta.SBOMSourceGenerated, CreatedAt: time.Now(), CreatedBy: "stowhouse"}
	row.Pin = testutil.PinBlob(t, e.store, row.DocumentDigest)
	gen, _, err := e.store.PutSBOM(ctx, row, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.PutScanResult(ctx, meta.ScanResult{SBOMID: gen.ID, Scanner: config.ScannerSecrets, Driver: meta.ScanDriverSecrets, ScannedAt: time.Now(),
		Findings: []meta.ScanFinding{{ID: "secret:private-key", Package: "package/<id_rsa>", Severity: meta.SeverityHigh, Kind: meta.FindingKindSecret,
			Layer: "sha256:" + strings.Repeat("ab", 32), Line: 3, Excerpt: "RSA private key (PEM)"}}}); err != nil {
		t.Fatal(err)
	}
	admin, _ := e.signIn(t, "alice", "admins")
	r := e.get(t, "/ui/vulnerabilities", admin)
	expect(t, "page", r, http.StatusOK,
		`<dt>Secrets</dt>`, `<span class="num">1</span> secret in stored artifacts`, `href="/ui/vulnerabilities?kind=secret">list them</a>`,
		// The counts by severity are of vulnerabilities only.
		`<a href="/ui/vulnerabilities" aria-current="true">All <span class="count">3</span></a>`,
		`>Secret</span> <a class="advisory" href="/ui/vulnerabilities?advisory=secret%3aprivate-key">secret:private-key</a>`,
		`<span class="filename">package/&lt;id_rsa&gt;</span> <span class="muted">line 3</span> <span class="reason">RSA private key (PEM)</span>`,
		`>Not judged by a rule</span>`, `by stowhouse-secrets`, `<option value="secret">secrets</option>`, `CVE-2024-0001`)
	if strings.Contains(r.body, "Waive secret:private-key") {
		t.Error("the page offers to waive a secret")
	}
	r = e.get(t, "/ui/vulnerabilities?kind=secret", admin)
	expect(t, "secrets only", r, http.StatusOK, `secret:private-key`, `<option value="secret" selected>secrets</option>`,
		`href="/api/v1/vulnerabilities.sarif?kind=secret" download>Export SARIF</a>`)
	if strings.Contains(r.body, "CVE-2024-0001") {
		t.Error("kind=secret lists a vulnerability")
	}
	expect(t, "bad kind", e.get(t, "/ui/vulnerabilities?kind=other", admin), http.StatusBadRequest)
	expect(t, "SBOMs", e.get(t, "/ui/sboms", admin), http.StatusOK, `>generated by stowhouse</span>`, `<option value="generated">generated</option>`)
	expect(t, "package", e.get(t, "/ui/hosted/npm-int/packages/left-pad", admin), http.StatusOK, `>generated by stowhouse</span>`)
}

// TestVulnerabilitiesPageWithoutScanning says scanning is off rather than
// showing an empty list, and refuses the full scan.
func TestVulnerabilitiesPageWithoutScanning(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	r := e.get(t, "/ui/vulnerabilities", admin)
	expect(t, "page", r, http.StatusOK, "Vulnerability scanning is not enabled on this server.", "<code>scan.enabled</code>")
	for _, s := range []string{"Run full scan", "Export SARIF", "Export CSV", "sevbar"} {
		if strings.Contains(r.body, s) {
			t.Errorf("page without scanning has %q", s)
		}
	}
	expect(t, "rescan", e.post(t, "/ui/vulnerabilities/rescan", url.Values{"csrf": {csrf}}, admin), http.StatusNotFound, "Vulnerability scanning")
}

// TestVulnerabilitiesPageVEX: what a VEX document that counts says shows with
// its finding, which a clearing one keeps from being shown as blocked.
func TestVulnerabilitiesPageVEX(t *testing.T) {
	e, _, sb := vulnEnv(t)
	ctx := t.Context()
	if _, _, err := e.store.PutVEX(ctx, meta.VEXDocument{Coordinates: sb.Coordinates, ArtifactDigest: sb.ArtifactDigest, Format: meta.VEXFormatOpenVEX, SpecVersion: "0.2.0",
		DocumentDigest: blob.Sum([]byte("vex")), DocumentSize: 3, Source: meta.VEXSourceUpload, CreatedAt: time.Now(), CreatedBy: "security", Statements: []meta.VEXStatement{
			{Vulnerability: "GHSA-aaaa-bbbb-cccc", Status: meta.VEXNotAffected, Justification: "component_not_present", Detail: "<b>"},
			{Vulnerability: "CVE-2024-0002", Status: meta.VEXUnderInvestigation}}}); err != nil {
		t.Fatal(err)
	}
	viewer, _ := e.signIn(t, "victor", "viewers")
	if r := e.get(t, "/ui/vulnerabilities?repo=npm-int", viewer); r.code != http.StatusOK || strings.Contains(r.body, "VEX") || strings.Count(r.body, ">Blocked</span>") != 2 {
		t.Errorf("a document nobody trusts shows: %d", r.code)
	}
	rule, err := e.srv.Admin().GetRule(ctx, "no-high")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.Admin().UpdateRule(ctx, "alice", "no-high", rule.Version, config.Rule{Name: "no-high", Type: config.RuleVulnerability,
		Params: &config.VulnerabilityParams{MaxSeverity: meta.SeverityMedium, OnUnscanned: "allow", VEXFrom: []string{"security"}}}); err != nil {
		t.Fatal(err)
	}
	r := e.get(t, "/ui/vulnerabilities?repo=npm-int", viewer)
	expect(t, "trusted", r, http.StatusOK, `accent" title="A VEX document of `, `sent by security, says so: component_not_present: &lt;b&gt;">VEX: not affected</span>`,
		`>VEX: under investigation</span>`, `>Export VEX</a>`)
	if n := strings.Count(r.body, ">Blocked</span>"); n != 1 {
		t.Errorf("%d findings shown as blocked, want 1", n)
	}
}
