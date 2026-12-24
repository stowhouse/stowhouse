package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// fakeEvidence answers Assess from fields and counts generation reads.
type fakeEvidence struct {
	mu         sync.Mutex
	a          Assessment
	err        error
	gen        int64
	genErr     error
	genReads   int
	lastDigest string
	scanners   []string
	vex        []meta.VEXDocument
	vexErr     error
}

func (f *fakeEvidence) VEX(_ context.Context, _ coord.Coordinates, by []string) ([]meta.VEXDocument, error) {
	out := []meta.VEXDocument{}
	for _, d := range f.vex {
		if slices.Contains(by, d.CreatedBy) {
			out = append(out, d)
		}
	}
	return out, f.vexErr
}

func (f *fakeEvidence) Scanners() []string {
	if f.scanners == nil {
		return []string{"trivy", "grype"}
	}
	return f.scanners
}

func (f *fakeEvidence) StoredFacts(context.Context, policy.FactKind, coord.Coordinates, string) ([]policy.Fact, error) {
	return nil, nil
}

func (f *fakeEvidence) Assess(_ context.Context, _ coord.Coordinates, digest string) (Assessment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastDigest = digest
	return f.a, f.err
}

func (f *fakeEvidence) ScanGeneration(context.Context) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.genReads++
	return f.gen, f.genErr
}

func vulnRule(p config.VulnerabilityParams) config.Rule {
	return config.Rule{Name: "vulns", Type: config.RuleVulnerability, OnError: config.FailClosed, Params: &p}
}

func newEngine(t *testing.T, ev policy.Facts, now func() time.Time, rules ...config.Rule) *policy.Engine {
	t.Helper()
	e, err := policy.New(policy.Options{Repo: "npm", Rules: rules, DecisionCacheTTL: time.Hour, Store: testutil.NewStore(), Facts: ev, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

var lodash = coord.Coordinates{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"}

func scanned(scanner string, fs ...meta.ScanFinding) meta.ScanResult {
	return meta.ScanResult{SBOMID: 1, Scanner: scanner, Driver: "trivy", DBVersion: "2@x", ScannedAt: time.Now(), Findings: fs}
}

func sev(id, s string, fixed ...string) meta.ScanFinding {
	return meta.ScanFinding{ID: id, Package: "lodash", Version: "4.17.20", Severity: s, FixedVersions: fixed}
}

func promote(t *testing.T, e *policy.Engine, info policy.VersionInfo) policy.Result {
	t.Helper()
	res, err := e.EvaluatePromote(context.Background(), info.Coordinates, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		return info, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// TestVulnerabilityMaxSeverity: a finding above max_severity refuses;
// at or below it allows; none refuses any finding, unknown included.
func TestVulnerabilityMaxSeverity(t *testing.T) {
	for _, tc := range []struct {
		max     string
		finding string
		refused bool
	}{
		{config.SeverityHigh, meta.SeverityCritical, true},
		{config.SeverityHigh, meta.SeverityHigh, false},
		{config.SeverityMedium, meta.SeverityHigh, true},
		{config.SeverityLow, meta.SeverityMedium, true},
		{config.SeverityLow, meta.SeverityNegligible, false},
		{config.SeverityNegligible, meta.SeverityLow, true},
		{config.SeverityUnknown, meta.SeverityNegligible, true},
		{config.SeverityUnknown, meta.SeverityUnknown, false},
		{config.SeverityNone, meta.SeverityUnknown, true},
	} {
		ev := &fakeEvidence{a: Assessment{SBOMs: 1, Results: []meta.ScanResult{scanned("trivy", sev("CVE-1", tc.finding, "4.17.21"))}}}
		e := newEngine(t, ev, time.Now, vulnRule(config.VulnerabilityParams{MaxSeverity: tc.max}))
		res := promote(t, e, policy.VersionInfo{Coordinates: lodash})
		if res.Refused() != tc.refused {
			t.Errorf("max %s, finding %s: %s %q", tc.max, tc.finding, res.Verdict, res.Reason)
		}
		if tc.refused && !strings.Contains(res.Reason, "1 vulnerability above "+tc.max+": CVE-1 ("+tc.finding+", lodash 4.17.20, fixed in 4.17.21) [trivy] (trivy db 2@x)") {
			t.Errorf("reason = %q", res.Reason)
		}
	}
}

// TestVulnerabilityIgnore: an ignored ID or alias, in any case, never
// refuses.
func TestVulnerabilityIgnore(t *testing.T) {
	f := sev("CVE-2021-23337", meta.SeverityCritical)
	f.Aliases = []string{"GHSA-35jh-r3h4-6jhm"}
	ev := &fakeEvidence{a: Assessment{SBOMs: 1, Results: []meta.ScanResult{scanned("trivy", f)}}}
	for _, ignore := range []string{"cve-2021-23337", "GHSA-35JH-R3H4-6JHM"} {
		e := newEngine(t, ev, time.Now, vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh, Ignore: []string{ignore}}))
		if res := promote(t, e, policy.VersionInfo{Coordinates: lodash}); res.Refused() || !strings.Contains(res.Reason, "1 ignored") {
			t.Errorf("ignore %s: %s %q", ignore, res.Verdict, res.Reason)
		}
	}
	e := newEngine(t, ev, time.Now, vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh, Ignore: []string{"CVE-0"}}))
	if res := promote(t, e, policy.VersionInfo{Coordinates: lodash}); !res.Refused() {
		t.Errorf("another ID ignored the finding: %q", res.Reason)
	}
}

// TestVulnerabilityFixableOnly: with fixable_only, a finding without a
// fixed version does not count.
func TestVulnerabilityFixableOnly(t *testing.T) {
	ev := &fakeEvidence{a: Assessment{SBOMs: 1, Results: []meta.ScanResult{scanned("trivy", sev("CVE-1", meta.SeverityCritical))}}}
	if res := promote(t, newEngine(t, ev, time.Now, vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh, FixableOnly: true})),
		policy.VersionInfo{Coordinates: lodash}); res.Refused() {
		t.Errorf("unfixable finding refused: %q", res.Reason)
	}
	if res := promote(t, newEngine(t, ev, time.Now, vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh})),
		policy.VersionInfo{Coordinates: lodash}); !res.Refused() || !strings.Contains(res.Reason, "no fix") {
		t.Errorf("without fixable_only: %s %q", res.Verdict, res.Reason)
	}
}

// TestVulnerabilityOnUnscanned: a version without SBOMs, or with SBOMs
// not scanned yet, gets on_unscanned (warn by default).
func TestVulnerabilityOnUnscanned(t *testing.T) {
	for _, tc := range []struct {
		on      string
		a       Assessment
		refused bool
		reason  string
	}{
		{"", Assessment{}, false, "warning: no SBOM is stored for npm:lodash@4.17.20; allowed by on_unscanned: warn"},
		{config.OnUnknownAllow, Assessment{}, false, "allowed by on_unscanned: allow"},
		{config.OnUnknownDeny, Assessment{}, true, "refused by on_unscanned: deny"},
		{config.OnUnknownDeny, Assessment{SBOMs: 2}, true, "has 2 SBOM(s), not scanned yet; refused"},
	} {
		ev := &fakeEvidence{a: tc.a}
		e := newEngine(t, ev, time.Now, vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh, OnUnscanned: tc.on}))
		if res := promote(t, e, policy.VersionInfo{Coordinates: lodash}); res.Refused() != tc.refused || !strings.Contains(res.Reason, tc.reason) {
			t.Errorf("on %q, %+v: %s %q", tc.on, tc.a, res.Verdict, res.Reason)
		}
	}
	// A versionless publish (a generic file) has no SBOM.
	e := newEngine(t, &fakeEvidence{}, time.Now, vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh, OnUnscanned: config.OnUnknownDeny}))
	res, err := e.EvaluatePublish(context.Background(), policy.VersionInfo{Coordinates: coord.Coordinates{Ecosystem: "generic", Name: "f"}})
	if err != nil || !res.Refused() || !strings.Contains(res.Reason, "has no version") {
		t.Errorf("versionless = %+v, %v", res, err)
	}
}

// TestVulnerabilityPartialCoverage: when some (SBOM, scanner) pair has no
// successful scan, clean results from the others are not a clean verdict:
// on_unscanned decides, and the reason says how many are missing. A
// finding above the threshold still refuses.
func TestVulnerabilityPartialCoverage(t *testing.T) {
	partial := Assessment{SBOMs: 2, Results: []meta.ScanResult{scanned("trivy")}, Missing: 3}
	for _, tc := range []struct {
		on      string
		refused bool
		reason  string
	}{
		{config.OnUnknownDeny, true, "3 of 4 SBOM scan(s) of npm:lodash@4.17.20 have not succeeded yet; the others found nothing above high (trivy db 2@x); refused by on_unscanned: deny"},
		{"", false, "warning: 3 of 4 SBOM scan(s)"},
		{config.OnUnknownAllow, false, "allowed by on_unscanned: allow"},
	} {
		e := newEngine(t, &fakeEvidence{a: partial}, time.Now, vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh, OnUnscanned: tc.on}))
		if res := promote(t, e, policy.VersionInfo{Coordinates: lodash}); res.Refused() != tc.refused || !strings.Contains(res.Reason, tc.reason) {
			t.Errorf("on %q: %s %q", tc.on, res.Verdict, res.Reason)
		}
	}
	hit := Assessment{SBOMs: 2, Results: []meta.ScanResult{scanned("trivy", sev("CVE-1", meta.SeverityCritical))}, Missing: 3}
	e := newEngine(t, &fakeEvidence{a: hit}, time.Now, vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh, OnUnscanned: config.OnUnknownAllow}))
	if res := promote(t, e, policy.VersionInfo{Coordinates: lodash}); !res.Refused() || !strings.Contains(res.Reason, "CVE-1") {
		t.Errorf("a finding with partial coverage = %s %q", res.Verdict, res.Reason)
	}
}

// TestVulnerabilityUnion: findings of several scanners and SBOMs count
// together, each finding once; the reason names the first few.
func TestVulnerabilityUnion(t *testing.T) {
	var fs []meta.ScanFinding
	for i := range 7 {
		fs = append(fs, sev(fmt.Sprintf("CVE-%d", i), meta.SeverityCritical))
	}
	ev := &fakeEvidence{a: Assessment{SBOMs: 2, Results: []meta.ScanResult{scanned("grype", fs[0]), scanned("trivy", fs...)}}}
	res := promote(t, newEngine(t, ev, time.Now, vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh})), policy.VersionInfo{Coordinates: lodash})
	if !res.Refused() || !strings.HasPrefix(res.Reason, "7 vulnerabilities above high: CVE-0 (") || !strings.Contains(res.Reason, "; and 2 more (grype db 2@x, trivy db 2@x)") {
		t.Errorf("reason = %q", res.Reason)
	}
	ev = &fakeEvidence{a: Assessment{SBOMs: 2, Results: []meta.ScanResult{scanned("grype"), {SBOMID: 2, Scanner: "grype", ScannedAt: time.Now()}}}}
	res = promote(t, newEngine(t, ev, time.Now, vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh})), policy.VersionInfo{Coordinates: lodash})
	if res.Refused() || !strings.Contains(res.Reason, "no vulnerability above high in the latest scans of 2 SBOM(s) (grype db 2@x, grype)") {
		t.Errorf("clean reason = %q", res.Reason)
	}
}

// TestVulnerabilityStages: the rule judges downloads, publishes and
// promotions, not metadata listings; it passes the artifact digest on.
func TestVulnerabilityStages(t *testing.T) {
	ev := &fakeEvidence{a: Assessment{SBOMs: 1, Results: []meta.ScanResult{scanned("trivy", sev("CVE-1", meta.SeverityCritical))}}}
	e := newEngine(t, ev, time.Now, vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh}))
	ctx := context.Background()
	rs, err := e.EvaluateMany(ctx, []coord.Coordinates{lodash}, nil)
	if err != nil || rs[0].Refused() {
		t.Errorf("metadata = %+v, %v", rs, err)
	}
	// No provider at the artifact stage: judged without a digest.
	res, err := e.Evaluate(ctx, lodash, nil)
	if err != nil || !res.Refused() || ev.lastDigest != "" {
		t.Errorf("artifact = %+v, %v, digest %q", res, err, ev.lastDigest)
	}
	d := blob.Sum([]byte("tarball")).String()
	res, err = e.EvaluatePublish(ctx, policy.VersionInfo{Coordinates: lodash, ArtifactDigest: d})
	if err != nil || !res.Refused() || ev.lastDigest != d {
		t.Errorf("publish = %+v, %v, digest %q", res, err, ev.lastDigest)
	}
	// Facts that cannot be read are an error for on_error.
	failing := policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{}, errBoom
	})
	if res, _ := e.EvaluatePromote(ctx, lodash, failing); !res.Refused() || !strings.Contains(res.Reason, "could not decide") {
		t.Errorf("failing provider = %+v", res)
	}
	ev.err = errBoom
	if res := promote(t, e, policy.VersionInfo{Coordinates: lodash}); !res.Refused() || !strings.Contains(res.Reason, "boom") {
		t.Errorf("assess failure = %+v", res)
	}
}

// TestVulnerabilityStateToken: a new scan generation misses the cached
// decision; the generation is read at most once per GenerationTTL.
func TestVulnerabilityStateToken(t *testing.T) {
	clk := &clock{t: time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)}
	ev := &fakeEvidence{gen: 1, a: Assessment{SBOMs: 1, Results: []meta.ScanResult{scanned("trivy")}}}
	e := newEngine(t, ev, clk.now, vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh}))
	ctx := context.Background()
	if res, _ := e.Evaluate(ctx, lodash, nil); res.Refused() || res.FromCache {
		t.Fatalf("first = %+v", res)
	}
	ev.a = Assessment{SBOMs: 1, Results: []meta.ScanResult{scanned("trivy", sev("CVE-1", meta.SeverityCritical))}}
	ev.gen = 2
	if res, _ := e.Evaluate(ctx, lodash, nil); !res.FromCache {
		t.Errorf("within the TTL the old decision serves: %+v", res)
	}
	clk.add(GenerationTTL)
	if res, _ := e.Evaluate(ctx, lodash, nil); !res.Refused() || res.FromCache {
		t.Errorf("after a new generation = %+v", res)
	}
	if ev.genReads != 2 {
		t.Errorf("generation read %d times, want 2", ev.genReads)
	}
	// A failing read bypasses the cache; the evaluation still runs.
	ev.genErr = errBoom
	clk.add(GenerationTTL)
	if res, _ := e.Evaluate(ctx, lodash, nil); !res.Refused() || res.FromCache {
		t.Errorf("with a failing generation = %+v", res)
	}
}

// TestVulnerabilityStateTokenScanners: the token names the configured
// scanners, so a restart that adds or removes one does not reuse
// decisions cached in the shared store under the old set.
func TestVulnerabilityStateTokenScanners(t *testing.T) {
	token := func(scanners ...string) string {
		t.Helper()
		ev := &fakeEvidence{gen: 7, scanners: scanners}
		impl, err := newRule(vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh}), policy.RuleDeps{Facts: ev, Now: time.Now})
		if err != nil {
			t.Fatal(err)
		}
		tok, err := impl.StateToken(context.Background(), lodash)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	both, one := token("trivy", "grype"), token("trivy")
	if both != "scan=7;scanners=grype,trivy" || one != "scan=7;scanners=trivy" {
		t.Errorf("tokens = %q, %q", both, one)
	}
	if token("grype", "trivy") != both {
		t.Error("the token depends on the scanners' order")
	}
}

func TestNewRuleRefused(t *testing.T) {
	if _, err := policy.New(policy.Options{Repo: "npm", Rules: []config.Rule{vulnRule(config.VulnerabilityParams{MaxSeverity: config.SeverityHigh})},
		Store: testutil.NewStore(), Facts: plainFacts{}}); err == nil || !strings.Contains(err.Error(), "needs scan results") {
		t.Errorf("facts without scans: %v", err)
	}
	r := vulnRule(config.VulnerabilityParams{})
	r.Params = nil
	if _, err := newRule(r, policy.RuleDeps{Facts: &fakeEvidence{}}); err == nil {
		t.Error("no block accepted")
	}
	for _, s := range []string{"critical", "severe"} {
		if _, err := newRule(vulnRule(config.VulnerabilityParams{MaxSeverity: s}), policy.RuleDeps{Facts: &fakeEvidence{}}); err == nil {
			t.Errorf("max_severity %s accepted", s)
		}
	}
}

type plainFacts struct{}

func (plainFacts) StoredFacts(context.Context, policy.FactKind, coord.Coordinates, string) ([]policy.Fact, error) {
	return nil, nil
}

func TestFacts(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.putSBOM(t, "npm:lodash@4.17.20", "tarball", "a")
	b := e.putSBOM(t, "npm:lodash@4.17.20", "other bytes", "b")
	e.putSBOM(t, "npm:lodash@4.17.21", "tarball", "c")
	put := func(id int64, scanner string, fs ...meta.ScanFinding) {
		if _, err := e.store.PutScanResult(ctx, meta.ScanResult{SBOMID: id, Scanner: scanner, Driver: "trivy", DBVersion: "1",
			ScannedAt: time.Now(), Findings: fs}); err != nil {
			t.Fatal(err)
		}
	}
	put(a.ID, "trivy", sev("CVE-1", meta.SeverityHigh))
	put(b.ID, "trivy")
	put(b.ID, "removed")
	if err := e.store.RecordScanFailure(ctx, meta.ScanFailure{SBOMID: a.ID, Scanner: "grype", Driver: "grype", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	f := NewFacts(e.store, []string{"trivy", "grype"})

	got, err := f.Assess(ctx, lodash, "")
	if err != nil || got.SBOMs != 2 || len(got.Results) != 2 || got.Missing != 2 {
		t.Errorf("every artifact = %+v, %v", got, err)
	}
	got, err = f.Assess(ctx, lodash, blob.Sum([]byte("tarball")).String())
	if err != nil || got.SBOMs != 1 || len(got.Results) != 1 || got.Results[0].SBOMID != a.ID || got.Missing != 1 {
		t.Errorf("by sha256 = %+v, %v", got, err)
	}
	// Another algorithm cannot select by bytes: every SBOM counts.
	if got, _ = f.Assess(ctx, lodash, "sha512:abcd"); got.SBOMs != 2 {
		t.Errorf("by sha512 = %+v", got)
	}
	if got, _ = f.Assess(ctx, coord.Coordinates{Ecosystem: "npm", Name: "none", Version: "1"}, ""); got.SBOMs != 0 || got.Results != nil {
		t.Errorf("no sboms = %+v", got)
	}
	if g, err := f.ScanGeneration(ctx); err != nil || g != 3 {
		t.Errorf("generation = %d, %v", g, err)
	}

	facts, err := f.StoredFacts(ctx, policy.FactScan, lodash, "")
	if err != nil || len(facts) != 2 || facts[0].Source != "trivy" || facts[0].Digest != a.ArtifactDigest.String() {
		t.Fatalf("facts = %+v, %v", facts, err)
	}
	var data scanFact
	if err := json.Unmarshal(facts[0].Data, &data); err != nil || data.SBOMID != a.ID || len(data.Findings) != 1 || data.DBVersion != "1" {
		t.Errorf("fact data = %s, %v", facts[0].Data, err)
	}
	if facts, err := f.StoredFacts(ctx, policy.FactSBOM, lodash, ""); facts != nil || err != nil {
		t.Errorf("other kind = %v, %v", facts, err)
	}

	bad := NewFacts(failingFactsStore{e.store, true, false}, nil)
	if _, err := bad.Assess(ctx, lodash, ""); !errors.Is(err, errBoom) {
		t.Errorf("list sboms failure = %v", err)
	}
	if _, err := bad.StoredFacts(ctx, policy.FactScan, lodash, ""); !errors.Is(err, errBoom) {
		t.Errorf("facts list failure = %v", err)
	}
	bad = NewFacts(failingFactsStore{e.store, false, true}, nil)
	if _, err := bad.Assess(ctx, lodash, ""); !errors.Is(err, errBoom) {
		t.Errorf("list results failure = %v", err)
	}
	if _, err := bad.StoredFacts(ctx, policy.FactScan, lodash, ""); !errors.Is(err, errBoom) {
		t.Errorf("facts results failure = %v", err)
	}
}

type failingFactsStore struct {
	FactsStore
	sboms, results bool
}

func (f failingFactsStore) ListSBOMs(ctx context.Context, q meta.SBOMFilter) ([]meta.SBOM, error) {
	if f.sboms {
		return nil, errBoom
	}
	return f.FactsStore.ListSBOMs(ctx, q)
}

func (f failingFactsStore) ListScanResults(ctx context.Context, ids []int64) ([]meta.ScanResult, error) {
	if f.results {
		return nil, errBoom
	}
	return f.FactsStore.ListScanResults(ctx, ids)
}

// TestGate holds the exported threshold to the rule's own judgement of one
// finding: severity above the maximum, the ignore list by ID or alias,
// and fixable_only.
func TestGate(t *testing.T) {
	high := meta.ScanFinding{ID: "CVE-2024-1", Aliases: []string{"GHSA-aaaa"}, Package: "a", Severity: meta.SeverityHigh}
	fixable := high
	fixable.FixedVersions = []string{"1.0.1"}
	low := meta.ScanFinding{ID: "CVE-2024-2", Package: "a", Severity: meta.SeverityLow}
	for _, tc := range []struct {
		name string
		p    config.VulnerabilityParams
		f    meta.ScanFinding
		want bool
	}{
		{"above the maximum", config.VulnerabilityParams{MaxSeverity: "medium"}, high, true},
		{"at the maximum", config.VulnerabilityParams{MaxSeverity: "high"}, high, false},
		{"below the maximum", config.VulnerabilityParams{MaxSeverity: "medium"}, low, false},
		{"none refuses any", config.VulnerabilityParams{MaxSeverity: "none"}, low, true},
		{"ignored by id", config.VulnerabilityParams{MaxSeverity: "low", Ignore: []string{"cve-2024-1"}}, high, false},
		{"ignored by alias", config.VulnerabilityParams{MaxSeverity: "low", Ignore: []string{"GHSA-AAAA"}}, high, false},
		{"fixable only, no fix", config.VulnerabilityParams{MaxSeverity: "low", FixableOnly: true}, high, false},
		{"fixable only, fix", config.VulnerabilityParams{MaxSeverity: "low", FixableOnly: true}, fixable, true},
	} {
		g, err := NewGate(&tc.p)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := g.Judge(tc.f, policy.Exploits{}, nil, time.Time{}).Refused; got != tc.want {
			t.Errorf("%s: Refuses = %v, want %v", tc.name, got, tc.want)
		}
	}
	if _, err := NewGate(nil); err == nil {
		t.Error("NewGate(nil) = nil error")
	}
	if _, err := NewGate(&config.VulnerabilityParams{MaxSeverity: "critical"}); err == nil {
		t.Error("NewGate with max_severity critical = nil error")
	}
}
