package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

const exploitFeedsOn = "exploit_feeds: {kev: {enabled: true}, epss: {enabled: true}}\n"

func f64(f float64) *float64 { return &f }

// TestVulnerabilityConditionsParse: both rule types take the conditions,
// with or without a severity, and keep them through the JSON the runtime
// rules are stored as.
func TestVulnerabilityConditionsParse(t *testing.T) {
	cfg := mustParse(t, osvVulnerabilities+exploitFeedsOn+osvVulnerabilityFile(`      osv_vulnerability: {min_cvss: 9, kev: true, epss_above: 0.1, grace: 7d}
    - name: scans
      type: vulnerability
      vulnerability: {max_severity: high, min_cvss: 8.5, kev: true, epss_above: 0.25, grace: 36h}
`))
	want := []any{
		&OSVVulnerabilityParams{MinCVSS: f64(9), KEV: true, EPSSAbove: f64(0.1), Grace: Duration(7 * 24 * time.Hour)},
		&VulnerabilityParams{MaxSeverity: SeverityHigh, MinCVSS: f64(8.5), KEV: true, EPSSAbove: f64(0.25), Grace: Duration(36 * time.Hour)},
	}
	for i, r := range cfg.Policy.Rules {
		b, err := MarshalRuleJSON(r)
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParseRuleJSON(b)
		if err != nil || !reflect.DeepEqual(back.Params, r.Params) {
			t.Errorf("%s: JSON round trip %s: %#v, %v", r.Name, b, back.Params, err)
		}
		c, ok := VulnerabilityConditionsOf(r)
		if !ok || c.MinCVSS == nil || !c.KEV || c.EPSSAbove == nil || c.Grace == 0 {
			t.Errorf("%s: conditions %+v, %v", r.Name, c, ok)
		}
		if !reflect.DeepEqual(r.Params, want[i]) {
			t.Errorf("%s: %#v, want %#v", r.Name, r.Params, want[i])
		}
	}
	if _, ok := VulnerabilityConditionsOf(Rule{Type: RuleMinAge}); ok {
		t.Error("a min-age rule has conditions")
	}
	// A rule as it was before the conditions has the JSON it had, which its
	// cached decisions are keyed by.
	b, err := MarshalRuleJSON(Rule{Name: "old", Type: RuleOSVVulnerability, Params: &OSVVulnerabilityParams{MaxSeverity: SeverityHigh}})
	if err != nil || strings.Contains(string(b), "cvss") || strings.Contains(string(b), "kev") || strings.Contains(string(b), "grace") {
		t.Errorf("a rule without conditions = %s, %v", b, err)
	}
}

func TestVulnerabilityConditionsValidation(t *testing.T) {
	for _, tt := range []struct{ name, feeds, block, want string }{
		{"min_cvss 0", exploitFeedsOn, "{min_cvss: 0}", "osv_vulnerability.min_cvss: must be above 0 and at most 10, got 0"},
		{"min_cvss 10.1", exploitFeedsOn, "{min_cvss: 10.1}", "min_cvss: must be above 0"},
		{"min_cvss NaN", exploitFeedsOn, "{min_cvss: .nan}", "min_cvss: must be above 0"},
		{"epss a percentage", exploitFeedsOn, "{epss_above: 10}", "osv_vulnerability.epss_above: is a probability"},
		{"epss 0", exploitFeedsOn, "{epss_above: 0}", "epss_above: is a probability"},
		{"negative grace", exploitFeedsOn, "{max_severity: high, grace: -1h}", "osv_vulnerability.grace: "},
		{"grace for kev alone", exploitFeedsOn, "{kev: true, grace: 7d}", "osv_vulnerability.grace: has no effect"},
		{"grace alone", exploitFeedsOn, "{grace: 7d}", "osv_vulnerability.max_severity: must be one of"},
		{"kev false alone", exploitFeedsOn, "{kev: false}", "osv_vulnerability.max_severity: must be one of"},
		{"a severity that is none", exploitFeedsOn, "{max_severity: critical, kev: true}", "max_severity: must be one of"},
		{"kev without its feed", "exploit_feeds: {epss: {enabled: true}}\n", "{kev: true}", `rule "cve" has kev, which needs exploit_feeds.kev.enabled: true`},
		{"epss without its feed", "exploit_feeds: {kev: {enabled: true}}\n", "{epss_above: 0.1}", `rule "cve" has epss_above, which needs exploit_feeds.epss.enabled: true`},
		{"min_cvss needs no feed", "", "{min_cvss: 7, grace: 7d}", ""},
		{"feeds on", exploitFeedsOn, "{kev: true, epss_above: 0.1}", ""},
	} {
		_, err := Parse(strings.NewReader(osvVulnerabilities + tt.feeds + osvVulnerabilityFile("      osv_vulnerability: "+tt.block+"\n")))
		if (err != nil) != (tt.want != "") || err != nil && !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", tt.name, err, tt.want)
		}
	}
	// So is a rule and a repository that come at runtime.
	cfg := mustParse(t, osvVulnerabilities+osvVulnerabilityFile("      osv_vulnerability: {max_severity: high}\n"))
	rule, err := cfg.MergeRuntimeRule(Rule{Name: "kev", Type: RuleOSVVulnerability, Params: &OSVVulnerabilityParams{KEV: true}})
	if err != nil {
		t.Fatalf("a rule no repository uses: %v", err)
	}
	repo := cfg.Repositories[0]
	repo.Name, repo.Policy = "other", []string{"kev"}
	if _, err := cfg.WithRuntimeRules([]Rule{rule}).MergeRuntimeRepository(repo); err == nil || !strings.Contains(err.Error(), "exploit_feeds.kev.enabled") {
		t.Errorf("a runtime repository with a rule whose feed is off: %v", err)
	}
}

func TestExploitFeeds(t *testing.T) {
	d := mustParse(t, minimal).ExploitFeeds
	if d.KEV.Enabled || d.EPSS.Enabled || d.KEV.URL != DefaultKEVURL || d.EPSS.URL != DefaultEPSSURL || d.KEV.SyncInterval.Std() != time.Hour ||
		d.EPSS.SyncInterval.Std() != 6*time.Hour || d.EPSS.Timeout <= 0 || d.EPSS.MaxDownloadBytes <= 0 {
		t.Errorf("defaults = %+v", d)
	}
	// A mirror, under any path.
	c := mustParse(t, minimal+"exploit_feeds:\n  readiness_grace: 10m\n  kev: {enabled: true, url: \"https://mirror.example/feeds/kev.json\", sync_interval: 12h}\n").ExploitFeeds
	if !c.KEV.Enabled || c.EPSS.Enabled || c.KEV.URL != "https://mirror.example/feeds/kev.json" || c.KEV.SyncInterval.Std() != 12*time.Hour || c.KEV.Timeout != d.KEV.Timeout || c.ReadinessGrace.Std() != 10*time.Minute {
		t.Errorf("mirror = %+v", c)
	}
	for block, want := range map[string]string{
		"kev: {enabled: true, url: kev.json}":         "exploit_feeds.kev.url: ",
		"epss: {enabled: true, url: \"\"}":            "exploit_feeds.epss.url: ",
		"epss: {enabled: true, sync_interval: 0s}":    "exploit_feeds.epss.sync_interval: must be positive",
		"epss: {enabled: true, timeout: 0s}":          "exploit_feeds.epss.timeout: must be positive",
		"kev: {enabled: true, max_download_bytes: 0}": "exploit_feeds.kev.max_download_bytes: must be positive",
		"readiness_grace: -1s":                        "exploit_feeds.readiness_grace: ",
	} {
		if _, err := Parse(strings.NewReader(minimal + "exploit_feeds:\n  " + block + "\n")); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", block, err, want)
		}
	}
}
