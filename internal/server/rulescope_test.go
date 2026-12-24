package server

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/evaluate"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestRuleScopeServed: a rule for some packages (ADR 0113) hides their
// refused versions from the listing, refuses their downloads and shows in
// their evaluations, all three alike, and has no part in any other
// package's.
func TestRuleScopeServed(t *testing.T) {
	npm := fakeupstream.NewNPM(t)
	fresh := time.Now().Add(-time.Hour)
	npm.Add(t, "acme-ui", "1.0.0", nil, fresh)
	npm.Add(t, "other", "1.0.0", nil, fresh)
	cfg := newWorld(t).configWith(t, "public", writerAuth())
	up := config.DefaultUpstream()
	up.URL, up.ArtifactHosts = npm.URL, []string{}
	cfg.Repositories = append(cfg.Repositories, config.Repository{Name: "scoped", Format: config.FormatNPM, Type: config.TypeProxy, Upstream: up, Policy: []string{"acme-age"}})
	cfg.Policy.Rules = append(cfg.Policy.Rules, config.Rule{Name: "acme-age", Type: config.RuleMinAge, MinAge: config.Duration(24 * time.Hour),
		OnError: config.FailClosed, Stages: []string{config.RuleStageDownload}, Packages: []string{"acme-*"}})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)
	for _, tc := range []struct {
		pkg     string
		outcome evaluate.Outcome
		rules   []string
		code    int
	}{
		{"acme-ui", evaluate.Refused, []string{"acme-age"}, http.StatusForbidden},
		{"other", evaluate.Allowed, nil, http.StatusOK},
	} {
		got := r.evaluated(t, tokenWriter, "scoped", true, "npm:"+tc.pkg+"@1.0.0")[0]
		var rules []string
		for _, x := range got.Rules {
			rules = append(rules, x.Name)
		}
		if got.Outcome != tc.outcome || !slices.Equal(rules, tc.rules) {
			t.Errorf("evaluation of %s = %+v, want %s by %v", tc.pkg, got, tc.outcome, tc.rules)
		}
		if tc.rules == nil && !strings.Contains(got.Reason, "no rule applies to this package") {
			t.Errorf("evaluation of %s: reason %q", tc.pkg, got.Reason)
		}
		_, doc := r.get(t, "/repository/scoped/"+tc.pkg)
		if listed := strings.Contains(doc, tc.pkg+"-1.0.0.tgz"); listed != (tc.code == http.StatusOK) {
			t.Errorf("%s listed = %t, and its download is %d", tc.pkg, listed, tc.code)
		}
		if code, body := r.get(t, "/repository/scoped/"+tc.pkg+"/-/"+tc.pkg+"-1.0.0.tgz"); code != tc.code {
			t.Errorf("download of %s = %d %.200s, want %d", tc.pkg, code, body, tc.code)
		}
	}
}

// TestGatingFeedsRuleScope: readiness does not wait for a feed whose rule
// judges no download.
func TestGatingFeedsRuleScope(t *testing.T) {
	rule := config.Rule{Name: "cves", Type: config.RuleOSVVulnerability, OnError: config.FailClosed,
		Params: &config.OSVVulnerabilityParams{MaxSeverity: "high"}}
	repo := config.Repository{Name: "npm-int", Format: config.FormatNPM, Type: config.TypeHosted, Policy: []string{"cves"}}
	for want, stages := range map[int][]string{1: nil, 0: {config.RuleStagePromote}} {
		rule.Stages = stages
		cfg := &config.Config{OSV: config.OSV{Enabled: true, Vulnerabilities: true}, Policy: config.Policy{Rules: []config.Rule{rule}}}
		if got := gatingFeeds(cfg, []config.Repository{repo}); len(got) != want {
			t.Errorf("stages %v: waits for %v, want %d feeds", stages, got, want)
		}
	}
}
