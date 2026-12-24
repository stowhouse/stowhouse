package policy

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// noFacts is a provider nobody may ask.
func noFacts(t *testing.T) Provider {
	return ProviderFunc(func(_ context.Context, c coord.Coordinates) (VersionInfo, error) {
		t.Errorf("the facts of %s were asked for", c)
		return VersionInfo{}, errors.New("no facts")
	})
}

func scoped(r config.Rule, stages, packages []string) config.Rule {
	r.Stages, r.Packages = stages, packages
	return r
}

// verdicts are what e says of c at each stage, in the order of the stages.
func verdicts(t *testing.T, e *Engine, c coord.Coordinates, p Provider) map[Stage]Result {
	t.Helper()
	ctx := t.Context()
	many, err := e.EvaluateMany(ctx, []coord.Coordinates{c}, p)
	if err != nil {
		t.Fatal(err)
	}
	art, err := e.Evaluate(ctx, c, p)
	if err != nil {
		t.Fatal(err)
	}
	out := map[Stage]Result{StageMetadata: many[0], StageArtifact: art}
	if out[StagePublish], err = e.EvaluatePublish(ctx, VersionInfo{Coordinates: c, Licences: []string{"GPL-3.0-only"}}); err != nil {
		t.Fatal(err)
	}
	if out[StagePromote], err = e.EvaluatePromote(ctx, c, p); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestScopeStages: a rule judges at the stages it names and no other, and a
// listing and a download never disagree over it. "Block promotion, warn on
// download" is two rules, whose findings carry their own names.
func TestScopeStages(t *testing.T) {
	lic := func(name string, dry bool, stages ...string) config.Rule {
		r := licenceCfg(config.LicenceParams{Deny: []string{"GPL-3.0-only"}})
		r.Name, r.DryRun, r.Stages = name, dry, stages
		return r
	}
	const down, pub, prom = config.RuleStageDownload, config.RuleStagePublish, config.RuleStagePromote
	for _, tc := range []struct {
		name  string
		rules []config.Rule
		// refused and found are the refusing rule and the dry-run finding by
		// stage, "" for none.
		refused, found map[Stage]string
	}{
		{"every stage", []config.Rule{lic("all", false)},
			map[Stage]string{StageMetadata: "all", StageArtifact: "all", StagePublish: "all", StagePromote: "all"}, nil},
		{"download", []config.Rule{lic("d", false, down)}, map[Stage]string{StageMetadata: "d", StageArtifact: "d"}, nil},
		{"publish", []config.Rule{lic("p", false, pub)}, map[Stage]string{StagePublish: "p"}, nil},
		{"promote", []config.Rule{lic("m", false, prom)}, map[Stage]string{StagePromote: "m"}, nil},
		{"block promotion, warn on download", []config.Rule{lic("warn", true, down), lic("block", false, prom)},
			map[Stage]string{StagePromote: "block"}, map[Stage]string{StageMetadata: "warn", StageArtifact: "warn"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, time.Hour, tc.rules...)
			for range 2 { // The second time from the cache.
				for s, res := range verdicts(t, e, npm("x", "1.0.0"), declared("GPL-3.0-only")) {
					rule := ""
					if res.Refused() {
						rule = res.Rule
					}
					found := strings.Join(res.DryRunFindings, ",")
					if rule != tc.refused[s] || found != tc.found[s] {
						t.Errorf("%s: refused by %q, found by %q; want %q and %q (%s)", s, rule, found, tc.refused[s], tc.found[s], res.Reason)
					}
				}
			}
		})
	}
}

// TestScopeLoadsNothing: a rule that does not judge a package or a stage
// asks for no fact, reads no feed, starts no first-seen clock and does not
// fail closed over any of them.
func TestScopeLoadsNothing(t *testing.T) {
	age := minAgeRule(time.Hour)
	pom := licenceCfg(config.LicenceParams{Allow: []string{"MIT"}, OnUnknown: config.OnUnknownDeny})
	staged := stagedRuleCfg(map[string]string{"metadata": "deny", "artifact": "deny"})
	staged.Params.(*stagedParams).Fact = "none"
	vuln := vulnRule(config.OSVVulnerabilityParams{MaxSeverity: "low"}) // Its feed was never synced.
	for _, r := range []config.Rule{age, pom, staged, vuln} {
		for what, narrowed := range map[string]config.Rule{
			"package": scoped(r, nil, []string{"acme-*"}),
			"stage":   scoped(r, []string{config.RuleStagePromote}, nil),
		} {
			t.Run(r.Type+" "+what, func(t *testing.T) {
				store := newVulnStore()
				e, err := New(Options{Repo: "npmjs", Rules: []config.Rule{narrowed}, DecisionCacheTTL: time.Hour, Store: store, Now: (&clock{t: t0}).now})
				if err != nil {
					t.Fatal(err)
				}
				c := npm("left-pad", "1.0.0")
				many, err := e.EvaluateMany(t.Context(), []coord.Coordinates{c}, manySeen{noFacts(t)})
				if err != nil || many[0].Verdict != Allow || len(many[0].Rules) != 0 {
					t.Errorf("listing: %+v, %v", many, err)
				}
				got, err := e.Evaluate(t.Context(), c, noFacts(t))
				if err != nil || got.Verdict != Allow || len(got.Rules) != 0 || !strings.Contains(got.Reason, "no rule applies") {
					t.Errorf("download: %+v, %v", got, err)
				}
				screened, err := e.Screen(t.Context(), "npm", []string{"left-pad"}, func(map[string]bool) map[string][]string {
					t.Error("the versions were asked for")
					return nil
				})
				if err != nil || screened.Names["left-pad"] {
					t.Errorf("screen: %+v, %v", screened, err)
				}
				if store.batchSeen != 0 || len(store.firstSeen) != 0 {
					t.Errorf("first-seen times recorded: %v", store.firstSeen)
				}
			})
		}
	}
	// The package it is for is judged, and does fail closed.
	e, err := New(Options{Repo: "npmjs", Rules: []config.Rule{scoped(vuln, nil, []string{"acme-*"})}, Store: newVulnStore(), Now: (&clock{t: t0}).now})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := e.Evaluate(t.Context(), npm("acme-ui", "1.0.0"), longAgo); err != nil || !got.Refused() {
		t.Errorf("acme-ui without a feed: %+v, %v", got, err)
	}
}

// TestScopeFirstSeen: only the versions a minimum age covers start a clock.
func TestScopeFirstSeen(t *testing.T) {
	store := newFakeStore()
	e, _ := newTestEngine(t, store, &clock{t: t0}, 0, scoped(minAgeRule(time.Hour), nil, []string{"acme-*"}))
	a, b := npm("acme-ui", "1.0.0"), npm("left-pad", "1.0.0")
	got, err := e.EvaluateMany(t.Context(), []coord.Coordinates{a, b}, manySeen{seenFacts(time.Time{})})
	if err != nil || !got[0].Refused() || got[1].Refused() {
		t.Fatalf("%+v, %v", got, err)
	}
	if _, ok := store.firstSeen["npmjs|"+a.String()]; !ok || len(store.firstSeen) != 1 {
		t.Errorf("first seen: %v, want %s alone", store.firstSeen, a)
	}
}

// TestScopeUploads: the files of a listing are held back only for a
// minimum age that covers the package and judges downloads.
func TestScopeUploads(t *testing.T) {
	c := coord.Coordinates{Ecosystem: "pypi", Name: "six", Version: "1.0"}
	for _, tc := range []struct {
		stages, packages []string
		refused          bool
	}{
		{nil, nil, true},
		{[]string{config.RuleStageDownload}, []string{"six"}, true},
		{[]string{config.RuleStagePromote}, nil, false},
		{nil, []string{"seven"}, false},
	} {
		e, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, 0, scoped(minAgeRule(time.Hour), tc.stages, tc.packages))
		got, err := e.EvaluateUpload(t.Context(), c, "six-1.0.tar.gz", t0.Add(-time.Minute))
		if err != nil || got.Refused() != tc.refused {
			t.Errorf("stages %v, packages %v: %+v, %v", tc.stages, tc.packages, got, err)
		}
	}
}

// TestScopeSpellings: another spelling of a name is no way around a rule.
func TestScopeSpellings(t *testing.T) {
	for _, tc := range []struct {
		pattern, eco, name string
		hub, want          bool
	}{
		{"acme-*", "npm", "acme-ui", false, true},
		{"acme-*", "npm", "acmee", false, false},
		{"acme-*", "npm", "ACME-UI", false, true},
		{"acme-ui", "pypi", "Acme_UI", false, true},
		{"acme-ui", "cargo", "acme_ui", false, true},
		{"acme.ui", "nuget", "Acme.UI", false, true},
		{"@acme/*", "npm", "@acme/ui", false, true},
		{"alpine", "oci", "library/alpine", true, true},
		{"alpine", "oci", "library/alpine", false, false},
	} {
		r := config.Rule{Packages: []string{tc.pattern}}
		if got := RuleCovers(r, tc.hub, tc.eco, tc.name); got != tc.want {
			t.Errorf("%s covers %s:%s (Docker Hub %t) = %t", tc.pattern, tc.eco, tc.name, tc.hub, got)
		}
	}
	if !RuleCovers(config.Rule{}, false, "npm", "x") {
		t.Error("a rule without packages does not cover x")
	}
}

// TestScopeCacheKeys: changing the scope misses the cache, a rule that is
// out of a decision has no part in its key, and the hash of a rule set
// without scopes is the one the release before had.
func TestScopeCacheKeys(t *testing.T) {
	plain := []config.Rule{osvRule("osv"), minAgeRule(72 * time.Hour)}
	const before = "275b7e388e21aec85f79995f103ad8e59a4e341f24b8a9b12898cf88a193945c"
	if got := RuleSetHash("npmjs", false, plain); got != before {
		t.Errorf("hash of a rule set without scopes = %s, was %s: every cached decision is lost", got, before)
	}
	seen := map[string]bool{before: true}
	for _, r := range []config.Rule{
		scoped(plain[1], []string{config.RuleStageDownload}, nil),
		scoped(plain[1], []string{config.RuleStagePromote}, nil),
		scoped(plain[1], nil, []string{"a"}),
		scoped(plain[1], nil, []string{"b"}),
	} {
		h := RuleSetHash("npmjs", false, []config.Rule{plain[0], r})
		if seen[h] {
			t.Errorf("stages %v, packages %v do not change the hash", r.Stages, r.Packages)
		}
		seen[h] = true
	}

	key := func(e *Engine, name string, s Stage) string {
		t.Helper()
		k, err := e.cacheKey(t.Context(), npm(name, "1.0.0"), s, nil)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	withToken := func(token string) *Engine {
		r := scoped(stagedRuleCfg(nil), []string{config.RuleStageDownload}, []string{"acme-*"})
		r.Params.(*stagedParams).Token = token
		e, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, time.Hour, r)
		// The parameter is in the hash too; only the token is of interest.
		e.ruleSetHash = "h"
		return e
	}
	a, b := withToken("1"), withToken("2")
	if key(a, "acme-ui", StageArtifact) == key(b, "acme-ui", StageArtifact) {
		t.Error("the state of a rule that judges the package is not in the key")
	}
	if key(a, "left-pad", StageArtifact) != key(b, "left-pad", StageArtifact) {
		t.Error("the state of a rule for other packages is in the key")
	}
	if key(a, "acme-ui", StageMetadata) == key(a, "acme-ui", StageArtifact) {
		t.Error("a listing's decision is reused for a download, where the rule may answer differently")
	}
	if key(a, "left-pad", StageMetadata) != key(a, "left-pad", StageArtifact) {
		t.Error("a package no rule judges by stage has two decisions")
	}
}

// TestScopeScreen: a screened catalog leaves out what a narrowed rule
// refuses of the packages it covers.
func TestScopeScreen(t *testing.T) {
	list := listRule(config.PackageList{Allow: []config.PackageListEntry{{Ecosystem: "rubygems", Packages: []string{"acme"}}}})
	list.Packages = []string{"acme*"}
	e, err := New(Options{Repo: "gems", Rules: []config.Rule{list}, Store: newFakeStore(), Now: (&clock{t: t0}).now})
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"acme", "acme-ui", "rack"}
	got, err := e.Screen(t.Context(), "rubygems", names, func(map[string]bool) map[string][]string { return screenCatalog })
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, n := range names {
		if got.Names[n] {
			out = append(out, n)
		}
	}
	if !slices.Equal(out, []string{"acme-ui"}) {
		t.Errorf("left out %v, want acme-ui alone", out)
	}
}
