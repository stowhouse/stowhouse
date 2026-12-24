package policy

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// TestDecisionsGolden pins what the built-in rules decide, through the
// engine's public entry points, for a matrix of rule sets, store states and
// versions: verdicts, deciding rules, reasons, dry-run findings, cache
// expiry, cacheability and the per-rule breakdown. It was recorded before
// the rule registry and evaluation stages were introduced (ADR 0024), so
// any change in testdata/decisions.golden is a change in behaviour of the
// existing rules. Rule set hashes are left out on purpose: their values
// change when hashVersion is bumped, their properties are tested in
// TestRuleSetHash.
func TestDecisionsGolden(t *testing.T) {
	ctx := context.Background()
	failOpen := func(r config.Rule) config.Rule { r.OnError = config.FailOpen; return r }
	dry := func(r config.Rule) config.Rule { r.DryRun = true; return r }
	ruleSets := []struct {
		name   string
		rules  []config.Rule
		dryRun bool
	}{
		{"none", nil, false},
		{"osv", []config.Rule{osvRule("osv")}, false},
		{"osv fail-open", []config.Rule{failOpen(osvRule("osv"))}, false},
		{"min-age", []config.Rule{minAgeRule(72 * time.Hour)}, false},
		{"min-age fail-open", []config.Rule{failOpen(minAgeRule(72 * time.Hour))}, false},
		{"min-age dry-run", []config.Rule{dry(minAgeRule(72 * time.Hour))}, false},
		{"osv then min-age", []config.Rule{osvRule("osv"), minAgeRule(72 * time.Hour)}, false},
		{"dry osv then min-age", []config.Rule{dry(osvRule("osv")), minAgeRule(72 * time.Hour)}, false},
		{"repository dry-run", []config.Rule{osvRule("osv"), minAgeRule(72 * time.Hour)}, true},
	}
	pub := map[string]time.Time{
		"npm:evil@1.0.0":      t0.Add(-1000 * time.Hour),
		"npm:old@1.0.0":       t0.Add(-100 * time.Hour),
		"npm:young@1.0.0":     t0.Add(-time.Hour),
		"npm:future@1.0.0":    t0.Add(time.Hour),
		"npm:weird@nonsemver": t0.Add(-100 * time.Hour),
		"pypi:x@1.0":          t0.Add(-100 * time.Hour),
		"generic:f@1":         t0.Add(-100 * time.Hour),
	}
	versions := []coord.Coordinates{
		npm("evil", "1.0.0"),
		npm("old", "1.0.0"),
		npm("young", "1.0.0"),
		npm("future", "1.0.0"),
		npm("nopub", "1.0.0"),
		npm("weird", "nonsemver"),
		{Ecosystem: "pypi", Name: "x", Version: "1.0"},
		{Ecosystem: "generic", Name: "f", Version: "1"},
	}
	provider := ProviderFunc(func(_ context.Context, c coord.Coordinates) (VersionInfo, error) {
		return VersionInfo{Coordinates: c, Published: pub[c.String()]}, nil
	})

	var out strings.Builder
	for _, rs := range ruleSets {
		for _, mode := range []string{"evaluate", "evaluate-many", "nil-provider"} {
			store := newFakeStore()
			syncedFeed(store, "npm", `"v1"`, allVersions("evil", "MAL-1"),
				meta.MaliciousRecord{Ecosystem: "npm", Name: "weird", ID: "MAL-2", Ranges: []meta.Range{{Type: "SEMVER", Events: []meta.Event{{Introduced: "1.0.0"}}}}})
			clk := &clock{t: t0}
			e, err := New(Options{Repo: "repo", Rules: rs.rules, DecisionCacheTTL: time.Hour, Store: store, Now: clk.now, DryRun: rs.dryRun})
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&out, "== %s / %s\n", rs.name, mode)
			var first []Result
			switch mode {
			case "evaluate", "nil-provider":
				var p Provider = provider
				if mode == "nil-provider" {
					p = nil
				}
				for _, c := range versions {
					res, err := e.Evaluate(ctx, c, p)
					if err != nil {
						t.Fatal(err)
					}
					first = append(first, res)
				}
			case "evaluate-many":
				first, err = e.EvaluateMany(ctx, versions, provider)
				if err != nil {
					t.Fatal(err)
				}
			}
			second, err := e.EvaluateMany(ctx, versions, provider)
			if err != nil {
				t.Fatal(err)
			}
			for i, res := range first {
				writeResult(&out, res)
				fmt.Fprintf(&out, "   again: cached=%v verdict=%s\n", second[i].FromCache, second[i].Verdict)
			}
		}
		for _, f := range []struct {
			name string
			at   time.Time
		}{{"a.whl", t0.Add(-100 * time.Hour)}, {"b.whl", t0.Add(-time.Hour)}, {"c.whl", time.Time{}}} {
			store := newFakeStore()
			e, err := New(Options{Repo: "repo", Rules: rs.rules, Store: store, Now: (&clock{t: t0}).now, DryRun: rs.dryRun})
			if err != nil {
				t.Fatal(err)
			}
			res, err := e.EvaluateUpload(ctx, coord.Coordinates{Ecosystem: "pypi", Name: "x", Version: "1.0"}, f.name, f.at)
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&out, "== %s / upload %s\n", rs.name, f.name)
			writeResult(&out, res)
		}
	}
	golden(t, "decisions.golden", out.String())
}

func writeResult(out *strings.Builder, res Result) {
	fmt.Fprintf(out, "%s: %s rule=%q reason=%q findings=%q cached=%v expires=%s\n",
		res.Coordinates, res.Verdict, res.Rule, res.Reason, res.DryRunFindings, res.FromCache, fmtTime(res.ExpiresAt))
	for _, r := range res.Rules {
		fmt.Fprintf(out, "   %s(%s): outcome=%s verdict=%s dry=%v err=%v until=%s reason=%q\n",
			r.Rule, r.Type, r.Outcome, r.Verdict, r.DryRun, r.Err != nil, fmtTime(r.ValidUntil), r.Reason)
	}
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

// golden compares got with testdata/name, or rewrites it with -update.
func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		gl, wl := strings.Split(got, "\n"), strings.Split(string(want), "\n")
		for i := range min(len(gl), len(wl)) {
			if gl[i] != wl[i] {
				t.Fatalf("%s differs at line %d:\n got: %s\nwant: %s", path, i+1, gl[i], wl[i])
			}
		}
		t.Fatalf("%s differs in length: got %d lines, want %d", path, len(gl), len(wl))
	}
}
