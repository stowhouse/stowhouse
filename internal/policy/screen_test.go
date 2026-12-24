package policy

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

type heldNames struct{ got []string }

func (h *heldNames) Held(r meta.HeldNameRecord)         { h.got = append(h.got, r.Name) }
func (*heldNames) Review(string, string, string) Review { return Review{} }

// screenCatalog are gems with their versions, some built for a platform.
var screenCatalog = map[string][]string{
	"rack":     {"2.0.0", "2.1.0", "3.0.0.beta1", "3.0.0"},
	"nokogiri": {"1.15.0", "1.16.0-x86_64-linux", "1.16.0-java", "1.17.0"},
	"evil":     {"1.0", "1.1"},
	"evil-one": {"1.0", "1.1"},
	"acme":     {"9.0"},
	"acme-ui":  {"9.0"},
	"acmee-ui": {"9.0"},
	"old":      {"0.1", "2.0"},
	"plain":    {"1.0"},
	"Rack":     {"1.0"},
}

func gemRecord(id, name string, versions []string, events ...meta.Event) (m meta.MaliciousRecord, v meta.VulnerabilityRecord) {
	var ranges []meta.Range
	if len(events) > 0 {
		ranges = []meta.Range{{Type: "ECOSYSTEM", Events: events}}
	}
	return meta.MaliciousRecord{Ecosystem: "RubyGems", Name: name, ID: "MAL-" + id, Versions: versions, Ranges: ranges},
		meta.VulnerabilityRecord{Ecosystem: "RubyGems", Name: name, ID: "GHSA-" + id, Severity: "critical", Versions: versions, Ranges: ranges}
}

var longAgo = ProviderFunc(func(_ context.Context, c coord.Coordinates) (VersionInfo, error) {
	return VersionInfo{Coordinates: c, Published: t0.Add(-1000 * time.Hour)}, nil
})

// TestScreen: what Screen finds in a catalog is what judging each of its
// versions finds, for every rule that needs only coordinates, and it asks
// for the versions of no package it can decide on without.
func TestScreen(t *testing.T) {
	evil, _ := gemRecord("1", "evil", nil, meta.Event{Introduced: "0"})
	one, _ := gemRecord("2", "evil-one", []string{"1.1"})
	_, noko := gemRecord("3", "nokogiri", nil, meta.Event{Introduced: "1.16.0"}, meta.Event{Fixed: "1.17.0"})
	_, rack := gemRecord("4", "rack", nil, meta.Event{Introduced: "0"}, meta.Event{Fixed: "3.0.0-beta1"})
	list := func(p config.PackageList) config.Rule {
		return config.Rule{Name: "list", Type: config.RulePackageList, OnError: config.FailClosed, Params: &p}
	}
	entry := func(name string, versions ...string) config.PackageListEntry {
		return config.PackageListEntry{Ecosystem: "rubygems", Packages: []string{name}, Versions: versions}
	}
	mal := config.Rule{Name: "mal", Type: config.RuleOSVMalicious, OnError: config.FailClosed}
	dry := mal
	dry.DryRun = true
	for _, tc := range []struct {
		name  string
		rules []config.Rule
		ok    []Approval
		// asked are the packages whose versions are asked for.
		asked   []string
		refused int
	}{
		{"nothing", nil, nil, nil, 0},
		{"only other rules", []config.Rule{minAgeRule(time.Hour)}, nil, nil, 0},
		{"malicious", []config.Rule{mal}, nil, []string{"evil", "evil-one"}, 3},
		{"a dry-run rule", []config.Rule{dry}, nil, nil, 0},
		{"vulnerable", []config.Rule{vulnRule(config.OSVVulnerabilityParams{MaxSeverity: "medium"})}, nil, []string{"nokogiri", "rack"}, 4},
		{"deny", []config.Rule{list(config.PackageList{Deny: []config.PackageListEntry{entry("old"), entry("rack", ">=3.0.0.a")}})}, nil, []string{"Rack", "rack"}, 4},
		{"allow", []config.Rule{list(config.PackageList{Allow: []config.PackageListEntry{entry("rack", "<2.1"), entry("plain")}})}, nil, []string{"rack"}, 17},
		{"confusion", []config.Rule{depConfRule(config.FailClosed, config.DependencyConfusion{InternalNames: []string{"acme", "acme-ui"}})}, nil, nil, 3},
		{"approved", []config.Rule{mal, list(config.PackageList{Deny: []config.PackageListEntry{entry("old")}})},
			[]Approval{{ID: "a", Repo: "gems", Package: "*", Versions: []string{"1.0", "0.1"}, Rules: []string{"mal", "list"}, Reason: "seen", Expires: t0.Add(time.Hour)}},
			[]string{"evil", "evil-one", "old"}, 3},
		{"waived", []config.Rule{vulnRule(config.OSVVulnerabilityParams{MaxSeverity: "medium"})},
			[]Approval{{ID: "w", Repo: "gems", Package: "rack", Versions: []string{"2.1.0"}, Advisory: "ghsa-4", Reason: "not called", Expires: t0.Add(time.Hour)}},
			[]string{"nokogiri", "rack"}, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newVulnStore()
			store.sync("RubyGems", "v1", noko, rack)
			syncedFeed(store.fakeStore, "RubyGems", `"m1"`, evil, one)
			held := &heldNames{}
			e, err := New(Options{Repo: "gems", Rules: tc.rules, Store: store, Now: (&clock{t: t0}).now, Reviews: held, Approvals: &liveApprovals{as: tc.ok}})
			if err != nil {
				t.Fatal(err)
			}
			names := make([]string, 0, len(screenCatalog))
			for n := range screenCatalog {
				names = append(names, n)
			}
			var asked []string
			got, err := e.Screen(t.Context(), "rubygems", names, func(which map[string]bool) map[string][]string {
				for n := range which {
					asked = append(asked, n)
				}
				return screenCatalog
			})
			if err != nil {
				t.Fatal(err)
			}
			if slices.Sort(asked); !slices.Equal(asked, tc.asked) {
				t.Errorf("asked for the versions of %q, want %q", asked, tc.asked)
			}
			if len(held.got) > 0 {
				t.Errorf("held %q, which nobody asked for", held.got)
			}
			refused := 0
			for name, versions := range screenCatalog {
				for _, v := range versions {
					c := coord.Coordinates{Ecosystem: "rubygems", Name: name, Version: v}
					want, err := e.EvaluateMany(t.Context(), []coord.Coordinates{c}, longAgo)
					if err != nil {
						t.Fatal(err)
					}
					have := got.Names[name] || got.Versions[name][v]
					if have != want[0].Refused() {
						t.Errorf("%s: screened %v, judged %v", c, have, want[0])
					}
					if have {
						refused++
					}
				}
			}
			if refused != tc.refused {
				t.Errorf("%d versions refused, want %d", refused, tc.refused)
			}
		})
	}
}

// TestScreenUndecided: a rule that cannot decide fails the catalog, or
// lets it pass where its on_error says so.
func TestScreenUndecided(t *testing.T) {
	for onError, want := range map[string]error{config.FailClosed: ErrFeedNotSynced, config.FailOpen: nil} {
		e, err := New(Options{Repo: "gems", Rules: []config.Rule{{Name: "mal", Type: config.RuleOSVMalicious, OnError: onError}}, Store: newFakeStore(), Now: (&clock{t: t0}).now})
		if err != nil {
			t.Fatal(err)
		}
		got, err := e.Screen(context.Background(), "rubygems", []string{"rack"}, func(map[string]bool) map[string][]string { return screenCatalog })
		if !errors.Is(err, want) || want == nil && !reflect.DeepEqual(got, &Screened{Names: map[string]bool{}, Versions: map[string]map[string]bool{}}) {
			t.Errorf("on_error %s: %v, %v", onError, got, err)
		}
	}
}
