package policy

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
)

func licenceCfg(p config.LicenceParams) config.Rule {
	return config.Rule{Name: "lic", Type: config.RuleLicence, OnError: config.FailClosed, Params: &p}
}

// declared returns a Provider whose VersionInfo carries licences.
func declared(licences ...string) Provider {
	return ProviderFunc(func(_ context.Context, c coord.Coordinates) (VersionInfo, error) {
		return VersionInfo{Coordinates: c, Published: t0.Add(-30 * 24 * time.Hour), Licences: licences}, nil
	})
}

func TestLicenceRule(t *testing.T) {
	ctx := context.Background()
	permissive := config.LicenceParams{
		Allow: []string{"MIT", "Apache-2.0", "ISC"},
		Exceptions: []config.LicenceException{
			{Packages: []string{"@acme/*"}, Reason: "our own"},
			{Packages: []string{"gpl-tool"}, Licences: []string{"GPL-3.0-only"}, Reason: "legal approved"},
			{Packages: []string{"gpl-*"}, Licences: []string{"LGPL-3.0-only"}},
		},
	}
	for _, tc := range []struct {
		name     string
		params   config.LicenceParams
		pkg      string
		licences []string
		verdict  Verdict
		reason   string
	}{
		{"allowed", permissive, "x", []string{"MIT"}, Allow, `licence "MIT" allowed under MIT`},
		{"OR with an allowed branch", permissive, "x", []string{"GPL-3.0-only OR Apache-2.0"}, Allow, `licence "GPL-3.0-only OR Apache-2.0" allowed under Apache-2.0`},
		{"AND needs both", permissive, "x", []string{"MIT AND GPL-3.0-only"}, Deny, `licence "MIT AND GPL-3.0-only" refused: GPL-3.0-only is not allowed`},
		{"several declared are ANDed", permissive, "x", []string{"MIT", "GPL-2.0-only"}, Deny, `licences "MIT", "GPL-2.0-only" refused: GPL-2.0-only is not allowed`},
		{"several allowed", permissive, "x", []string{"MIT", "ISC"}, Allow, `licences "MIT", "ISC" allowed under MIT, ISC`},
		{"exempt package", permissive, "@acme/tool", []string{"AGPL-3.0-only"}, Allow, "exempt by the licence exception for @acme/* (our own)"},
		{"exempt unknown", permissive, "@acme/tool", nil, Allow, "exempt by the licence exception for @acme/*"},
		{"exception grants", permissive, "gpl-tool", []string{"GPL-3.0-only AND MIT"}, Allow,
			`licence "GPL-3.0-only AND MIT" allowed under GPL-3.0-only (by exception), MIT (exception: legal approved)`},
		{"grants of two exceptions", permissive, "gpl-tool", []string{"LGPL-3.0-only"}, Allow,
			`licence "LGPL-3.0-only" allowed under LGPL-3.0-only (by exception) (exception: legal approved)`},
		{"grant without a reason", permissive, "gpl-other", []string{"LGPL-3.0-only"}, Allow, `licence "LGPL-3.0-only" allowed under LGPL-3.0-only (by exception)`},
		{"grant for another licence", permissive, "gpl-tool", []string{"AGPL-3.0-only"}, Deny, `licence "AGPL-3.0-only" refused: AGPL-3.0-only is not allowed`},
		{"unknown warns by default", permissive, "x", nil, Allow, "warning: licence unknown (no licence declared); allowed by on_unknown: warn"},
		{"empty list is unknown", permissive, "x", []string{}, Allow, "warning: licence unknown (no licence declared)"},
		{"invalid is unknown", permissive, "x", []string{"UNLICENSED"}, Allow,
			`warning: licence unknown ("UNLICENSED" is not a valid SPDX licence expression: "UNLICENSED" is not an SPDX License List`},
		{"invalid with a refused one is refused", permissive, "x", []string{"SEE LICENSE IN LICENSE", "GPL-3.0-only"}, Deny,
			`licences "SEE LICENSE IN LICENSE", "GPL-3.0-only" refused: GPL-3.0-only is not allowed`},
		{"invalid with an allowed one is unknown", permissive, "x", []string{"MIT", "License :: OSI Approved :: BSD License"}, Allow,
			`warning: licence unknown ("License :: OSI Approved :: BSD License" is not a valid SPDX licence expression`},
		{"on_unknown allow", config.LicenceParams{Deny: []string{"GPL-3.0-only"}, OnUnknown: config.OnUnknownAllow}, "x", nil, Allow,
			"licence unknown (no licence declared); allowed by on_unknown: allow"},
		{"on_unknown deny", config.LicenceParams{Deny: []string{"GPL-3.0-only"}, OnUnknown: config.OnUnknownDeny}, "x", nil, Deny,
			"licence unknown (no licence declared); refused by on_unknown: deny"},
		{"deny list", config.LicenceParams{Deny: []string{"GPL-3.0-only"}}, "x", []string{"GPL-3.0"}, Deny, `licence "GPL-3.0" refused: GPL-3.0 is denied`},
		{"deny list allows the rest", config.LicenceParams{Deny: []string{"GPL-3.0-only"}}, "x", []string{"BSD-2-Clause"}, Allow, `licence "BSD-2-Clause" allowed under BSD-2-Clause`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, 0, licenceCfg(tc.params))
			res, err := e.Evaluate(ctx, npm(tc.pkg, "1.0.0"), declared(tc.licences...))
			if err != nil {
				t.Fatal(err)
			}
			if res.Rules[0].Outcome != tc.verdict || !strings.Contains(res.Rules[0].Reason, tc.reason) {
				t.Errorf("outcome %s %q, want %s containing %q", res.Rules[0].Outcome, res.Rules[0].Reason, tc.verdict, tc.reason)
			}
		})
	}
}

// TestLicenceUnknownPerStage checks on_unknown: deny refuses an unknown
// licence at the artifact, publish and promote stages but not in a
// listing, and that the stage is in the cache key so the listing's allow
// never answers the download.
func TestLicenceUnknownPerStage(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	e, _ := newTestEngine(t, store, &clock{t: t0}, time.Hour, licenceCfg(config.LicenceParams{OnUnknown: config.OnUnknownDeny}))
	c := npm("x", "1.0.0")
	many, err := e.EvaluateMany(ctx, []coord.Coordinates{c}, declared())
	if err != nil || many[0].Verdict != Allow || !strings.Contains(many[0].Reason, "listed, and refused by on_unknown: deny when downloaded") {
		t.Fatalf("metadata = %+v, %v", many, err)
	}
	res, err := e.Evaluate(ctx, c, declared())
	if err != nil || res.Verdict != Deny || res.FromCache {
		t.Fatalf("artifact = %+v, %v", res, err)
	}
	pub, err := e.EvaluatePublish(ctx, VersionInfo{Coordinates: c})
	if err != nil || pub.Verdict != Deny {
		t.Fatalf("publish = %+v, %v", pub, err)
	}
	pub, err = e.EvaluatePublish(ctx, VersionInfo{Coordinates: c, Licences: []string{"MIT"}})
	if err != nil || pub.Verdict != Allow {
		t.Fatalf("publish with a licence = %+v, %v", pub, err)
	}
	prom, err := e.EvaluatePromote(ctx, c, declared())
	if err != nil || prom.Verdict != Deny {
		t.Fatalf("promote = %+v, %v", prom, err)
	}
	// A known, refused licence is refused at the metadata stage too.
	e2, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, time.Hour, licenceCfg(config.LicenceParams{Deny: []string{"MIT"}}))
	many, err = e2.EvaluateMany(ctx, []coord.Coordinates{c}, declared("MIT"))
	if err != nil || many[0].Verdict != Deny {
		t.Fatalf("metadata refusal = %+v, %v", many, err)
	}
}

// TestLicenceProvider checks that a LicenceProvider is asked only when
// VersionInfo has no licences, once per version, and only on a cache
// miss; that its error is the rule's error, decided by on_error and not
// cached; and that other rules never trigger it.
func TestLicenceProvider(t *testing.T) {
	ctx := context.Background()
	c := npm("crate", "1.0.0")
	calls := 0
	var fail error
	p := WithLicences(declared(), func(_ context.Context, got coord.Coordinates) ([]string, error) {
		calls++
		if got != c {
			t.Errorf("Licences(%v)", got)
		}
		return []string{"MIT"}, fail
	})
	e, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, time.Hour,
		minAgeRule(time.Hour), licenceCfg(config.LicenceParams{Allow: []string{"MIT"}}), licenceCfg(config.LicenceParams{Allow: []string{"MIT"}}))
	res, err := e.Evaluate(ctx, c, p)
	if err != nil || res.Verdict != Allow || calls != 1 {
		t.Fatalf("first = %+v, %v, calls %d", res, err, calls)
	}
	res, err = e.Evaluate(ctx, c, p)
	if err != nil || !res.FromCache || calls != 1 {
		t.Fatalf("cached = %+v, %v, calls %d", res, err, calls)
	}
	// Licences in VersionInfo win; the provider is not asked.
	e2, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, 0, licenceCfg(config.LicenceParams{Allow: []string{"ISC"}}))
	res, _ = e2.Evaluate(ctx, c, WithLicences(declared("ISC"), func(context.Context, coord.Coordinates) ([]string, error) {
		t.Error("provider asked although VersionInfo had licences")
		return nil, nil
	}))
	if res.Verdict != Allow {
		t.Errorf("VersionInfo licences: %+v", res)
	}
	// Only min-age: the provider is never asked.
	calls = 0
	e3, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, 0, minAgeRule(time.Hour))
	if _, err := e3.Evaluate(ctx, c, WithLicences(declared(), func(context.Context, coord.Coordinates) ([]string, error) {
		calls++
		return nil, nil
	})); err != nil || calls != 0 {
		t.Errorf("min-age asked for licences: %v, calls %d", err, calls)
	}
	// An error is decided by on_error and not cached.
	fail = errors.New("crate fetch failed")
	store := newFakeStore()
	e4, _ := newTestEngine(t, store, &clock{t: t0}, time.Hour, licenceCfg(config.LicenceParams{Allow: []string{"MIT"}}))
	res, err = e4.Evaluate(ctx, c, WithLicences(declared(), func(context.Context, coord.Coordinates) ([]string, error) { return nil, fail }))
	if err != nil || res.Verdict != Deny || !errors.Is(res.Rules[0].Err, fail) || !strings.Contains(res.Reason, "licence facts: crate fetch failed") {
		t.Fatalf("error = %+v, %v", res, err)
	}
	if len(store.decisions) != 0 {
		t.Error("a failed evaluation was cached")
	}
	// A version facts error is the rule's error too.
	res, _ = e4.Evaluate(ctx, c, ProviderFunc(func(context.Context, coord.Coordinates) (VersionInfo, error) {
		return VersionInfo{}, errors.New("no facts")
	}))
	if res.Verdict != Deny || res.Rules[0].Err == nil {
		t.Errorf("facts error = %+v", res)
	}
	// Without a provider the licence is unknown.
	res, _ = e4.EvaluatePublish(ctx, VersionInfo{Coordinates: c})
	if res.Verdict != Allow || !strings.Contains(res.Reason, "warning: licence unknown") {
		t.Errorf("no provider = %+v", res)
	}
}

func TestNewLicenceRuleErrors(t *testing.T) {
	for name, r := range map[string]config.Rule{
		"no block":        {Name: "l", Type: config.RuleLicence, OnError: config.FailClosed},
		"bad allow":       licenceCfg(config.LicenceParams{Allow: []string{"nope"}}),
		"bad deny":        licenceCfg(config.LicenceParams{Deny: []string{"MIT OR ISC"}}),
		"bad grant":       licenceCfg(config.LicenceParams{Deny: []string{"MIT"}, Exceptions: []config.LicenceException{{Packages: []string{"x"}, Licences: []string{"?"}}}}),
		"wrong parameter": {Name: "l", Type: config.RuleLicence, OnError: config.FailClosed, Params: &struct{}{}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := newLicenceRule(r, RuleDeps{}); err == nil {
				t.Error("accepted")
			}
		})
	}
	r, err := newLicenceRule(licenceCfg(config.LicenceParams{Deny: []string{"MIT"}}), RuleDeps{})
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := r.StateToken(context.Background(), npm("x", "1")); tok != "" || err != nil {
		t.Errorf("StateToken = %q, %v", tok, err)
	}
}

// TestLicenceGate has the licence report's question answered as the rule
// answers a download.
func TestLicenceGate(t *testing.T) {
	cfg := licenceCfg(config.LicenceParams{Allow: []string{"MIT"}, OnUnknown: config.OnUnknownDeny, Exceptions: []config.LicenceException{
		{Packages: []string{"gpl-tool"}, Licences: []string{"GPL-3.0-only"}}, {Packages: []string{"@acme/*"}},
	}})
	g, err := NewLicenceGate(cfg)
	if err != nil || !g.Exceptions() {
		t.Fatalf("gate: %v, exceptions %v", err, g.Exceptions())
	}
	for _, tt := range []struct {
		name     string
		declared []string
		want     string
	}{
		{"x", []string{"MIT OR GPL-3.0-only"}, LicenceAllowed},
		{"x", []string{"MIT", "GPL-3.0-only"}, LicenceRefused},
		{"x", []string{"UNLICENSED"}, LicenceRefused},
		{"x", nil, LicenceRefused},
		{"gpl-tool", []string{"GPL-3.0-only"}, LicenceAllowed},
		{"", []string{"GPL-3.0-only"}, LicenceRefused},
		{"@acme/x", nil, LicenceAllowed},
		{"", []string{"MIT"}, LicenceAllowed},
	} {
		if got := g.Judge(tt.name, tt.declared); got != tt.want {
			t.Errorf("%q with %q = %s, want %s", tt.name, tt.declared, got, tt.want)
		}
	}
	warn, err := NewLicenceGate(licenceCfg(config.LicenceParams{Deny: []string{"MIT"}}))
	if err != nil || warn.Exceptions() || warn.Judge("x", nil) != LicenceAllowed || warn.Judge("x", []string{"MIT"}) != LicenceRefused {
		t.Errorf("a deny list: %v", err)
	}
	// What the stored SBOMs decide is not for the gate to say.
	for _, tt := range []struct {
		components bool
		declared   []string
		want       string
	}{
		{false, nil, LicenceUndecided},
		{false, []string{"MIT"}, LicenceAllowed},
		{false, []string{"UNLICENSED"}, LicenceRefused},
		{true, nil, LicenceUndecided},
		{true, []string{"MIT"}, LicenceUndecided},
		{true, []string{"GPL-3.0-only"}, LicenceRefused},
	} {
		g, err := NewLicenceGate(licenceCfg(config.LicenceParams{Allow: []string{"MIT"}, OnUnknown: config.OnUnknownDeny,
			Sources: []string{config.LicenceSourceSBOM}, SBOMComponents: tt.components}))
		if err != nil {
			t.Fatal(err)
		}
		if got := g.Judge("x", tt.declared); got != tt.want {
			t.Errorf("sources: [sbom], components %v, with %q = %s, want %s", tt.components, tt.declared, got, tt.want)
		}
	}
	if _, err := NewLicenceGate(config.Rule{Name: "lic", Type: config.RuleLicence}); err == nil {
		t.Error("a rule without its block is taken")
	}
}
