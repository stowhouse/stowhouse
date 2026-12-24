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

// fakeSBOMs answers with its facts, keyed by artifact digest.
type fakeSBOMs struct {
	facts map[string][]SBOMLicenceFacts
	err   error
	calls int
}

func (f *fakeSBOMs) SBOMLicences(_ context.Context, _ coord.Coordinates, digest string) ([]SBOMLicenceFacts, error) {
	f.calls++
	return f.facts[digest], f.err
}

const (
	jarDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
)

func sourceEngine(t *testing.T, sboms SBOMLicences, clk *clock, p config.LicenceParams, mod func(*Options)) *Engine {
	t.Helper()
	o := Options{Repo: "maven", Rules: []config.Rule{licenceCfg(p)}, DecisionCacheTTL: time.Hour, Store: newFakeStore(), Now: clk.now, SBOMs: sboms}
	if mod != nil {
		mod(&o)
	}
	e, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func mvn(version string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: "maven", Name: "org.example:lib", Version: version}
}

func fixed(info VersionInfo) Provider {
	return ProviderFunc(func(_ context.Context, c coord.Coordinates) (VersionInfo, error) {
		info.Coordinates = c
		return info, nil
	})
}

func document(d LicenceDeclaration, err error) func(context.Context) (LicenceDeclaration, error) {
	return func(context.Context) (LicenceDeclaration, error) { return d, err }
}

func TestLicenceSources(t *testing.T) {
	pom, sbom := []string{config.LicenceSourcePOM}, []string{config.LicenceSourceSBOM}
	both := []string{config.LicenceSourceSBOM, config.LicenceSourcePOM}
	mit := LicenceDeclaration{Licences: []string{"MIT"}, From: "in its POM"}
	none := LicenceDeclaration{Unknown: "its POM declares none and has no parent"}
	own := func(l ...string) []SBOMLicenceFacts { return []SBOMLicenceFacts{{Own: l}} }
	comps := func(cs ...ComponentLicences) []SBOMLicenceFacts {
		return []SBOMLicenceFacts{{Own: []string{"MIT"}, Components: cs}}
	}
	for _, tt := range []struct {
		name    string
		sources []string
		comps   bool
		eco     string
		info    VersionInfo
		sboms   []SBOMLicenceFacts
		want    Verdict
		reason  string
	}{
		{"no source is asked by default", nil, false, "", VersionInfo{LicenceDocument: document(LicenceDeclaration{}, errors.New("asked"))}, own("MIT"),
			Deny, "licence unknown (the rule does not read POMs: licence.sources does not include pom); refused by on_unknown: deny"},
		{"default of another format", nil, false, "", VersionInfo{}, own("MIT"), Deny, "licence unknown (no licence declared)"},
		{"POM allows", pom, false, "", VersionInfo{LicenceDocument: document(mit, nil)}, nil, Allow, `licence "MIT" in its POM allowed under MIT`},
		{"POM refuses", pom, false, "", VersionInfo{LicenceDocument: document(LicenceDeclaration{Licences: []string{"GPL-3.0-only"}, From: "inherited from its parent a:b:1"}, nil)}, nil,
			Deny, `licence "GPL-3.0-only" inherited from its parent a:b:1 refused: GPL-3.0-only is not allowed`},
		{"a choice needs one", pom, false, "", VersionInfo{LicenceDocument: document(LicenceDeclaration{Licences: []string{"GPL-3.0-only", "MIT"}, Choice: true}, nil)}, nil, Allow, "allowed under MIT"},
		{"a choice with an unreadable one", pom, false, "", VersionInfo{LicenceDocument: document(LicenceDeclaration{Licences: []string{"MIT"}, Unreadable: []string{"odd"}, Choice: true}, nil)}, nil, Allow, "allowed under MIT"},
		{"a refused choice stays refused", pom, false, "", VersionInfo{LicenceDocument: document(LicenceDeclaration{Licences: []string{"GPL-3.0-only"}, Unreadable: []string{"odd"}, Choice: true}, nil)}, nil,
			Deny, "refused: GPL-3.0-only is not allowed; the other choice is unknown (odd)"},
		{"POM unknown", pom, false, "", VersionInfo{LicenceDocument: document(none, nil)}, own("MIT"), Deny, "licence unknown (its POM declares none and has no parent)"},
		{"metadata goes before the POM", pom, false, "", VersionInfo{Licences: []string{"ISC"}, LicenceDocument: document(mit, nil)}, nil, Deny, `licence "ISC" refused`},
		{"the POM itself is served", pom, false, "", VersionInfo{IsLicenceDocument: true, LicenceDocument: document(LicenceDeclaration{Licences: []string{"GPL-3.0-only"}}, nil)}, nil, Allow, "served whatever it says"},
		{"not without a source", nil, false, "", VersionInfo{IsLicenceDocument: true, LicenceDocument: document(mit, nil)}, nil, Deny, "licence unknown"},
		{"a POM that cannot be fetched", pom, false, "", VersionInfo{LicenceDocument: document(LicenceDeclaration{}, errors.New("upstream down"))}, nil, Deny, "could not decide, denied (fail-closed): licence facts: upstream down"},

		{"POM then SBOM", both, false, "", VersionInfo{LicenceDocument: document(none, nil)}, own("MIT"), Allow, `licence "MIT" in its SBOM allowed`},
		{"SBOM never overrides the POM", both, false, "", VersionInfo{LicenceDocument: document(LicenceDeclaration{Unreadable: []string{`"Odd" is not known`}}, nil)}, own("MIT"), Deny, `licence unknown ("Odd" is not known)`},
		{"SBOM alone", sbom, false, "", VersionInfo{}, own("The MIT License"), Allow, `licence "MIT" in its SBOM allowed`},
		{"SBOM refuses", sbom, false, "", VersionInfo{}, own("MIT", "GPL-3.0-only"), Deny, "GPL-3.0-only is not allowed"},
		{"every SBOM counts", sbom, false, "", VersionInfo{}, []SBOMLicenceFacts{{Own: []string{"MIT"}}, {Own: []string{"GPL-3.0-only"}}}, Deny, "GPL-3.0-only is not allowed"},
		{"no SBOM", sbom, false, "", VersionInfo{}, nil, Deny, "licence unknown (no licence declared, and no SBOM is stored for it)"},
		{"SBOM without its own licence", sbom, false, "", VersionInfo{}, own(), Deny, "nor by its SBOM for the package itself"},
		{"components are not judged by default", sbom, false, "", VersionInfo{}, comps(ComponentLicences{Licences: []string{"GPL-3.0-only"}, Count: 1, Example: "bad 1"}), Allow, `licence "MIT" in its SBOM allowed`},
		{"a component refuses", sbom, true, "", VersionInfo{}, comps(ComponentLicences{Licences: []string{"MIT"}, Count: 2, Example: "a 1"}, ComponentLicences{Licences: []string{"GPL-3.0-only"}, Count: 3, Example: "bad 1"}),
			Deny, "3 of the 5 components in its SBOM refused: bad 1 and 2 more (GPL-3.0-only)"},
		{"an unknown component", sbom, true, "", VersionInfo{}, comps(ComponentLicences{Count: 1, Example: "bare 1"}, ComponentLicences{Licences: []string{"Odd"}, Count: 1, Example: "odd 1"}),
			Deny, "licence unknown (2 of the 2 components in its SBOM: bare 1 (no licence); odd 1 (Odd))"},
		{"all components allowed", sbom, true, "", VersionInfo{}, comps(ComponentLicences{Licences: []string{"The MIT License"}, Count: 2, Example: "a 1"}), Allow, "the licences of all 2 components in its SBOM are allowed"},
		{"components of a package need its own licence", sbom, true, "", VersionInfo{}, []SBOMLicenceFacts{{Components: []ComponentLicences{{Licences: []string{"MIT"}, Count: 1}}}}, Deny, "nor by its SBOM for the package itself"},
		{"components need an SBOM", sbom, true, "", VersionInfo{Licences: []string{"MIT"}}, nil, Deny, "no SBOM is stored for it, so its components are not known"},
		{"an image has only components", sbom, true, "oci", VersionInfo{}, []SBOMLicenceFacts{{Components: []ComponentLicences{{Licences: []string{"MIT"}, Count: 1}}}}, Allow, "all 1 components"},
		{"an image whose SBOM is empty", sbom, true, "oci", VersionInfo{}, []SBOMLicenceFacts{{}}, Deny, "its SBOM lists no components"},
		{"an image without components judged", sbom, false, "oci", VersionInfo{}, []SBOMLicenceFacts{{Components: []ComponentLicences{{Licences: []string{"MIT"}, Count: 1}}}}, Deny, "licence unknown"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := config.LicenceParams{Allow: []string{"MIT"}, OnUnknown: config.OnUnknownDeny, Sources: tt.sources, SBOMComponents: tt.comps}
			e := sourceEngine(t, &fakeSBOMs{facts: map[string][]SBOMLicenceFacts{jarDigest: tt.sboms}}, &clock{t: t0}, p, nil)
			tt.info.ArtifactDigest = jarDigest
			c := mvn("1.0")
			if tt.eco != "" {
				c = coord.Coordinates{Ecosystem: tt.eco, Name: "app", Version: jarDigest}
			}
			res, err := e.Evaluate(t.Context(), c, fixed(tt.info))
			if err != nil {
				t.Fatal(err)
			}
			if res.Verdict != tt.want || !strings.Contains(res.Rules[0].Reason, tt.reason) {
				t.Errorf("%s %q, want %s containing %q", res.Verdict, res.Rules[0].Reason, tt.want, tt.reason)
			}
		})
	}
}

// TestLicenceSourceStages: a listing asks no source; a publish before the
// POM or the SBOM is let through, a promotion is not; and the POM itself
// is judged when it is published.
func TestLicenceSourceStages(t *testing.T) {
	sboms := &fakeSBOMs{}
	p := config.LicenceParams{Allow: []string{"MIT"}, OnUnknown: config.OnUnknownDeny, Sources: []string{config.LicenceSourcePOM, config.LicenceSourceSBOM}}
	e := sourceEngine(t, sboms, &clock{t: t0}, p, nil)
	c := mvn("1.0")
	asked := 0
	info := VersionInfo{Coordinates: c, ArtifactDigest: jarDigest, LicenceDocument: func(context.Context) (LicenceDeclaration, error) {
		asked++
		return LicenceDeclaration{Unknown: "its POM is not in this repository", Pending: true}, nil
	}}
	many, err := e.EvaluateMany(t.Context(), []coord.Coordinates{c}, fixed(info))
	if err != nil || many[0].Verdict != Allow || asked != 0 || sboms.calls != 0 {
		t.Fatalf("listing = %+v, %v; %d POMs and %d SBOM lookups", many, err, asked, sboms.calls)
	}
	res, err := e.EvaluatePublish(t.Context(), info)
	if err != nil || res.Verdict != Allow || !strings.Contains(res.Rules[0].Reason, "licence not known yet (its POM is not in this repository, and no SBOM is stored for it)") {
		t.Fatalf("publish = %+v, %v", res, err)
	}
	if res, err = e.EvaluatePromote(t.Context(), c, fixed(info)); err != nil || res.Verdict != Deny {
		t.Fatalf("promote = %+v, %v", res, err)
	}
	info.IsLicenceDocument = true
	info.LicenceDocument = document(LicenceDeclaration{Licences: []string{"GPL-3.0-only"}}, nil)
	if res, err = e.EvaluatePublish(t.Context(), info); err != nil || res.Verdict != Deny {
		t.Fatalf("publish of a refused POM = %+v, %v", res, err)
	}
}

// TestLicenceSourceCaching: what a POM alone says is cached as long as any
// decision, what rests on an SBOM or a parent only briefly, a failure not
// at all, and the POM's own answer, given without a digest, never stands
// for the jar.
func TestLicenceSourceCaching(t *testing.T) {
	clk := &clock{t: t0}
	sboms := &fakeSBOMs{facts: map[string][]SBOMLicenceFacts{}}
	p := config.LicenceParams{Allow: []string{"MIT"}, OnUnknown: config.OnUnknownDeny, Sources: []string{config.LicenceSourcePOM, config.LicenceSourceSBOM}}
	e := sourceEngine(t, sboms, clk, p, nil)
	eval := func(v string, info VersionInfo) Result {
		t.Helper()
		res, err := e.Evaluate(t.Context(), mvn(v), fixed(info))
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	mit := VersionInfo{LicenceDocument: document(LicenceDeclaration{Licences: []string{"MIT"}}, nil)}
	if res := eval("1", mit); !res.ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Errorf("a POM's licence is kept until %v", res.ExpiresAt)
	}
	inherited := VersionInfo{LicenceDocument: document(LicenceDeclaration{Licences: []string{"MIT"}, Temporary: true}, nil)}
	if res := eval("2", inherited); !res.ExpiresAt.Equal(t0.Add(licenceFactsTTL)) {
		t.Errorf("an inherited licence is kept until %v", res.ExpiresAt)
	}
	jar := VersionInfo{ArtifactDigest: jarDigest}
	if res := eval("3", jar); res.Verdict != Deny || !res.ExpiresAt.Equal(t0.Add(licenceFactsTTL)) {
		t.Errorf("without an SBOM: %+v", res)
	}
	sboms.facts[jarDigest] = []SBOMLicenceFacts{{Own: []string{"MIT"}}}
	clk.t = t0.Add(licenceFactsTTL)
	if res := eval("3", jar); res.Verdict != Allow || res.FromCache {
		t.Errorf("after the SBOM came: %+v", res)
	}
	if res := eval("4", VersionInfo{LicenceDocument: document(LicenceDeclaration{}, errors.New("down"))}); res.Verdict != Deny || !res.ExpiresAt.IsZero() {
		t.Errorf("a failure was cached: %+v", res)
	}
	pom := VersionInfo{IsLicenceDocument: true}
	gpl := VersionInfo{LicenceDocument: document(LicenceDeclaration{Licences: []string{"GPL-3.0-only"}}, nil)}
	if res := eval("5", pom); res.Verdict != Allow {
		t.Errorf("the POM: %+v", res)
	}
	if res := eval("5", gpl); res.Verdict != Deny || res.FromCache {
		t.Errorf("the jar after its POM: %+v", res)
	}
	if res := eval("5", pom); res.Verdict != Allow || !res.FromCache {
		t.Errorf("the POM again: %+v", res)
	}
}

// TestLicenceSourceSHA256: an SBOM is looked up by the SHA-256 also when
// the artifact is judged by another digest.
func TestLicenceSourceSHA256(t *testing.T) {
	sboms := &fakeSBOMs{facts: map[string][]SBOMLicenceFacts{jarDigest: {{Own: []string{"MIT"}}}}}
	p := config.LicenceParams{Allow: []string{"MIT"}, OnUnknown: config.OnUnknownDeny, Sources: []string{config.LicenceSourceSBOM}}
	e := sourceEngine(t, sboms, &clock{t: t0}, p, nil)
	res, err := e.Evaluate(t.Context(), npm("x", "1"), fixed(VersionInfo{ArtifactDigest: "sha512:00", SHA256: jarDigest}))
	if err != nil || res.Verdict != Allow {
		t.Errorf("= %+v, %v", res, err)
	}
	res, err = e.Evaluate(t.Context(), npm("y", "1"), fixed(VersionInfo{ArtifactDigest: "sha512:00"}))
	if err != nil || res.Verdict != Deny || !strings.Contains(res.Reason, "its SHA-256 is not known") {
		t.Errorf("without a SHA-256 = %+v, %v", res, err)
	}
}

// TestLicenceSourceDryRunAndApproval: both work as for any refusal.
func TestLicenceSourceDryRunAndApproval(t *testing.T) {
	p := config.LicenceParams{Deny: []string{"GPL-3.0-only"}, Sources: []string{config.LicenceSourcePOM}}
	gpl := fixed(VersionInfo{LicenceDocument: document(LicenceDeclaration{Licences: []string{"GPL-3.0-only"}, From: "in its POM"}, nil)})
	e := sourceEngine(t, nil, &clock{t: t0}, p, func(o *Options) { o.DryRun = true })
	res, err := e.Evaluate(t.Context(), mvn("1.0"), gpl)
	if err != nil || res.Verdict != Allow || len(res.DryRunFindings) != 1 || !strings.Contains(res.Reason, "in its POM refused: GPL-3.0-only is denied") {
		t.Errorf("dry run = %+v, %v", res, err)
	}
	a := approval("legal", "org.example:lib", []string{"1.0"}, "lic")
	a.Repo = "maven"
	e = sourceEngine(t, nil, &clock{t: t0}, p, func(o *Options) { o.Approvals = StaticApprovals{a} })
	if res, err = e.Evaluate(t.Context(), mvn("1.0"), gpl); err != nil || res.Verdict != Allow || !strings.Contains(res.Rules[0].Reason, "GPL-3.0-only is denied") {
		t.Errorf("approved = %+v, %v", res, err)
	}
	if res, err = e.Evaluate(t.Context(), mvn("1.1"), gpl); err != nil || res.Verdict != Deny {
		t.Errorf("another version = %+v, %v", res, err)
	}
}

func TestLicenceSBOMSourceNeedsSBOMs(t *testing.T) {
	_, err := New(Options{Repo: "r", Store: newFakeStore(), Rules: []config.Rule{licenceCfg(config.LicenceParams{Deny: []string{"MIT"}, Sources: []string{config.LicenceSourceSBOM}})}})
	if err == nil || !strings.Contains(err.Error(), "needs the stored SBOMs") {
		t.Errorf("New = %v", err)
	}
}

// TestLicenceUpstreamSBOM: an SBOM from upstream lets nothing through that is
// refused without it, whatever it and the version say, and refuses what it
// shows to be refused only where no other SBOM is stored (ADR 0131).
func TestLicenceUpstreamSBOM(t *testing.T) {
	of := func(own string, comps ...string) SBOMLicenceFacts {
		var f SBOMLicenceFacts
		if own != "" {
			f.Own = []string{own}
		}
		for _, c := range comps {
			f.Components = append(f.Components, ComponentLicences{Licences: []string{c}, Count: 1, Example: "x 1"})
		}
		return f
	}
	sboms := []SBOMLicenceFacts{of(""), of("MIT"), of("GPL-3.0-only"), of("", "MIT"), of("", "MIT", "GPL-3.0-only"), of("MIT", "MIT"), of("MIT", "Odd")}
	own := [][]SBOMLicenceFacts{nil}
	for _, s := range sboms {
		own = append(own, []SBOMLicenceFacts{s})
	}
	var added int
	for _, onUnknown := range []string{config.OnUnknownDeny, config.OnUnknownWarn, config.OnUnknownAllow} {
		for _, comps := range []bool{false, true} {
			for _, c := range []coord.Coordinates{mvn("1.0"), {Ecosystem: "oci", Name: "app", Version: jarDigest}} {
				for _, declared := range [][]string{nil, {"MIT"}, {"GPL-3.0-only"}, {"Odd"}} {
					for _, mine := range own {
						judge := func(all []SBOMLicenceFacts) Result {
							p := config.LicenceParams{Allow: []string{"MIT"}, OnUnknown: onUnknown, Sources: []string{config.LicenceSourceSBOM}, SBOMComponents: comps}
							e := sourceEngine(t, &fakeSBOMs{facts: map[string][]SBOMLicenceFacts{jarDigest: all}}, &clock{t: t0}, p, nil)
							res, err := e.Evaluate(t.Context(), c, fixed(VersionInfo{ArtifactDigest: jarDigest, Licences: declared}))
							if err != nil {
								t.Fatal(err)
							}
							return res
						}
						before := judge(mine)
						for _, up := range sboms {
							up.Upstream = true
							after := judge(append([]SBOMLicenceFacts{up}, mine...))
							switch {
							case before.Refused() && !after.Refused():
								t.Errorf("%s, components %v, %s declares %v, SBOMs %+v: allowed with %+v", onUnknown, comps, c, declared, mine, up)
							case !before.Refused() && after.Refused():
								added++
								if len(mine) > 0 || !strings.Contains(after.Reason, "its upstream sent") {
									t.Errorf("%s, SBOMs %+v: refused with %+v: %s", onUnknown, mine, up, after.Reason)
								}
							}
						}
					}
				}
			}
		}
	}
	if added == 0 {
		t.Error("no SBOM from upstream refused anything")
	}
}
