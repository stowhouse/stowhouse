package config

import (
	"fmt"
	"slices"
	"strings"
)

// RuleDependencyConfusion is the dependency-confusion rule type (ADR 0032):
// a proxy repository refuses public packages that take, or nearly take, an
// internal package's name.
const RuleDependencyConfusion = "dependency-confusion"

// What a dependency-confusion rule does with a public name one edit from
// an internal one (DependencyConfusion.SimilarToInternal).
const (
	SimilarOff  = "off"
	SimilarHold = "hold"
	SimilarDeny = "deny"
)

// DependencyConfusion is the parameter block of a dependency-confusion
// rule (dependency_confusion:). Names are compared normalized for their
// ecosystem: PEP 503 for PyPI, lowercase with '-' for '_' for crates.io,
// as published (an npm scope included) otherwise.
type DependencyConfusion struct {
	// InternalNames are package name patterns (MatchPathPattern syntax:
	// "@acme/*", "acme-*") that the proxy never serves: internal names,
	// published or not. Written normalized for PyPI and crates.io.
	InternalNames []string `yaml:"internal_names,omitempty"`
	// HostedClaims refuses a name claimed (meta.HostedClaim: published
	// once, kept through unpublish) by any hosted repository of the
	// proxy's format.
	HostedClaims bool `yaml:"hosted_claims,omitempty"`
	// SimilarToInternal is what the rule does with a name one edit from an
	// internal one (a claimed name, or an InternalNames entry without
	// wildcards): SimilarOff, SimilarHold or SimilarDeny. Empty means
	// SimilarHold.
	SimilarToInternal string `yaml:"similar_to_internal,omitempty"`
	// AllowSimilar are name patterns exempt from SimilarToInternal: public
	// packages whose names merely resemble an internal one.
	AllowSimilar []string `yaml:"allow_similar,omitempty"`
}

// Similar returns SimilarToInternal with its default applied.
func (p *DependencyConfusion) Similar() string {
	if p.SimilarToInternal == "" {
		return SimilarHold
	}
	return p.SimilarToInternal
}

// IsLiteralName reports whether a name pattern has no wildcard or escape,
// so that it names exactly one package.
func IsLiteralName(pattern string) bool { return !strings.ContainsAny(pattern, `*?[\`) }

func init() {
	RegisterRuleType(RuleType{
		Name:            RuleDependencyConfusion,
		Block:           "dependency_confusion",
		Stages:          []string{RuleStageDownload},
		Unscoped:        "internal_names, hosted_claims and allow_similar say which names it refuses",
		NewParams:       func() any { return &DependencyConfusion{} },
		Validate:        validateDependencyConfusion,
		CheckRepository: checkDependencyConfusionRepository,
	})
}

func validateDependencyConfusion(r Rule, add func(path, msg string)) {
	const block = "dependency_confusion"
	p, _ := r.Params.(*DependencyConfusion)
	if p == nil {
		add(block, "required for type "+RuleDependencyConfusion)
		return
	}
	patterns := func(field string, list []string) {
		for i, pat := range list {
			fp := fmt.Sprintf("%s.%s[%d]", block, field, i)
			switch msg := checkPathPattern(pat); {
			case msg != "":
				add(fp, msg)
			case slices.Index(list, pat) < i:
				add(fp, fmt.Sprintf("%q is listed twice", pat))
			}
		}
	}
	patterns("internal_names", p.InternalNames)
	patterns("allow_similar", p.AllowSimilar)
	if len(p.InternalNames) == 0 && !p.HostedClaims {
		add(block, "names nothing to protect: set internal_names, hosted_claims: true, or both")
	}
	switch p.SimilarToInternal {
	case "", SimilarOff, SimilarHold, SimilarDeny:
	default:
		add(block+".similar_to_internal", fmt.Sprintf("must be %s, %s or %s, got %q", SimilarOff, SimilarHold, SimilarDeny, p.SimilarToInternal))
		return
	}
	literal := slices.ContainsFunc(p.InternalNames, IsLiteralName)
	switch {
	case p.SimilarToInternal != "" && p.SimilarToInternal != SimilarOff && !p.HostedClaims && !literal:
		add(block+".similar_to_internal", "has no internal name to compare with: it needs hosted_claims: true or an internal_names entry without wildcards")
	case p.Similar() == SimilarOff && len(p.AllowSimilar) > 0:
		add(block+".allow_similar", "has no effect with similar_to_internal: "+SimilarOff)
	}
}

// checkDependencyConfusionRepository refuses the rule on anything but a
// proxy (a hosted repository would refuse its own names) and, for formats
// whose names are compared normalized, patterns that could never match.
func checkDependencyConfusionRepository(r Rule, repo Repository, add func(msg string)) {
	if repo.Type != TypeProxy {
		add(fmt.Sprintf("type %s applies to %s repositories only: a %s repository would refuse the names it holds", RuleDependencyConfusion, TypeProxy, repo.Type))
		return
	}
	p, _ := r.Params.(*DependencyConfusion)
	if p == nil {
		return
	}
	bad, form := normalizedPatterns(repo.Format)
	if bad == nil {
		return
	}
	for _, list := range [][]string{p.InternalNames, p.AllowSimilar} {
		for _, pat := range list {
			if bad(pat) {
				add(fmt.Sprintf("pattern %q can never match a %s repository's names: %s", pat, repo.Format, form))
			}
		}
	}
}

// normalizedPatterns describes the name patterns of a format whose names
// compare normalized: bad reports a pattern that can never match a
// normalized name, and form says how such a name is written. bad is nil
// for every other format.
func normalizedPatterns(format string) (bad func(pattern string) bool, form string) {
	switch format {
	case FormatPyPI:
		return func(s string) bool { return strings.ToLower(s) != s || strings.ContainsAny(s, "_.") },
			"PyPI names match normalized (PEP 503): lowercase, with '-' for runs of '-', '_' and '.'"
	case FormatCargo:
		return func(s string) bool { return strings.ToLower(s) != s || strings.Contains(s, "_") },
			"crate names match normalized: lowercase, with '-' for '_'"
	case FormatNuGet:
		return func(s string) bool { return strings.ToLower(s) != s }, "NuGet package ids match in lowercase"
	}
	return nil, ""
}
