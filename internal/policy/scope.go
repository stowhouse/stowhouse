package policy

import (
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// scope is what a rule's stages and packages leave it to judge (ADR 0113).
// The zero scope is that of a rule with neither: everything.
type scope struct {
	stages   []string
	packages []packagePattern
	// dockerHub is Options.DockerHub: an official image goes by two names.
	dockerHub bool
}

func newScope(r config.Rule, dockerHub bool) scope {
	return scope{stages: r.Stages, packages: packagePatterns(r.Packages), dockerHub: dockerHub}
}

// ruleStage is the configuration's name for the stage s: a listing and a
// download are one stage to a rule's stages.
func ruleStage(s Stage) string {
	switch s {
	case StagePublish:
		return config.RuleStagePublish
	case StagePromote:
		return config.RuleStagePromote
	case StageMetadata, StageArtifact:
	}
	return config.RuleStageDownload
}

// at reports whether the rule's stages have it judged at s. Whether its
// type is, RuleType.appliesAt says.
func (x scope) at(s Stage) bool {
	return len(x.stages) == 0 || slices.Contains(x.stages, ruleStage(s))
}

// covers reports whether the rule's packages have it judge c. The names are
// compared as a package-list's deny entries are, normalized and with letter
// case ignored, so that no other spelling of a package is a way around it.
func (x scope) covers(c coord.Coordinates) bool {
	if len(x.packages) == 0 {
		return true
	}
	return matchPackages(x.packages, packageNames(c, x.dockerHub), packagePattern.matchesFolded) != nil
}

// RuleCovers reports whether the packages of r, a configured rule, have it
// judge the package name of ecosystem in a repository (Options.DockerHub):
// for a report about rules, which has no engine.
func RuleCovers(r config.Rule, dockerHub bool, ecosystem, name string) bool {
	return newScope(r, dockerHub).covers(coord.Coordinates{Ecosystem: ecosystem, Name: name})
}

// TypeJudgesAt reports whether rules of the registered type name are judged
// at stage, one of config.RuleStages. config.RuleType.Stages must say the
// same, since validation goes by it.
func TypeJudgesAt(name, stage string) bool {
	t, ok := lookupRule(name)
	return ok && slices.ContainsFunc([]Stage{StageMetadata, StageArtifact, StagePublish, StagePromote}, func(s Stage) bool {
		return ruleStage(s) == stage && t.appliesAt(s)
	})
}

func packagePatterns(in []string) []packagePattern {
	var out []packagePattern
	for _, p := range in {
		out = append(out, packagePattern{raw: p, folded: strings.ToLower(p), literal: config.IsLiteralName(p)})
	}
	return out
}

// matchPackages returns the first of patterns that matches one of names
// under the comparison by, or nil.
func matchPackages(patterns []packagePattern, names []string, by func(packagePattern, string) bool) *packagePattern {
	for i, p := range patterns {
		for _, n := range names {
			if by(p, n) {
				return &patterns[i]
			}
		}
	}
	return nil
}

// packageNames are the names c's package goes by: its name, for PyPI,
// crates.io and NuGet in the one form their registries resolve every spelling to,
// and on a proxy of Docker Hub an official image's short name too.
func packageNames(c coord.Coordinates, dockerHub bool) []string {
	n := c.Name
	if c.Ecosystem == config.FormatPyPI || c.Ecosystem == config.FormatCargo || c.Ecosystem == config.FormatNuGet {
		n = normalizeName(c.Ecosystem, n)
	}
	names := []string{n}
	if dockerHub {
		if alias := ociOfficialAlias(c.Ecosystem, n); alias != "" {
			names = append(names, alias)
		}
	}
	return names
}
