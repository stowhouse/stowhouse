package config

import (
	"fmt"
	"slices"
	"strings"
)

// A rule may be narrowed to some of the moments at which policy judges a
// version (Rule.Stages) and to some packages (Rule.Packages); ADR 0113. A
// rule that names neither applies wherever its type does.

// Rule stages, the values of Rule.Stages.
const (
	// RuleStageDownload is a read: what a listing shows and what a
	// download serves. The two are one stage here so that no rule can hide
	// a version it serves, or list one it refuses, for the stages it names.
	RuleStageDownload = "download"
	// RuleStagePublish is a client's publish to a hosted repository, and
	// the second check of a promotion or import into one.
	RuleStagePublish = "publish"
	// RuleStagePromote is a promotion into a hosted repository.
	RuleStagePromote = "promote"
)

// RuleStages are the values of Rule.Stages.
var RuleStages = []string{RuleStageDownload, RuleStagePublish, RuleStagePromote}

// notAtPublish are the stages of the rule types that judge an upstream's
// copy of a version (ADR 0024).
var notAtPublish = []string{RuleStageDownload, RuleStagePromote}

// JudgesAt reports whether rules of the type are judged at stage, one of
// RuleStages.
func (t RuleType) JudgesAt(stage string) bool {
	return len(t.Stages) == 0 || slices.Contains(t.Stages, stage)
}

// JudgesAt reports whether r is judged at stage, one of RuleStages: its
// type is, and Stages, when set, names it.
func (r Rule) JudgesAt(stage string) bool {
	if t, ok := LookupRuleType(r.Type); ok && !t.JudgesAt(stage) {
		return false
	}
	return len(r.Stages) == 0 || slices.Contains(r.Stages, stage)
}

// ruleScope validates the stages and packages of r, a rule of type t.
func (v *validator) ruleScope(path string, r Rule, t RuleType) {
	if t.Unscoped != "" {
		if r.Stages != nil {
			v.add(path+".stages", "not for type %s: %s", r.Type, t.Unscoped)
		}
		if r.Packages != nil {
			v.add(path+".packages", "not for type %s: %s", r.Type, t.Unscoped)
		}
		return
	}
	if r.Stages != nil && len(r.Stages) == 0 {
		v.add(path+".stages", "is empty, so the rule would never apply; name a stage (%s), or leave stages out for every one", strings.Join(RuleStages, ", "))
	}
	for i, s := range r.Stages {
		p := fmt.Sprintf("%s.stages[%d]", path, i)
		switch j := slices.Index(r.Stages, s); {
		case !slices.Contains(RuleStages, s):
			v.add(p, "must be %s, got %q", orList(RuleStages), s)
		case j < i:
			v.add(p, "%q is also stages[%d]", s, j)
		case !t.JudgesAt(s):
			v.add(p, "a rule of type %s is never judged at %s, only at %s", r.Type, s, strings.Join(t.Stages, " and "))
		}
	}
	if r.Packages != nil && len(r.Packages) == 0 {
		v.add(path+".packages", "is empty, so the rule would never apply; name a package pattern, or leave packages out for every package")
	}
	for i, pat := range r.Packages {
		p := fmt.Sprintf("%s.packages[%d]", path, i)
		if msg := checkPathPattern(pat); msg != "" {
			v.add(p, "%s", msg)
		} else if j := slices.Index(r.Packages, pat); j < i {
			v.add(p, "%q is also packages[%d]", pat, j)
		}
	}
}

// ruleScopeRepository reports, at path, why the stages and packages of
// rule leave nothing for it to judge in repo, whose policy names it.
func (v *validator) ruleScopeRepository(path string, rule Rule, repo *Repository) {
	if t, ok := LookupRuleType(rule.Type); !ok || t.Unscoped != "" {
		return // reported at the rule
	}
	if len(rule.Stages) > 0 && !slices.ContainsFunc(rule.Stages, repo.hasRuleStage) {
		why := "which is only downloaded from"
		if repo.Type == TypeHosted {
			why = "whose files are served without a policy evaluation"
		}
		v.add(path, "rule %q is judged only at %s, which never happens in a %s %s repository, %s",
			rule.Name, strings.Join(rule.Stages, " and "), repo.Format, repo.Type, why)
	}
	for _, pat := range rule.Packages {
		if checkPathPattern(pat) != "" {
			continue // reported at the rule
		}
		msg := checkPackagePattern(repo.Format, pat)
		if msg == "" && repo.Format != FormatGeneric {
			msg = unmatchablePattern(repo.Format, pat)
		}
		if msg != "" {
			v.add(path, "rule %q: packages: %s", rule.Name, msg)
		}
	}
}

// hasRuleStage reports whether policy judges anything at stage in r, a
// proxy or a hosted repository.
func (r *Repository) hasRuleStage(stage string) bool {
	switch {
	case stage == RuleStageDownload:
		return r.Format != FormatGeneric
	case !slices.Contains(RuleStages, stage):
		return true // reported at the rule
	}
	return r.Type == TypeHosted
}
