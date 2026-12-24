package config

import (
	"fmt"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/licence"
)

// RuleLicence refuses versions whose declared licence its lists do not
// allow (ADR 0031). Its parameters are the licence: block (LicenceParams).
const RuleLicence = "licence"

// LicenceParams.OnUnknown values: what a licence rule does with a version
// whose licence it cannot tell (none declared, or not a valid SPDX
// expression).
const (
	// OnUnknownAllow allows the version.
	OnUnknownAllow = "allow"
	// OnUnknownWarn allows the version and says so in the decision's
	// reason, which the audit log records. The default.
	OnUnknownWarn = "warn"
	// OnUnknownDeny refuses the version.
	OnUnknownDeny = "deny"
)

// LicenceParams.Sources values: where a licence rule looks for the licence
// of a version whose own metadata states none (ADR 0090).
const (
	// LicenceSourcePOM is the POM of a Maven version and the parents it
	// inherits from.
	LicenceSourcePOM = "pom"
	// LicenceSourceSBOM are the SBOMs stored for the version (ADR 0036).
	LicenceSourceSBOM = "sbom"
)

// LicenceSources are the values of LicenceParams.Sources.
var LicenceSources = []string{LicenceSourcePOM, LicenceSourceSBOM}

// LicenceParams is the licence: block of a RuleLicence rule.
type LicenceParams struct {
	// Allow, when not empty, are the only licences allowed: each entry
	// is one SPDX licence identifier, optionally with "+" or followed by
	// WITH and an exception identifier, or a LicenseRef-. Empty: every
	// licence Deny does not refuse is allowed.
	Allow []string `yaml:"allow,omitempty"`
	// Deny are licences refused, in the same form as Allow. An entry may
	// not be in both lists.
	Deny []string `yaml:"deny,omitempty"`
	// OnUnknown is OnUnknownAllow, OnUnknownWarn or OnUnknownDeny.
	// Default (empty) OnUnknownWarn.
	OnUnknown string `yaml:"on_unknown,omitempty"`
	// Sources are further places to look for the licence of a version
	// whose metadata states none, asked in this order whatever order they
	// are listed in: LicenceSourcePOM, LicenceSourceSBOM. Default (empty)
	// none, which leaves such a version's licence unknown.
	Sources []string `yaml:"sources,omitempty"`
	// SBOMComponents also judges every component the version's SBOMs
	// list, not only the version's own licence. It needs LicenceSourceSBOM
	// in Sources. Default false.
	SBOMComponents bool `yaml:"sbom_components,omitempty"`
	// Exceptions relax the rule for some packages.
	Exceptions []LicenceException `yaml:"exceptions,omitempty"`
}

// LicenceException relaxes a licence rule for the packages it names.
type LicenceException struct {
	// Packages are package name patterns (MatchPathPattern syntax, as a
	// token's paths): an npm name with its scope, a PyPI name normalized,
	// a Go module path, a crate name as the index spells it. At least
	// one.
	Packages []string `yaml:"packages"`
	// Licences, when not empty, are licences (Allow's form) allowed for
	// these packages whatever Allow and Deny say. Empty: the packages
	// are exempt from the rule altogether, unknown licence included.
	Licences []string `yaml:"licences,omitempty"`
	// Reason records why, for the people reading the configuration and
	// the decisions; it is shown in the reason of a decision the
	// exception made.
	Reason string `yaml:"reason,omitempty"`
}

// EffectiveOnUnknown returns OnUnknown, or OnUnknownWarn when it is empty.
func (p *LicenceParams) EffectiveOnUnknown() string {
	if p.OnUnknown == "" {
		return OnUnknownWarn
	}
	return p.OnUnknown
}

func init() {
	RegisterRuleType(RuleType{
		Name:      RuleLicence,
		Block:     "licence",
		NewParams: func() any { return &LicenceParams{} },
		Validate:  validateLicence,
	})
}

func validateLicence(r Rule, add func(path, msg string)) {
	p, _ := r.Params.(*LicenceParams)
	if p == nil {
		add("licence", "required for type "+RuleLicence+": allow, deny or on_unknown: deny")
		return
	}
	switch p.OnUnknown {
	case "", OnUnknownAllow, OnUnknownWarn, OnUnknownDeny:
	default:
		add("licence.on_unknown", fmt.Sprintf("must be %s, %s or %s, got %q", OnUnknownAllow, OnUnknownWarn, OnUnknownDeny, p.OnUnknown))
	}
	for i, src := range p.Sources {
		path := fmt.Sprintf("licence.sources[%d]", i)
		if !slices.Contains(LicenceSources, src) {
			add(path, fmt.Sprintf("must be one of %s, got %q", strings.Join(LicenceSources, ", "), src))
		} else if k := slices.Index(p.Sources, src); k < i {
			add(path, fmt.Sprintf("%q is also sources[%d]", src, k))
		}
	}
	if p.SBOMComponents && !slices.Contains(p.Sources, LicenceSourceSBOM) {
		add("licence.sbom_components", "needs "+LicenceSourceSBOM+" in licence.sources, which is where components come from")
	}
	if len(p.Allow) == 0 && len(p.Deny) == 0 && p.OnUnknown != OnUnknownDeny {
		add("licence", "needs allow, deny or on_unknown: deny; otherwise the rule allows everything")
	}
	allow := licenceList(p.Allow, "licence.allow", licence.Licence.Key, add)
	deny := licenceList(p.Deny, "licence.deny", licence.Licence.DenyKey, add)
	// A deny entry overrules an allow entry with the same deny key (for
	// a GNU licence, any form of the same version), so the allow entry
	// could never apply.
	for i, d := range deny {
		for j, a := range allow {
			if d != nil && a != nil && d.DenyKey() == a.DenyKey() {
				add(fmt.Sprintf("licence.deny[%d]", i), fmt.Sprintf("%q denies allow[%d] %q; a licence is either allowed or denied", p.Deny[i], j, p.Allow[j]))
			}
		}
	}
	for i, e := range p.Exceptions {
		path := fmt.Sprintf("licence.exceptions[%d]", i)
		if len(e.Packages) == 0 {
			add(path+".packages", "required: at least one package name pattern")
		}
		for j, pat := range e.Packages {
			pp := fmt.Sprintf("%s.packages[%d]", path, j)
			if msg := checkPathPattern(pat); msg != "" {
				add(pp, msg)
			} else if k := slices.Index(e.Packages, pat); k < j {
				add(pp, fmt.Sprintf("%q is also packages[%d]", pat, k))
			}
		}
		licenceList(e.Licences, path+".licences", licence.Licence.Key, add)
	}
}

// licenceList validates a list of licence entries at path, reporting
// entries that do not parse and duplicates: two entries with one key
// (licence.Licence.Key for allow lists and grants, DenyKey for deny
// lists), such as "GPL-2.0" and "GPL-2.0-only", or in a deny list
// "GPL-3.0-only" and "GPL-3.0-or-later". It returns each entry parsed,
// nil for one that does not parse.
func licenceList(entries []string, path string, key func(licence.Licence) string, add func(path, msg string)) []*licence.Licence {
	first := map[string]int{}
	out := make([]*licence.Licence, len(entries))
	for i, s := range entries {
		ep := fmt.Sprintf("%s[%d]", path, i)
		l, err := licence.ParseLicence(s)
		if err != nil {
			add(ep, err.Error())
			continue
		}
		out[i] = &l
		k := key(l)
		if j, dup := first[k]; dup {
			add(ep, fmt.Sprintf("%q is the same licence as [%d]", s, j))
			continue
		}
		first[k] = i
	}
	return out
}
