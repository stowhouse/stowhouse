package policy

import (
	"context"
	"fmt"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/version"
)

// The package-list rule (ADR 0065) refuses packages by name and version.
// It is judged at every stage, and its answer depends only on the
// coordinates and its configuration, so it is stage-invariant and its
// decisions are shared between a listing and the download that follows.
//
// It never fails: a version that cannot be placed in an entry's ranges is
// refused, whatever on_error says, because the entry names the package and
// an odd version string must not be a way around it. It is not
// NameApprovable: like every rule that judges the artifact rather than its
// age, it yields only to an approval of the exact version (ADR 0052).
func init() {
	RegisterRule(config.RulePackageList, RuleType{New: newPackageList, StageInvariant: true})
}

// packageList is a configured package-list rule.
type packageList struct {
	allow, deny []packageEntry
	// dockerHub is RuleDeps.DockerHub: an official image "library/<name>"
	// is also judged as "<name>" (ociOfficialAlias).
	dockerHub bool
}

type packageEntry struct {
	ecosystem string
	patterns  []packagePattern
	ranges    []version.Range
	reason    string
}

// packagePattern is a name pattern and its lowercase form, which deny
// entries match as well.
type packagePattern struct {
	raw, folded string
	literal     bool
}

func newPackageList(cfg config.Rule, d RuleDeps) (Rule, error) {
	p, _ := cfg.Params.(*config.PackageList)
	if p == nil {
		return nil, fmt.Errorf("type %s needs a package_list block", config.RulePackageList)
	}
	r := &packageList{dockerHub: d.DockerHub}
	var err error
	if r.allow, err = packageEntries(p.Allow); err != nil {
		return nil, fmt.Errorf("package_list.allow%w", err)
	}
	if r.deny, err = packageEntries(p.Deny); err != nil {
		return nil, fmt.Errorf("package_list.deny%w", err)
	}
	return r, nil
}

func packageEntries(in []config.PackageListEntry) ([]packageEntry, error) {
	out := make([]packageEntry, len(in))
	for i, e := range in {
		pe := packageEntry{ecosystem: e.Ecosystem, reason: e.Reason, patterns: packagePatterns(e.Packages)}
		for _, s := range e.Versions {
			rg, err := version.ParseRange(config.VersionScheme(e.Ecosystem), s)
			if err != nil {
				return nil, fmt.Errorf("[%d].versions: %w", i, err)
			}
			pe.ranges = append(pe.ranges, rg)
		}
		out[i] = pe
	}
	return out, nil
}

// Evaluate judges the deny list first, then the allow list.
func (r *packageList) Evaluate(_ context.Context, in *Input) (Outcome, error) {
	c := in.Coordinates
	names := r.names(c)
	for _, e := range r.deny {
		pat, ok := e.match(c.Ecosystem, names, packagePattern.matchesFolded)
		if !ok {
			continue
		}
		where, ok, err := e.contains(c, true)
		if err != nil {
			return Outcome{Verdict: Deny, Reason: fmt.Sprintf("%s matches deny entry %q, and its version cannot be compared with the entry's versions, so it is refused: %v%s",
				quoteName(c.Name), pat, err, reasonSuffix(e.reason))}, nil
		}
		if ok {
			return Outcome{Verdict: Deny, Reason: fmt.Sprintf("%s matches deny entry %q%s%s", quoteName(c.Name), pat, where, reasonSuffix(e.reason))}, nil
		}
	}
	if len(r.allow) == 0 {
		return Outcome{Verdict: Allow, Reason: "not on the deny list"}, nil
	}
	why := "is not on the allow list, and packages not on it are refused"
	for _, e := range r.allow {
		pat, ok := e.match(c.Ecosystem, names, packagePattern.matches)
		if !ok {
			continue
		}
		where, ok, err := e.contains(c, false)
		switch {
		case err != nil:
			why = fmt.Sprintf("matches allow entry %q, but its version cannot be compared with the entry's versions: %v", pat, err)
		case ok:
			return Outcome{Verdict: Allow, Reason: fmt.Sprintf("%s matches allow entry %q%s%s", quoteName(c.Name), pat, where, reasonSuffix(e.reason))}, nil
		default:
			why = fmt.Sprintf("matches allow entry %q, but its version is in none of the entry's versions", pat)
		}
	}
	return Outcome{Verdict: Deny, Reason: quoteName(c.Name) + " " + why}, nil
}

// StateToken is empty: the answer depends only on the coordinates and the
// configuration, which the rule set hash covers.
func (*packageList) StateToken(context.Context, coord.Coordinates) (string, error) { return "", nil }

// names are the names c's package goes by (packageNames).
func (r *packageList) names(c coord.Coordinates) []string { return packageNames(c, r.dockerHub) }

// match returns the first pattern of e that matches one of names, under
// the comparison by.
func (e packageEntry) match(ecosystem string, names []string, by func(packagePattern, string) bool) (string, bool) {
	if e.ecosystem != ecosystem {
		return "", false
	}
	if p := matchPackages(e.patterns, names, by); p != nil {
		return p.raw, true
	}
	return "", false
}

// matches is the comparison of allow entries: case counts, since where a
// registry tells two cases apart (npm's legacy names, Go, Maven) they are
// different packages, and allowing one must not allow the other.
func (p packagePattern) matches(name string) bool {
	if p.literal {
		return p.raw == name
	}
	return config.MatchPathPattern(p.raw, name)
}

// matchesFolded is the comparison of deny entries: case does not count,
// since an upstream may resolve another case to the same package (a Go
// module on a case-insensitive host). The pattern is tried as written as
// well, because lowercasing changes what a class such as [^A-Z] matches.
func (p packagePattern) matchesFolded(name string) bool {
	folded := strings.ToLower(name)
	if p.literal {
		return p.folded == folded
	}
	return config.MatchPathPattern(p.raw, name) || config.MatchPathPattern(p.folded, folded)
}

// contains reports whether c's version is one of e's, and says which
// range, for a reason. An error means the version cannot be compared.
//
// With local set, a PyPI version with a local part ("1.0+cu118") is also
// compared without it: it is a build of 1.0, and to pip "==1.0" includes
// it, so denying 1.0 denies it too. An allow entry does not extend to it.
//
// A timestamped build of a Maven SNAPSHOT is compared as its SNAPSHOT
// version, and with local set also as it is spelled (judgedVersions): to
// allow ">= 1.0" is not to allow a build of 1.0-SNAPSHOT.
func (e packageEntry) contains(c coord.Coordinates, local bool) (where string, ok bool, err error) {
	if len(e.ranges) == 0 {
		return "", true, nil
	}
	versions := []string{c.Version}
	if s := snapshotOf(c); s != "" {
		versions = []string{s}
		if local {
			versions = judgedVersions(c)
		}
	}
	if public, _, cut := strings.Cut(c.Version, "+"); local && cut && c.Ecosystem == config.FormatPyPI {
		versions = append(versions, public)
	}
	for _, rg := range e.ranges {
		for _, v := range versions {
			in, err := rg.Contains(v)
			if err != nil {
				return "", false, err
			}
			if in {
				return " (versions " + rg.String() + ")", true, nil
			}
		}
	}
	return "", false, nil
}
