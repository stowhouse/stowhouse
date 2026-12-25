package config

import (
	"fmt"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/version"
)

// RulePackageList refuses packages by name and version: those its deny
// list names, and, where it has an allow list, those that list does not
// name (ADR 0065). Its parameters are the package_list: block
// (PackageList).
const RulePackageList = "package-list"

// PackageList is the package_list: block of a RulePackageList rule. A
// version a Deny entry matches is refused whatever Allow says.
type PackageList struct {
	// Allow, when it has an entry for a repository's ecosystem, are the
	// only packages this rule lets through there: a version no entry
	// matches is refused. It never overrides another rule's refusal. A
	// rule with an allow list may be named only by repositories whose
	// format has an entry.
	Allow []PackageListEntry `yaml:"allow,omitempty"`
	// Deny are packages refused. With Deny alone, everything it does not
	// match is let through.
	Deny []PackageListEntry `yaml:"deny,omitempty"`
}

// PackageListEntry names packages of one ecosystem, all their versions or
// those in some ranges.
type PackageListEntry struct {
	// Ecosystem is the repository format the entry applies to. Required;
	// every format but generic, whose files policy does not judge when
	// they are read.
	Ecosystem string `yaml:"ecosystem"`
	// Packages are package name patterns (MatchPathPattern syntax): an npm name
	// with its scope, a PyPI or crate name normalized, a NuGet package id in
	// lowercase, a Go module path, "group:artifact" for Maven, an image name
	// without registry host or tag. At least one.
	Packages []string `yaml:"packages"`
	// Versions, when not empty, limit the entry to versions in at least
	// one of these ranges (version.ParseRange: ">=1.2.0, <1.4.1"), in the
	// ecosystem's own version order. Only for ecosystems that have one
	// (VersionScheme).
	Versions []string `yaml:"versions,omitempty"`
	// Reason records why; a refusal by a Deny entry shows it.
	Reason string `yaml:"reason,omitempty"`
}

// VersionScheme returns the version order of a repository format, or
// version.NoScheme for a format whose versions stowhouse cannot order: oci
// (digests), apt and rpm, and generic files, which have none.
func VersionScheme(format string) version.Scheme {
	switch format {
	case FormatNPM, FormatGo, FormatCargo, FormatHelm, FormatTerraform, FormatPub, FormatSwift, FormatAnsible, FormatHex:
		return version.SchemeSemVer
	case FormatPyPI:
		return version.SchemePEP440
	case FormatMaven:
		return version.SchemeMaven
	case FormatConda:
		return version.SchemeConda
	case FormatRubyGems:
		return version.SchemeRubyGems
	case FormatComposer:
		return version.SchemeComposer
	case FormatConan:
		return version.SchemeConan
	case FormatAPK:
		return version.SchemeAPK
	case FormatCRAN:
		return version.SchemeCRAN
	case FormatNuGet:
		return version.SchemeNuGet
	}
	return version.NoScheme
}

// packageListFormats are the values of PackageListEntry.Ecosystem.
var packageListFormats = []string{FormatNPM, FormatPyPI, FormatGo, FormatCargo, FormatMaven, FormatOCI, FormatApt, FormatRPM, FormatHelm, FormatNuGet, FormatConda, FormatRubyGems, FormatTerraform, FormatComposer, FormatConan, FormatAPK, FormatHuggingFace, FormatPub, FormatSwift, FormatAnsible, FormatCRAN, FormatHex}

func init() {
	RegisterRuleType(RuleType{
		Name:            RulePackageList,
		Block:           "package_list",
		NewParams:       func() any { return &PackageList{} },
		Validate:        validatePackageList,
		CheckRepository: checkPackageListRepository,
	})
}

func validatePackageList(r Rule, add func(path, msg string)) {
	p, _ := r.Params.(*PackageList)
	if p == nil || len(p.Allow) == 0 && len(p.Deny) == 0 {
		add("package_list", "required for type "+RulePackageList+": allow, deny or both")
		return
	}
	for _, l := range []struct {
		field   string
		entries []PackageListEntry
	}{{"allow", p.Allow}, {"deny", p.Deny}} {
		for i, e := range l.entries {
			validatePackageListEntry(e, fmt.Sprintf("package_list.%s[%d]", l.field, i), add)
		}
	}
}

func validatePackageListEntry(e PackageListEntry, path string, add func(path, msg string)) {
	known := slices.Contains(packageListFormats, e.Ecosystem)
	switch {
	case e.Ecosystem == "":
		add(path+".ecosystem", "required; "+orList(packageListFormats))
	case e.Ecosystem == FormatGeneric:
		add(path+".ecosystem", "generic files are served without a policy evaluation, so the entry would not stop a download")
	case !known:
		add(path+".ecosystem", fmt.Sprintf("must be %s, got %q", orList(packageListFormats), e.Ecosystem))
	}
	if len(e.Packages) == 0 {
		add(path+".packages", "required: at least one package name pattern")
	}
	for i, pat := range e.Packages {
		pp := fmt.Sprintf("%s.packages[%d]", path, i)
		msg := checkPathPattern(pat)
		if msg == "" && known {
			msg = unmatchablePattern(e.Ecosystem, pat)
		}
		if j := slices.Index(e.Packages, pat); msg == "" && j < i {
			msg = fmt.Sprintf("%q is also packages[%d]", pat, j)
		}
		if msg != "" {
			add(pp, msg)
		}
	}
	if known && len(e.Versions) > 0 {
		scheme := VersionScheme(e.Ecosystem)
		if scheme == version.NoScheme {
			add(path+".versions", fmt.Sprintf("stowhouse has no version order for %s, so a range cannot be applied; leave versions out to match every version", e.Ecosystem))
		} else {
			for i, s := range e.Versions {
				_, err := version.ParseRange(scheme, s)
				switch {
				case err != nil:
					add(fmt.Sprintf("%s.versions[%d]", path, i), err.Error())
				case scheme == version.SchemeConda && strings.Contains(s, "-"):
					// The order is of the version alone, so a build named
					// here would be ignored in silence.
					add(fmt.Sprintf("%s.versions[%d]", path, i), fmt.Sprintf("%q names a build: a range is of the version alone, and matches every build of it", s))
				case scheme == version.SchemeRubyGems && strings.Contains(s, "-"):
					add(fmt.Sprintf("%s.versions[%d]", path, i), fmt.Sprintf("%q names a platform: a range is of the version alone, and matches the gem for every platform", s))
				case scheme == version.SchemeConan && strings.Contains(s, "#"):
					add(fmt.Sprintf("%s.versions[%d]", path, i), fmt.Sprintf("%q names a recipe revision: a range is of the version alone, and matches every revision of it", s))
				case scheme == version.SchemeAPK && namesAPKArch(s):
					add(fmt.Sprintf("%s.versions[%d]", path, i), fmt.Sprintf("%q names an architecture: a range is of the version alone, and matches the package of every architecture", s))
				}
			}
		}
	}
	if strings.ContainsRune(e.Reason, 0) {
		// The metadata store refuses NUL in a decision's reason.
		add(path+".reason", "must not contain NUL")
	}
}

// namesAPKArch reports whether a bound of the range s ends in a package's
// architecture, which the order does not look at.
func namesAPKArch(s string) bool {
	return slices.ContainsFunc(strings.Split(s, ","), func(b string) bool {
		return !version.ValidAPK(strings.TrimLeft(b, "<>= "))
	})
}

// unmatchablePattern returns why pat, a valid path pattern, can never match
// a package name of ecosystem, or "". A deny entry that silently matches
// nothing is the failure this rule must not have, so the spellings a
// person is likely to write by mistake are refused rather than ignored.
func unmatchablePattern(ecosystem, pat string) string {
	never := func(why string) string {
		return fmt.Sprintf("%q can never match a %s package: %s", pat, ecosystem, why)
	}
	if strings.ContainsAny(pat, "<>=") || strings.LastIndexByte(pat, '@') > 0 {
		return never("the pattern is of the name alone; a version goes in versions")
	}
	if bad, form := normalizedPatterns(ecosystem); bad != nil && bad(pat) {
		return never(form)
	}
	slash, colon := strings.Contains(pat, "/"), strings.Count(pat, ":")
	switch ecosystem {
	case FormatNPM:
		first, _, _ := strings.Cut(pat, "/")
		switch {
		case !slash && pat[0] == '@':
			return never("a scope alone is not a package; write \"" + pat + "/*\"")
		case slash && first != AnySegments && !strings.ContainsRune(`@*?[\`, rune(first[0])),
			strings.Count(pat, "/") > 1 && !strings.Contains(pat, AnySegments):
			return never("names are \"name\" or \"@scope/name\"")
		}
	case FormatPyPI:
		if strings.Contains(pat, "--") {
			return never("PyPI names match normalized (PEP 503): a run of '-' is one '-'")
		}
	case FormatGo:
		if strings.Contains(pat, "!") {
			return never("write the module path itself, with its capitals, not the proxy protocol's '!' escapes")
		}
	case FormatMaven:
		if group, artifact, _ := strings.Cut(pat, ":"); colon != 1 || group == "" || artifact == "" {
			return never("names are \"group:artifact\", such as \"org.apache.logging.log4j:log4j-core\" or \"org.apache.*:*\"")
		}
	case FormatOCI:
		if colon > 0 || strings.ToLower(pat) != pat {
			return never("image names are lowercase, without a registry host's port, a tag or a digest")
		}
	case FormatConda:
		if colon > 0 || strings.ToLower(pat) != pat {
			return never("conda package names are lowercase, without a channel")
		}
	case FormatRubyGems:
		if colon > 0 {
			return never("the pattern is of the gem's name alone")
		}
	case FormatTerraform:
		if colon > 0 || strings.ToLower(pat) != pat || !slash && pat != AnySegments {
			return never("names are \"namespace/type\" for a provider and \"namespace/name/system\" for a module, in lowercase and without a registry's host name")
		}
	case FormatComposer:
		if colon > 0 || strings.ToLower(pat) != pat || !slash && pat != AnySegments || strings.Count(pat, "/") > 1 && !strings.Contains(pat, AnySegments) {
			return never("names are \"vendor/package\", in lowercase")
		}
	case FormatConan:
		if n := strings.Count(pat, "/"); colon > 0 || strings.Contains(pat, "#") || (n == 1 || n > 2) && !strings.Contains(pat, AnySegments) {
			return never("names are \"name\", or \"user/channel/name\" for a recipe that has a user and a channel, \"_\" standing for the one it lacks")
		}
	case FormatHelm:
		if colon > 0 {
			return never("the pattern is of the chart name alone")
		}
	case FormatNuGet:
		if colon > 0 {
			return never("the pattern is of the package id alone")
		}
	case FormatAPK:
		if colon > 0 || strings.ContainsAny(pat, "~!") {
			return never("the pattern is of the package name alone, without an architecture, a branch or what a package provides (\"so:\", \"cmd:\")")
		}
	case FormatAnsible:
		if colon > 0 || strings.ToLower(pat) != pat || !strings.ContainsAny(pat, ".*") {
			return never("names are \"namespace.collection\", in lowercase")
		}
	case FormatApt, FormatRPM:
		if colon > 0 {
			return never("the pattern is of the package name alone, without an architecture or epoch")
		}
	}
	if slash && (ecosystem == FormatPyPI || ecosystem == FormatCargo || ecosystem == FormatMaven || ecosystem == FormatApt || ecosystem == FormatRPM || ecosystem == FormatHelm || ecosystem == FormatNuGet || ecosystem == FormatConda || ecosystem == FormatRubyGems || ecosystem == FormatAPK || ecosystem == FormatPub || ecosystem == FormatSwift || ecosystem == FormatAnsible || ecosystem == FormatCRAN) {
		return never("names have no '/'")
	}
	return ""
}

// checkPackageListRepository refuses a rule whose allow list has no entry
// for the repository's format: read strictly it would refuse everything,
// and read leniently the operator would believe an allow list applies
// where none does.
func checkPackageListRepository(r Rule, repo Repository, add func(msg string)) {
	p, _ := r.Params.(*PackageList)
	if p == nil || len(p.Allow) == 0 {
		return
	}
	if !slices.ContainsFunc(p.Allow, func(e PackageListEntry) bool { return e.Ecosystem == repo.Format }) {
		add(fmt.Sprintf("its allow list has no entry with ecosystem %s, so it would refuse every package of this repository; add one, or use a rule without an allow list", repo.Format))
	}
}
