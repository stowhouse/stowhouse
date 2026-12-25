package osv

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/version"
)

// OSV ecosystem names this package interprets versions for. They match
// config.OSVEcosystem.
const (
	EcosystemNPM  = "npm"
	EcosystemPyPI = "PyPI"
	EcosystemGo   = "Go"
	// EcosystemCratesIO is Cargo's registry, crates.io.
	EcosystemCratesIO = "crates.io"
	// EcosystemMaven is Maven Central and other Maven repositories;
	// package names are "<groupId>:<artifactId>".
	EcosystemMaven = "Maven"
	// EcosystemRubyGems is rubygems.org. Names are case-sensitive.
	EcosystemRubyGems = "RubyGems"
	// EcosystemPackagist is the registry of Composer packages; package names
	// are "<vendor>/<package>".
	EcosystemPackagist = "Packagist"
	// EcosystemNuGet is nuget.org; package ids compare without case.
	EcosystemNuGet = "NuGet"
	// EcosystemPub is pub.dev, the registry of Dart and Flutter packages.
	EcosystemPub = "Pub"
	// EcosystemCRAN is the Comprehensive R Archive Network. Names are
	// case-sensitive.
	EcosystemCRAN = "CRAN"
	// EcosystemHex is hex.pm, the registry of Erlang and Elixir packages.
	// Versions are Semantic Versioning.
	EcosystemHex = "Hex"
)

// OSV range types.
const (
	RangeSemVer    = "SEMVER"
	RangeEcosystem = "ECOSYSTEM"
	RangeGit       = "GIT"
)

// ErrUnsupported is wrapped by errors for an ecosystem or range type whose
// versions this package cannot order.
var ErrUnsupported = errors.New("osv: unsupported")

// NormalizeName returns the form a package name is stored and looked up by
// for the OSV ecosystem: PEP 503 normalisation for PyPI (lowercase, every
// run of '-', '_' and '.' replaced by one '-'); for crates.io lowercase with
// every '_' replaced by '-', because crates.io refuses a crate whose name
// differs from an existing one only in case or in '-' versus '_', so such
// names denote one crate; lowercase for Packagist and NuGet, whose
// package names ignore case; the name unchanged for npm and every other ecosystem. Ingest and
// lookup both use it, so "Foo.Bar" and "foo_bar" find the same advisories.
func NormalizeName(ecosystem, name string) string {
	switch ecosystem {
	case EcosystemPyPI:
	case EcosystemCratesIO:
		return strings.ReplaceAll(strings.ToLower(name), "_", "-")
	case EcosystemPackagist:
		return strings.ToLower(name)
	case EcosystemNuGet:
		return strings.ToLower(name)
	default:
		return name
	}
	var b strings.Builder
	b.Grow(len(name))
	sep := false
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '-' || c == '_' || c == '.':
			sep = true
			continue
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
		}
		if sep {
			b.WriteByte('-')
			sep = false
		}
		b.WriteByte(c)
	}
	if sep {
		b.WriteByte('-')
	}
	return b.String()
}

// order is one ecosystem's version order: parse turns a version string into
// the value compare orders.
type order struct {
	parse   func(s string) (any, error)
	compare func(a, b any) int
}

func orderOf[T interface{ Compare(T) int }](parse func(string) (T, error)) *order {
	return &order{
		parse:   func(s string) (any, error) { return parse(s) },
		compare: func(a, b any) int { return a.(T).Compare(b.(T)) },
	}
}

var (
	semVerOrder = orderOf(version.ParseSemVer)
	pep440Order = orderOf(version.ParsePEP440)
	mavenOrder  = orderOf(version.ParseMaven)
	gemOrder    = orderOf(version.ParseRubyGemsAdvisory)
	// A branch without a number ("dev-main") is in no range, and so an error.
	composerOrder = orderOf(version.ParseComposer)
	nugetOrder    = orderOf(version.ParseNuGet)
	cranOrder     = orderOf(version.ParseCRAN)
	// The distributions' own orders, for the packages found inside an
	// image (ADR 0140).
	dpkgOrder = orderOf(parseDpkg)
	apkOrder  = orderOf(parseAPK)
)

// Prefixes of the OSV ecosystems of distribution packages, whose names carry
// the release after a colon ("Debian:12", "Ubuntu:22.04:LTS",
// "Alpine:v3.19").
const (
	PrefixDebian = "Debian"
	PrefixUbuntu = "Ubuntu"
	PrefixAlpine = "Alpine"
)

// distribution returns the distribution an OSV ecosystem name is a release
// of: what stands before its first colon, or all of it.
func distribution(ecosystem string) string {
	d, _, _ := strings.Cut(ecosystem, ":")
	return d
}

// dpkgVersion is a Debian package version, ordered as dpkg orders them.
type dpkgVersion string

func parseDpkg(s string) (dpkgVersion, error) {
	if _, err := version.CompareDebian(s, s); err != nil {
		return "", err
	}
	return dpkgVersion(s), nil
}

// Compare implements the order. Both versions have been parsed, so the
// comparison cannot fail.
func (v dpkgVersion) Compare(w dpkgVersion) int {
	c, _ := version.CompareDebian(string(v), string(w))
	return c
}

// apkVersion is an Alpine package version, ordered as apk orders them.
type apkVersion string

func parseAPK(s string) (apkVersion, error) {
	if _, err := version.CompareAPK(s, s); err != nil {
		return "", err
	}
	return apkVersion(s), nil
}

// Compare implements the order, as dpkgVersion's does.
func (v apkVersion) Compare(w apkVersion) int {
	c, _ := version.CompareAPK(string(v), string(w))
	return c
}

// orderFor returns the version order OSV specifies for a range type in an
// ecosystem: SEMVER ranges use SemVer 2.0.0; ECOSYSTEM ranges use the
// ecosystem's own order, which is SemVer for npm, Go and crates.io, PEP 440
// for PyPI, the POM reference's version order for Maven,
// Gem::Version's for RubyGems and Composer's for Packagist and NuGet's for
// NuGet, dpkg's for every release of Debian and Ubuntu ("Debian:12") and
// apk's for every release of Alpine ("Alpine:v3.19"). NuGet's order is SemVer's with more spellings ("1.0", "1.0.0.4"),
// so a SEMVER range over NuGet versions uses it too: SemVer would refuse to
// compare a four-part version.
//
// Go module versions carry a "v" prefix ("v1.2.3", "v2.0.0+incompatible")
// and OSV writes Go versions without it ("1.2.3"); version.ParseSemVer
// ignores one leading "v", so the two compare equal, and comparing ignores
// build metadata such as "+incompatible", as SemVer does. Pseudo-versions
// are SemVer pre-releases and order as the go command orders them.
func orderFor(ecosystem, rangeType string) (*order, error) {
	switch {
	case ecosystem == EcosystemNuGet && (rangeType == RangeSemVer || rangeType == RangeEcosystem):
		return nugetOrder, nil
	case ecosystem == EcosystemCRAN && (rangeType == RangeSemVer || rangeType == RangeEcosystem):
		// An R version ("0.9-12") is no SemVer, whatever the range is called.
		return cranOrder, nil
	case rangeType == RangeSemVer:
		return semVerOrder, nil
	case rangeType == RangeEcosystem && (ecosystem == EcosystemNPM || ecosystem == EcosystemGo || ecosystem == EcosystemCratesIO || ecosystem == EcosystemPub || ecosystem == EcosystemHex):
		return semVerOrder, nil
	case rangeType == RangeEcosystem && ecosystem == EcosystemPyPI:
		return pep440Order, nil
	case rangeType == RangeEcosystem && ecosystem == EcosystemMaven:
		return mavenOrder, nil
	case rangeType == RangeEcosystem && ecosystem == EcosystemRubyGems:
		return gemOrder, nil
	case rangeType == RangeEcosystem && ecosystem == EcosystemPackagist:
		return composerOrder, nil
	case rangeType == RangeEcosystem && (distribution(ecosystem) == PrefixDebian || distribution(ecosystem) == PrefixUbuntu):
		return dpkgOrder, nil
	case rangeType == RangeEcosystem && distribution(ecosystem) == PrefixAlpine:
		return apkOrder, nil
	}
	return nil, fmt.Errorf("%w: range type %q in ecosystem %q", ErrUnsupported, rangeType, ecosystem)
}

// released returns the version advisories speak of for v, a version of
// stowhouse's coordinates: for a gem built for a platform
// ("1.16.0-x86_64-linux") the version without it, since OSV records name
// none.
func released(ecosystem, v string) string {
	if ecosystem == EcosystemRubyGems {
		v, _, _ = strings.Cut(v, "-")
	}
	return v
}

// parsed is a version string and what it parses to in one order.
type parsed struct {
	s   string
	v   any
	err error
}

func (o *order) of(s string) parsed {
	v, err := o.parse(s)
	return parsed{s: s, v: v, err: err}
}

// sameVersion reports whether an explicitly listed version names v: equal
// strings, or equal under the ecosystem's version order (PyPI's "1.0" and
// "1.0.0" are the same release).
func sameVersion(o *order, listed string, v parsed) bool {
	if listed == v.s {
		return true
	}
	if o == nil || v.err != nil {
		return false
	}
	l, err := o.parse(listed)
	return err == nil && o.compare(l, v.v) == 0
}

// Affected reports whether version v of the package is affected according
// to an advisory's explicit versions and ranges, as the OSV schema defines
// it: v is affected if it is listed in versions or falls inside any range.
//
// Range evaluation follows the OSV specification: events are sorted by
// version, "introduced" turns affectedness on at and above its version,
// "fixed" off at and above, "last_affected" off above, and "limit" bounds
// the range from above. "introduced": "0" means every version, so a range
// consisting only of introduced "0" events matches any v without parsing
// it, which is how most MAL- advisories ("all versions are malicious") are
// written. GIT ranges name commits, not versions, and never match.
//
// An error means the answer could not be determined: v or an event version
// does not parse, or the range type is unknown. A match in versions or in
// another range still wins, so Affected returns (true, nil) whenever any
// part of the advisory proves v affected.
func Affected(ecosystem string, versions []string, ranges []meta.Range, v string) (bool, error) {
	v = released(ecosystem, v)
	if len(versions) > 0 {
		o, _ := orderFor(ecosystem, RangeEcosystem) // Nil: only an equal string matches.
		pv := parsed{s: v}
		if o != nil {
			pv = o.of(v)
		}
		if slices.ContainsFunc(versions, func(l string) bool { return sameVersion(o, l, pv) }) {
			return true, nil
		}
	}
	var errs []error
	for _, r := range ranges {
		c := compileRange(ecosystem, r, nil)
		in, err := c.contains(v)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if in {
			return true, nil
		}
	}
	return false, errors.Join(errs...)
}

func allVersions(r meta.Range) bool {
	if len(r.Events) == 0 {
		return false
	}
	for _, e := range r.Events {
		if e != (meta.Event{Introduced: "0"}) {
			return false
		}
	}
	return true
}

// boundary is one range event reduced to its kind and version.
type boundary struct {
	kind boundaryKind
	s    string
	v    any
	zero bool // introduced "0": below every version
}

type boundaryKind string

const (
	introduced   boundaryKind = "introduced"
	fixed        boundaryKind = "fixed"
	lastAffected boundaryKind = "last_affected"
	limit        boundaryKind = "limit"
)

// compiledRange is an OSV range with its events parsed and sorted, so that
// asking it about many versions parses each event once.
type compiledRange struct {
	// never is set for a range that covers no version: a GIT range, or one
	// without events.
	never bool
	// all is set for a range that covers every version, parsable or not.
	all bool
	// err is why the range cannot be evaluated: ErrUnsupported, or bad's
	// version does not parse.
	err   error
	bad   *boundary
	order *order
	// bounds are sorted by version; first is the first of the events, in
	// the order given, that names one.
	// first is nil when only the zero version is named.
	bounds []boundary
	first  *boundary
	// fixes are the fixed versions a range with err names.
	fixes []string
}

// compileRange compiles r. repair, when not nil, returns what an event
// version that does not parse was meant to be.
func compileRange(ecosystem string, r meta.Range, repair func(boundary) string) compiledRange {
	if r.Type == RangeGit {
		return compiledRange{never: true}
	}
	o, err := orderFor(ecosystem, r.Type)
	if err != nil {
		return compiledRange{err: err, fixes: fixedIn(r)}
	}
	if allVersions(r) {
		return compiledRange{all: true}
	}
	c := compiledRange{order: o}
	for _, e := range r.Events {
		var b boundary
		switch {
		case e.Introduced != "":
			b = boundary{kind: introduced, s: e.Introduced, zero: e.Introduced == "0"}
		case e.Fixed != "":
			b = boundary{kind: fixed, s: e.Fixed}
		case e.LastAffected != "":
			b = boundary{kind: lastAffected, s: e.LastAffected}
		case e.Limit != "":
			b = boundary{kind: limit, s: e.Limit}
		default:
			continue
		}
		// A malformed event is an error rather than an arbitrary sort
		// position.
		if !b.zero {
			if c.first == nil {
				c.first = &b
			}
			b.v, err = o.parse(b.s)
			if err != nil && repair != nil {
				if v, rerr := o.parse(repair(b)); rerr == nil {
					b.v, err = v, nil
				}
			}
			if err != nil {
				return compiledRange{err: err, bad: &b, order: o, fixes: fixedIn(r)}
			}
		}
		c.bounds = append(c.bounds, b)
	}
	c.never = len(c.bounds) == 0
	slices.SortStableFunc(c.bounds, func(a, b boundary) int {
		switch {
		case a.zero && b.zero:
			return 0
		case a.zero:
			return -1
		case b.zero:
			return 1
		}
		return o.compare(a.v, b.v)
	})
	return c
}

// fixedIn returns the versions of r's fixed events, as written.
func fixedIn(r meta.Range) []string {
	var out []string
	for _, e := range r.Events {
		if e.Fixed != "" {
			out = append(out, e.Fixed)
		}
	}
	return out
}

// contains reports whether the range covers version v.
func (c *compiledRange) contains(v string) (bool, error) {
	if c.never || c.all {
		return c.all, nil
	}
	var pv parsed
	if c.order != nil {
		pv = c.order.of(v)
	}
	if err := c.undetermined(pv); err != nil {
		return false, err
	}
	return c.covers(pv.v, pv.v), nil
}

// undetermined returns why the range cannot say whether it covers v, which
// is in c.order: nil if it can.
func (c *compiledRange) undetermined(v parsed) error {
	switch {
	case c.err != nil && c.bad == nil:
		return c.err
	case c.err != nil:
		return fmt.Errorf("osv: compare %q with %s %q: %w", v.s, c.bad.kind, c.bad.s, c.err)
	case v.err != nil && c.first != nil:
		return fmt.Errorf("osv: compare %q with %s %q: %w", v.s, c.first.kind, c.first.s, v.err)
	}
	return nil
}

// covers is contains for a parsed version and a range with bounds. release
// is the version last_affected is compared with: v itself, or the release
// v is a build of.
func (c *compiledRange) covers(v, release any) bool {
	affected := false
	for _, b := range c.bounds {
		switch b.kind {
		case introduced:
			if b.zero || c.order.compare(v, b.v) >= 0 {
				affected = true
			}
		case fixed:
			if c.order.compare(v, b.v) >= 0 {
				affected = false
			}
		case lastAffected:
			if c.order.compare(release, b.v) > 0 {
				affected = false
			}
		case limit:
			if c.order.compare(v, b.v) >= 0 {
				return false
			}
		}
	}
	return affected
}
