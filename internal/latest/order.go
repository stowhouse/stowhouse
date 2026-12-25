package latest

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/module"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/apk"
	"github.com/stowhouse/stowhouse/internal/format/maven"
	"github.com/stowhouse/stowhouse/internal/format/rubygems"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/version"
)

// release is a version of the package: of an rpm repository, the versions
// stored for its architectures, of a conda one those of its builds, and of a
// RubyGems one those for its platforms.
type release struct {
	version string
	stored  []string
	created time.Time
	// deprecated is npm's message, which other formats use for a yank.
	deprecated string
	// pre is whether it is a prerelease; low, one that orders before every
	// other prerelease (Go's pseudo-versions).
	pre, low bool
}

// parsed is a release with its version parsed.
type parsed[V any] struct {
	release
	v V
}

// order returns the versions among sums q allows, newest first. tag is
// npm's dist-tag "latest", or "". It fails with ErrNotFound when there is
// none, saying why.
func order(repo config.Repository, name string, sums []meta.HostedVersionSummary, tag string, q Query) ([]release, error) {
	var all []release
	for _, s := range sums {
		if config.IsRPMMetadataVersion(repo.Format, name, s.Version) {
			continue // The repository's own documents are no package.
		}
		if repo.Format == config.FormatMaven && !maven.ServesVersion(repo, s.Version) {
			continue
		}
		all = append(all, release{version: s.Version, stored: []string{s.Version}, created: s.CreatedAt, deprecated: s.Deprecated})
	}
	switch repo.Format {
	case config.FormatPyPI:
		all = sorted(all, version.ParsePEP440, version.PEP440.Compare, func(r *release, v version.PEP440) { r.pre = v.PreL != "" || v.DevN != "" })
	case config.FormatMaven:
		all = sorted(all, version.ParseMaven, version.Maven.Compare, func(r *release, v version.Maven) { r.pre = v.PreRelease() })
	case config.FormatNuGet:
		all = sorted(all, version.ParseNuGet, version.NuGet.Compare, func(r *release, v version.NuGet) { r.pre = v.Prerelease() })
	case config.FormatApt:
		all = sortedText(all, version.CompareDebian)
	case config.FormatRPM:
		all = sortedText(together(all, evr), version.CompareRPM)
	case config.FormatAPK:
		all = sortedText(together(all, apkVersion), version.CompareAPK)
	case config.FormatConda:
		all = sortedText(together(all, condaVersion), version.CompareConda)
	case config.FormatRubyGems:
		all = sorted(together(all, gemVersion), version.ParseRubyGems, version.RubyGems.Compare, func(r *release, v version.RubyGems) { r.pre = v.Prerelease() })
	case config.FormatComposer:
		all = sorted(all, version.ParseComposer, version.Composer.Compare, func(r *release, _ version.Composer) { r.pre = !version.ComposerStable(r.version) })
	case config.FormatCRAN:
		all = sortedText(together(all, cranVersion), version.CompareCRAN)
	case config.FormatConan:
		all = sorted(all, version.ParseConan, version.Conan.Compare, func(r *release, v version.Conan) { r.pre = v.Prerelease() })
	default:
		all = sorted(all, version.ParseSemVer, version.SemVer.Compare, func(r *release, v version.SemVer) {
			r.pre = v.Pre != nil
			r.low = repo.Format == config.FormatGo && module.IsPseudoVersion(r.version)
		})
	}
	if len(all) == 0 {
		return nil, notFound("no version of %s in repository %s has a place in the order of %s versions", name, repo.Name, repo.Format)
	}
	if q.Prefix != "" {
		all = slices.DeleteFunc(all, func(r release) bool { return !hasPrefix(repo.Format, r.version, q.Prefix) })
		if len(all) == 0 {
			return nil, notFound("no version of %s starts with %s", name, q.Prefix)
		}
	}
	// What cargo calls yanked and NuGet unlisted.
	if repo.Format == config.FormatCargo || repo.Format == config.FormatNuGet {
		all = slices.DeleteFunc(all, func(r release) bool { return r.deprecated != "" })
		if len(all) == 0 {
			return nil, notFound("every such version of %s is yanked or unlisted", name)
		}
	}
	if q.Prerelease {
		return all, nil
	}
	// What npm install resolves first, whatever it is.
	var first []release
	if i := slices.IndexFunc(all, func(r release) bool { return tag != "" && r.version == tag }); i >= 0 {
		first = append(first, all[i])
		all = slices.Delete(all, i, i+1)
	}
	newest := first
	if len(newest) == 0 {
		newest = all
	}
	example := newest[0].version
	all = slices.DeleteFunc(all, func(r release) bool { return r.pre })
	if repo.Format == config.FormatNPM {
		slices.SortStableFunc(all, func(a, b release) int { return cmpBool(a.deprecated != "", b.deprecated != "") })
	}
	if all = append(first, all...); len(all) == 0 {
		return nil, notFound("%s has only prereleases, the newest %s: ask for it with prerelease=true", name, example)
	}
	return all, nil
}

// sorted returns the releases whose version parses, newest first. note
// records what the parsed version says of the release. Of two that are
// equal in the format's order the one stored last is newer.
func sorted[V any](rs []release, parse func(string) (V, error), compare func(a, b V) int, note func(*release, V)) []release {
	ps := make([]parsed[V], 0, len(rs))
	for _, r := range rs {
		v, err := parse(r.version)
		if err != nil {
			continue
		}
		note(&r, v)
		ps = append(ps, parsed[V]{r, v})
	}
	slices.SortFunc(ps, func(a, b parsed[V]) int {
		return cmp.Or(cmpBool(a.low, b.low), compare(b.v, a.v), b.created.Compare(a.created), strings.Compare(b.version, a.version))
	})
	out := make([]release, len(ps))
	for i, p := range ps {
		out[i] = p.release
	}
	return out
}

// sortedText is sorted for an order that compares strings and has no
// prereleases.
func sortedText(rs []release, compare func(a, b string) (int, error)) []release {
	parse := func(s string) (string, error) {
		_, err := compare(s, s)
		return s, err
	}
	return sorted(rs, parse, func(a, b string) int {
		c, _ := compare(a, b) // Both passed parse.
		return c
	}, func(*release, string) {})
}

// evr is the version of an rpm without its architecture, and condaVersion
// that of a conda package without its build and platform.
func evr(stored string) string {
	if i := strings.LastIndexByte(stored, '.'); i >= 0 {
		return stored[:i]
	}
	return stored
}

// gemVersion is the version of a gem without its platform.
func gemVersion(stored string) string {
	v, _, _ := rubygems.SplitVersion(stored)
	return v
}

// apkVersion is the version of an apk package without its architecture.
func apkVersion(stored string) string {
	v, _, ok := apk.SplitVersion(stored)
	if !ok {
		return stored
	}
	return v
}

func condaVersion(stored string) string {
	v, _, _ := strings.Cut(stored, "-")
	return v
}

// together makes one release of the versions of gives the same for: an
// rpm's or an apk's that differ in the architecture alone, and the builds of a conda
// version, which a hosted repository stores as part of the version.
func together(rs []release, of func(stored string) string) []release {
	at := map[string]int{}
	var out []release
	for _, r := range rs {
		v := of(r.version)
		i, ok := at[v]
		if !ok {
			at[v] = len(out)
			r.version = v
			out = append(out, r)
			continue
		}
		out[i].stored = append(out[i].stored, r.stored...)
		if r.created.After(out[i].created) {
			out[i].created = r.created
		}
	}
	return out
}

// hasPrefix reports whether version v starts with prefix, and prefix ends
// where a number of v does. A prefix without an epoch is of the version
// after v's: "1" is no 1:0.5-1. A PyPI release is stored without its
// trailing zeros, which prefix may have.
func hasPrefix(format, v, prefix string) bool {
	epoch := ""
	switch format {
	case config.FormatApt, config.FormatRPM:
		epoch = ":"
	case config.FormatPyPI, config.FormatConda:
		epoch = "!"
	}
	if epoch != "" && !strings.Contains(prefix, epoch) {
		if _, rest, ok := strings.Cut(v, epoch); ok {
			v = rest
		}
	}
	starts := func(v string) bool {
		rest, ok := strings.CutPrefix(v, prefix)
		return ok && (rest == "" || !digit(prefix[len(prefix)-1]) || !digit(rest[0]))
	}
	if starts(v) {
		return true
	}
	if format != config.FormatPyPI {
		return false
	}
	p, err := version.ParsePEP440(v)
	if err != nil {
		return false
	}
	for len(p.Release) <= strings.Count(prefix, ".") {
		p.Release = append(p.Release, "0")
	}
	return starts(p.String())
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

// cmpBool orders false before true.
func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

// Ordered is a version with its place in a package's order.
type Ordered struct {
	Version string
	// Prerelease is whether the format calls it one.
	Prerelease bool
}

// Order returns versions, those of one package of a format, newest first in
// the format's own order, without the ones that have no place in it. Unlike
// a request for the latest version it leaves a Go pseudo-version where
// SemVer has it, among the versions around its commit.
func Order(format string, versions []string) []Ordered {
	if format == config.FormatGo {
		format = config.FormatNPM // SemVer, without the exception.
	}
	sums := make([]meta.HostedVersionSummary, len(versions))
	for i, v := range versions {
		sums[i].Version = v
	}
	rs, err := order(config.Repository{Format: format}, "", sums, "", Query{Prerelease: true})
	if err != nil {
		return nil // None has a place.
	}
	out := make([]Ordered, len(rs))
	for i, r := range rs {
		out[i] = Ordered{r.version, r.pre}
	}
	return out
}

// cranVersion is the version of an R package in a stored one: a binary's
// has what it was built for after a '_'.
func cranVersion(stored string) string {
	v, _, _ := strings.Cut(stored, "_")
	return v
}
