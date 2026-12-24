package osv

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/version"
)

// Advisories are the vulnerability records of one package, prepared for
// asking which of them cover a version (ADR 0072). Building it parses every
// version the records name once, so that judging a listing of thousands of
// versions does not parse them again for each. It is immutable and safe for
// concurrent use.
type Advisories struct {
	ecosystem string
	pkg       string
	// order is the ecosystem's version order; nil when this package knows
	// none, and then a version matches only by an equal string.
	order *order
	recs  []advisory
	// groups are the records that describe the same vulnerability, in
	// record order.
	groups []group
	// byString finds the records listing a version by its exact string,
	// byOrder, sorted, by the version it parses to.
	byString map[string][]int
	byOrder  []listedVersion
}

type listedVersion struct {
	v    any
	recs []int
}

// group is one vulnerability: the indexes into recs of the records that
// describe it, and of those whose severity it takes when they give none.
type group struct {
	recs    []int
	related []int
}

// advisory is one record with its ranges compiled.
type advisory struct {
	id       string
	aliases  []string
	severity string
	cvss     *meta.CVSS
	known    time.Time
	ranges   []compiledRange
}

// NewAdvisories prepares recs, the records of package name (as
// meta.Vulnerabilities returns them) in the OSV ecosystem.
//
// Records that share an identifier, directly or through a third, describe
// one vulnerability: OSV's aliases are symmetric and transitive, and
// databases republish each other's advisories, so the same CVE usually
// arrives as a GHSA record and an ecosystem's own. The exception is a
// record that stands for several (RUSTSEC-2020-0014 lists seven CVEs, each
// with a GHSA record of its own): records of one database are different
// vulnerabilities, so where the identifiers connect two of those, every
// record is a vulnerability of its own, and ignoring one CVE does not
// ignore the rest.
func NewAdvisories(ecosystem, name string, recs []meta.VulnerabilityRecord) *Advisories {
	a := &Advisories{ecosystem: ecosystem, pkg: name, byString: map[string][]int{}}
	a.order, _ = orderFor(ecosystem, RangeEcosystem)
	repair := repairSemVer
	if ecosystem == EcosystemPyPI {
		repair = repairPEP440
	}
	for i, r := range recs {
		adv := advisory{id: r.ID, aliases: r.Aliases, severity: r.Severity, cvss: r.CVSS, known: r.KnownSince}
		for _, rg := range r.Ranges {
			if c := compileRange(ecosystem, rg, repair); !c.never {
				adv.ranges = append(adv.ranges, c)
			}
		}
		a.recs = append(a.recs, adv)
		for _, v := range r.Versions {
			if l := a.byString[v]; len(l) == 0 || l[len(l)-1] != i {
				a.byString[v] = append(l, i)
			}
		}
	}
	a.groups = groupByAlias(a.recs)
	if a.order != nil {
		for s, in := range a.byString {
			if v, err := a.order.parse(s); err == nil {
				a.byOrder = append(a.byOrder, listedVersion{v: v, recs: in})
			}
		}
		slices.SortFunc(a.byOrder, func(x, y listedVersion) int { return a.order.compare(x.v, y.v) })
	}
	return a
}

// repairSemVer and repairPEP440 return what an event version that breaks
// its ecosystem's grammar was meant to be. Reviewed records of widely used
// packages have such events (next "13.0", github.com/docker/docker
// "17.06.0-ce", torch "2.7.1-NA"), and one that is not understood leaves
// every version of the package undetermined.
//
// Missing SemVer components are 0 and leading zeros are dropped, as OSV's
// own matching does.
func repairSemVer(b boundary) string {
	core, rest := b.s, ""
	if i := strings.IndexAny(b.s, "-+"); i >= 0 {
		core, rest = b.s[:i], b.s[i:]
	}
	parts := strings.Split(strings.TrimPrefix(core, "v"), ".")
	for i, p := range parts {
		if len(p) > 1 {
			parts[i] = strings.TrimLeft(p[:len(p)-1], "0") + p[len(p)-1:]
		}
	}
	for len(parts) < 3 {
		parts = append(parts, "0")
	}
	return strings.Join(parts, ".") + rest
}

// repairPEP440 drops a suffix PEP 440 has no place for: "-NA", which is how
// a CPE without an update is written, and a build name ("2.6.0-cu124").
// The latter is kept for a fixed event, where dropping it would call the
// release before the fix fixed.
func repairPEP440(b boundary) string {
	release, suffix, _ := strings.Cut(b.s, "-")
	if !strings.Contains(release, ".") || b.kind == fixed && suffix != "NA" {
		return b.s
	}
	return release
}

// groupByAlias groups recs by the vulnerability they describe (see
// NewAdvisories). Identifiers are compared without case.
func groupByAlias(recs []advisory) []group {
	root := make([]int, len(recs))
	var find func(i int) int
	find = func(i int) int {
		if root[i] != i {
			root[i] = find(root[i])
		}
		return root[i]
	}
	owner := map[string]int{}
	for i, r := range recs {
		root[i] = i
		for _, id := range append([]string{r.id}, r.aliases...) {
			id = strings.ToLower(id)
			o, ok := owner[id]
			if !ok {
				owner[id] = i
				continue
			}
			x, y := find(o), find(i)
			root[max(x, y)] = min(x, y)
		}
	}
	at := map[int]int{}
	var connected [][]int
	for i := range recs {
		r := find(i)
		c, ok := at[r]
		if !ok {
			c = len(connected)
			at[r] = c
			connected = append(connected, nil)
		}
		connected[c] = append(connected[c], i)
	}
	groups := make([]group, 0, len(connected))
	for _, c := range connected {
		databases := map[string]bool{}
		for _, i := range c {
			db, _, _ := strings.Cut(recs[i].id, "-")
			databases[db] = true
		}
		if len(databases) == len(c) {
			groups = append(groups, group{recs: c, related: c})
			continue
		}
		for _, i := range c {
			groups = append(groups, group{recs: []int{i}, related: c})
		}
	}
	return groups
}

// Len is the number of records.
func (a *Advisories) Len() int { return len(a.recs) }

// Match is what a package's vulnerability records say about one version.
type Match struct {
	// Findings are the vulnerabilities the version is affected by, one for
	// every group of records that share an identifier.
	Findings []meta.ScanFinding
	// Undetermined are the vulnerabilities that may affect the version:
	// no record proves that it is affected, and at least one could not be
	// evaluated. FixedVersions of an undetermined finding are every fixed
	// version its records name.
	Undetermined []meta.ScanFinding
	// Err is why the Undetermined ones are; nil when there are none.
	Err error
}

// Match returns the vulnerabilities of version v, whose Package is the name
// given to NewAdvisories and Version v.
//
// A version is affected if a record lists it or one of its ranges covers
// it, as for Affected, except that a PyPI version with a local label
// ("2.0+cu118") is also affected when the release it is a build of is
// listed or the last affected one: it holds the same code, and PEP 440
// orders it above. A timestamped build of a Maven SNAPSHOT
// ("1.0-20261127.120000-3") is also affected when the SNAPSHOT version is,
// which orders before the release where the build orders after it (ADR 0078).
//
// A finding's severity is the highest of the records that cover v. When
// none of those is rated it is the highest of the records connected to them
// by an identifier: a Go or RUSTSEC record often has no severity while the
// GHSA record of the same vulnerability has one. Its CVSS
// score is chosen likewise, the newest version's and then the highest, and it
// is known since the earliest of its records was. Its FixedVersions are the fixes that follow v.
func (a *Advisories) Match(v string) Match {
	var m Match
	c := a.candidate(released(a.ecosystem, v))
	listed := make([]bool, len(a.recs))
	a.markListed(listed, c.own)
	if c.release.s != c.own.s {
		a.markListed(listed, c.release)
	}

	var errs []error
	for _, g := range a.groups {
		var hits []int
		var fixes []parsed
		undetermined := false
		for _, i := range g.recs {
			r := &a.recs[i]
			hit, f, err := r.match(c, listed[i])
			switch {
			case hit:
				hits = append(hits, i)
				fixes = append(fixes, f...)
			case err != nil:
				undetermined = true
				errs = append(errs, fmt.Errorf("%s: %w", r.id, err))
			}
		}
		switch {
		case len(hits) > 0:
			m.Findings = append(m.Findings, a.finding(g, hits, v, a.sortedFixes(fixes)))
		case undetermined:
			m.Undetermined = append(m.Undetermined, a.finding(g, g.recs, v, a.allFixes(g.recs)))
		}
	}
	if len(m.Undetermined) > 0 {
		m.Err = errors.Join(errs...)
	}
	return m
}

// candidate is a version being matched, parsed once for all the records.
type candidate struct {
	order *order
	// own is the version in order, the ecosystem's; release the release, or
	// the Maven SNAPSHOT version, it is a build of, or own again.
	own, release parsed
	// snapshot is whether release is a SNAPSHOT version: it is then asked
	// about in its own right, as own is.
	snapshot bool
	// semver is the version as SemVer, for a SEMVER range in an ecosystem
	// with another order.
	semver func() parsed
}

func (a *Advisories) candidate(v string) *candidate {
	c := &candidate{order: a.order, own: parsed{s: v}}
	if a.order != nil {
		c.own = a.order.of(v)
	}
	c.release = c.own
	if p, ok := c.own.v.(version.PEP440); ok && c.own.err == nil && len(p.Local) > 0 {
		c.release = parsed{s: p.Public().String(), v: p.Public()}
	}
	if a.ecosystem == EcosystemMaven {
		if s, ok := version.MavenSnapshotVersion(v); ok {
			c.release, c.snapshot = a.order.of(s), true
		}
	}
	c.semver = sync.OnceValue(func() parsed { return semVerOrder.of(v) })
	return c
}

// in returns the version and its release in o.
func (c *candidate) in(o *order) (own, release parsed) {
	if o == c.order {
		return c.own, c.release
	}
	// The only other order a range can have, or none and then this is only
	// for its error.
	v := c.semver()
	return v, v
}

func (a *Advisories) markListed(listed []bool, v parsed) {
	for _, i := range a.byString[v.s] {
		listed[i] = true
	}
	if a.order == nil || v.err != nil {
		return
	}
	at, _ := slices.BinarySearchFunc(a.byOrder, v.v, func(l listedVersion, v any) int { return a.order.compare(l.v, v) })
	for ; at < len(a.byOrder) && a.order.compare(a.byOrder[at].v, v.v) == 0; at++ {
		for _, i := range a.byOrder[at].recs {
			listed[i] = true
		}
	}
}

// match reports whether the advisory covers v, and the fixed versions that
// follow it. An error means that no part of the advisory proves v affected
// and one of its ranges could not be evaluated.
func (r *advisory) match(v *candidate, listed bool) (bool, []parsed, error) {
	hit := listed
	var in, after []parsed
	var errs []error
	for i := range r.ranges {
		c := &r.ranges[i]
		if c.all {
			hit = true
			continue
		}
		own, release := v.in(c.order)
		if err := c.undetermined(own); err != nil {
			errs = append(errs, err)
			continue
		}
		var covered bool
		from := own
		if v.snapshot {
			// The release a SNAPSHOT leads to may be the fix.
			covered, from = c.covers(own.v, own.v) || c.covers(release.v, release.v), release
		} else {
			covered = c.covers(own.v, release.v)
		}
		hit = hit || covered
		if fix, ok := c.nextFix(from.v); ok && covered {
			in = append(in, fix)
		} else if ok {
			after = append(after, fix)
		}
	}
	switch {
	case !hit:
		return false, nil, errors.Join(errs...)
	case len(in) > 0:
		return true, in, nil
	}
	// v is affected without a range that says where that ends (it is only
	// listed): the fixes that come after it are the best the record has.
	return true, after, nil
}

// nextFix is the first fixed event above v.
func (c *compiledRange) nextFix(v any) (parsed, bool) {
	for _, b := range c.bounds {
		if b.kind == fixed && c.order.compare(b.v, v) > 0 {
			return parsed{s: b.s, v: b.v}, true
		}
	}
	return parsed{}, false
}

// sortedFixes returns the strings of fixes, each once, in version order; in
// string order if the ecosystem's order cannot place one of them.
func (a *Advisories) sortedFixes(fixes []parsed) []string {
	placed := a.order != nil
	for i := range fixes {
		if placed {
			fixes[i] = a.order.of(fixes[i].s)
			placed = fixes[i].err == nil
		}
	}
	slices.SortStableFunc(fixes, func(x, y parsed) int {
		if placed {
			return a.order.compare(x.v, y.v)
		}
		return strings.Compare(x.s, y.s)
	})
	var out []string
	for _, f := range fixes {
		if !slices.Contains(out, f.s) {
			out = append(out, f.s)
		}
	}
	return out
}

func (a *Advisories) allFixes(recs []int) []string {
	var fixes []parsed
	for _, i := range recs {
		for _, c := range a.recs[i].ranges {
			for _, s := range c.fixes {
				fixes = append(fixes, parsed{s: s})
			}
			for _, b := range c.bounds {
				if b.kind == fixed {
					fixes = append(fixes, parsed{s: b.s, v: b.v})
				}
			}
		}
	}
	return a.sortedFixes(fixes)
}

// finding describes the vulnerability g, of whose records hits cover v.
func (a *Advisories) finding(g group, hits []int, v string, fixes []string) meta.ScanFinding {
	f := meta.ScanFinding{ID: a.recs[hits[0]].id, Package: a.pkg, Version: v, FixedVersions: fixes}
	f.Severity = a.highest(hits)
	if f.Severity == meta.SeverityUnknown {
		f.Severity = a.highest(g.related)
	}
	if f.CVSS = a.cvss(hits); f.CVSS == nil {
		f.CVSS = a.cvss(g.related)
	}
	for _, i := range g.recs {
		// One vulnerability is known since the first of its records was.
		if at := a.recs[i].known; !at.IsZero() && (f.KnownSince.IsZero() || at.Before(f.KnownSince)) {
			f.KnownSince = at
		}
		for _, id := range append([]string{a.recs[i].id}, a.recs[i].aliases...) {
			if id != f.ID && !slices.Contains(f.Aliases, id) {
				f.Aliases = append(f.Aliases, id)
			}
		}
	}
	slices.Sort(f.Aliases)
	return f
}

// cvss is the CVSS score that counts of recs (meta.CVSS.Over); nil without
// any.
func (a *Advisories) cvss(recs []int) *meta.CVSS {
	var top *meta.CVSS
	for _, i := range recs {
		if a.recs[i].cvss.Over(top) {
			top = a.recs[i].cvss
		}
	}
	return top
}

func (a *Advisories) highest(recs []int) string {
	top := 0
	for _, i := range recs {
		top = max(top, meta.SeverityRank(a.recs[i].severity))
	}
	return meta.Severities[top]
}
