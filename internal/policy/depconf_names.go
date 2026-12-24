package policy

import (
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/osv"
)

// normalizeName returns the form in which the dependency-confusion rule
// compares names of ecosystem (a coordinates ecosystem, which is a
// repository format):
//
//	pypi   PEP 503: lowercase, every run of '-', '_' and '.' one '-'
//	cargo  lowercase, '_' as '-' (crates.io refuses names differing only so)
//	npm    lowercase, scope included: the registry takes only lowercase new
//	       names, but legacy mixed-case ones exist, and a case variant of an
//	       internal name must count as that name, not merely resemble it
//	composer  lowercase, as Packagist ignores case
//	nuget  lowercase: package ids ignore case
//	other  unchanged (Go module paths are case-sensitive; OCI names are
//	       lowercase already)
//
// PyPI and crates.io use osv.NormalizeName, which OSV ingest and lookup
// use, so "Acme_Lib" and "acme.lib" are one PyPI project here as there.
func normalizeName(ecosystem, name string) string {
	if ecosystem == config.FormatNPM {
		return strings.ToLower(name)
	}
	if eco := config.OSVEcosystem(ecosystem); eco != "" {
		return osv.NormalizeName(eco, name)
	}
	return name
}

// matchName reports whether the normalized name n of ecosystem matches
// pattern. npm and composer patterns are folded to lowercase as the names are; PyPI,
// crates.io and NuGet patterns are validated to be in normalized form already.
func matchName(ecosystem, pattern, n string) bool {
	if ecosystem == config.FormatNPM || ecosystem == config.FormatComposer {
		pattern = strings.ToLower(pattern)
	}
	return config.MatchPathPattern(pattern, n)
}

// foldName is the form two names are compared in for similarity: the
// normalized name in lowercase, so that a case variant of an internal Go
// module path counts as similar to it (npm names are lowercase already).
func foldName(normalized string) string { return strings.ToLower(normalized) }

// minSimilarRunes is the shortest internal name the similarity check
// compares with. Distance 1 around a name of one to three characters
// covers a large share of every short name a registry holds, so such a
// name would hold unrelated packages rather than catch typosquats.
const minSimilarRunes = 4

// nameIndex finds the internal names within distance 1 of a name: one
// rune inserted, deleted or substituted, or two adjacent runes swapped
// (optimal string alignment distance 1), compared folded. Lookups cost
// O(len(name)) map probes however many names it holds (a symmetric-delete
// index), so a listing of hundreds of versions stays cheap. Not safe for
// concurrent writes; read-only once built.
type nameIndex struct {
	// names maps a folded internal name to its normalized form (the
	// smallest, when several fold alike).
	names map[string]string
	// dels maps each folded internal name with one rune deleted to the
	// folded name and the deleted rune's position.
	dels map[string][]deletion
	// longest is the rune count of the longest indexed name. A name more
	// than one rune longer is within distance 1 of none, so similar does
	// no work for it: the cost of a lookup is bounded by the internal
	// names, not by what a client puts in a request path.
	longest int
}

// maxSimilarRunes is the longest internal name the similarity check
// compares with (npm allows 214 characters), which bounds both the index's
// memory per name and a lookup's work.
const maxSimilarRunes = 256

type deletion struct {
	folded string
	at     int
}

func newNameIndex() *nameIndex {
	return &nameIndex{names: map[string]string{}, dels: map[string][]deletion{}}
}

// add indexes the normalized internal name n, unless it is shorter than
// minSimilarRunes or longer than maxSimilarRunes.
func (x *nameIndex) add(n string) {
	f := foldName(n)
	runes := utf8.RuneCountInString(f)
	if runes < minSimilarRunes || runes > maxSimilarRunes {
		return
	}
	x.longest = max(x.longest, runes)
	if old, ok := x.names[f]; ok {
		x.names[f] = min(old, n)
		return
	}
	x.names[f] = n
	rs := []rune(f)
	for i := range rs {
		d := deleteRune(rs, i)
		x.dels[d] = append(x.dels[d], deletion{folded: f, at: i})
	}
}

// similar returns, sorted, the normalized internal names within distance
// 1 of the normalized name n, other than n itself.
func (x *nameIndex) similar(n string) []string {
	if x == nil || len(x.names) == 0 {
		return nil
	}
	f := foldName(n)
	if utf8.RuneCountInString(f) > x.longest+1 {
		return nil
	}
	rs := []rune(f)
	var out []string
	hit := func(folded string) {
		if m, ok := x.names[folded]; ok && m != n && !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	hit(f) // a case variant
	for i := range rs {
		d := deleteRune(rs, i)
		hit(d) // n is an internal name with a rune inserted
		for _, e := range x.dels[d] {
			if e.at == i {
				hit(e.folded) // the rune at i substituted
			}
		}
	}
	for _, e := range x.dels[f] {
		hit(e.folded) // n is an internal name with a rune deleted
	}
	for i := 0; i+1 < len(rs); i++ {
		if rs[i] != rs[i+1] {
			sw := slices.Clone(rs)
			sw[i], sw[i+1] = sw[i+1], sw[i]
			hit(string(sw)) // two adjacent runes swapped
		}
	}
	slices.Sort(out)
	return out
}

func deleteRune(rs []rune, i int) string {
	return string(rs[:i]) + string(rs[i+1:])
}
