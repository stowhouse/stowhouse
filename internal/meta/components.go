package meta

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Bounds on a component search (ADR 0036, amendment "component search").
const (
	// MaxComponentQueryBytes is the longest name, version or purl a
	// component search takes. It is under componentKeyChars, so a stored
	// name cut there never equals what a search looks for.
	MaxComponentQueryBytes = 500
	// MinComponentPrefixBytes is the shortest name prefix a search takes:
	// a shorter one matches a large share of every component stored.
	MinComponentPrefixBytes = 3
	// MaxComponentOffset is the largest offset ListRepositoryComponents
	// pages to, as MaxFindingOffset is for findings.
	MaxComponentOffset = 100000
)

// componentKeyChars is where an indexed name or purl is cut: Postgres
// refuses an index entry over about 2,700 bytes, and a stored name may
// have 4 KiB (migration sbom_component_search).
const componentKeyChars = 512

// ErrComponentSearchTimeout is a component search given up because it ran
// longer than the store lets one run.
var ErrComponentSearchTimeout = errors.New("the component search took too long")

// RepositoryComponent is a component listed by an SBOM of bytes that
// repository Repo holds.
type RepositoryComponent struct {
	RepositorySBOM
	// Ordinal is the component's position in the SBOM, from 0.
	Ordinal   int
	Component SBOMComponent
}

// RepositoryComponentFilter selects components across repositories. Name
// or PURL is required; what is set must all match. Every comparison
// ignores ASCII case and nothing else, except as ComponentPURL says.
type RepositoryComponentFilter struct {
	// Repos are the repositories to search; none selects nothing.
	Repos []SBOMRepo
	// Name is the component's whole name as the SBOM gives it, or, with
	// NamePrefix, how it starts. Every character stands for itself.
	Name       string
	NamePrefix bool
	// Version is the component's version, or, where the SBOM gives none,
	// the version of its purl.
	Version string
	// PURL is a package URL. Its type, namespace and name must equal the
	// component's (ParseComponentPURL), and its version, when it has one,
	// that of the component's purl or, where that has none, the
	// component's version. Qualifiers and subpath are not compared.
	PURL string
	// Sort is one of ComponentSorts, reversed with Desc: the component's
	// name or version, the repository or when the SBOM was stored. "" is the
	// newest SBOM first, which also breaks ties, then the component's place
	// in the SBOM and the repository.
	Sort ListSort
	Desc bool
	// Offset skips that many rows; negative means none.
	Offset int
	// Limit caps the number returned. Zero or negative means
	// DefaultSBOMLimit.
	Limit int
}

// Validate checks that f is a search the store runs, and returns an error
// wrapping ErrInvalid. Stores call it; callers need not.
func (f RepositoryComponentFilter) Validate() error {
	if f.Name == "" && f.PURL == "" {
		return invalid("component search: a name or a purl is required")
	}
	if err := checkSort(f.Sort, ComponentSorts); err != nil {
		return err
	}
	for _, v := range []string{f.Name, f.Version, f.PURL} {
		if len(v) > MaxComponentQueryBytes {
			return invalid("component search: %d bytes, want at most %d", len(v), MaxComponentQueryBytes)
		}
	}
	if f.NamePrefix && len(f.Name) < MinComponentPrefixBytes {
		return invalid("component search: a name prefix needs at least %d bytes", MinComponentPrefixBytes)
	}
	if err := checkStorable("component search", "name", f.Name, "version", f.Version, "purl", f.PURL); err != nil {
		return err
	}
	if f.PURL != "" {
		if _, err := ParseComponentPURL(f.PURL); err != nil {
			return invalid("component search: purl: %v", err)
		}
	}
	return nil
}

// Matches reports whether f selects c, without regard to repositories. It
// is what componentWhere asks of Postgres; the conformance tests and
// TestPostgresComponentKeys hold the two to the same answers.
func (f RepositoryComponentFilter) Matches(c SBOMComponent) bool {
	name, version, purl := SearchFold(c.Name), SearchFold(c.Version), normalizePURL(c.PURL)
	if f.Name != "" {
		want := SearchFold(f.Name)
		if f.NamePrefix && !strings.HasPrefix(name, want) || !f.NamePrefix && name != want {
			return false
		}
	}
	if f.Version != "" {
		have := version
		if have == "" {
			have = purl.Version
		}
		if have != SearchFold(f.Version) {
			return false
		}
	}
	if f.PURL != "" {
		want := normalizePURL(f.PURL)
		if purl.Key != want.Key {
			return false
		}
		have := purl.Version
		if have == "" {
			have = version
		}
		if want.Version != "" && have != want.Version {
			return false
		}
	}
	return true
}

// ComponentPURL is the part of a package URL a component search compares,
// normalised: tools spell one package in several ways.
type ComponentPURL struct {
	// Key is "pkg:<type>/<namespace>/<name>" in lower case, with the
	// punctuation tools percent-encode decoded and, for PyPI, "_" and "."
	// read as "-".
	Key string
	// Version is the version in lower case, decoded alike; "" for none.
	Version string
}

// ParseComponentPURL reads the package URL s, which must have a type and a
// name.
func ParseComponentPURL(s string) (ComponentPURL, error) {
	p := normalizePURL(s)
	rest, ok := strings.CutPrefix(p.Key, "pkg:")
	if !ok {
		return ComponentPURL{}, errors.New(`must start with "pkg:"`)
	}
	typ, name, _ := strings.Cut(rest, "/")
	if typ == "" || name == "" {
		return ComponentPURL{}, errors.New(`must have a type and a name, as in "pkg:npm/lodash"`)
	}
	if strings.Trim(typ, "abcdefghijklmnopqrstuvwxyz0123456789.+-") != "" {
		return ComponentPURL{}, fmt.Errorf("type %q has a character a purl type cannot have", typ)
	}
	if _, err := url.PathUnescape(s); err != nil {
		return ComponentPURL{}, errors.New("has a broken percent-encoding")
	}
	return p, nil
}

// SamePURL reports whether the package URLs a and b name the same package
// in the same version, as a component search compares them (ComponentPURL):
// however a tool spells it, and whatever its qualifiers are.
func SamePURL(a, b string) bool {
	x, y := normalizePURL(a), normalizePURL(b)
	return x == y && x.Version != ""
}

// purlDecoded are the percent-encodings normalizePURL decodes, in lower
// case: the ASCII punctuation found in names and versions, which some
// tools encode and others do not. "%25" is not among them, so nothing is
// decoded twice.
var purlDecoded = [][2]string{{"%40", "@"}, {"%2f", "/"}, {"%3a", ":"}, {"%2b", "+"}, {"%2d", "-"}, {"%2e", "."},
	{"%5f", "_"}, {"%7e", "~"}, {"%21", "!"}}

var purlDecoder = func() *strings.Replacer {
	var pairs []string
	for _, d := range purlDecoded {
		pairs = append(pairs, d[0], d[1])
	}
	return strings.NewReplacer(pairs...)
}()

// normalizePURL is componentPURLKey and componentPURLVersion in Go: the
// same steps in the same order, on any string.
func normalizePURL(s string) ComponentPURL {
	s, _, _ = strings.Cut(s, "#")
	s, _, _ = strings.Cut(s, "?")
	s = SearchFold(s)
	if rest, ok := strings.CutPrefix(s, "pkg:/"); ok {
		s = "pkg:" + strings.TrimLeft(rest, "/")
	}
	var p ComponentPURL
	// The version follows the first "@" that does not start a segment: an
	// npm scope may stand unencoded ("pkg:npm/@babel/core@7.0.0").
	for i := 1; i < len(s); i++ {
		if s[i] == '@' && s[i-1] != '/' {
			s, p.Version = s[:i], purlDecoder.Replace(s[i+1:])
			break
		}
	}
	pypi := strings.HasPrefix(s, "pkg:pypi/")
	s = purlDecoder.Replace(s)
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	s = strings.TrimRight(s, "/")
	if pypi {
		s = strings.NewReplacer("_", "-", ".", "-").Replace(s)
	}
	if r := []rune(s); len(r) > componentKeyChars {
		s = string(r[:componentKeyChars])
	}
	p.Key = s
	return p
}
