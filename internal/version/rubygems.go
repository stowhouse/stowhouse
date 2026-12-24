package version

import (
	"cmp"
	"fmt"
	"strings"
)

// RubyGems is a version of a gem as Gem::Version orders it: runs of digits
// and of letters, of which the first letter starts the pre-release part.
type RubyGems struct {
	// release are the numbers before the first letter and pre everything
	// from it, both without the zeros at their end, which do not count.
	release, pre []string
}

// maxRubyGemsLen bounds a version. The longest on rubygems.org has 93
// characters, its platform included.
const maxRubyGemsLen = 256

// ParseRubyGems parses the version of a gem, "1.2.0.rc1". What follows a
// '-' is not looked at: the versions of published gems hold none, and
// stowhouse writes "<version>-<platform>" for one that is built for a
// platform. Errors wrap ErrInvalid.
func ParseRubyGems(s string) (RubyGems, error) {
	v, _, _ := strings.Cut(s, "-")
	return parseRubyGems(s, v)
}

// ParseRubyGemsAdvisory parses a version an advisory names. Some are
// written as SemVer writes them ("4.0.0-beta.2" for the gem
// 4.0.0.beta.2), so a '-' is read as a '.'. Errors wrap ErrInvalid.
func ParseRubyGemsAdvisory(s string) (RubyGems, error) {
	return parseRubyGems(s, strings.ReplaceAll(s, "-", "."))
}

func parseRubyGems(s, v string) (RubyGems, error) {
	fail := func(why string) error { return fmt.Errorf("%w %q: %s", ErrInvalid, s, why) }
	switch {
	case len(v) > maxRubyGemsLen:
		return RubyGems{}, fmt.Errorf("%w: a gem version longer than %d characters", ErrInvalid, maxRubyGemsLen)
	case v == "" || !isDigit(v[0]):
		return RubyGems{}, fail("a gem version starts with a digit")
	}
	var out RubyGems
	for part := range strings.SplitSeq(v, ".") {
		if part == "" {
			return RubyGems{}, fail("a gem version has something between its dots")
		}
		for i := 0; i < len(part); {
			j := i
			for j < len(part) && isDigit(part[j]) == isDigit(part[i]) {
				if !isDigit(part[j]) && !isLetter(part[j]) {
					return RubyGems{}, fail("a gem version holds letters, digits and '.'")
				}
				j++
			}
			seg := part[i:j]
			if isDigit(seg[0]) {
				seg = trimZeros(seg)
			}
			if out.pre != nil || !isDigit(seg[0]) {
				out.pre = append(out.pre, seg)
			} else {
				out.release = append(out.release, seg)
			}
			i = j
		}
	}
	out.release, out.pre = dropZeros(out.release), dropZeros(out.pre)
	return out, nil
}

func dropZeros(s []string) []string {
	for len(s) > 0 && s[len(s)-1] == "0" {
		s = s[:len(s)-1]
	}
	return s
}

// Prerelease reports whether v is one: gem and Bundler leave those out
// unless asked for.
func (v RubyGems) Prerelease() bool { return len(v.pre) > 0 }

// Compare returns -1, 0 or 1 as v orders before, equal to or after w.
func (v RubyGems) Compare(w RubyGems) int {
	at := func(v RubyGems, i int) string {
		if i < len(v.release) {
			return v.release[i]
		}
		if i -= len(v.release); i < len(v.pre) {
			return v.pre[i]
		}
		return "0"
	}
	for i := range max(len(v.release)+len(v.pre), len(w.release)+len(w.pre)) {
		a, b := at(v, i), at(w, i)
		if a == b {
			continue
		}
		switch na, nb := isDigit(a[0]), isDigit(b[0]); {
		case na && nb:
			return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
		case na:
			return 1
		case nb:
			return -1
		}
		return strings.Compare(a, b)
	}
	return 0
}

// CompareRubyGems returns -1, 0 or 1 as Gem::Version orders a before,
// equal to or after b, their platforms aside (ParseRubyGems).
func CompareRubyGems(a, b string) (int, error) {
	va, err := ParseRubyGems(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseRubyGems(b)
	if err != nil {
		return 0, err
	}
	return va.Compare(vb), nil
}
