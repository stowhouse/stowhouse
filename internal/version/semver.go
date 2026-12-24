package version

import (
	"fmt"
	"strings"
)

// SemVer is a parsed Semantic Versioning 2.0.0 version.
//
// Invariants, established by ParseSemVer: Major, Minor and Patch are digit
// strings without leading zeros; each Pre identifier is non-empty, made of
// ASCII letters, digits and '-', and is a digit string without leading
// zeros if it is all digits; each Build identifier is non-empty and made of
// ASCII letters, digits and '-'.
type SemVer struct {
	Major, Minor, Patch string
	// Pre holds the dot-separated pre-release identifiers, nil for a release.
	Pre []string
	// Build holds the dot-separated build metadata identifiers. Build
	// metadata is ignored when ordering versions.
	Build []string
}

// ParseSemVer parses s as a SemVer 2.0.0 version. Like npm's strict parser
// it ignores surrounding whitespace and one leading 'v' or '='; anything
// else outside the specification's grammar is an error, including leading
// zeros in numeric components.
func ParseSemVer(s string) (SemVer, error) {
	in := s
	s = strings.TrimSpace(s)
	if s != "" && (s[0] == 'v' || s[0] == '=') {
		s = s[1:]
	}
	fail := func(why string) (SemVer, error) {
		return SemVer{}, fmt.Errorf("%w: semver %q: %s", ErrInvalid, in, why)
	}

	var v SemVer
	core, build, hasBuild := strings.Cut(s, "+")
	if hasBuild {
		ids := strings.Split(build, ".")
		for _, id := range ids {
			if !isSemVerIdent(id) {
				return fail("bad build metadata")
			}
		}
		v.Build = ids
	}
	core, pre, hasPre := strings.Cut(core, "-")
	if hasPre {
		ids := strings.Split(pre, ".")
		for _, id := range ids {
			if !isSemVerIdent(id) || (isDigits(id) && len(id) > 1 && id[0] == '0') {
				return fail("bad pre-release identifier")
			}
		}
		v.Pre = ids
	}
	nums := strings.Split(core, ".")
	if len(nums) != 3 {
		return fail("want MAJOR.MINOR.PATCH")
	}
	for _, n := range nums {
		if !isDigits(n) || (len(n) > 1 && n[0] == '0') {
			return fail("bad numeric component")
		}
	}
	v.Major, v.Minor, v.Patch = nums[0], nums[1], nums[2]
	return v, nil
}

// isSemVerIdent reports whether s is a non-empty run of [0-9A-Za-z-].
func isSemVerIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && c != '-' {
			return false
		}
	}
	return true
}

// String returns the canonical form, without a leading 'v'.
func (v SemVer) String() string {
	var b strings.Builder
	b.WriteString(v.Major + "." + v.Minor + "." + v.Patch)
	if len(v.Pre) > 0 {
		b.WriteString("-" + strings.Join(v.Pre, "."))
	}
	if len(v.Build) > 0 {
		b.WriteString("+" + strings.Join(v.Build, "."))
	}
	return b.String()
}

// Compare returns -1, 0 or +1 as v sorts before, equal to or after w under
// SemVer 2.0.0 precedence. Build metadata is ignored, so two versions that
// differ only in it compare equal.
func (v SemVer) Compare(w SemVer) int {
	for _, p := range [][2]string{{v.Major, w.Major}, {v.Minor, w.Minor}, {v.Patch, w.Patch}} {
		if c := cmpNum(p[0], p[1]); c != 0 {
			return c
		}
	}
	switch {
	case len(v.Pre) == 0 && len(w.Pre) == 0:
		return 0
	case len(v.Pre) == 0:
		return 1
	case len(w.Pre) == 0:
		return -1
	}
	for i := 0; i < len(v.Pre) && i < len(w.Pre); i++ {
		if c := cmpPreIdent(v.Pre[i], w.Pre[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(v.Pre) < len(w.Pre):
		return -1
	case len(v.Pre) > len(w.Pre):
		return 1
	}
	return 0
}

// cmpPreIdent orders pre-release identifiers: numeric ones numerically and
// below alphanumeric ones, alphanumeric ones in ASCII order.
func cmpPreIdent(a, b string) int {
	an, bn := isDigits(a), isDigits(b)
	switch {
	case an && bn:
		return cmpNum(a, b)
	case an:
		return -1
	case bn:
		return 1
	}
	return strings.Compare(a, b)
}

// CompareSemVer parses a and b with ParseSemVer and compares them.
func CompareSemVer(a, b string) (int, error) {
	va, err := ParseSemVer(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseSemVer(b)
	if err != nil {
		return 0, err
	}
	return va.Compare(vb), nil
}
