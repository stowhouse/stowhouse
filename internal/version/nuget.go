package version

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"
)

// NuGet is a parsed NuGet package version: Semantic Versioning 2.0.0 with
// the liberties NuGet takes (NuGet.Versioning.NuGetVersion). It has one to
// four numeric parts, absent ones being zero, each at most a 32-bit signed
// integer; leading zeros are allowed and mean nothing; pre-release labels
// compare without regard to case; and build metadata names nothing: 1.0,
// 1.0.0, 1.0.0.0 and 1.0.0+build are one version.
type NuGet struct {
	// Parts are the numeric parts.
	Parts [4]int32
	// Labels holds the dot-separated pre-release labels as written, nil
	// for a release.
	Labels []string
	// SemVer2 is whether the version needs a SemVer 2.0.0 client: it has
	// build metadata or more than one pre-release label.
	SemVer2 bool
}

// ParseNuGet parses s as a NuGet version. Whitespace around it is ignored;
// a leading "v" is not part of the grammar. Errors wrap ErrInvalid.
func ParseNuGet(s string) (NuGet, error) {
	fail := func(why string) error {
		return fmt.Errorf("%w: NuGet version %q: %s", ErrInvalid, s, why)
	}
	var v NuGet
	rest, build, hasBuild := strings.Cut(strings.TrimSpace(s), "+")
	if hasBuild {
		for id := range strings.SplitSeq(build, ".") {
			if !isSemVerIdent(id) {
				return NuGet{}, fail("bad build metadata")
			}
		}
	}
	core, pre, hasPre := strings.Cut(rest, "-")
	if hasPre {
		v.Labels = strings.Split(pre, ".")
		for _, l := range v.Labels {
			if !isSemVerIdent(l) {
				return NuGet{}, fail("bad pre-release label")
			}
		}
	}
	nums := strings.Split(core, ".")
	if len(nums) > len(v.Parts) {
		return NuGet{}, fail("more than four numeric parts")
	}
	for i, n := range nums {
		p, ok := nugetInt(n)
		if !ok {
			return NuGet{}, fail("want one to four numeric parts, each at most 2147483647")
		}
		v.Parts[i] = p
	}
	v.SemVer2 = hasBuild || len(v.Labels) > 1
	return v, nil
}

// nugetInt parses a run of digits that fits in 32 bits, whatever zeros
// lead it.
func nugetInt(s string) (int32, bool) {
	if !isDigits(s) {
		return 0, false
	}
	t := strings.TrimLeft(s, "0")
	if t == "" {
		return 0, true
	}
	if len(t) > 10 {
		return 0, false
	}
	n, err := strconv.ParseInt(t, 10, 32)
	if err != nil {
		return 0, false
	}
	return int32(n), true
}

// Prerelease reports whether v has pre-release labels.
func (v NuGet) Prerelease() bool { return len(v.Labels) > 0 }

func (v NuGet) format(label func(string) string) string {
	b := make([]byte, 0, 32)
	for i, p := range v.Parts {
		if i == 3 && p == 0 {
			break
		}
		if i > 0 {
			b = append(b, '.')
		}
		b = strconv.AppendInt(b, int64(p), 10)
	}
	for i, l := range v.Labels {
		if i == 0 {
			b = append(b, '-')
		} else {
			b = append(b, '.')
		}
		b = append(b, label(l)...)
	}
	return string(b)
}

// Normalized returns NuGet's normalised form: three numeric parts, or four
// when the fourth is not zero, the labels as written and no build
// metadata. It is what NuGet clients and nuget.org display.
func (v NuGet) Normalized() string { return v.format(func(l string) string { return l }) }

// String returns the canonical form: the normalised one in lower case with
// numeric labels free of leading zeros. Two versions have the same
// canonical form exactly when they compare equal.
func (v NuGet) String() string { return v.format(canonicalLabel) }

func canonicalLabel(l string) string {
	if n, ok := nugetInt(l); ok {
		return strconv.Itoa(int(n))
	}
	return strings.ToLower(l)
}

// Compare returns -1, 0 or +1 as v sorts before, equal to or after w in
// NuGet's order: the numeric parts, then a pre-release below its release,
// then the labels, those that are 32-bit integers numerically and below
// the others, the others by character without regard to case.
func (v NuGet) Compare(w NuGet) int {
	for i, p := range v.Parts {
		if c := cmp.Compare(p, w.Parts[i]); c != 0 {
			return c
		}
	}
	if !v.Prerelease() || !w.Prerelease() {
		// A release (no labels) is above a pre-release.
		return cmp.Compare(min(len(w.Labels), 1), min(len(v.Labels), 1))
	}
	for i := 0; i < len(v.Labels) && i < len(w.Labels); i++ {
		if c := cmpNuGetLabel(v.Labels[i], w.Labels[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(v.Labels), len(w.Labels))
}

func cmpNuGetLabel(a, b string) int {
	an, aok := nugetInt(a)
	bn, bok := nugetInt(b)
	switch {
	case aok && bok:
		return cmp.Compare(an, bn)
	case aok:
		return -1
	case bok:
		return 1
	}
	return strings.Compare(strings.ToLower(a), strings.ToLower(b))
}

// CompareNuGet parses a and b with ParseNuGet and compares them.
func CompareNuGet(a, b string) (int, error) {
	va, err := ParseNuGet(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseNuGet(b)
	if err != nil {
		return 0, err
	}
	return va.Compare(vb), nil
}
