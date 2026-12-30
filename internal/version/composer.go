package version

import (
	"fmt"
	"regexp"
	"strings"
)

// Composer's version grammar (composer/semver's VersionParser): numbers,
// then a stability with numbers of its own, then "-dev".
const composerModifier = `[._-]?(?:(stable|beta|b|RC|alpha|a|patch|pl|p)((?:[.-]?\d+)*)?)?([.-]?dev)?`

var (
	composerClassic = regexp.MustCompile(`(?i)^v?(\d{1,5})(\.\d+)?(\.\d+)?(\.\d+)?` + composerModifier + `$`)
	composerDate    = regexp.MustCompile(`(?i)^v?(\d{4}(?:[.:-]?\d{2}){1,6}(?:[.:-]?\d{1,3}){0,2})` + composerModifier + `$`)
	composerBranch  = regexp.MustCompile(`(?i)^v?(\d+)(\.(?:\d+|[xX*]))?(\.(?:\d+|[xX*]))?(\.(?:\d+|[xX*]))?[.-]?dev$`)
	composerStable  = regexp.MustCompile(`(?i)@(?:stable|RC|beta|alpha|dev)$`)
	composerBuild   = regexp.MustCompile(`^([^,\s+]+)\+\S+$`)
	composerNotNum  = regexp.MustCompile(`\D`)
)

// maxComposerVersion bounds what NormalizeComposer looks at.
const maxComposerVersion = 256

// composerBranchNumber stands for the "x" of a branch "2.x-dev": higher
// than every release of it.
const composerBranchNumber = "9999999"

// NormalizeComposer returns s as Composer normalizes it, the form Composer
// compares versions in and calls version_normalized: "v1.2" is "1.2.0.0",
// "1.0beta2" is "1.0.0.0-beta2", "2.x-dev" is
// "2.9999999.9999999.9999999-dev", and the branch "main" is "dev-main". What
// follows a '#', the commit stowhouse writes after a branch, is not part of
// the version.
func NormalizeComposer(s string) (string, error) {
	orig := s
	s, _, _ = strings.Cut(s, "#")
	if s = strings.TrimSpace(s); len(s) > maxComposerVersion || s == "" {
		return "", fmt.Errorf("%w %.100q: not a Composer version", ErrInvalid, orig)
	}
	if n, ok := normalizePlainComposer(s); ok {
		return n, nil
	}
	return normalizeAnyComposer(s, orig)
}

// normalizePlainComposer normalizes a version of one to four numbers, with
// or without a "v", as most releases have, and reports false for any other:
// a listing normalizes each of its versions several times, and the regexps
// take many times as long.
func normalizePlainComposer(s string) (string, bool) {
	if s[0] == 'v' || s[0] == 'V' {
		s = s[1:]
	}
	d, rest := cutDigits(s)
	if d == "" || len(d) > 5 {
		return "", false
	}
	n := 1
	for ; rest != ""; n++ {
		if rest[0] != '.' || n == 4 {
			return "", false
		}
		if d, rest = cutDigits(rest[1:]); d == "" {
			return "", false
		}
	}
	return s + ".0.0.0"[:2*(4-n)], true
}

// normalizeAnyComposer is NormalizeComposer for every version; orig is what
// an error names.
func normalizeAnyComposer(s, orig string) (string, error) {
	s = strings.TrimSuffix(s, composerStable.FindString(s))
	switch s {
	case "master", "trunk", "default":
		s = "dev-" + s
	}
	if len(s) > 4 && strings.EqualFold(s[:4], "dev-") {
		return "dev-" + s[4:], nil
	}
	// Composer drops build metadata.
	if m := composerBuild.FindStringSubmatch(s); m != nil {
		s = m[1]
	}
	if m := composerClassic.FindStringSubmatch(s); m != nil {
		core := m[1]
		for _, p := range m[2:5] {
			if p == "" {
				p = ".0"
			}
			core += p
		}
		return core + composerSuffix(m[5:]), nil
	}
	if m := composerDate.FindStringSubmatch(s); m != nil {
		return composerNotNum.ReplaceAllString(m[1], ".") + composerSuffix(m[2:]), nil
	}
	if m := composerBranch.FindStringSubmatch(s); m != nil {
		out := m[1]
		for _, p := range m[2:5] {
			if p == "" || strings.ContainsAny(p, "xX*") {
				p = "." + composerBranchNumber
			}
			out += p
		}
		return out + "-dev", nil
	}
	return "", fmt.Errorf("%w %.100q: not a Composer version", ErrInvalid, orig)
}

// composerSuffix writes the matches of composerModifier: the stability, its
// numbers and the "dev".
func composerSuffix(m []string) string {
	st := strings.ToLower(m[0])
	switch st {
	case "stable":
		return ""
	case "a":
		st = "alpha"
	case "b":
		st = "beta"
	case "p", "pl":
		st = "patch"
	case "rc":
		st = "RC"
	}
	if st != "" {
		st = "-" + st + strings.TrimLeft(m[1], ".-")
	}
	if m[2] != "" {
		st += "-dev"
	}
	return st
}

// ComposerBranch reports whether s is a version of a branch, whose content
// changes with every commit: "dev-main", "2.x-dev", "1.0.0-dev".
func ComposerBranch(s string) bool {
	n, err := NormalizeComposer(s)
	return err == nil && (strings.HasPrefix(n, "dev-") || strings.HasSuffix(n, "-dev"))
}

// ComposerStable reports whether s is a stable release: neither a branch
// nor an alpha, beta or release candidate.
func ComposerStable(s string) bool {
	n, err := NormalizeComposer(s)
	if err != nil || strings.HasPrefix(n, "dev-") {
		return false
	}
	_, suffix, has := strings.Cut(n, "-")
	return !has || strings.HasPrefix(suffix, "patch") && !strings.HasSuffix(suffix, "-dev")
}

// CompareComposer returns -1, 0 or 1 as Composer orders a before, equal to
// or after b: PHP's version_compare of the normalized versions. "dev",
// "alpha", "beta" and "RC" are before the release and "patch" after it. A
// branch that is not named for a version ("dev-main") has no place in the
// order, and is an error wrapping ErrInvalid.
func CompareComposer(a, b string) (int, error) {
	pa, err := composerParts(a)
	if err != nil {
		return 0, err
	}
	pb, err := composerParts(b)
	if err != nil {
		return 0, err
	}
	return cmpComposerParts(pa, pb), nil
}

// Composer is a parsed version of Composer's, for Compare.
type Composer struct{ parts []string }

// ParseComposer parses s. A branch without a number does not parse.
func ParseComposer(s string) (Composer, error) {
	p, err := composerParts(s)
	return Composer{parts: p}, err
}

// Compare orders c and d as CompareComposer does.
func (c Composer) Compare(d Composer) int { return cmpComposerParts(c.parts, d.parts) }

// composerParts splits a version into its numbers and words.
func composerParts(s string) ([]string, error) {
	n, err := NormalizeComposer(s)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(n, "dev-") {
		return nil, fmt.Errorf("%w %.100q: a branch has no place in the order of versions", ErrInvalid, s)
	}
	var out []string
	digits := false
	start := 0
	flush := func(end int) {
		if end > start {
			p := n[start:end]
			if digits {
				p = trimZeros(p)
			}
			out = append(out, p)
		}
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		isDigit := c >= '0' && c <= '9'
		switch {
		case c == '.' || c == '-':
			flush(i)
			start = i + 1
		case i == start:
			digits = isDigit
		case isDigit != digits:
			flush(i)
			start, digits = i, isDigit
		}
	}
	flush(len(n))
	return out, nil
}

// composerRank orders the words of a normalized version and, as "", a
// number.
func composerRank(word string) int {
	switch word {
	case "dev":
		return 0
	case "alpha":
		return 1
	case "beta":
		return 2
	case "RC":
		return 3
	case "patch":
		return 5
	}
	return 4 // A number, or the end.
}

func cmpComposerParts(a, b []string) int {
	for i := 0; i < max(len(a), len(b)); i++ {
		if i >= len(a) {
			return -cmpComposerEnd(b[i])
		}
		if i >= len(b) {
			return cmpComposerEnd(a[i])
		}
		da, db := isDigits(a[i]), isDigits(b[i])
		c := composerRank(a[i]) - composerRank(b[i])
		if da && db {
			c = cmpNum(a[i], b[i])
		}
		switch {
		case c < 0:
			return -1
		case c > 0:
			return 1
		}
	}
	return 0
}

// cmpComposerEnd compares a version with one that lacks its rest, which
// starts with part: more numbers are more, a word is what it says.
func cmpComposerEnd(part string) int {
	if isDigits(part) || composerRank(part) > composerRank("") {
		return 1
	}
	return -1
}
