package version

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// The kinds of part an apk version has, in the only order they may come
// in. A version that ends is ordered after one that goes on with an unknown
// part, so the end is the last kind.
const (
	apkFirst = iota
	apkDigits
	apkLetter
	apkSuffix
	apkSuffixNumber
	apkCommit
	apkRevision
	apkEnd
)

// apkSuffixes are the suffixes after a '_', in their order. The empty one
// stands for a version without a suffix: what is before it is a
// pre-release.
var apkSuffixes = []string{"alpha", "beta", "pre", "rc", "", "cvs", "svn", "git", "hg", "p"}

type apkPart struct {
	kind int
	text string
}

// CompareAPK returns -1, 0 or 1 as the apk version a orders before, equal
// to or after b, as Alpine's apk does. A version is
// number{.number}[letter]{_suffix[number]}[~commit][-r<revision>]
// (apk-package(5)), and what follows the revision's digits after a '.' is
// not looked at: stowhouse writes "<version>.<arch>" for the version of a
// package.
func CompareAPK(a, b string) (int, error) {
	pa, err := parseAPK(a)
	if err != nil {
		return 0, err
	}
	pb, err := parseAPK(b)
	if err != nil {
		return 0, err
	}
	for i := 0; ; i++ {
		x, y := pa[i], pb[i]
		if x.kind != y.kind {
			switch {
			case x.prerelease():
				return -1, nil
			case y.prerelease():
				return 1, nil
			}
			return cmp.Compare(y.kind, x.kind), nil
		}
		if x.kind == apkEnd {
			return 0, nil
		}
		if c := cmpAPKPart(x, y); c != 0 {
			return c, nil
		}
	}
}

// ValidAPK reports whether s is a version apk accepts, without an
// architecture.
func ValidAPK(s string) bool {
	p, err := parseAPK(s)
	return err == nil && !strings.HasPrefix(p[len(p)-1].text, ".")
}

func (p apkPart) prerelease() bool {
	return p.kind == apkSuffix && slices.Index(apkSuffixes, p.text) < slices.Index(apkSuffixes, "")
}

func cmpAPKPart(a, b apkPart) int {
	switch a.kind {
	case apkDigits:
		// As Gentoo's: with a leading zero the digits compare as text, so
		// 1.01 is before 1.1.
		if a.text[0] == '0' || b.text[0] == '0' {
			return strings.Compare(a.text, b.text)
		}
	case apkLetter, apkCommit:
		return strings.Compare(a.text, b.text)
	case apkSuffix:
		return cmp.Compare(slices.Index(apkSuffixes, a.text), slices.Index(apkSuffixes, b.text))
	}
	return cmpNum(trimZeros(a.text), trimZeros(b.text))
}

// parseAPK splits s into its parts. The last is apkEnd, whose text is the
// ".<arch>" that was not looked at.
func parseAPK(s string) ([]apkPart, error) {
	fail := func() ([]apkPart, error) {
		return nil, fmt.Errorf("%w %q: not an apk version, as 1.2.3_rc1-r0", ErrInvalid, s)
	}
	num, rest := cutDigits(s)
	if num == "" {
		return fail()
	}
	parts := []apkPart{{apkFirst, num}}
	last := apkFirst
	add := func(kind int, text string) {
		parts, last = append(parts, apkPart{kind, text}), kind
	}
	for rest != "" {
		c := rest[0]
		switch {
		case c == '.' && last <= apkDigits && len(rest) > 1 && isDigit(rest[1]):
			num, rest = cutDigits(rest[1:])
			add(apkDigits, num)
		case c >= 'a' && c <= 'z' && last <= apkDigits:
			add(apkLetter, rest[:1])
			rest = rest[1:]
		case c == '_' && last <= apkSuffixNumber:
			var name string
			name, rest = cutLetters(rest[1:])
			if name == "" || !slices.Contains(apkSuffixes, name) {
				return fail()
			}
			add(apkSuffix, name)
			if num, rest = cutDigits(rest); num != "" {
				add(apkSuffixNumber, num)
			}
		case c == '~' && last < apkCommit:
			n := 1
			for n < len(rest) && (isDigit(rest[n]) || rest[n] >= 'a' && rest[n] <= 'f') {
				n++
			}
			if n == 1 {
				return fail()
			}
			add(apkCommit, rest[1:n])
			rest = rest[n:]
		case c == '-' && last < apkRevision && strings.HasPrefix(rest, "-r"):
			if num, rest = cutDigits(rest[2:]); num == "" {
				return fail()
			}
			add(apkRevision, num)
		case c == '.' && len(rest) > 1 && isLetter(rest[1]):
			add(apkEnd, rest)
			return parts, nil
		default:
			return fail()
		}
	}
	return append(parts, apkPart{kind: apkEnd}), nil
}
