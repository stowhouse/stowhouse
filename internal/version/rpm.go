package version

import (
	"cmp"
	"strings"
)

// CompareRPM returns -1, 0 or 1 as the rpm version a orders before, equal
// to or after b, each [epoch:]version[-release] without an architecture,
// as rpm and dnf do: the epoch first, a missing one being 0, then the
// version, then the release (rpm-version(7)). A '~' orders before
// everything, the end included, and a '^' after the end but before anything
// else. An empty version, or one whose epoch is not a number, wraps
// ErrInvalid.
func CompareRPM(a, b string) (int, error) {
	ae, ar, err := splitEpoch("rpm", a)
	if err != nil {
		return 0, err
	}
	be, br, err := splitEpoch("rpm", b)
	if err != nil {
		return 0, err
	}
	av, arel := cutRevision(ar)
	bv, brel := cutRevision(br)
	return cmp.Or(cmpNum(ae, be), cmpRPM(av, bv), cmpRPM(arel, brel)), nil
}

// cmpRPM is rpm's rpmvercmp: runs of digits and runs of letters, compared
// one by one, whatever separates them. A number is newer than letters, and
// what has more runs is newer.
func cmpRPM(a, b string) int {
	for {
		a, b = skipSeparators(a), skipSeparators(b)
		at, bt := strings.HasPrefix(a, "~"), strings.HasPrefix(b, "~")
		ac, bc := strings.HasPrefix(a, "^"), strings.HasPrefix(b, "^")
		switch {
		case at && bt, ac && bc:
			a, b = a[1:], b[1:]
			continue
		case at:
			return -1
		case bt:
			return 1
		case a == "" && b == "":
			return 0
		case ac:
			if b == "" {
				return 1
			}
			return -1
		case bc:
			if a == "" {
				return -1
			}
			return 1
		case a == "":
			return -1
		case b == "":
			return 1
		}
		var as, bs string
		if isDigit(a[0]) {
			as, a = cutDigits(a)
			bs, b = cutDigits(b)
			if bs == "" {
				return 1
			}
			if c := cmpNum(trimZeros(as), trimZeros(bs)); c != 0 {
				return c
			}
			continue
		}
		as, a = cutLetters(a)
		bs, b = cutLetters(b)
		if bs == "" {
			return -1
		}
		if c := strings.Compare(as, bs); c != 0 {
			return c
		}
	}
}

// skipSeparators returns s from its first character that is compared.
func skipSeparators(s string) string {
	for s != "" && !isDigit(s[0]) && !isLetter(s[0]) && s[0] != '~' && s[0] != '^' {
		s = s[1:]
	}
	return s
}

// cutLetters splits s after the letters it starts with.
func cutLetters(s string) (letters, rest string) {
	i := 0
	for i < len(s) && isLetter(s[i]) {
		i++
	}
	return s[:i], s[i:]
}
