package version

import (
	"cmp"
	"fmt"
	"strings"
)

// CompareDebian returns -1, 0 or 1 as the Debian version a orders before,
// equal to or after b, as dpkg --compare-versions does
// ([epoch:]upstream[-revision], deb-version(7)): the epoch first, a missing
// one being 0, then the upstream version, then the revision, a missing one
// being equal to "0". A '~' orders before everything, the end included. An
// empty version, or one whose epoch is not a number, wraps ErrInvalid.
func CompareDebian(a, b string) (int, error) {
	ae, ar, err := splitEpoch("debian", a)
	if err != nil {
		return 0, err
	}
	be, br, err := splitEpoch("debian", b)
	if err != nil {
		return 0, err
	}
	au, arev := cutRevision(ar)
	bu, brev := cutRevision(br)
	return cmp.Or(cmpNum(ae, be), cmpDebian(au, bu), cmpDebian(arev, brev)), nil
}

// splitEpoch returns the epoch of v, "0" when it has none, and the rest.
func splitEpoch(scheme, v string) (epoch, rest string, err error) {
	epoch, rest, ok := strings.Cut(v, ":")
	if !ok {
		epoch, rest = "0", v
	}
	if !isDigits(epoch) || rest == "" {
		return "", "", fmt.Errorf("%w: %s %q", ErrInvalid, scheme, v)
	}
	return trimZeros(epoch), rest, nil
}

// cutRevision splits s at its last '-', before a Debian revision or an rpm
// release; without one, all of s is the version.
func cutRevision(s string) (version, revision string) {
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

// cmpDebian is dpkg's verrevcmp: alternately a run of other characters,
// compared by debianOrder, and a run of digits, compared as a number.
func cmpDebian(a, b string) int {
	for a != "" || b != "" {
		for a != "" && !isDigit(a[0]) || b != "" && !isDigit(b[0]) {
			if c := cmp.Compare(debianOrder(a), debianOrder(b)); c != 0 {
				return c
			}
			// Equal, so neither has ended and neither is at a digit.
			a, b = a[1:], b[1:]
		}
		var an, bn string
		an, a = cutDigits(a)
		bn, b = cutDigits(b)
		if c := cmpNum(trimZeros(an), trimZeros(bn)); c != 0 {
			return c
		}
	}
	return 0
}

// debianOrder is the weight of the first character of s in a run without
// digits: '~', then the end of the run, then letters, then the rest.
func debianOrder(s string) int {
	switch {
	case s == "" || isDigit(s[0]):
		return 0
	case s[0] == '~':
		return -1
	case isLetter(s[0]):
		return int(s[0])
	}
	return int(s[0]) + 256
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// cutDigits splits s after the digits it starts with.
func cutDigits(s string) (digits, rest string) {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return s[:i], s[i:]
}
