// Package version parses and orders package version strings the way the
// ecosystems stowhouse proxies order them: Semantic Versioning 2.0.0 for npm,
// PEP 440 for PyPI, the POM reference's version order for Maven, and dpkg's,
// rpm's, apk's, conda's, Composer's and Conan's comparisons.
//
// The policy engine needs a version order to decide whether a version falls
// inside an OSV affected range ("introduced 1.2.0, fixed 1.4.1"). Comparing
// version strings as text gets that wrong ("1.10.0" < "1.9.0"), and so does
// treating every ecosystem as semver (PyPI's "1.0.post1" and "1.0rc1" are
// not semver at all). The parsers here are deliberately minimal but follow
// each specification exactly, because a wrong answer either blocks a good
// version or serves a malicious one.
//
// Numeric components are kept as decimal digit strings, not machine
// integers, so arbitrarily long numbers parse and compare correctly instead
// of overflowing.
package version

import (
	"errors"
	"strings"
)

// ErrInvalid is wrapped by every parse error from this package.
var ErrInvalid = errors.New("invalid version")

// trimZeros returns the digit string d without leading zeros, keeping a
// single "0" for zero. d is non-empty and all ASCII digits.
func trimZeros(d string) string {
	t := strings.TrimLeft(d, "0")
	if t == "" {
		return "0"
	}
	return t
}

// cmpNum compares two digit strings without leading zeros (as returned by
// trimZeros) numerically.
func cmpNum(a, b string) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// isDigits reports whether s is non-empty and all ASCII digits.
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
