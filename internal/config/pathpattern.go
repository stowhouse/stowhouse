package config

import (
	"errors"
	"fmt"
	pathpkg "path"
	"slices"
	"strings"
)

// MaxPathPatternLen bounds one token path pattern (Token.Paths), so that
// matching stays cheap whatever a configuration holds.
const MaxPathPatternLen = 1024

// AnySegments is the path pattern segment that matches any number of
// segments, including none.
const AnySegments = "**"

// checkPathPattern returns "" if p is a valid token path pattern, and a
// message saying what is wrong otherwise. A pattern is 1 to
// MaxPathPatternLen bytes with no whitespace or control characters, of
// '/'-separated segments that are non-empty (no leading, trailing or
// doubled '/'), each either AnySegments or a path.Match pattern that does
// not otherwise contain "**".
func checkPathPattern(p string) string {
	switch {
	case len(p) > MaxPathPatternLen:
		return fmt.Sprintf("pattern is longer than %d bytes", MaxPathPatternLen)
	case !isToken(p):
		return fmt.Sprintf("%q must be non-empty with no whitespace or control characters", p)
	}
	for seg := range strings.SplitSeq(p, "/") {
		switch {
		case seg == "":
			return fmt.Sprintf("%q has an empty segment: no leading, trailing or doubled '/'", p)
		case seg == AnySegments:
		case strings.Contains(seg, AnySegments):
			return fmt.Sprintf("%q: \"**\" must be a whole segment, as in \"@acme/**\"", p)
		default:
			if _, err := pathpkg.Match(seg, ""); err != nil {
				return fmt.Sprintf("%q is not a valid pattern: %v", p, err)
			}
		}
	}
	return ""
}

// MatchPathPattern reports whether name matches pattern, a valid token
// path pattern (Token.Paths). Both are split at '/'; a segment
// AnySegments matches any number of name segments, including none, and
// every other segment matches one name segment as path.Match does ('*'
// and '?' never match '/'). So "@acme/*" matches the npm package
// "@acme/tool", "acme-*" the PyPI project "acme-lib", and "releases/**"
// every generic file under releases/. An invalid pattern matches
// nothing.
func MatchPathPattern(pattern, name string) bool {
	if checkPathPattern(pattern) != "" {
		return false
	}
	ps := strings.Split(pattern, "/")
	ns := strings.Split(name, "/")
	// ok[j] reports whether ps[i:] matches ns[j:], computed for i from
	// len(ps) down to 0: O(len(ps)*len(ns)) however many "**" segments
	// the pattern has.
	ok := make([]bool, len(ns)+1)
	ok[len(ns)] = true
	for _, p := range slices.Backward(ps) {
		next := make([]bool, len(ns)+1)
		if p == AnySegments {
			// "**" matches none (ok[j]) or ns[j] then more (next[j+1]).
			next[len(ns)] = ok[len(ns)]
			for j := len(ns) - 1; j >= 0; j-- {
				next[j] = ok[j] || next[j+1]
			}
		} else {
			for j := range len(ns) {
				if ok[j+1] {
					m, _ := pathpkg.Match(p, ns[j])
					next[j] = m
				}
			}
		}
		ok = next
	}
	return ok[0]
}

// ValidatePathPattern returns nil if p is a valid token path pattern
// (MatchPathPattern syntax), and an error saying what is wrong otherwise.
func ValidatePathPattern(p string) error {
	if msg := checkPathPattern(p); msg != "" {
		return errors.New(msg)
	}
	return nil
}

// checkPackagePattern returns "" if p is a valid path pattern
// (checkPathPattern) that can match the package names of a repository of
// format, and a message saying what is wrong otherwise. Where a format
// compares names in one normalized form, a pattern in another form would
// match nothing, silently.
func checkPackagePattern(format, p string) string {
	if msg := checkPathPattern(p); msg != "" {
		return msg
	}
	upper := strings.ToLower(p) != p
	switch {
	case format == FormatPyPI && (upper || strings.ContainsAny(p, "_.")):
		return fmt.Sprintf("%q: PyPI names match normalized (PEP 503): lowercase, with '-' for runs of '-', '_' and '.'", p)
	case format == FormatCargo && (upper || strings.Contains(p, "_")):
		return fmt.Sprintf("%q: crate names match normalized: lowercase, with '-' for '_'", p)
	case format == FormatApt && upper:
		return fmt.Sprintf("%q: Debian package names are lowercase, so a pattern with capitals matches nothing", p)
	case (format == FormatComposer || format == FormatConan || format == FormatAPK || format == FormatAnsible) && unmatchablePattern(format, p) != "":
		return unmatchablePattern(format, p)
	case format == FormatOCI && upper:
		return fmt.Sprintf("%q: OCI image names are lowercase, so a pattern with capitals matches nothing", p)
	case format == FormatNuGet && upper:
		return fmt.Sprintf("%q: NuGet package ids match in lowercase, so a pattern with capitals matches nothing", p)
	}
	return ""
}

// ValidatePackagePattern returns nil if p is a valid path pattern that can
// match the package names of a repository of format, as upstream.include
// and upstream.exclude require, and an error saying what is wrong
// otherwise.
func ValidatePackagePattern(format, p string) error {
	if msg := checkPackagePattern(format, p); msg != "" {
		return errors.New(msg)
	}
	return nil
}
