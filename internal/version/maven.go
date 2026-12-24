package version

import (
	"fmt"
	"strings"
)

// Maven is a parsed Maven version, ordered by the Version Order
// Specification of the Maven POM reference
// (https://maven.apache.org/pom.html#Version_Order_Specification), which
// OSV uses for ECOSYSTEM ranges in its Maven ecosystem:
//
//   - The version is split into tokens at '.' and '-' and at every
//     transition between digits and other characters; a transition counts
//     as a '-'. An empty token is "0". Comparison is case-insensitive.
//   - Each token keeps the separator before it (the first counts as '.').
//   - Trailing "null" tokens (0, "", "final", "ga", "release") are trimmed,
//     at the end and before every '-'.
//   - Tokens compare in order; the shorter version is padded with null
//     tokens. With equal kinds, numbers compare numerically and qualifiers
//     by alpha < beta < milestone < rc = cr < snapshot < "" = final = ga =
//     release < sp, then any other qualifier, alphabetically. Otherwise
//     qualifier < -number < .number. "a1", "b1" and "m1" are alpha-1,
//     beta-1 and milestone-1.
//
// A padding token compares as 0 against a number and as the release
// qualifier "" against a qualifier, as Maven's ComparableVersion does, so
// "1-sp" and "1.sp" are both after "1".
type Maven struct {
	tokens []mavenToken
}

// mavenToken is one token of a Maven version.
type mavenToken struct {
	// sep is the separator before the token: '.' or '-'.
	sep byte
	// num reports that val is a number (digits without leading zeros).
	num bool
	// val is the number, or the lowercase qualifier with its alias
	// resolved ("" for final, ga and release; "rc" for cr).
	val string
}

// null reports a token that trimming removes: 0 or the release qualifier.
func (t mavenToken) null() bool {
	if t.num {
		return t.val == "0"
	}
	return t.val == ""
}

// mavenQualifiers are the known qualifiers in order.
var mavenQualifiers = []string{"alpha", "beta", "milestone", "rc", "snapshot", "", "sp"}

// ParseMaven parses s as a Maven version. Maven accepts any string as a
// version; ParseMaven refuses only the empty string and strings with
// whitespace or control characters, which no repository layout can hold.
func ParseMaven(s string) (Maven, error) {
	if s == "" {
		return Maven{}, fmt.Errorf("%w: empty Maven version", ErrInvalid)
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c == 0x7f {
			return Maven{}, fmt.Errorf("%w: Maven version %q contains whitespace or a control character", ErrInvalid, s)
		}
	}
	s = asciiLower(s)
	var toks []mavenToken
	sep := byte('.')
	start := 0
	digits := false
	emit := func(end int, beforeDigit bool) {
		toks = append(toks, mavenTokenOf(sep, s[start:end], beforeDigit))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '.' || c == '-' {
			emit(i, false)
			sep, start, digits = c, i+1, false
			continue
		}
		d := c >= '0' && c <= '9'
		if i > start && d != digits {
			emit(i, d)
			sep, start = '-', i
		}
		digits = d
	}
	emit(len(s), false)
	return Maven{tokens: trimMaven(toks)}, nil
}

// asciiLower lowercases the ASCII letters of s.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// mavenTokenOf builds the token raw after sep. beforeDigit reports that a
// digit follows raw directly, which makes "a", "b" and "m" aliases.
func mavenTokenOf(sep byte, raw string, beforeDigit bool) mavenToken {
	switch {
	case raw == "":
		return mavenToken{sep: sep, num: true, val: "0"}
	case isDigits(raw):
		return mavenToken{sep: sep, num: true, val: trimZeros(raw)}
	}
	q := raw
	switch raw {
	case "a", "b", "m":
		if beforeDigit {
			q = map[string]string{"a": "alpha", "b": "beta", "m": "milestone"}[raw]
		}
	case "cr":
		q = "rc"
	case "ga", "final", "release":
		q = ""
	}
	return mavenToken{sep: sep, val: q}
}

// trimMaven drops the null tokens at the end and before each '-' token.
func trimMaven(toks []mavenToken) []mavenToken {
	out := make([]mavenToken, 0, len(toks))
	for i := len(toks) - 1; i >= 0; i-- {
		t := toks[i]
		if t.null() && (len(out) == 0 || out[len(out)-1].sep == '-') {
			continue
		}
		out = append(out, t)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// String returns a canonical spelling of v: lowercase, aliases resolved,
// null tokens trimmed, "ga" for a release qualifier left between other
// tokens, a leading "0" kept before a '-'. It parses back to a version
// equal to v; a version made only of null tokens is "0".
func (v Maven) String() string {
	if len(v.tokens) == 0 {
		return "0"
	}
	var b strings.Builder
	if v.tokens[0].sep == '-' {
		// A trimmed leading null ("0-1"): keep it so the '-' survives.
		b.WriteByte('0')
	}
	for i, t := range v.tokens {
		if i > 0 || t.sep == '-' {
			b.WriteByte(t.sep)
		}
		switch {
		case t.num:
			b.WriteString(t.val)
		case t.val == "":
			b.WriteString("ga")
		default:
			b.WriteString(t.val)
		}
	}
	return b.String()
}

// PreRelease reports whether v has a pre-release qualifier: alpha, beta,
// milestone, rc (or cr) or snapshot, in any position, including their
// a1/b1/m1 shortcuts. Other qualifiers ("sp", "jre", "android") do not
// make a pre-release.
func (v Maven) PreRelease() bool {
	release := qualifierIndex("")
	for _, t := range v.tokens {
		if i := qualifierIndex(t.val); !t.num && i >= 0 && i < release {
			return true
		}
	}
	return false
}

// Defined reports whether every qualifier of v is one the Version Order
// Specification defines. Of a version with any other ("jre", "dev", a commit
// hash) Maven only says where it sorts, not what it is.
func (v Maven) Defined() bool {
	for _, t := range v.tokens {
		if !t.num && qualifierIndex(t.val) < 0 {
			return false
		}
	}
	return true
}

// MavenSnapshotVersion returns the SNAPSHOT version a timestamped build
// belongs to: "1.0-SNAPSHOT" for "1.0-20261127.120000-3", the form a
// build's file names spell. ok is false for any other version.
//
// The two order differently: a build sorts after 1.0, as a number after
// the release, while 1.0-SNAPSHOT sorts before it. A range that is meant
// to hold the SNAPSHOT must therefore be asked about both.
func MavenSnapshotVersion(v string) (snapshot string, ok bool) {
	i := strings.LastIndexByte(v, '-')
	if i < 0 || !isDigits(v[i+1:]) {
		return "", false
	}
	const stamp = len("-20060102.150405")
	base := v[:i]
	if len(base) <= stamp {
		return "", false
	}
	base, at := base[:len(base)-stamp], base[len(base)-stamp:]
	if at[0] != '-' || at[9] != '.' || !isDigits(at[1:9]) || !isDigits(at[10:]) {
		return "", false
	}
	return base + "-SNAPSHOT", true
}

// Compare returns -1, 0 or 1 as v orders before, equal to or after w.
func (v Maven) Compare(w Maven) int {
	n := max(len(v.tokens), len(w.tokens))
	for i := range n {
		var c int
		switch {
		case i >= len(v.tokens):
			c = -cmpMavenPad(w.tokens[i])
		case i >= len(w.tokens):
			c = cmpMavenPad(v.tokens[i])
		default:
			c = cmpMavenToken(v.tokens[i], w.tokens[i])
		}
		if c != 0 {
			return c
		}
	}
	return 0
}

// cmpMavenPad compares t with the padding token of the shorter version: 0
// for a number, the release qualifier for a qualifier.
func cmpMavenPad(t mavenToken) int {
	if t.num {
		return cmpNum(t.val, "0")
	}
	return cmpQualifier(t.val, "")
}

// mavenRank orders tokens of different kinds: qualifier < -number <
// .number.
func mavenRank(t mavenToken) int {
	switch {
	case !t.num:
		return 0
	case t.sep == '-':
		return 1
	default:
		return 2
	}
}

func cmpMavenToken(a, b mavenToken) int {
	ra, rb := mavenRank(a), mavenRank(b)
	switch {
	case ra < rb:
		return -1
	case ra > rb:
		return 1
	case a.num:
		return cmpNum(a.val, b.val)
	default:
		return cmpQualifier(a.val, b.val)
	}
}

// cmpQualifier orders two qualifiers: the known ones in mavenQualifiers
// order, then the others alphabetically.
func cmpQualifier(a, b string) int {
	ia, ib := qualifierIndex(a), qualifierIndex(b)
	switch {
	case ia >= 0 && ib >= 0:
		return cmpInt(ia, ib)
	case ia >= 0:
		return -1
	case ib >= 0:
		return 1
	default:
		return strings.Compare(a, b)
	}
}

func qualifierIndex(q string) int {
	for i, k := range mavenQualifiers {
		if k == q {
			return i
		}
	}
	return -1
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// CompareMaven parses a and b with ParseMaven and compares them.
func CompareMaven(a, b string) (int, error) {
	va, err := ParseMaven(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseMaven(b)
	if err != nil {
		return 0, err
	}
	return va.Compare(vb), nil
}
