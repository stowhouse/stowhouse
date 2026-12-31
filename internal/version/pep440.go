package version

import (
	"fmt"
	"regexp"
	"strings"
)

// pep440Pattern is the PEP 440 "VERSION_PATTERN" (appendix B), which accepts
// every spelling PEP 440 normalises. Go's regexp picks submatches with
// leftmost-first (backtracking) preference, the same choice as the Python
// reference implementation.
var pep440Pattern = regexp.MustCompile(`^(?i)v?` +
	`(?:(?P<epoch>[0-9]+)!)?` +
	`(?P<release>[0-9]+(?:\.[0-9]+)*)` +
	`(?P<pre>[-_.]?(?P<pre_l>a|b|c|rc|alpha|beta|pre|preview)[-_.]?(?P<pre_n>[0-9]+)?)?` +
	`(?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?` +
	`(?P<dev>[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?` +
	`(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)

var pep440Group = func() map[string]int {
	m := map[string]int{}
	for i, n := range pep440Pattern.SubexpNames() {
		if n != "" {
			m[n] = i
		}
	}
	return m
}()

// PEP440 is a parsed PEP 440 version, held in normalised form.
//
// Invariants, established by ParsePEP440: Epoch and every Release element,
// PreN, PostN and DevN are digit strings without leading zeros; Release is
// non-empty; PreL is "", "a", "b" or "rc", and PreN is set if and only if
// PreL is; PostN and DevN are "" when absent; each Local segment is a
// non-empty run of lowercase ASCII letters and digits, without leading
// zeros if it is all digits.
type PEP440 struct {
	Epoch   string
	Release []string
	PreL    string
	PreN    string
	PostN   string
	DevN    string
	Local   []string
}

// ParsePEP440 parses s as a PEP 440 version, accepting every alternative
// spelling the specification normalises (case, a leading 'v', separators,
// "alpha"/"c"/"rev", implicit numbers, surrounding whitespace).
func ParsePEP440(s string) (PEP440, error) {
	if v, ok := parsePlainPEP440(s); ok {
		return v, nil
	}
	return parseAnyPEP440(s)
}

// parsePlainPEP440 parses the spellings nearly every version has, those of
// the normalised form without an epoch or a local label, and reports false
// for any other. A project page has thousands of files, each with a version
// to parse, and the regexp takes many times as long.
func parsePlainPEP440(s string) (PEP440, bool) {
	v := PEP440{Epoch: "0"}
	for {
		d, rest := cutDigits(s)
		if d == "" {
			return PEP440{}, false
		}
		if v.Release == nil {
			v.Release = make([]string, 0, 1+strings.Count(rest, "."))
		}
		v.Release, s = append(v.Release, trimZeros(d)), rest
		if len(s) < 2 || s[0] != '.' || s[1] < '0' || s[1] > '9' {
			break
		}
		s = s[1:]
	}
	for _, l := range [...]string{"a", "b", "rc"} {
		if rest, ok := strings.CutPrefix(s, l); ok {
			d, rest := cutDigits(rest)
			if d == "" {
				return PEP440{}, false
			}
			v.PreL, v.PreN, s = l, trimZeros(d), rest
			break
		}
	}
	for _, p := range [...]struct {
		prefix string
		n      *string
	}{{".post", &v.PostN}, {".dev", &v.DevN}} {
		if rest, ok := strings.CutPrefix(s, p.prefix); ok {
			d, rest := cutDigits(rest)
			if d == "" {
				return PEP440{}, false
			}
			*p.n, s = trimZeros(d), rest
		}
	}
	return v, s == ""
}

// parseAnyPEP440 is ParsePEP440 for every spelling.
func parseAnyPEP440(s string) (PEP440, error) {
	m := pep440Pattern.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return PEP440{}, fmt.Errorf("%w: PEP 440 %q", ErrInvalid, s)
	}
	g := func(name string) string { return m[pep440Group[name]] }

	v := PEP440{Epoch: "0"}
	if e := g("epoch"); e != "" {
		v.Epoch = trimZeros(e)
	}
	for r := range strings.SplitSeq(g("release"), ".") {
		v.Release = append(v.Release, trimZeros(r))
	}
	if l := strings.ToLower(g("pre_l")); l != "" {
		switch l {
		case "alpha":
			l = "a"
		case "beta":
			l = "b"
		case "c", "pre", "preview":
			l = "rc"
		}
		v.PreL, v.PreN = l, numOrZero(g("pre_n"))
	}
	switch {
	case g("post_n1") != "":
		v.PostN = trimZeros(g("post_n1"))
	case g("post_l") != "":
		v.PostN = numOrZero(g("post_n2"))
	}
	if g("dev_l") != "" {
		v.DevN = numOrZero(g("dev_n"))
	}
	if l := g("local"); l != "" {
		v.Local = strings.FieldsFunc(strings.ToLower(l), func(r rune) bool {
			return r == '-' || r == '_' || r == '.'
		})
		for i, seg := range v.Local {
			if isDigits(seg) {
				v.Local[i] = trimZeros(seg)
			}
		}
	}
	return v, nil
}

func numOrZero(d string) string {
	if d == "" {
		return "0"
	}
	return trimZeros(d)
}

// String returns the PEP 440 normalised form; ParsePEP440 parses it back to
// an equal value.
func (v PEP440) String() string {
	var b strings.Builder
	if v.Epoch != "0" && v.Epoch != "" {
		b.WriteString(v.Epoch + "!")
	}
	b.WriteString(strings.Join(v.Release, "."))
	if v.PreL != "" {
		b.WriteString(v.PreL + v.PreN)
	}
	if v.PostN != "" {
		b.WriteString(".post" + v.PostN)
	}
	if v.DevN != "" {
		b.WriteString(".dev" + v.DevN)
	}
	if len(v.Local) > 0 {
		b.WriteString("+" + strings.Join(v.Local, "."))
	}
	return b.String()
}

// Public returns v without its local version segment: "2.0+cu118" is a
// build of the release "2.0".
func (v PEP440) Public() PEP440 {
	v.Local = nil
	return v
}

// Compare returns -1, 0 or +1 as v sorts before, equal to or after w under
// PEP 440 ordering: epoch, then release (trailing zeros ignored, so 1.0 ==
// 1.0.0), then dev-only < pre-release < release < post-release, with a
// development release sorting just before the version it develops, and
// finally the local version label.
func (v PEP440) Compare(w PEP440) int {
	if c := cmpNum(v.Epoch, w.Epoch); c != 0 {
		return c
	}
	if c := cmpRelease(v.Release, w.Release); c != 0 {
		return c
	}
	if c := cmpPre(v, w); c != 0 {
		return c
	}
	// Absent post-release sorts first.
	if c := cmpOptional(v.PostN, w.PostN, -1); c != 0 {
		return c
	}
	// Absent dev-release sorts last.
	if c := cmpOptional(v.DevN, w.DevN, 1); c != 0 {
		return c
	}
	return cmpLocal(v.Local, w.Local)
}

func cmpRelease(a, b []string) int {
	a, b = trimTrailingZeros(a), trimTrailingZeros(b)
	for i := 0; i < len(a) && i < len(b); i++ {
		if c := cmpNum(a[i], b[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	}
	return 0
}

func trimTrailingZeros(r []string) []string {
	n := len(r)
	for n > 0 && r[n-1] == "0" {
		n--
	}
	return r[:n]
}

// preRank places a version's pre-release part on a line: a dev release of a
// final version (no pre, no post) sorts below every pre-release, a final or
// post release above every pre-release.
func preRank(v PEP440) int {
	switch {
	case v.PreL == "" && v.PostN == "" && v.DevN != "":
		return 0
	case v.PreL == "":
		return 2
	}
	return 1
}

func cmpPre(v, w PEP440) int {
	rv, rw := preRank(v), preRank(w)
	if rv != rw {
		if rv < rw {
			return -1
		}
		return 1
	}
	if rv != 1 {
		return 0
	}
	if v.PreL != w.PreL {
		// "a" < "b" < "rc" happens to be byte order.
		return strings.Compare(v.PreL, w.PreL)
	}
	return cmpNum(v.PreN, w.PreN)
}

// cmpOptional compares optional numbers, with an absent one ("") sorting
// below (absent = -1) or above (absent = 1) every present one.
func cmpOptional(a, b string, absent int) int {
	switch {
	case a == "" && b == "":
		return 0
	case a == "":
		return absent
	case b == "":
		return -absent
	}
	return cmpNum(a, b)
}

// cmpLocal orders local version labels: no label sorts first; segments
// compare pairwise, numeric segments numerically and above alphanumeric
// ones, alphanumeric ones lexically; a label that is a prefix of another
// sorts first.
func cmpLocal(a, b []string) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		an, bn := isDigits(a[i]), isDigits(b[i])
		var c int
		switch {
		case an && bn:
			c = cmpNum(a[i], b[i])
		case an:
			c = 1
		case bn:
			c = -1
		default:
			c = strings.Compare(a[i], b[i])
		}
		if c != 0 {
			return c
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	}
	return 0
}

// ComparePEP440 parses a and b with ParsePEP440 and compares them.
func ComparePEP440(a, b string) (int, error) {
	va, err := ParsePEP440(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParsePEP440(b)
	if err != nil {
		return 0, err
	}
	return va.Compare(vb), nil
}

// PEP440Release is packaging's canonicalize_version: the PEP 440
// normalised form with trailing ".0" release segments removed ("1.0.0"
// and "1.0" are "1", "2.0rc1" is "2rc1"), the key of a release in a hosted
// PyPI repository, so that versions pip considers equal are one release.
// It reports false for a version that is not PEP 440.
func PEP440Release(s string) (string, bool) {
	v, err := ParsePEP440(s)
	if err != nil {
		return "", false
	}
	n := len(v.Release)
	for n > 1 && v.Release[n-1] == "0" {
		n--
	}
	v.Release = v.Release[:n]
	return v.String(), true
}
