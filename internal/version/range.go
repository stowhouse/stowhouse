package version

import (
	"fmt"
	"strings"
)

// Scheme is a version order this package implements.
type Scheme string

// The schemes. NoScheme is the scheme of an ecosystem without one: OCI
// digests have no order, and that of Debian and RPM versions
// (CompareDebian, CompareRPM) is not offered for ranges.
const (
	NoScheme     Scheme = ""
	SchemeSemVer Scheme = "SemVer"
	SchemePEP440 Scheme = "PEP 440"
	SchemeMaven  Scheme = "Maven"
	SchemeConda  Scheme = "conda"
	// SchemeRubyGems is Gem::Version's order.
	SchemeRubyGems Scheme = "RubyGems"
	// SchemeComposer has no place for a branch without a number
	// ("dev-main").
	SchemeComposer Scheme = "Composer"
	// SchemeConan is the Conan 2 client's order. A recipe revision after a
	// version's '#' is not looked at.
	SchemeConan Scheme = "Conan"
	SchemeNuGet Scheme = "NuGet"
	// SchemeAPK is the order of Alpine's apk. The architecture stowhouse
	// ends a package's version with is not looked at.
	SchemeAPK Scheme = "apk"
	// SchemeCRAN is the order of R's package_version.
	SchemeCRAN Scheme = "R"
)

// Compare returns -1, 0 or 1 as a orders before, equal to or after b under
// s. A version that does not parse wraps ErrInvalid.
func (s Scheme) Compare(a, b string) (int, error) {
	switch s {
	case SchemeSemVer:
		return CompareSemVer(a, b)
	case SchemePEP440:
		return ComparePEP440(a, b)
	case SchemeMaven:
		return CompareMaven(a, b)
	case SchemeConda:
		return CompareConda(a, b)
	case SchemeRubyGems:
		return CompareRubyGems(a, b)
	case SchemeComposer:
		return CompareComposer(a, b)
	case SchemeConan:
		return CompareConan(a, b)
	case SchemeNuGet:
		return CompareNuGet(a, b)
	case SchemeAPK:
		return CompareAPK(a, b)
	case SchemeCRAN:
		return CompareCRAN(a, b)
	}
	return 0, fmt.Errorf("%w: no version order", ErrInvalid)
}

// Range is a set of versions given by bounds that must all hold, such as
// ">=1.2.0, <1.4.1". It is a plain interval of the scheme's order: unlike
// npm's and pip's own range syntaxes it has no rule that leaves
// pre-releases out, so "<2.0.0" holds 2.0.0-rc.1 and ">=2.0.0" does not.
type Range struct {
	scheme Scheme
	bounds []bound
}

type bound struct {
	op      string
	version string
}

// ParseRange parses comma-separated bounds, each one of the operators
// "=", "<", "<=", ">" and ">=" followed by a version of scheme. A range no
// version can be in (">2.0.0, <1.0.0") is an error, since it is a mistake
// that would otherwise go unnoticed. Errors wrap ErrInvalid.
func ParseRange(scheme Scheme, s string) (Range, error) {
	fail := func(format string, args ...any) error {
		return fmt.Errorf("%w range %q: %s", ErrInvalid, s, fmt.Sprintf(format, args...))
	}
	r := Range{scheme: scheme}
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		v := strings.TrimLeft(part, "<>=!~^")
		op := part[:len(part)-len(v)]
		switch op {
		case "=", "<", "<=", ">", ">=":
		case "":
			return Range{}, fail("%q has no operator: write \"=%s\" for that version alone, or a bound with <, <=, > or >=", part, part)
		default:
			return Range{}, fail("unknown operator %q: use =, <, <=, > or >=", op)
		}
		v = strings.TrimSpace(v)
		if strings.TrimLeft(v, "<>=!~^") != v {
			// ParseSemVer takes a leading "=", which would read "> =1.0.0"
			// as ">1.0.0".
			return Range{}, fail("%q has a space inside its operator", part)
		}
		if _, err := scheme.Compare(v, v); err != nil {
			return Range{}, fail("%v", err)
		}
		r.bounds = append(r.bounds, bound{op: op, version: v})
	}
	for _, lo := range r.bounds {
		for _, hi := range r.bounds {
			if lo.op[0] == '<' || hi.op[0] == '>' {
				continue
			}
			c, err := scheme.Compare(lo.version, hi.version)
			if err != nil {
				return Range{}, fail("%v", err)
			}
			if c > 0 || c == 0 && (lo.op == ">" || hi.op == "<") {
				return Range{}, fail("no version is both %s%s and %s%s", lo.op, lo.version, hi.op, hi.version)
			}
		}
	}
	return r, nil
}

// Contains reports whether v is in r. A v that is not a version of r's
// scheme is an error wrapping ErrInvalid, never a plain false: the caller
// decides what an unorderable version means.
func (r Range) Contains(v string) (bool, error) {
	in := true
	for _, b := range r.bounds {
		c, err := r.scheme.Compare(v, b.version)
		if err != nil {
			return false, err
		}
		switch b.op {
		case "=":
			in = in && c == 0
		case "<":
			in = in && c < 0
		case "<=":
			in = in && c <= 0
		case ">":
			in = in && c > 0
		case ">=":
			in = in && c >= 0
		}
	}
	return in, nil
}

// String returns r with its bounds in the order they were written.
func (r Range) String() string {
	parts := make([]string, len(r.bounds))
	for i, b := range r.bounds {
		parts[i] = b.op + b.version
	}
	return strings.Join(parts, ", ")
}
