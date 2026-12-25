package version

import (
	"fmt"
	"strconv"
)

// CRAN is a version of an R package: R's package_version, a sequence of at
// least two non-negative integers separated by single '.' or '-'
// characters ("1.4.0", "0.9-12").
type CRAN []uint64

// maxCRANParts bounds the integers of a version; CRAN's own have at most
// four.
const maxCRANParts = 16

// ParseCRAN parses a version as R does. An error wraps ErrInvalid.
func ParseCRAN(s string) (CRAN, error) {
	bad := func(why string) (CRAN, error) {
		return nil, fmt.Errorf("%w R package version %.80q: %s", ErrInvalid, s, why)
	}
	if s == "" || len(s) > 128 {
		return bad("empty or too long")
	}
	var out CRAN
	start := 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) && s[i] != '.' && s[i] != '-' {
			if s[i] < '0' || s[i] > '9' {
				return bad("it is integers separated by '.' or '-'")
			}
			continue
		}
		if i == start {
			return bad("an integer is missing")
		}
		n, err := strconv.ParseUint(s[start:i], 10, 63)
		if err != nil {
			return bad("an integer is too large")
		}
		if len(out) == maxCRANParts {
			return bad("too many integers")
		}
		out = append(out, n)
		start = i + 1
	}
	if len(out) < 2 {
		return bad("it has at least two integers")
	}
	return out, nil
}

// Compare orders versions as R's compareVersion does: integer by integer,
// and a version that is the start of another before it ("1.0" before
// "1.0.0").
func (v CRAN) Compare(o CRAN) int {
	for i := 0; i < len(v) && i < len(o); i++ {
		switch {
		case v[i] < o[i]:
			return -1
		case v[i] > o[i]:
			return 1
		}
	}
	switch {
	case len(v) < len(o):
		return -1
	case len(v) > len(o):
		return 1
	}
	return 0
}

// CompareCRAN compares two R package versions.
func CompareCRAN(a, b string) (int, error) {
	pa, err := ParseCRAN(a)
	if err != nil {
		return 0, err
	}
	pb, err := ParseCRAN(b)
	if err != nil {
		return 0, err
	}
	return pa.Compare(pb), nil
}
