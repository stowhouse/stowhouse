package version

import (
	"fmt"
	"strings"
)

// CompareConda returns -1, 0 or 1 as conda orders a before, equal to or
// after b. A version is "[epoch!]version[+local]", compared without regard
// to case. Its components, parted by '.', '-' and '_', are runs of digits
// and of other characters; a component that starts with a letter has a 0
// before it, and missing parts count as 0. Digits order after letters
// ("1.1a1" is before "1.1"), "dev" before every other letter, and "post"
// after everything.
//
// What follows a '-' is not looked at: conda versions hold none, and
// stowhouse writes "<version>-<build>.<subdir>" for the version of a
// package.
func CompareConda(a, b string) (int, error) {
	pa, err := parseConda(a)
	if err != nil {
		return 0, err
	}
	pb, err := parseConda(b)
	if err != nil {
		return 0, err
	}
	for i := range pa {
		if c := cmpCondaParts(pa[i], pb[i]); c != 0 {
			return c, nil
		}
	}
	return 0, nil
}

// condaZero stands for what one version has and the other has not.
var condaZero = []string{"0"}

// parseConda splits s into its version, with the epoch before it, and its
// local version, each a list of components.
func parseConda(s string) ([2][][]string, error) {
	var out [2][][]string
	fail := func(why string) ([2][][]string, error) {
		return out, fmt.Errorf("%w %q: %s", ErrInvalid, s, why)
	}
	v, _, _ := strings.Cut(strings.ToLower(s), "-")
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && !strings.ContainsRune("*.+!_", rune(c)) {
			return fail("a conda version holds letters, digits, '.', '_', '+', '!' and '*'")
		}
	}
	epoch := "0"
	if e, rest, ok := strings.Cut(v, "!"); ok {
		if !isDigits(e) || strings.Contains(rest, "!") {
			return fail("the epoch before '!' is not a number")
		}
		epoch, v = trimZeros(e), rest
	}
	v, local, hasLocal := strings.Cut(v, "+")
	if strings.Contains(local, "+") {
		return fail("more than one '+'")
	}
	main, ok := condaParts(v)
	if !ok {
		return fail("an empty component")
	}
	out[0] = append([][]string{{epoch}}, main...)
	if hasLocal {
		if out[1], ok = condaParts(local); !ok {
			return fail("an empty component")
		}
	}
	return out, nil
}

// condaParts splits v into components, and each into its runs. A '_' that
// ends v belongs to the last component: OpenSSL's "1.0.1_" is before
// "1.0.1a".
func condaParts(v string) ([][]string, bool) {
	body, trailing := strings.CutSuffix(v, "_")
	parts := strings.Split(strings.ReplaceAll(body, "_", "."), ".")
	if trailing {
		parts[len(parts)-1] += "_"
	}
	out := make([][]string, len(parts))
	for i, p := range parts {
		if p == "" {
			return nil, false
		}
		var runs []string
		if class(p[0]) != '0' {
			runs = append(runs, "0")
		}
		for start, j := 0, 1; j <= len(p); j++ {
			if j < len(p) && class(p[j]) == class(p[start]) {
				continue
			}
			run := p[start:j]
			if isDigits(run) {
				run = trimZeros(run)
			}
			runs, start = append(runs, run), j
		}
		out[i] = runs
	}
	return out, true
}

// class is what kind of run a character of a component is part of.
func class(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return '0'
	case c == '*':
		return '*'
	}
	return 'a'
}

func cmpCondaParts(a, b [][]string) int {
	for i := range max(len(a), len(b)) {
		x, y := condaZero, condaZero
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		for k := range max(len(x), len(y)) {
			r, s := "0", "0"
			if k < len(x) {
				r = x[k]
			}
			if k < len(y) {
				s = y[k]
			}
			if c := cmpCondaRun(r, s); c != 0 {
				return c
			}
		}
	}
	return 0
}

// cmpCondaRun compares two runs: '*' and letters, then numbers, then
// "post".
func cmpCondaRun(a, b string) int {
	rank := func(s string) int {
		switch {
		case s == "post":
			return 4
		case isDigits(s):
			return 3
		case s == "dev":
			return 1
		case s[0] == '*':
			return 0
		}
		return 2
	}
	ra, rb := rank(a), rank(b)
	switch {
	case ra < rb:
		return -1
	case ra > rb:
		return 1
	case ra == 3:
		return cmpNum(a, b)
	}
	return strings.Compare(a, b)
}
