package version

import (
	"cmp"
	"fmt"
	"strings"
)

// Conan is a version of a Conan recipe as the Conan 2 client orders it
// (conan.internal.model.version.Version). Any text is a version: items
// between dots, which compare as numbers where both are, then what follows
// the first '-' (a pre-release) and the last '+' (a build).
type Conan struct {
	// items are without the zeros at the end.
	items []string
	pre   *Conan
	build *Conan
}

// maxConanLen bounds a version. The client refuses one of more than 101
// characters.
const maxConanLen = 256

// ParseConan parses s. What follows a '#', the recipe revision that
// stowhouse's coordinates have after a version, is not part of it.
func ParseConan(s string) (Conan, error) {
	v, _, _ := strings.Cut(s, "#")
	if v == "" || len(v) > maxConanLen {
		return Conan{}, fmt.Errorf("%w %.100q: a Conan version has 1 to %d characters", ErrInvalid, s, maxConanLen)
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; c <= ' ' || c >= 0x7f || strings.IndexByte("/@:,", c) >= 0 {
			return Conan{}, fmt.Errorf("%w %.100q: a Conan version holds letters, digits and \"_+.-\"", ErrInvalid, s)
		}
	}
	var out Conan
	if i := strings.LastIndexByte(v, '+'); i >= 0 {
		b := conanItems(v[i+1:])
		v, out.build = v[:i], &b
	}
	if main, pre, ok := strings.Cut(v, "-"); ok {
		p := conanItems(pre)
		v, out.pre = main, &p
	}
	out.items = conanItems(v).items
	return out, nil
}

func conanItems(s string) Conan {
	items := strings.Split(s, ".")
	for i, it := range items {
		if isDigits(it) {
			items[i] = cmp.Or(strings.TrimLeft(it, "0"), "0")
		}
	}
	for len(items) > 0 && items[len(items)-1] == "0" {
		items = items[:len(items)-1]
	}
	return Conan{items: items}
}

// Prerelease reports whether v is a pre-release, which a version range
// leaves out unless it asks for one.
func (v Conan) Prerelease() bool { return v.pre != nil }

// Compare returns -1, 0 or 1 as v orders before, equal to or after w.
func (v Conan) Compare(w Conan) int {
	if c := compareConanItems(v.items, w.items); c != 0 {
		return c
	}
	switch {
	case v.pre != nil && w.pre == nil:
		return -1
	case v.pre == nil && w.pre != nil:
		return 1
	case v.pre != nil:
		if c := compareConanItems(v.pre.items, w.pre.items); c != 0 {
			return c
		}
	}
	switch {
	case v.build == nil && w.build == nil:
		return 0
	case v.build == nil:
		return -1
	case w.build == nil:
		return 1
	}
	return compareConanItems(v.build.items, w.build.items)
}

func compareConanItems(a, b []string) int {
	for i := range min(len(a), len(b)) {
		c := strings.Compare(a[i], b[i])
		if isDigits(a[i]) && isDigits(b[i]) {
			c = cmp.Or(cmp.Compare(len(a[i]), len(b[i])), c)
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a), len(b))
}

// CompareConan returns -1, 0 or 1 as Conan orders a before, equal to or
// after b, their recipe revisions aside (ParseConan).
func CompareConan(a, b string) (int, error) {
	va, err := ParseConan(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseConan(b)
	if err != nil {
		return 0, err
	}
	return va.Compare(vb), nil
}
