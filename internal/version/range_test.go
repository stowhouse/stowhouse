package version

import (
	"errors"
	"strings"
	"testing"
)

func TestRangeContains(t *testing.T) {
	for _, tc := range []struct {
		scheme  Scheme
		rng     string
		in, out []string
	}{
		{SchemeSemVer, "=3.3.6", []string{"3.3.6", "v3.3.6", "3.3.6+build.1"}, []string{"3.3.5", "3.3.7", "3.3.6-rc.1"}},
		{SchemeSemVer, ">=1.2.0, <1.10.1", []string{"1.2.0", "1.9.0", "1.10.0", "1.10.1-rc.1"}, []string{"1.1.9", "1.2.0-rc.1", "1.10.1"}},
		{SchemeSemVer, ">1.0.0,<=2.0.0", []string{"1.0.1", "2.0.0"}, []string{"1.0.0", "2.0.1"}},
		{SchemeSemVer, "<v1.5.0", []string{"v0.0.0-20240101000000-abcdefabcdef", "v1.4.9+incompatible"}, []string{"v1.5.0+incompatible"}},
		{SchemePEP440, "<2.0", []string{"1.0.post1", "2.0rc1", "2.0.dev1"}, []string{"2", "2.0.0", "2.0+local", "1!0.1"}},
		{SchemePEP440, "=1.0", []string{"1", "v1.0.0"}, []string{"1.0.post1", "1.0+cu118"}},
		{SchemeMaven, ">=2.0-beta9, <2.17.1", []string{"2.0-beta9", "2.0", "2.17.0", "2.17.1-SNAPSHOT"}, []string{"2.0-beta8", "2.17.1", "2.17.1-sp1"}},
		{SchemeNuGet, ">=1.2, <2.0.0.1", []string{"1.2.0.0", "2.0", "2.0.0-RC.1", "1.10"}, []string{"1.2-beta", "2.0.0.1"}},
	} {
		r, err := ParseRange(tc.scheme, tc.rng)
		if err != nil {
			t.Fatalf("ParseRange(%s, %q): %v", tc.scheme, tc.rng, err)
		}
		for want, vs := range map[bool][]string{true: tc.in, false: tc.out} {
			for _, v := range vs {
				if got, err := r.Contains(v); err != nil || got != want {
					t.Errorf("%s %q contains %q = %v, %v; want %v", tc.scheme, tc.rng, v, got, err, want)
				}
			}
		}
	}
}

func TestRangeContainsUnparseable(t *testing.T) {
	// The second bound decides nothing, and the first is already false:
	// the version is an error all the same.
	r, err := ParseRange(SchemeSemVer, ">=1.0.0, <2.0.0")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"", "1.0", "latest", "01.0.0"} {
		if in, err := r.Contains(v); in || !errors.Is(err, ErrInvalid) {
			t.Errorf("Contains(%q) = %v, %v; want ErrInvalid", v, in, err)
		}
	}
	if got := r.String(); got != ">=1.0.0, <2.0.0" {
		t.Errorf("String() = %q", got)
	}
}

func TestParseRangeInvalid(t *testing.T) {
	for _, tc := range []struct {
		scheme    Scheme
		rng, want string
	}{
		{SchemeSemVer, "", "no operator"},
		{SchemeSemVer, "1.2.3", `write "=1.2.3"`},
		{SchemeSemVer, ">=1.0.0,", "no operator"},
		{SchemeSemVer, "==1.0.0", `unknown operator "=="`},
		{SchemeSemVer, "^1.0.0", `unknown operator "^"`},
		{SchemeSemVer, "!=1.0.0", `unknown operator "!="`},
		{SchemeSemVer, ">=1.0", "MAJOR.MINOR.PATCH"},
		{SchemeSemVer, ">=1.0.0 <2.0.0", "invalid version"},
		{SchemeSemVer, "> =1.0.0", "space inside its operator"},
		{SchemePEP440, "<=1.x", "PEP 440"},
		{SchemeMaven, "<", "empty Maven version"},
		{SchemeSemVer, ">2.0.0, <1.0.0", "no version is both"},
		{SchemeSemVer, ">1.0.0, <=1.0.0", "no version is both"},
		{SchemeSemVer, "=1.0.0, =1.0.1", "no version is both"},
		{NoScheme, "=1", "no version order"},
	} {
		if _, err := ParseRange(tc.scheme, tc.rng); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("ParseRange(%s, %q) = %v, want ErrInvalid with %q", tc.scheme, tc.rng, err, tc.want)
		}
	}
}
