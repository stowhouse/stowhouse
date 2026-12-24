package version

import (
	"errors"
	"testing"
)

func TestParseNuGet(t *testing.T) {
	for _, tt := range []struct {
		in, normalized, canonical string
		semver2                   bool
	}{
		{"1", "1.0.0", "1.0.0", false},
		{"1.0", "1.0.0", "1.0.0", false},
		{"1.0.0", "1.0.0", "1.0.0", false},
		{"1.0.0.0", "1.0.0", "1.0.0", false},
		{"1.0.0.7", "1.0.0.7", "1.0.0.7", false},
		{" 01.002.0003 ", "1.2.3", "1.2.3", false},
		{"1.0-Beta", "1.0.0-Beta", "1.0.0-beta", false},
		{"1.0.0+Build.5", "1.0.0", "1.0.0", true},
		{"1.2.3.4-RC.01+x", "1.2.3.4-RC.01", "1.2.3.4-rc.1", true},
		{"1.0.0-00", "1.0.0-00", "1.0.0-0", false},
		{"1.0.0-099999999999", "1.0.0-099999999999", "1.0.0-099999999999", false},
		{"2147483647.0.0", "2147483647.0.0", "2147483647.0.0", false},
		{"1.0.0--x-", "1.0.0--x-", "1.0.0--x-", false},
	} {
		v, err := ParseNuGet(tt.in)
		if err != nil {
			t.Errorf("ParseNuGet(%q): %v", tt.in, err)
			continue
		}
		if v.Normalized() != tt.normalized || v.String() != tt.canonical || v.SemVer2 != tt.semver2 {
			t.Errorf("ParseNuGet(%q) = %q, %q, %v; want %q, %q, %v", tt.in, v.Normalized(), v.String(), v.SemVer2,
				tt.normalized, tt.canonical, tt.semver2)
		}
	}
	for _, in := range []string{"", "v1.0.0", "=1.0.0", "1.", ".1", "1..0", "1.0.0.0.0", "2147483648.0", "1.x", "-1.0", "1.0-", "1.0-a..b",
		"1.0-a_b", "1.0+", "1.0+a+b", "1.0/../2", "1.0 -a"} {
		if v, err := ParseNuGet(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseNuGet(%q) = %v, %v; want ErrInvalid", in, v, err)
		}
	}
}

// TestNuGetOrder checks NuGet's order. Each version sorts strictly before
// the next.
func TestNuGetOrder(t *testing.T) {
	checkOrder(t, []string{
		"0.9",
		"1.0.0-2",
		"1.0.0-10",
		"1.0.0-10.a",
		"1.0.0-99999999999",
		"1.0.0-ALPHA",
		"1.0.0-alpha.1",
		"1.0.0-Alpha.beta",
		"1.0.0-beta2",
		"1.0.0-beta20",
		"1.0.0-beta3",
		"1.0",
		"1.0.0.1-rc",
		"1.0.0.1",
		"1.0.1",
		"1.10",
		"2",
	}, CompareNuGet)
	for _, eq := range [][2]string{{"1", "1.0.0.0"}, {"1.0-RC", "1.0.0-rc"}, {"1.0+a", "1.0+b"}, {"1.0-01", "1.0-1"}} {
		if c, err := CompareNuGet(eq[0], eq[1]); err != nil || c != 0 {
			t.Errorf("CompareNuGet(%q, %q) = %d, %v; want equal", eq[0], eq[1], c, err)
		}
	}
}
