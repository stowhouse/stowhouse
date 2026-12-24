package version

import (
	"errors"
	"testing"
)

// TestCompareRubyGems holds the order Gem::Version has.
func TestCompareRubyGems(t *testing.T) {
	ordered := []string{
		"0.0.0.a", "0", "0.9", "1.0.0.a", "1.0.0.alpha.2", "1.0.0.b1", "1.0.0.b2", "1.0.0.pre.1", "1.0.0.rc1", "1.0.0.rc2", "1.0.0.rc10",
		"1.0", "1.0.1.a", "1.0.1", "1.2.b1", "1.2.9", "1.2.10", "1.10", "2.0.0.0.1", "20240101", "123456789012345678901234567890",
	}
	for i, a := range ordered {
		for j, b := range ordered {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got, err := CompareRubyGems(a, b); err != nil || got != want {
				t.Errorf("CompareRubyGems(%q, %q) = %d, %v, want %d", a, b, got, err, want)
			}
		}
	}
	for _, eq := range [][2]string{{"1.0", "1"}, {"1.0.0.0", "1"}, {"1.0.a", "1.a"}, {"1.a.0", "1.a"}, {"1.01", "1.1"}, {"1.a1", "1.a.1"}, {"1.16.0-x86_64-linux", "1.16.0"}, {"1.0-java", "1-ruby"}} {
		if c, err := CompareRubyGems(eq[0], eq[1]); err != nil || c != 0 {
			t.Errorf("CompareRubyGems(%q, %q) = %d, %v, want 0", eq[0], eq[1], c, err)
		}
	}
	for _, bad := range []string{"", "a", "-1", "1..2", "1.", ".1", "1.0_1", "1 ", "1.é", "v1"} {
		if _, err := CompareRubyGems(bad, "1"); !errors.Is(err, ErrInvalid) {
			t.Errorf("CompareRubyGems(%q) = %v, want ErrInvalid", bad, err)
		}
	}
	for v, want := range map[string]bool{"1.0": false, "1.0.rc1": true, "1.0.a": true, "1.0-x86-mingw32": false} {
		if p, err := ParseRubyGems(v); err != nil || p.Prerelease() != want {
			t.Errorf("%q is a pre-release: %v, %v, want %v", v, p.Prerelease(), err, want)
		}
	}
}

func FuzzCompareRubyGems(f *testing.F) {
	f.Add("1.0.a1", "1.0.rc.2", "1.0.0")
	f.Fuzz(func(t *testing.T, a, b, c string) {
		ab, err := CompareRubyGems(a, b)
		if err != nil {
			return
		}
		if ba, _ := CompareRubyGems(b, a); ba != -ab {
			t.Errorf("%q, %q: %d and %d", a, b, ab, ba)
		}
		bc, err := CompareRubyGems(b, c)
		if err != nil {
			return
		}
		if ac, _ := CompareRubyGems(a, c); ab == bc && ac != ab {
			t.Errorf("not transitive: %q, %q, %q", a, b, c)
		}
	})
}
