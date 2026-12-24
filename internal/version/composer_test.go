package version

import (
	"errors"
	"testing"
)

// TestNormalizeComposer holds what composer/semver 3.4 makes of versions.
func TestNormalizeComposer(t *testing.T) {
	for in, want := range map[string]string{
		"1":                       "1.0.0.0",
		"1.2":                     "1.2.0.0",
		"v1.2.3":                  "1.2.3.0",
		"1.2.3.4":                 "1.2.3.4",
		"01.02":                   "01.02.0.0",
		"1.0.0-stable":            "1.0.0.0",
		"1.0a1":                   "1.0.0.0-alpha1",
		"1.0.0beta.2":             "1.0.0.0-beta2",
		"1.0.0-RC1":               "1.0.0.0-RC1",
		"1.0.0-rc.1.2":            "1.0.0.0-RC1.2",
		"1.0.0-pl3":               "1.0.0.0-patch3",
		"1.0.0-p":                 "1.0.0.0-patch",
		"1.0.0-beta2-dev":         "1.0.0.0-beta2-dev",
		"1.0.0+build.5":           "1.0.0.0",
		"1.0.0-alpha1+2":          "1.0.0.0-alpha1",
		"2024.01.02":              "2024.01.02.0",
		"20240102":                "20240102",
		"20240102-133000":         "20240102.133000",
		"2.x-dev":                 "2.9999999.9999999.9999999-dev",
		"v2.1.x-dev":              "2.1.9999999.9999999-dev",
		"1.0.0-dev":               "1.0.0.0-dev",
		"dev-main":                "dev-main",
		"DEV-feature/Foo":         "dev-feature/Foo",
		"master":                  "dev-master",
		"dev-main#0123abcd":       "dev-main",
		"2.x-dev#0123abcd":        "2.9999999.9999999.9999999-dev",
		"1.0.0@stable":            "1.0.0.0",
		"9999999-dev":             "9999999-dev",
		"dev-1.0.x-with-a-suffix": "dev-1.0.x-with-a-suffix",
	} {
		if got, err := NormalizeComposer(in); err != nil || got != want {
			t.Errorf("NormalizeComposer(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "#1", "dev-", "a", "1.2.3.4.5", "1.0-foo", "1..2", "feature/x", "^1.0", "1.0.0-beta-x"} {
		if got, err := NormalizeComposer(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("NormalizeComposer(%q) = %q, %v, want ErrInvalid", bad, got, err)
		}
	}
}

func TestCompareComposer(t *testing.T) {
	ordered := []string{
		"1.0.0-dev", "1.0.0-alpha1", "1.0.0-alpha2", "1.0.0-beta1", "1.0.0-beta10", "1.0.0-RC1", "1.0.0", "1.0.0-p1", "1.0.0-p2",
		"1.0.1", "1.2", "1.10", "1.x-dev", "2.0.0-beta1-dev", "2.0.0-beta1", "2.0", "20240102", "20240102-1330",
	}
	for i, a := range ordered {
		for j, b := range ordered {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got, err := CompareComposer(a, b); err != nil || got != want {
				t.Errorf("CompareComposer(%q, %q) = %d, %v, want %d", a, b, got, err, want)
			}
		}
	}
	for _, eq := range [][2]string{{"v1.0", "1.0.0.0"}, {"1.0.0b2", "1.0-beta.2"}, {"1.02", "1.2"}, {"1.0+a", "1.0+b"}, {"2.x-dev#abc", "2.x-dev"}} {
		if c, err := CompareComposer(eq[0], eq[1]); err != nil || c != 0 {
			t.Errorf("CompareComposer(%q, %q) = %d, %v, want 0", eq[0], eq[1], c, err)
		}
	}
	for _, bad := range []string{"dev-main", "dev-main#abc", "master", "x"} {
		if _, err := CompareComposer(bad, "1"); !errors.Is(err, ErrInvalid) {
			t.Errorf("CompareComposer(%q) = %v, want ErrInvalid", bad, err)
		}
	}
}

func TestComposerStability(t *testing.T) {
	for v, want := range map[string][2]bool{ // stable, branch
		"1.0": {true, false}, "1.0-p1": {true, false}, "1.0-RC1": {false, false}, "1.0-dev": {false, true}, "1.0-p1-dev": {false, true},
		"dev-main#abc": {false, true}, "2.x-dev": {false, true}, "nonsense": {false, false},
	} {
		if s, b := ComposerStable(v), ComposerBranch(v); s != want[0] || b != want[1] {
			t.Errorf("%q: stable %v, branch %v, want %v", v, s, b, want)
		}
	}
}

func FuzzCompareComposer(f *testing.F) {
	f.Add("1.0a1", "2.x-dev", "1.0-p1")
	f.Fuzz(func(t *testing.T, a, b, c string) {
		_, err := NormalizeComposer(a)
		if err != nil {
			return
		}
		ab, err := CompareComposer(a, b)
		if err != nil {
			return
		}
		if ba, _ := CompareComposer(b, a); ba != -ab {
			t.Errorf("%q, %q: %d and %d", a, b, ab, ba)
		}
		bc, err := CompareComposer(b, c)
		if err != nil {
			return
		}
		if ac, _ := CompareComposer(a, c); ab <= 0 && bc <= 0 && ac > 0 {
			t.Errorf("%q <= %q <= %q, but the first is after the last", a, b, c)
		}
	})
}
