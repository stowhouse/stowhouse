package version

import (
	"errors"
	"testing"
)

// TestDebianOrder: each version sorts strictly before the next, as
// dpkg --compare-versions has it.
func TestDebianOrder(t *testing.T) {
	checkOrder(t, []string{
		"0~~",
		"0~",
		"0",
		"1.0~~",
		"1.0~~a",
		"1.0~beta1-1",
		"1.0~beta1-1ubuntu1",
		"1.0~rc1-1",
		"1.0",
		"1.0-0.1",
		"1.0-1~bpo12+1",
		"1.0-1",
		"1.0-1+b1",
		"1.0-1+deb12u1",
		"1.0-1.1",
		"1.0-1.2",
		"1.0-1.10",
		"1.0-2",
		"1.0a-1",
		"1.0+dfsg-1",
		"1.0-1-1",
		"1.0.1-1",
		"1.9",
		"1.10",
		"99999999999999999999999.1",
		"1:0.1",
		"2:0.0.1-1",
		"10:0",
	}, CompareDebian)
	checkEqual(t, CompareDebian, [][2]string{
		{"1.0", "0:1.0"}, {"1.0", "1.0-0"}, {"1.0", "1.00"}, {"1.0-1", "1.0-01"}, {"01:1.0", "1:1.0"},
	})
	checkInvalid(t, CompareDebian)
}

// TestRPMOrder: each version sorts strictly before the next, as
// rpmdev-vercmp has it. The cases are those of rpm's own test suite
// (tests/rpmvercmp.at) put in one order, with epochs and releases.
func TestRPMOrder(t *testing.T) {
	checkOrder(t, []string{
		"1.0~rc1",
		"1.0~rc1^git1",
		"1.0~rc2-1",
		"1.0",
		"1.0-0.1.rc1.fc40",
		"1.0-1.el9",
		"1.0-1.el9_2",
		"1.0-1.el9_2.1",
		"1.0-1.el10",
		"1.0-1.fc39",
		"1.0-1.fc40",
		"1.0-1.1",
		"1.0-2.el9",
		"1.0-10.el9",
		"1.0^git1~pre",
		"1.0^git1",
		"1.0^git2",
		"1.0^20160101",
		"1.0^20160101^git1",
		"1.0a",
		"1.0.1",
		"2.0",
		"2.0.1",
		"2.0.1a",
		"5.5p1",
		"5.5p2",
		"5.5p10",
		"5.6p1",
		"6.0",
		"6.0.rc1",
		"10xyz",
		"10.1xyz",
		"20101121",
		"20101122",
		"1:0.1-1",
		"2:0.0.1-1",
	}, CompareRPM)
	checkEqual(t, CompareRPM, [][2]string{
		{"1.0-1", "0:1.0-1"}, {"2_0", "2.0"}, {"2.0", "2_0"}, {"a", "a"}, {"a+", "a+"}, {"a+", "a_"}, {"+a", "_a"},
		{"1.05", "1.5"}, {"1.0010", "1.10"}, {"1.0~rc1", "1.0~rc1"}, {"1.0^", "1.0^"},
	})
	for _, p := range [][2]string{{"xyz10", "xyz10.1"}, {"xyz.4", "8"}, {"xyz.4", "2"}, {"5.5p1", "5.5p10"}, {"1.0.1", "1.0.1a"}, {"5.0.a", "5.0.1"}} {
		if c, err := CompareRPM(p[0], p[1]); err != nil || c != -1 {
			t.Errorf("CompareRPM(%q, %q) = %d, %v, want -1", p[0], p[1], c, err)
		}
	}
	checkInvalid(t, CompareRPM)
}

func checkEqual(t *testing.T, cmp func(a, b string) (int, error), pairs [][2]string) {
	t.Helper()
	for _, p := range pairs {
		if c, err := cmp(p[0], p[1]); err != nil || c != 0 {
			t.Errorf("compare(%q, %q) = %d, %v, want 0", p[0], p[1], c, err)
		}
	}
}

func checkInvalid(t *testing.T, cmp func(a, b string) (int, error)) {
	t.Helper()
	for _, bad := range []string{"", ":1", "1:", "x:1.0", "-1:1.0"} {
		if _, err := cmp(bad, "1.0"); !errors.Is(err, ErrInvalid) {
			t.Errorf("compare(%q, 1.0): %v, want ErrInvalid", bad, err)
		}
		if _, err := cmp("1.0", bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("compare(1.0, %q): %v, want ErrInvalid", bad, err)
		}
	}
}

// FuzzDistro checks that the Debian and rpm comparisons never panic, are
// antisymmetric and find a version equal to itself.
func FuzzDistro(f *testing.F) {
	for _, s := range []string{"1:1.0~rc1-1", "1.0^git1-2.el9", "", "~", "^~^", "a-b-c", "1.\xff2"} {
		f.Add(s, "1.0-1")
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		for name, cmp := range map[string]func(a, b string) (int, error){"debian": CompareDebian, "rpm": CompareRPM} {
			ab, err := cmp(a, b)
			if err != nil {
				continue
			}
			if ba, err := cmp(b, a); err != nil || ba != -ab {
				t.Fatalf("%s: compare(%q, %q) = %d, reversed %d, %v", name, a, b, ab, ba, err)
			}
			if aa, err := cmp(a, a); err != nil || aa != 0 {
				t.Fatalf("%s: compare(%q, itself) = %d, %v", name, a, aa, err)
			}
		}
	})
}
