package version

import (
	"errors"
	"testing"
)

// TestCompareAPK holds the order that apk-tools 2.14.13 and 3.0.11 both
// give (apk version -t). The one exception is a commit hash before a
// _suffix, 1.0~ab12-r0 and 1.0_cvs: this is the order of 3.0, and 2.14 has
// it the other way round.
func TestCompareAPK(t *testing.T) {
	ordered := []string{
		"0.9-r3", "1.0_alpha1", "1.0_beta", "1.0_pre20200101", "1.0_rc", "1.0_rc1-r0", "1.0_rc2", "1.0-r0", "1.0-r1", "1.0-r10",
		"1.0~ab12-r0", "1.0_cvs", "1.0_git20200101", "1.0_p1_rc2", "1.0_p1", "1.0_p1-r1", "1.0a", "1.0b", "1.0.0", "1.01", "1.1", "1.1.01", "1.1.1", "1.2.9", "1.2.10",
		"20240101", "123456789012345678901234567890",
	}
	for i, a := range ordered {
		for j, b := range ordered {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got, err := CompareAPK(a, b); err != nil || got != want {
				t.Errorf("CompareAPK(%q, %q) = %d, %v, want %d", a, b, got, err, want)
			}
		}
	}
	// A package's coordinates end in its architecture.
	for _, eq := range [][2]string{{"1.0-r1.x86_64", "1.0-r1"}, {"1.0-r1.x86_64", "1.0-r1.aarch64"}, {"1.0.x86", "1.0"}, {"01.0", "1.0"}} {
		if c, err := CompareAPK(eq[0], eq[1]); err != nil || c != 0 {
			t.Errorf("CompareAPK(%q, %q) = %d, %v, want 0", eq[0], eq[1], c, err)
		}
	}
	for _, bad := range []string{"", "v1", "1.", "1..2", "1.0-", "1.0-r", "1.0-1", "1.0_foo", "1.0_", "1.0~", "1.0~xyz", "1.0ab", "1.0-r1-r2", "1.0-r1_p1", "1 0", "1.0.", "1:1.0"} {
		if _, err := CompareAPK(bad, "1"); !errors.Is(err, ErrInvalid) {
			t.Errorf("CompareAPK(%q) = %v, want ErrInvalid", bad, err)
		}
		if ValidAPK(bad) {
			t.Errorf("ValidAPK(%q)", bad)
		}
	}
	if !ValidAPK("1.36.1_p2~0a1b-r2") || ValidAPK("1.0-r1.x86_64") {
		t.Error("ValidAPK takes a version without an architecture")
	}
	r, err := ParseRange(SchemeAPK, ">=1.36.1-r2, <1.37")
	if err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]bool{"1.36.1-r1.x86_64": false, "1.36.1-r2.x86_64": true, "1.37.0-r0.x86_64": false, "1.37_rc1-r0.noarch": true} {
		if in, err := r.Contains(v); err != nil || in != want {
			t.Errorf("%s in %s: %v, %v, want %v", v, r, in, err, want)
		}
	}
}
