package version

import (
	"errors"
	"testing"
)

// TestCompareConan holds the order the Conan 2.35 client gives
// (conan.internal.model.version.Version); the list was sorted with it.
func TestCompareConan(t *testing.T) {
	ordered := []string{
		"0.9", "1-a", "1.0.0-alpha.1", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.10", "1", "1+4", "1.0.0+5.1", "1.0.1", "1.2.9", "1.2.10",
		"1.2.11.a", "1.10", "2.0", "3.a", "20240101", "123456789012345678901234567890", "cci.20200203", "cci.20230101", "system",
	}
	for i, a := range ordered {
		for j, b := range ordered {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got, err := CompareConan(a, b); err != nil || got != want {
				t.Errorf("CompareConan(%q, %q) = %d, %v, want %d", a, b, got, err, want)
			}
		}
	}
	for _, eq := range [][2]string{{"1.0", "1"}, {"1.0.0", "1"}, {"1.01", "1.1"}, {"1.0-a.0", "1-a"}, {"1.3.1#f52e03ae3d251dec704634230cd806a2", "1.3.1#b8bc2603263cf7eccbd6e17e66b0ed76"}} {
		if c, err := CompareConan(eq[0], eq[1]); err != nil || c != 0 {
			t.Errorf("CompareConan(%q, %q) = %d, %v, want 0", eq[0], eq[1], c, err)
		}
	}
	for _, bad := range []string{"", "#abc", "1 0", "1/2", "1@a", "é"} {
		if _, err := CompareConan(bad, "1"); !errors.Is(err, ErrInvalid) {
			t.Errorf("CompareConan(%q) = %v, want ErrInvalid", bad, err)
		}
	}
	for v, want := range map[string]bool{"1.0": false, "1.0-rc1": true, "1.0+b-1": false, "cci.20200203": false} {
		if p, err := ParseConan(v); err != nil || p.Prerelease() != want {
			t.Errorf("%q is a pre-release: %v, %v, want %v", v, p.Prerelease(), err, want)
		}
	}
	r, err := ParseRange(SchemeConan, ">=1.3, <1.3.2")
	if err != nil {
		t.Fatal(err)
	}
	if in, err := r.Contains("1.3.1#f52e03ae3d251dec704634230cd806a2"); err != nil || !in {
		t.Errorf("a revision of 1.3.1 is in %s: %v, %v", r, in, err)
	}
}
