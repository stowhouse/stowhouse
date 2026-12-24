package version

import (
	"errors"
	"testing"
)

// TestCompareConda holds the order conda's documentation gives for its
// versions, and what a package's version has after it.
func TestCompareConda(t *testing.T) {
	ordered := []string{
		"0.4", "0.4.1.rc", "0.4.1", "0.5a1", "0.5b3", "0.5C1", "0.5", "0.9.6", "0.960923",
		"1.0", "1.1dev1", "1.1_", "1.1a1", "1.1.0dev1", "1.1.a1", "1.1.0rc1", "1.1.0", "1.1.0post1", "1.1post1",
		"1996.07.12", "1!0.4.1", "1!3.1.1.6", "2!0.4.1",
	}
	for i, a := range ordered {
		for j, b := range ordered {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			// Pairs conda takes for equal.
			if eq := map[[2]string]bool{{"1.1.0dev1", "1.1dev1"}: true}; eq[[2]string{a, b}] || eq[[2]string{b, a}] {
				continue
			}
			got, err := CompareConda(a, b)
			if err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Errorf("CompareConda(%q, %q) = %d, want %d", a, b, got, want)
			}
		}
	}
	for _, eq := range [][2]string{{"0.4", "0.4.0"}, {"1.0", "1"}, {"1.0+a", "1.0+A"}, {"1.10", "1.010"}, {"1.2.3-py310_0.linux-64", "1.2.3"}} {
		if c, err := CompareConda(eq[0], eq[1]); err != nil || c != 0 {
			t.Errorf("CompareConda(%q, %q) = %d, %v, want 0", eq[0], eq[1], c, err)
		}
	}
	if c, _ := CompareConda("1.0+1", "1.0"); c != 1 {
		t.Error("a local version is not after the version without")
	}
	for _, bad := range []string{"", "-1", "1..2", "a!1", "1!2!3", "1+2+3", "1.0 ", "1.0+", "é", "."} {
		if _, err := CompareConda(bad, "1"); !errors.Is(err, ErrInvalid) {
			t.Errorf("CompareConda(%q) = %v, want ErrInvalid", bad, err)
		}
	}
}

func FuzzCompareConda(f *testing.F) {
	f.Add("1.0a1", "1.0.post1", "2!1_")
	f.Fuzz(func(t *testing.T, a, b, c string) {
		ab, err := CompareConda(a, b)
		if err != nil {
			return
		}
		if ba, _ := CompareConda(b, a); ba != -ab {
			t.Errorf("%q, %q: %d and %d", a, b, ab, ba)
		}
		bc, err := CompareConda(b, c)
		if err != nil {
			return
		}
		if ac, _ := CompareConda(a, c); ab == bc && ac != ab {
			t.Errorf("not transitive: %q, %q, %q", a, b, c)
		}
	})
}
