package version

import (
	"errors"
	"testing"
)

func TestCompareCRAN(t *testing.T) {
	// Each is before the next.
	order := []string{"0.1", "0.9-12", "0.9.13", "0.10", "1.0", "1.0-0", "1.0.0.1", "1.0.1", "1.2", "1.10", "2.0", "2023.12.1"}
	for i, a := range order {
		for j, b := range order {
			got, err := CompareCRAN(a, b)
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if err != nil || got != want {
				t.Errorf("CompareCRAN(%q, %q) = %d, %v; want %d", a, b, got, err, want)
			}
		}
	}
	if c, err := SchemeCRAN.Compare("1.0-1", "1.0.1"); err != nil || c != 0 {
		t.Errorf("'-' and '.' separate alike: %d, %v", c, err)
	}
	for _, bad := range []string{"", "1", "1.", ".1", "1..2", "1.0a", "v1.0", "1.0+b", "1.0_win", "1.-2", "99999999999999999999.1", "1.2.3.4.5.6.7.8.9.10.11.12.13.14.15.16.17"} {
		if _, err := ParseCRAN(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseCRAN(%q) = %v, want ErrInvalid", bad, err)
		}
	}
	if _, err := ParseRange(SchemeCRAN, ">=1.0-0, <2.0"); err != nil {
		t.Error(err)
	}
}
