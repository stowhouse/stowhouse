package version

import (
	"errors"
	"testing"
)

func TestParseSemVer(t *testing.T) {
	tests := []struct {
		in, want string
		ok       bool
	}{
		{"1.2.3", "1.2.3", true},
		{"v1.2.3", "1.2.3", true},
		{"=1.2.3", "1.2.3", true},
		{" 1.2.3 ", "1.2.3", true},
		{"0.0.0", "0.0.0", true},
		{"1.0.0-alpha.1", "1.0.0-alpha.1", true},
		{"1.0.0-0.3.7", "1.0.0-0.3.7", true},
		{"1.0.0-x-y-z.--", "1.0.0-x-y-z.--", true},
		{"1.0.0+20130313144700", "1.0.0+20130313144700", true},
		{"1.0.0-beta+exp.sha.5114f85", "1.0.0-beta+exp.sha.5114f85", true},
		{"99999999999999999999999.1.1", "99999999999999999999999.1.1", true},
		{"1.0.0+001", "1.0.0+001", true},
		{"1.2", "", false},
		{"1.2.3.4", "", false},
		{"01.2.3", "", false},
		{"1.2.3-01", "", false},
		{"1.2.3-", "", false},
		{"1.2.3-a..b", "", false},
		{"1.2.3+", "", false},
		{"1.2.3-a_b", "", false},
		{"vv1.2.3", "", false},
		{"", "", false},
		{"0", "", false},
		{"1.2.x", "", false},
	}
	for _, tt := range tests {
		v, err := ParseSemVer(tt.in)
		if (err == nil) != tt.ok {
			t.Errorf("ParseSemVer(%q) error = %v, want ok=%v", tt.in, err, tt.ok)
			continue
		}
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("ParseSemVer(%q) error %v does not wrap ErrInvalid", tt.in, err)
			}
			continue
		}
		if got := v.String(); got != tt.want {
			t.Errorf("ParseSemVer(%q).String() = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// TestSemVerOrder checks the precedence example of SemVer 2.0.0 section 11
// plus numeric and build-metadata cases. Each version sorts strictly before
// the next.
func TestSemVerOrder(t *testing.T) {
	order := []string{
		"0.9.99",
		"1.0.0-alpha",
		"1.0.0-alpha.1",
		"1.0.0-alpha.beta",
		"1.0.0-beta",
		"1.0.0-beta.2",
		"1.0.0-beta.11",
		"1.0.0-rc.1",
		"1.0.0",
		"1.0.1",
		"1.2.0",
		"1.10.0",
		"2.0.0",
		"10.0.0",
		"99999999999999999999.0.0",
	}
	checkOrder(t, order, CompareSemVer)
	if c, err := CompareSemVer("1.0.0+a", "1.0.0+b"); err != nil || c != 0 {
		t.Errorf("build metadata must not affect order: got %d, %v", c, err)
	}
	if _, err := CompareSemVer("1.0.0", "nope"); err == nil {
		t.Error("CompareSemVer with an invalid version succeeded")
	}
}

func TestParsePEP440Normalise(t *testing.T) {
	tests := []struct{ in, want string }{
		{"1.0", "1.0"},
		{"v1.0", "1.0"},
		{"  1.0\n", "1.0"},
		{"01.002.0003", "1.2.3"},
		{"1!2.0", "1!2.0"},
		{"0!1.0", "1.0"},
		{"1.0a1", "1.0a1"},
		{"1.0.alpha.1", "1.0a1"},
		{"1.0-ALPHA_1", "1.0a1"},
		{"1.0a", "1.0a0"},
		{"1.0b2", "1.0b2"},
		{"1.0beta2", "1.0b2"},
		{"1.0c1", "1.0rc1"},
		{"1.0pre1", "1.0rc1"},
		{"1.0preview1", "1.0rc1"},
		{"1.0rc1", "1.0rc1"},
		{"1.0-1", "1.0.post1"},
		{"1.0post", "1.0.post0"},
		{"1.0.rev3", "1.0.post3"},
		{"1.0-r4", "1.0.post4"},
		{"1.0.post1.dev2", "1.0.post1.dev2"},
		{"1.0dev", "1.0.dev0"},
		{"1.0-dev-3", "1.0.dev3"},
		{"1.0a1.post2.dev3+ubuntu-1_A.007", "1.0a1.post2.dev3+ubuntu.1.a.7"},
		{"1.0+abc.5", "1.0+abc.5"},
		{"2.0.0RC1", "2.0.0rc1"},
	}
	for _, tt := range tests {
		v, err := ParsePEP440(tt.in)
		if err != nil {
			t.Errorf("ParsePEP440(%q): %v", tt.in, err)
			continue
		}
		if got := v.String(); got != tt.want {
			t.Errorf("ParsePEP440(%q).String() = %q, want %q", tt.in, got, tt.want)
		}
	}
	for _, bad := range []string{"", "1.0.", ".1", "1.0+", "1.0+a..b", "1.0-", "1.0a1b2", "1!", "a1.0", "1.0 1", "1.0+a b", "1.x", "1.0.dev1.post1", "vv1"} {
		if v, err := ParsePEP440(bad); err == nil {
			t.Errorf("ParsePEP440(%q) = %v, want error", bad, v)
		} else if !errors.Is(err, ErrInvalid) {
			t.Errorf("ParsePEP440(%q) error %v does not wrap ErrInvalid", bad, err)
		}
	}
}

// TestPEP440Order follows the ordering example in PEP 440 ("Summary of
// permitted suffixes and relative ordering") plus epoch, local and
// trailing-zero cases. Each version sorts strictly before the next.
func TestPEP440Order(t *testing.T) {
	order := []string{
		"1.0.dev456",
		"1.0a1",
		"1.0a2.dev456",
		"1.0a12.dev456",
		"1.0a12",
		"1.0b1.dev456",
		"1.0b2",
		"1.0b2.post345.dev456",
		"1.0b2.post345",
		"1.0rc1.dev456",
		"1.0rc1",
		"1.0",
		"1.0+abc.5",
		"1.0+abc.7",
		"1.0+5",
		"1.0.post456.dev34",
		"1.0.post456",
		"1.0.15",
		"1.1.dev1",
		"1.10",
		"2",
		"1!0.1",
	}
	checkOrder(t, order, ComparePEP440)
	equal := [][2]string{
		{"1.0", "1.0.0"},
		{"1.0", "1.0.0.0"},
		{"1", "v1.0"},
		{"1.0a", "1.0a0"},
		{"1.0c1", "1.0rc1"},
		{"1.0+01", "1.0+1"},
		{"0!1.0", "1.0"},
	}
	for _, p := range equal {
		if c, err := ComparePEP440(p[0], p[1]); err != nil || c != 0 {
			t.Errorf("ComparePEP440(%q, %q) = %d, %v; want 0", p[0], p[1], c, err)
		}
	}
	if c, _ := ComparePEP440("1.0+a", "1.0+a.0"); c != -1 {
		t.Errorf("a local label that is a prefix of another must sort first, got %d", c)
	}
}

func checkOrder(t *testing.T, order []string, cmp func(a, b string) (int, error)) {
	t.Helper()
	for i, a := range order {
		for j, b := range order {
			want := 0
			switch {
			case i < j:
				want = -1
			case i > j:
				want = 1
			}
			got, err := cmp(a, b)
			if err != nil {
				t.Fatalf("compare(%q, %q): %v", a, b, err)
			}
			if got != want {
				t.Errorf("compare(%q, %q) = %d, want %d", a, b, got, want)
			}
		}
	}
}

func TestPEP440Release(t *testing.T) {
	for in, want := range map[string]string{
		"1.0.0": "1", "1.0": "1", "1": "1", "0": "0", "1.0.1": "1.0.1", "2.0rc1": "2rc1",
		"1.0.0.post1": "1.post1", "1.0-1": "1.post1", "V1.0.0": "1", "1.0.0+local": "1+local", "not a version": "",
	} {
		got, ok := PEP440Release(in)
		if got != want || ok != (want != "") {
			t.Errorf("PEP440Release(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}
