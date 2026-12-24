package version

import (
	"errors"
	"testing"
)

func TestParseMavenInvalid(t *testing.T) {
	for _, s := range []string{"", "1.0 beta", "1.0\t", "1\x00", "1\x7f"} {
		if _, err := ParseMaven(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseMaven(%q) = %v, want ErrInvalid", s, err)
		}
	}
	if _, err := CompareMaven("", "1"); err == nil {
		t.Error("CompareMaven with an empty a succeeded")
	}
	if _, err := CompareMaven("1", ""); err == nil {
		t.Error("CompareMaven with an empty b succeeded")
	}
}

func TestMavenString(t *testing.T) {
	for in, want := range map[string]string{
		"1.0.0":           "1",
		"1.0.0.RELEASE":   "1",
		"1-GA-1":          "1-1",
		"1-ga.1":          "1-ga.1",
		"2.0.0-M1":        "2-milestone-1",
		"1.0-CR2":         "1-rc-2",
		"1.0a1":           "1-alpha-1",
		"1.0.a":           "1.0.a",
		"0":               "0",
		"0.0":             "0",
		"0-1":             "0-1",
		"ga-1":            "0-1",
		"1.":              "1",
		"1..2":            "1.0.2",
		"007":             "7",
		"1.0-SNAPSHOT":    "1-snapshot",
		"1.2.3-foo2":      "1.2.3-foo-2",
		"Final":           "0",
		"alpha":           "alpha",
		"1-0.1":           "1-0.1",
		"20030203.000129": "20030203.129",
	} {
		v, err := ParseMaven(in)
		if err != nil {
			t.Fatalf("ParseMaven(%q): %v", in, err)
		}
		if got := v.String(); got != want {
			t.Errorf("ParseMaven(%q).String() = %q, want %q", in, got, want)
		}
		again, err := ParseMaven(v.String())
		if err != nil || again.Compare(v) != 0 {
			t.Errorf("%q: canonical %q does not round-trip (%v)", in, v.String(), err)
		}
	}
}

// TestMavenOrder checks the examples of the POM reference's Version Order
// Specification and Maven's ComparableVersion test order.
func TestMavenOrder(t *testing.T) {
	checkOrder(t, []string{
		"1-alpha-1",
		"1-alpha-2",
		"1-beta-1",
		"1-milestone-1",
		"1-rc-1",
		"1-snapshot",
		"1",
		"1-sp",
		"1-sp-1",
		"1-foo",
		"1-foo2",
		"1-foo10",
		"1-1",
		"1-2",
		"1.0.1",
		"1.1",
		"1.1.1",
		"1.2-alpha",
		"1.2",
		"1.10",
		"2.0.0-M1",
		"2.0.0-M2",
		"2.0.0",
		"10",
		"99999999999999999999",
		"100000000000000000000",
	}, CompareMaven)

	equal := [][2]string{
		{"1", "1.0"},
		{"1", "1.0.0"},
		{"1.ga", "1-ga"},
		{"1-ga", "1-0"},
		{"1-0", "1.0"},
		{"1", "1-final"},
		{"1", "1.RELEASE"},
		{"1-a1", "1-alpha-1"},
		{"1-b1", "1-beta-1"},
		{"1-m1", "1-milestone-1"},
		{"1-cr1", "1-rc-1"},
		{"1.foo", "1-foo"},
		{"1-GA-1", "1-1"},
		{"1.0-ALPHA1", "1.0-alpha-1"},
		{"01.002", "1.2"},
	}
	for _, p := range equal {
		if c, err := CompareMaven(p[0], p[1]); err != nil || c != 0 {
			t.Errorf("CompareMaven(%q, %q) = %d, %v; want 0", p[0], p[1], c, err)
		}
	}

	less := [][2]string{
		{"1-sp", "1-sp.1"},
		{"1-ga.1", "1-sp.1"},
		{"1-sp-1", "1-ga-1"},
		{"1-foo", "1-1"},
		{"1-1", "1.1"},
		{"1", "1.sp"},
		{"1.alpha", "1"},
		{"1", "1.foo"},
		{"1-alpha", "1-a"}, // "a" not before a digit is an unknown qualifier, after alpha
		{"1-0.1", "1.1"},
		{"1", "1-0.1"},
		{"1-xyz", "1-zzz"},
		{"1-sp", "1-abc"},
	}
	for _, p := range less {
		if c, err := CompareMaven(p[0], p[1]); err != nil || c != -1 {
			t.Errorf("CompareMaven(%q, %q) = %d, %v; want -1", p[0], p[1], c, err)
		}
		if c, err := CompareMaven(p[1], p[0]); err != nil || c != 1 {
			t.Errorf("CompareMaven(%q, %q) = %d, %v; want 1", p[1], p[0], c, err)
		}
	}
}

func TestMavenPreRelease(t *testing.T) {
	for s, want := range map[string]bool{
		"1.0": false, "1.0-sp1": false, "33.0-jre": false, "1.0.RELEASE": false, "1.0-Final": false,
		"1.0-alpha-1": true, "2.0.0-M1": true, "1.0-RC2": true, "1.0-cr1": true, "1.0b1": true,
		"1.0-SNAPSHOT": true, "1.0-beta.jre": true, "1.0-a": false,
	} {
		v, err := ParseMaven(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := v.PreRelease(); got != want {
			t.Errorf("ParseMaven(%q).PreRelease() = %v, want %v", s, got, want)
		}
	}
}

func TestMavenDefined(t *testing.T) {
	for s, want := range map[string]bool{
		"1.0": true, "0": true, "1.0-sp1": true, "1.0.RELEASE": true, "1.0-Final": true, "1.0-1": true, "1-ga.1": true,
		"1.0-alpha-1": true, "1.0-SNAPSHOT": true, "1.0-cr1": true, "1.0-m2": true,
		"33.0-jre": false, "1.0-dev": false, "2.0-preview.1": false, "1.0-a": false, "v1.0": false,
		"1.0-rc1-jre": false, "1.4.2-3b9d1f0": false,
	} {
		v, err := ParseMaven(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := v.Defined(); got != want {
			t.Errorf("ParseMaven(%q).Defined() = %v, want %v", s, got, want)
		}
	}
}

func TestMavenSnapshotVersion(t *testing.T) {
	for v, want := range map[string]string{
		"1.0-20261127.120000-3":          "1.0-SNAPSHOT",
		"1.0-rc-1-20261127.120000-12":    "1.0-rc-1-SNAPSHOT",
		"1.0":                            "",
		"1.0-SNAPSHOT":                   "",
		"1.0-20261127.120000":            "",
		"1.0-20261127.120000-":           "",
		"1.0-20261127.120000-3a":         "",
		"1.0-20261127-120000-3":          "",
		"1.0.20261127.120000-3":          "",
		"1.0-2026112x.120000-3":          "",
		"-20261127.120000-3":             "",
		"20261127.120000-3":              "",
		"":                               "",
		"1.0-20261127.120000-3-SNAPSHOT": "",
	} {
		if got, ok := MavenSnapshotVersion(v); got != want || ok != (want != "") {
			t.Errorf("MavenSnapshotVersion(%q) = %q, %v, want %q", v, got, ok, want)
		}
	}
}
