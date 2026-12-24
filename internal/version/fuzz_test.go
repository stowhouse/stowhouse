package version

import "testing"

// FuzzSemVer checks that ParseSemVer never panics, that the canonical form
// of anything it accepts parses back to an equal version with the same
// canonical form, and that Compare is antisymmetric.
func FuzzSemVer(f *testing.F) {
	for _, s := range []string{"1.2.3", "v1.0.0-alpha.1+build.5", "0.0.0-0", "1.0.0-x-y.--", "01.1.1", "1.2", ""} {
		f.Add(s, "1.0.0-beta.11")
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		va, err := ParseSemVer(a)
		if err != nil {
			return
		}
		s := va.String()
		again, err := ParseSemVer(s)
		if err != nil {
			t.Fatalf("canonical form %q of %q does not parse: %v", s, a, err)
		}
		if again.String() != s || again.Compare(va) != 0 {
			t.Fatalf("round trip of %q: %q then %q", a, s, again.String())
		}
		vb, err := ParseSemVer(b)
		if err != nil {
			return
		}
		if va.Compare(vb) != -vb.Compare(va) {
			t.Fatalf("Compare(%q, %q) not antisymmetric", a, b)
		}
	})
}

// FuzzPEP440 checks that ParsePEP440 never panics, that the normalised form
// of anything it accepts parses back to an equal version with the same
// normalised form, and that Compare is antisymmetric.
func FuzzPEP440(f *testing.F) {
	for _, s := range []string{"1.0", "1!2.0a1.post2.dev3+local.7", "v1.0-1", "1.0.alpha", "1.0+", "1..0", ""} {
		f.Add(s, "1.0rc1")
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		va, err := ParsePEP440(a)
		if err != nil {
			return
		}
		s := va.String()
		again, err := ParsePEP440(s)
		if err != nil {
			t.Fatalf("normalised form %q of %q does not parse: %v", s, a, err)
		}
		if again.String() != s || again.Compare(va) != 0 {
			t.Fatalf("round trip of %q: %q then %q", a, s, again.String())
		}
		vb, err := ParsePEP440(b)
		if err != nil {
			return
		}
		if va.Compare(vb) != -vb.Compare(va) {
			t.Fatalf("Compare(%q, %q) not antisymmetric", a, b)
		}
	})
}

// FuzzMaven checks that ParseMaven never panics, that the canonical form of
// anything it accepts parses back to an equal version with the same
// canonical form, and that Compare is antisymmetric.
func FuzzMaven(f *testing.F) {
	for _, s := range []string{"1.0", "2.0.0-M1", "1-sp.1", "1.0a1", "0-1", "1..2-", "RELEASE", ""} {
		f.Add(s, "1.0-SNAPSHOT")
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		va, err := ParseMaven(a)
		if err != nil {
			return
		}
		s := va.String()
		again, err := ParseMaven(s)
		if err != nil {
			t.Fatalf("canonical form %q of %q does not parse: %v", s, a, err)
		}
		if again.String() != s || again.Compare(va) != 0 {
			t.Fatalf("round trip of %q: %q then %q", a, s, again.String())
		}
		vb, err := ParseMaven(b)
		if err != nil {
			return
		}
		if va.Compare(vb) != -vb.Compare(va) {
			t.Fatalf("Compare(%q, %q) not antisymmetric", a, b)
		}
	})
}

// FuzzNuGet checks that ParseNuGet never panics, that the canonical and
// the normalised form of anything it accepts parse back to an equal
// version with the same canonical form, that Compare is antisymmetric, and
// that two versions compare equal exactly when their canonical forms are
// the same, which storage relies on.
func FuzzNuGet(f *testing.F) {
	for _, s := range []string{"1", "1.0", "1.0.0.0", "1.2.3.4-Beta.01+meta", "01.002.3", "2147483648.0", "1.0.0-99999999999", "1.0--x", ""} {
		f.Add(s, "1.0.0-beta.1")
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		va, err := ParseNuGet(a)
		if err != nil {
			return
		}
		s := va.String()
		for _, form := range []string{s, va.Normalized()} {
			again, err := ParseNuGet(form)
			if err != nil {
				t.Fatalf("form %q of %q does not parse: %v", form, a, err)
			}
			if again.String() != s || again.Compare(va) != 0 {
				t.Fatalf("round trip of %q: %q then %q", a, s, again.String())
			}
		}
		vb, err := ParseNuGet(b)
		if err != nil {
			return
		}
		if va.Compare(vb) != -vb.Compare(va) {
			t.Fatalf("Compare(%q, %q) not antisymmetric", a, b)
		}
		if (va.Compare(vb) == 0) != (s == vb.String()) {
			t.Fatalf("Compare(%q, %q) = %d, canonical forms %q and %q", a, b, va.Compare(vb), s, vb.String())
		}
	})
}
