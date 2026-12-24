package licence

import (
	"slices"
	"testing"
)

func TestNormalize(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"mit", "MIT"},
		{"MIT OR Apache-2.0", "Apache-2.0 OR MIT"},
		{"(apache-2.0 OR mit)", "Apache-2.0 OR MIT"},
		{"MIT OR MIT", "MIT"},
		{"GPL-2.0", "GPL-2.0-only"},
		{"GPL-2.0+", "GPL-2.0-or-later"},
		{"GPL-2.0-only+ AND GPL-2.0-or-later", "GPL-2.0-or-later"},
		{"GPL-2.0-with-classpath-exception", "GPL-2.0-only WITH Classpath-exception-2.0"},
		{"Apache-2.0+", "Apache-2.0+"},
		{"MIT AND (ISC OR (0BSD OR ISC))", "(0BSD OR ISC) AND MIT"},
		{"MIT AND (ISC AND 0BSD)", "0BSD AND ISC AND MIT"},
		{"(MIT OR MIT) AND (ISC AND 0BSD)", "0BSD AND ISC AND MIT"},
		{"MIT OR (MIT AND ISC)", "ISC AND MIT OR MIT"},
		{"licenseref-Mine OR MIT", "LicenseRef-Mine OR MIT"},
	} {
		e, err := Parse(tt.in)
		if err != nil {
			t.Fatal(err)
		}
		got := e.Normalize()
		if got.String() != tt.want {
			t.Errorf("%q = %q, want %q", tt.in, got, tt.want)
		}
		again, err := Parse(got.String())
		if err != nil || again.Normalize().String() != tt.want {
			t.Errorf("%q normalized twice = %q, %v", tt.in, again.Normalize(), err)
		}
	}
}

func TestReadDeclared(t *testing.T) {
	d := ReadDeclared([]string{"MIT OR ISC", "SEE LICENSE IN LICENSE", "0BSD AND Zlib"})
	if d.Known() || len(d.Invalid) != 1 || d.Invalid[0].Text != "SEE LICENSE IN LICENSE" || d.Invalid[0].Err == nil {
		t.Errorf("read as %+v", d)
	}
	if got := d.Expr().String(); got != "(MIT OR ISC) AND 0BSD AND Zlib" {
		t.Errorf("together: %q", got)
	}
	if ReadDeclared(nil).Known() || !ReadDeclared([]string{"MIT"}).Known() || ReadDeclared([]string{"MIT"}).Expr().String() != "MIT" {
		t.Error("none is known, or one is not")
	}
}

func TestCovers(t *testing.T) {
	for _, tt := range []struct {
		l, o string
		want bool
	}{
		{"GPL-2.0", "GPL-2.0-only WITH Classpath-exception-2.0", true},
		{"GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-only", false},
		{"GPL-2.0-only", "GPL-2.0-or-later", false},
		{"apache-2.0", "Apache-2.0+", true},
		{"MIT", "MIT-0", false},
	} {
		l, err := ParseLicence(tt.l)
		o, err2 := ParseLicence(tt.o)
		if err != nil || err2 != nil || l.Covers(o) != tt.want {
			t.Errorf("%s covers %s = %v, want %v (%v, %v)", tt.l, tt.o, !tt.want, tt.want, err, err2)
		}
	}
}

// FuzzNormalize has a normalized expression name the same licences and
// judge the same.
func FuzzNormalize(f *testing.F) {
	for _, s := range []string{"MIT", "GPL-2.0+ OR (MIT AND ISC)", "GPL-2.0-with-GCC-exception WITH Classpath-exception-2.0", "A", "Apache-2.0+ AND apache-2.0"} {
		f.Add(s)
	}
	gpl, _ := ParseLicence("GPL-2.0")
	mit, _ := ParseLicence("MIT")
	f.Fuzz(func(t *testing.T, s string) {
		e, err := Parse(s)
		if err != nil {
			return
		}
		n := e.Normalize()
		if back, err := Parse(n.String()); len(n.String()) <= MaxExpressionLen && (err != nil || back.Normalize().String() != n.String()) {
			t.Fatalf("%q = %q, which reads as %q, %v", s, n, back, err)
		}
		for _, ls := range []Lists{{Deny: []Licence{gpl}}, {Allow: []Licence{mit}}} {
			if a, b := ls.Judge(e, nil).Allowed, ls.Judge(n, nil).Allowed; a != b {
				t.Fatalf("%q allowed %v, normalized %q %v", s, a, n, b)
			}
		}
		keys := func(e Expr) (out []string) {
			for _, l := range e.Licences() {
				out = append(out, l.Key())
			}
			slices.Sort(out)
			return slices.Compact(out)
		}
		if a, b := keys(e), keys(n); !slices.Equal(a, b) {
			t.Fatalf("%q names %q, normalized %q", s, a, b)
		}
	})
}
