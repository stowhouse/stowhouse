package coord

import (
	"errors"
	"testing"
)

func TestParseValid(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want Coordinates
	}{
		{"npm:left-pad@1.3.0", Coordinates{"npm", "left-pad", "1.3.0"}},
		{"npm:@types/node@22.0.0", Coordinates{"npm", "@types/node", "22.0.0"}},
		{"npm:@types/node", Coordinates{"npm", "@types/node", ""}},
		{"pypi:requests", Coordinates{"pypi", "requests", ""}},
		{"pypi:Requests@2.32.3", Coordinates{"pypi", "Requests", "2.32.3"}},
		{"go:golang.org/x/net@v0.30.0", Coordinates{"go", "golang.org/x/net", "v0.30.0"}},
		{"cargo:serde@1.0.210", Coordinates{"cargo", "serde", "1.0.210"}},
		{"oci:library/alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1",
			Coordinates{"oci", "library/alpine", "sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1"}},
		{"maven2:org.apache.commons:commons-lang3@3.17.0", Coordinates{"maven2", "org.apache.commons:commons-lang3", "3.17.0"}},
		{"pypi:naïve@1", Coordinates{"pypi", "naïve", "1"}},
	} {
		got, err := Parse(tc.in)
		if err != nil {
			t.Errorf("Parse(%q): %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("Parse(%q) = %+v, want %+v", tc.in, got, tc.want)
		}
		if s := got.String(); s != tc.in {
			t.Errorf("Parse(%q).String() = %q, want the input back", tc.in, s)
		}
	}
}

func TestParseInvalid(t *testing.T) {
	for _, in := range []string{
		"",
		"npm",
		":left-pad",
		"NPM:left-pad",
		"9pm:left-pad",
		"np-m:left-pad",
		"npm:",
		"npm:@",
		"npm:left-pad@",
		"npm:left pad",
		"npm:left-pad@1 .0",
		"npm:left\tpad",
		"npm:left-pad\n",
		"npm:a@b@c",
		"npm:left-pad@\x7f",
		"npm:\xff",
	} {
		c, err := Parse(in)
		if err == nil {
			t.Errorf("Parse(%q) = %+v, want an error", in, c)
			continue
		}
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%q) error %v does not wrap ErrInvalid", in, err)
		}
	}
}

func TestValidateDirectConstruction(t *testing.T) {
	// A handler that builds Coordinates by hand can produce a value Parse
	// never would; Validate must catch it so String/Parse stay inverse.
	bad := Coordinates{Ecosystem: "npm", Name: "a@b"}
	if err := bad.Validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Validate(%+v) = %v, want ErrInvalid", bad, err)
	}
	if _, err := Parse(bad.String()); err != nil {
		t.Fatalf("Parse(%q) should succeed, got %v", bad.String(), err)
	}
	if c, _ := Parse(bad.String()); c == bad {
		t.Fatalf("Parse(%q) reproduced an invalid value; Validate and Parse disagree", bad.String())
	}
}

// FuzzParse checks the contract Parse promises: anything it accepts is valid,
// canonical, and round-trips exactly through String.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"npm:left-pad@1.3.0",
		"npm:@types/node@22.0.0",
		"pypi:requests",
		"go:golang.org/x/net@v0.30.0",
		"cargo:serde@1.0.210",
		"oci:library/alpine@sha256:abc",
		"npm:a@b@c",
		"npm:",
		"",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		c, err := Parse(s)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Parse(%q) error %v does not wrap ErrInvalid", s, err)
			}
			return
		}
		if err := c.Validate(); err != nil {
			t.Fatalf("Parse(%q) accepted a value Validate rejects: %v", s, err)
		}
		out := c.String()
		if out != s {
			t.Fatalf("Parse(%q).String() = %q; Parse must not normalise", s, out)
		}
		again, err := Parse(out)
		if err != nil {
			t.Fatalf("Parse(%q) ok but Parse(String()) failed: %v", s, err)
		}
		if again != c {
			t.Fatalf("round trip changed %+v to %+v", c, again)
		}
	})
}
