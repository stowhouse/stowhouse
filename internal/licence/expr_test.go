package licence

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{"MIT", "MIT"},
		{"mit", "MIT"},
		{"  Apache-2.0\t", "Apache-2.0"},
		{"GPL-2.0+", "GPL-2.0+"},
		{"gpl-2.0-or-later", "GPL-2.0-or-later"},
		{"Apache-2.0+", "Apache-2.0+"},
		{"MIT OR Apache-2.0", "MIT OR Apache-2.0"},
		{"MIT AND Apache-2.0", "MIT AND Apache-2.0"},
		{"(MIT OR Apache-2.0)", "MIT OR Apache-2.0"},
		{"MIT OR Apache-2.0 AND BSD-3-Clause", "MIT OR Apache-2.0 AND BSD-3-Clause"},
		{"(MIT OR Apache-2.0) AND BSD-3-Clause", "(MIT OR Apache-2.0) AND BSD-3-Clause"},
		{"MIT AND (Apache-2.0 AND ISC)", "MIT AND Apache-2.0 AND ISC"},
		{"((MIT))", "MIT"},
		{"GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-only WITH Classpath-exception-2.0"},
		{"gpl-2.0-only with-ignored", ""},
		{"Apache-2.0 WITH llvm-exception OR MIT", "Apache-2.0 WITH LLVM-exception OR MIT"},
		{"LicenseRef-acme-1.0", "LicenseRef-acme-1.0"},
		{"licenseref-Acme", "LicenseRef-Acme"},
		{"DocumentRef-spdx-tool-1.2:LicenseRef-MIT-Style-2", "DocumentRef-spdx-tool-1.2:LicenseRef-MIT-Style-2"},
		{"documentref-x:licenseref-y", "DocumentRef-x:LicenseRef-y"},
		{"MIT WITH AdditionRef-foo", "MIT WITH AdditionRef-foo"},
		{"MIT WITH DocumentRef-d:AdditionRef-foo", "MIT WITH DocumentRef-d:AdditionRef-foo"},
		{"(MIT)AND(ISC)", "MIT AND ISC"},
		{"MIT\nOR\r\nISC", "MIT OR ISC"},
	} {
		e, err := Parse(tc.in)
		if tc.want == "" {
			if err == nil {
				t.Errorf("Parse(%q) = %s, want an error", tc.in, e)
			}
			continue
		}
		if err != nil {
			t.Errorf("Parse(%q): %v", tc.in, err)
			continue
		}
		if got := e.String(); got != tc.want {
			t.Errorf("Parse(%q) = %q, want %q", tc.in, got, tc.want)
		}
		// The canonical form parses to the same tree.
		again, err := Parse(e.String())
		if err != nil || again.String() != e.String() {
			t.Errorf("Parse(%q) round trip: %v, %v", e.String(), again, err)
		}
	}
}

func TestParseStructure(t *testing.T) {
	e, err := Parse("MIT OR Apache-2.0 AND GPL-2.0+ WITH Classpath-exception-2.0")
	if err != nil {
		t.Fatal(err)
	}
	if e.Op != OpOr || len(e.Args) != 2 || e.Args[0].Op != OpLicence || e.Args[1].Op != OpAnd {
		t.Fatalf("precedence: %+v", e)
	}
	gpl := e.Args[1].Args[1].Licence
	if gpl.ID != "GPL-2.0" || !gpl.Plus || gpl.Exception != "Classpath-exception-2.0" {
		t.Errorf("WITH binds tightest: %+v", gpl)
	}
	var ids []string
	for _, l := range e.Licences() {
		ids = append(ids, l.ID)
	}
	if !slices.Equal(ids, []string{"MIT", "Apache-2.0", "GPL-2.0"}) {
		t.Errorf("Licences = %v", ids)
	}
	ref, _ := Parse("LicenseRef-x")
	if !ref.Licence.IsRef() || e.Args[0].Licence.IsRef() {
		t.Error("IsRef")
	}
}

func TestParseErrors(t *testing.T) {
	for _, tc := range []struct {
		in, msg string
	}{
		{"", "empty"},
		{"   ", "empty"},
		{"NOT-A-LICENCE", `"NOT-A-LICENCE" is not an SPDX License List ` + ListVersion + " identifier"},
		{"MIT or Apache-2.0", "unexpected \"or\""},
		{"mit and isc", "unexpected \"and\""},
		{"and", `"and": operators are upper case`},
		{"MIT OR", "expected a licence identifier, got end of expression"},
		{"OR MIT", "expected a licence identifier, got operator OR at offset 0"},
		{"MIT ISC", `unexpected "ISC" at offset 4`},
		{"(MIT", `expected ")", got end of expression`},
		{"MIT)", `unexpected ")" at offset 3`},
		{"()", `expected a licence identifier, got ")"`},
		{"MIT WITH", "expected a licence exception identifier after WITH, got end of expression"},
		{"MIT WITH (x)", "expected a licence exception identifier after WITH"},
		{"MIT WITH Nope-exception", `"Nope-exception" is not an SPDX License List`},
		{"MIT WITH ISC", `"ISC" is a licence, not a licence exception`},
		{"MIT WITH Classpath-exception-2.0 WITH LLVM-exception", "unexpected operator WITH"},
		{"(MIT) WITH LLVM-exception", "unexpected operator WITH"},
		{"MIT+ +", `unexpected "+" at offset 5`},
		{"GPL-2.0++", `"GPL-2.0++": "+" may only end`},
		{"+", `"+": "+" may only end`},
		{"LicenseRef-", "a LicenseRef- needs an id"},
		{"LicenseRef-a+", "a LicenseRef- needs an id"},
		{"LicenseRef-a_b", "unexpected character '_'"},
		{"x:LicenseRef-a", "only a DocumentRef-<id> may qualify"},
		{"DocumentRef-:LicenseRef-a", "only a DocumentRef-<id> may qualify"},
		{"DocumentRef-d:MIT", "a DocumentRef- here must be followed by a LicenseRef-"},
		{"MIT WITH DocumentRef-d:LLVM-exception", "a DocumentRef- here must be followed by a AdditionRef-"},
		{"MIT:ISC", `only a DocumentRef- may be followed by ":"`},
		{"MIT/ISC", "unexpected character '/'"},
		{"MIT, ISC", "unexpected character ','"},
		{"MIT OR é", "unexpected character"},
		{strings.Repeat("(", MaxDepth+1) + "MIT" + strings.Repeat(")", MaxDepth+1), "nested deeper"},
		{strings.Repeat("MIT OR ", MaxExpressionLen), "longer than"},
	} {
		_, err := Parse(tc.in)
		if err == nil || !errors.Is(err, ErrSyntax) || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("Parse(%q) = %v, want ErrSyntax containing %q", tc.in, err, tc.msg)
		}
	}
	// Nesting up to the limit is fine.
	if _, err := Parse(strings.Repeat("(", MaxDepth) + "MIT" + strings.Repeat(")", MaxDepth)); err != nil {
		t.Errorf("nesting at the limit: %v", err)
	}
}

func TestParseLicence(t *testing.T) {
	l, err := ParseLicence("gpl-2.0-only with classpath-exception-2.0")
	if err == nil {
		t.Errorf("lower-case with: %+v", l)
	}
	l, err = ParseLicence("gpl-2.0-only WITH classpath-exception-2.0")
	if err != nil || l.String() != "GPL-2.0-only WITH Classpath-exception-2.0" {
		t.Errorf("ParseLicence = %v, %v", l, err)
	}
	if _, err := ParseLicence("MIT OR ISC"); err == nil || !strings.Contains(err.Error(), "compound expression") {
		t.Errorf("compound: %v", err)
	}
	if _, err := ParseLicence("nope"); !errors.Is(err, ErrSyntax) {
		t.Errorf("invalid: %v", err)
	}
}

func TestTokenString(t *testing.T) {
	for tok, want := range map[token]string{
		{kind: tokEnd}:               "end of expression",
		{kind: tokOpen, text: "("}:   `"("`,
		{kind: tokAnd, text: "AND"}:  "operator AND",
		{kind: tokWord, text: "MIT"}: `"MIT"`,
	} {
		if got := tok.String(); got != want {
			t.Errorf("%+v.String() = %q, want %q", tok, got, want)
		}
	}
}

// FuzzParse checks that Parse never panics, that whatever it accepts has a
// canonical form that parses back to itself, and that the canonical form
// only names identifiers from the embedded lists or references.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"MIT", "MIT OR Apache-2.0", "(MIT AND ISC) OR GPL-2.0+",
		"GPL-2.0-only WITH Classpath-exception-2.0", "LicenseRef-x",
		"DocumentRef-a:LicenseRef-b", "MIT WITH AdditionRef-x", "((((MIT))))",
		"mit or isc", "MIT AND", ")(", "GPL-2.0++",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		e, err := Parse(s)
		if err != nil {
			if !errors.Is(err, ErrSyntax) {
				t.Fatalf("Parse(%q) error does not wrap ErrSyntax: %v", s, err)
			}
			return
		}
		c := e.String()
		again, err := Parse(c)
		if err != nil {
			t.Fatalf("canonical form %q of %q does not parse: %v", c, s, err)
		}
		if again.String() != c {
			t.Fatalf("canonical form not stable: %q -> %q", c, again.String())
		}
		for _, l := range e.Licences() {
			if !l.IsRef() {
				if id, ok := LookupLicence(l.ID); !ok || id != l.ID {
					t.Fatalf("%q names %q, not a listed identifier", s, l.ID)
				}
			}
		}
	})
}
