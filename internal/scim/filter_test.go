package scim

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseFilter(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`userName eq "bjensen"`, `userName eq "bjensen"`},
		{`userName Eq "bjensen"`, `userName eq "bjensen"`},
		{`  userName   eq   "a b"  `, `userName eq "a b"`},
		{`name.familyName co "O'Malley"`, `name.familyName co "O'Malley"`},
		{`userName eq "say \"hi\" \\ \u00e9"`, `userName eq "say \"hi\" \\ é"`},
		{`title pr`, `title pr`},
		{`meta.lastModified gt "2011-05-13T04:42:34Z"`, `meta.lastModified gt "2011-05-13T04:42:34Z"`},
		{`active eq true`, `active eq true`},
		{`active eq False`, `active eq false`},
		{`x eq null`, `x eq null`},
		{`n ge 12.5e3`, `n ge 12.5e3`},
		{`n lt -1`, `n lt -1`},
		{`title pr and userType eq "Employee"`, `(title pr and userType eq "Employee")`},
		{`a pr or b pr and c pr`, `(a pr or (b pr and c pr))`},
		{`a pr and b pr or c pr`, `((a pr and b pr) or c pr)`},
		{`(a pr or b pr) and c pr`, `((a pr or b pr) and c pr)`},
		{`not (a pr)`, `not (a pr)`},
		{`NOT(a pr)`, `not (a pr)`},
		{`notes eq "x"`, `notes eq "x"`},
		{`order pr`, `order pr`},
		{`andy pr and orson pr`, `(andy pr and orson pr)`},
		{`emails[type eq "work" and value co "@example.com"]`, `emails[(type eq "work" and value co "@example.com")]`},
		{`userType eq "Employee" and (emails co "example.com" or emails.value co "example.org")`,
			`(userType eq "Employee" and (emails co "example.com" or emails.value co "example.org"))`},
		{`urn:ietf:params:scim:schemas:core:2.0:User:userName sw "J"`, `urn:ietf:params:scim:schemas:core:2.0:User:userName sw "J"`},
		{`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager.displayName pr`,
			`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager.displayName pr`},
		{`members[value eq "42"]`, `members[value eq "42"]`},
		{`members.value eq "42"`, `members.value eq "42"`},
		{`$ref eq "x"`, `$ref eq "x"`},
	} {
		f, err := ParseFilter(tc.in)
		if err != nil {
			t.Errorf("ParseFilter(%q): %v", tc.in, err)
			continue
		}
		if got := f.String(); got != tc.want {
			t.Errorf("ParseFilter(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestParseFilterRefuses(t *testing.T) {
	deep := strings.Repeat("(", maxFilterDepth+2) + "a pr" + strings.Repeat(")", maxFilterDepth+2)
	for _, in := range []string{
		"", "   ", "userName", "userName eq", "userName eq bjensen", `userName eq "x`, `userName eq "x" and`, `userName xx "x"`,
		`userName eq "x" garbage`, `(userName eq "x"`, `userName eq "x")`, `not userName eq "x"`, `userName eq 'x'`,
		`userName eq"x"`, `userName pr"x"`, `1name pr`, `.name pr`, `name. pr`, `name..x pr`, `a.b.c pr`, `emails[type eq "work"`,
		`emails[]`, `emails[type]`, `emails[a[b pr]]`, `emails.value[type pr]`, `emails[type pr].value pr`, `urn: pr`, `urn:x pr`,
		`userName eq "\x"`, "userName eq \"a\x00\"", "userName eq \"\xff\"", `a pr andb pr`, `a pr or`, `or a pr`, `a eq 01`, `a eq +1`,
		`a eq 1 2`, "a\tpr", `a pr and (b pr or)`, deep, strings.Repeat("a", maxFilterLength) + " pr",
	} {
		if f, err := ParseFilter(in); err == nil {
			t.Errorf("ParseFilter(%q) = %s, want an error", shorten(in), f)
		} else if !errors.Is(err, errFilter) {
			t.Errorf("ParseFilter(%q): %v does not wrap errFilter", shorten(in), err)
		}
	}
}

func TestParsePath(t *testing.T) {
	for _, tc := range []struct {
		in, attr, filter, sub string
	}{
		{"userName", "userName", "", ""},
		{"name.givenName", "name.givenName", "", ""},
		{"members", "members", "", ""},
		{`members[value eq "7"]`, "members", `value eq "7"`, ""},
		{`emails[type eq "work"].value`, "emails", `type eq "work"`, "value"},
		{`emails[type eq "work" and primary eq true].value`, "emails", `(type eq "work" and primary eq true)`, "value"},
		{`addresses[type eq "work"].streetAddress`, "addresses", `type eq "work"`, "streetAddress"},
		{"urn:ietf:params:scim:schemas:core:2.0:User:name.familyName", "urn:ietf:params:scim:schemas:core:2.0:User:name.familyName", "", ""},
		{"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department", "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department", "", ""},
	} {
		p, err := ParsePath(tc.in)
		if err != nil {
			t.Errorf("ParsePath(%q): %v", tc.in, err)
			continue
		}
		filter := ""
		if p.Filter != nil {
			filter = p.Filter.String()
		}
		if p.Attr.String() != tc.attr || filter != tc.filter || p.Sub != tc.sub {
			t.Errorf("ParsePath(%q) = %s [%s] %s", tc.in, p.Attr, filter, p.Sub)
		}
	}
	for _, in := range []string{"", "a b", "a[", "a[b pr", "a[b pr]c", "a[b pr].", "a[b pr].c.d", "a.b[c pr]", `a eq "b"`, "a[b pr][c pr]", "[a pr]", "a/b"} {
		if p, err := ParsePath(in); err == nil {
			t.Errorf("ParsePath(%q) = %+v, want an error", in, p)
		}
	}
}

func TestEqualities(t *testing.T) {
	for in, want := range map[string]string{
		`userName eq "a"`:                             `userName eq "a"`,
		`userName eq "a" and externalId eq "b"`:       `userName eq "a";externalId eq "b"`,
		`members[value eq "3"]`:                       `members.value eq "3"`,
		`displayName eq "g" and members.value eq "3"`: `displayName eq "g";members.value eq "3"`,
		`userName ne "a"`:                             "",
		`userName eq "a" or externalId eq "b"`:        "",
		`not (userName eq "a")`:                       "",
		`userName pr`:                                 "",
		`members[value eq "3" and type eq "User"]`:    "",
		`userName eq "a" and title sw "b"`:            "",
	} {
		f, err := ParseFilter(in)
		if err != nil {
			t.Fatal(err)
		}
		eqs, ok := equalities(f)
		var parts []string
		for _, e := range eqs {
			parts = append(parts, e.String())
		}
		got := strings.Join(parts, ";")
		if !ok {
			got = ""
		}
		if got != want {
			t.Errorf("equalities(%s) = %q, want %q", in, got, want)
		}
	}
}

func TestMatches(t *testing.T) {
	var work, home any
	_ = json.Unmarshal([]byte(`{"type":"work","value":"A@example.com","primary":true}`), &work)
	_ = json.Unmarshal([]byte(`{"Type":"home","value":"b@example.org"}`), &home)
	for _, tc := range []struct {
		filter string
		v      any
		want   bool
	}{
		{`type eq "work"`, work, true},
		{`type eq "WORK"`, work, true},
		{`type eq "work"`, home, false},
		{`type eq "home"`, home, true},
		{`type ne "work"`, home, true},
		{`value co "example"`, work, true},
		{`value sw "a@"`, work, true},
		{`value ew ".org"`, work, false},
		{`primary eq true`, work, true},
		{`primary eq "True"`, work, true},
		{`primary eq true`, home, false},
		{`primary pr`, home, false},
		{`type eq "work" and primary eq true`, work, true},
		{`type eq "home" or primary eq true`, work, true},
		{`not (type eq "home")`, work, true},
		{`value eq "7"`, "7", true},
		{`value eq "8"`, "7", false},
		{`display eq "7"`, "7", false},
	} {
		f, err := ParseFilter(tc.filter)
		if err != nil {
			t.Fatal(err)
		}
		if got := matches(f, tc.v); got != tc.want {
			t.Errorf("matches(%s, %v) = %v", tc.filter, tc.v, got)
		}
	}
}

// FuzzParseFilter checks that no input makes the parser panic or run
// away, and that what it accepts is written back as a filter it reads as
// the same one.
func FuzzParseFilter(f *testing.F) {
	for _, s := range []string{
		`userName eq "bjensen"`, `name.familyName co "O'Malley"`, `title pr and userType eq "Employee"`,
		`emails[type eq "work" and value co "@example.com"] or ims[type eq "xmpp"]`, `not (a pr) and (b gt 1 or c le -2.5e3)`,
		`urn:ietf:params:scim:schemas:core:2.0:User:userName sw "J"`, `members[value eq "42"]`, `a eq "\u00e9\\\""`, `((((a pr))))`,
		`x eq null`, `x eq true`, "", "(", `a[`, `a eq "`, "not (", `a.b.c`, `urn:`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		flt, err := ParseFilter(s)
		if p, perr := ParsePath(s); perr == nil && p.Attr.Name == "" {
			t.Fatalf("ParsePath(%q) accepted a path without an attribute", s)
		}
		if err != nil {
			if flt != nil || !errors.Is(err, errFilter) {
				t.Fatalf("ParseFilter(%q) = %v, %v", s, flt, err)
			}
			return
		}
		out := flt.String()
		again, err := ParseFilter(out)
		if err != nil {
			// Written back, a filter can be longer or one level deeper
			// than the limits allow; nothing else may refuse it.
			if len(out) > maxFilterLength || strings.Contains(err.Error(), "nested deeper") {
				return
			}
			t.Fatalf("ParseFilter(%q) = %s, which does not parse: %v", s, out, err)
		}
		if again.String() != out {
			t.Fatalf("ParseFilter(%q) = %s, read back as %s", s, out, again)
		}
	})
}

// TestMatchesOrderAndAbsence: the comparisons TestMatches leaves out. Only
// strings have an order; what a value lacks equals nothing.
func TestMatchesOrderAndAbsence(t *testing.T) {
	var v any
	_ = json.Unmarshal([]byte(`{"value":"m@example.com","display":"","primary":false,"ref":null}`), &v)
	for _, tc := range []struct {
		filter string
		want   bool
	}{
		{`value gt "a"`, true},
		{`value gt "M@EXAMPLE.COM"`, false},
		{`value ge "M@EXAMPLE.COM"`, true},
		{`value lt "z"`, true},
		{`value lt "m@example.com"`, false},
		{`value le "m@example.com"`, true},
		{`value le "a"`, false},
		{`value co "@EXAMPLE."`, true},
		{`value ew ".COM"`, true},
		{`value sw "example"`, false},
		{`value ne "M@example.com"`, false},

		// A boolean has no order and no parts, also written as a string.
		{`primary eq false`, true},
		{`primary eq "false"`, true},
		{`primary ne true`, true},
		{`primary ne false`, false},
		{`primary gt true`, false},
		{`primary lt true`, false},
		{`primary eq null`, false},
		// A string is not the boolean it spells.
		{`value eq true`, false},
		{`value ne true`, true},
		{`value gt 1`, false},

		// Present is more than there: not null and not empty.
		{`value pr`, true},
		{`primary pr`, true},
		{`display pr`, false},
		{`ref pr`, false},
		{`missing pr`, false},
		{`ref eq null`, true},
		{`ref ne null`, false},

		// An attribute the value lacks equals nothing, null included.
		{`missing eq "x"`, false},
		{`missing eq null`, false},
		{`missing ne "x"`, true},
		{`missing co ""`, false},
		{`not (missing eq "x")`, true},
		{`missing eq "x" or value pr`, true},
		{`missing ne "x" and display pr`, false},
		// Names compare without case.
		{`VALUE eq "m@example.com"`, true},
		{`Primary eq false`, true},
	} {
		f, err := ParseFilter(tc.filter)
		if err != nil {
			t.Fatalf("%s: %v", tc.filter, err)
		}
		if got := matches(f, v); got != tc.want {
			t.Errorf("matches(%s) = %t, want %t", tc.filter, got, tc.want)
		}
	}
}

// TestFilterErrorShortensWhatItQuotes: a filter is a stranger's text, and an
// error that quotes it does so in a few bytes of valid UTF-8.
func TestFilterErrorShortensWhatItQuotes(t *testing.T) {
	for _, tok := range []string{strings.Repeat("x", 500), strings.Repeat("é", 300), strings.Repeat("x", 19) + "日本語" + strings.Repeat("y", 100), "short"} {
		_, err := ParseFilter("userName eq " + tok)
		if !errors.Is(err, errFilter) {
			t.Fatalf("ParseFilter(userName eq %.10s...) = %v, want errFilter", tok, err)
		}
		msg := err.Error()
		// %q writes half a character as an escape such as \xe6.
		if len(msg) > 200 || !utf8.ValidString(msg) || strings.Contains(msg, "\ufffd") || strings.Contains(msg, `\x`) {
			t.Errorf("error of %d bytes for a token of %d: %q", len(msg), len(tok), msg)
		}
		if len(tok) <= 20 && !strings.Contains(msg, tok) {
			t.Errorf("error %q does not name the token %q", msg, tok)
		}
	}
}
