package licence

import (
	"slices"
	"strings"
	"testing"
)

func mustLicences(t *testing.T, ss ...string) []Licence {
	t.Helper()
	out := make([]Licence, len(ss))
	for i, s := range ss {
		l, err := ParseLicence(s)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = l
	}
	return out
}

func TestJudge(t *testing.T) {
	permissive := Lists{Allow: mustLicences(t, "MIT", "Apache-2.0", "BSD-3-Clause", "ISC")}
	denyGPL := Lists{Deny: mustLicences(t, "GPL-3.0-only", "AGPL-3.0-only")}
	both := Lists{
		Allow: mustLicences(t, "MIT", "GPL-2.0-only WITH Classpath-exception-2.0", "LicenseRef-acme"),
		Deny:  mustLicences(t, "GPL-2.0-only"),
	}
	plus := Lists{Allow: mustLicences(t, "Apache-2.0+"), Deny: mustLicences(t, "Apache-2.0")}
	for _, tc := range []struct {
		name    string
		lists   Lists
		expr    string
		grants  []string
		allowed bool
		why     []string
	}{
		{"allowed licence", permissive, "MIT", nil, true, []string{"MIT"}},
		{"case-insensitive", permissive, "mit", nil, true, []string{"MIT"}},
		{"not on the allow list", permissive, "GPL-3.0-only", nil, false, []string{"GPL-3.0-only is not allowed"}},
		{"OR: any branch", permissive, "GPL-3.0-only OR MIT", nil, true, []string{"MIT"}},
		{"OR: first allowed branch", permissive, "Apache-2.0 OR MIT", nil, true, []string{"Apache-2.0"}},
		{"OR: no branch", permissive, "GPL-3.0-only OR AGPL-3.0-only", nil, false,
			[]string{"GPL-3.0-only is not allowed", "AGPL-3.0-only is not allowed"}},
		{"AND: all", permissive, "MIT AND ISC", nil, true, []string{"MIT", "ISC"}},
		{"AND: one refused", permissive, "MIT AND GPL-3.0-only", nil, false, []string{"GPL-3.0-only is not allowed"}},
		{"AND of ORs", permissive, "(MIT OR GPL-3.0-only) AND (GPL-2.0-only OR ISC)", nil, true, []string{"MIT", "ISC"}},
		{"OR of ANDs", permissive, "(MIT AND GPL-3.0-only) OR (ISC AND GPL-2.0-only)", nil, false,
			[]string{"GPL-3.0-only is not allowed", "GPL-2.0-only is not allowed"}},
		{"duplicates collapse", permissive, "GPL-3.0-only AND (GPL-3.0-only OR GPL-3.0-only)", nil, false,
			[]string{"GPL-3.0-only is not allowed"}},
		{"deny-only allows the rest", denyGPL, "MIT", nil, true, []string{"MIT"}},
		{"deny-only denies", denyGPL, "GPL-3.0-only", nil, false, []string{"GPL-3.0-only is denied"}},
		{"deprecated GNU identifier", denyGPL, "GPL-3.0", nil, false, []string{"GPL-3.0 is denied"}},
		{"deprecated GNU identifier with +", denyGPL, "GPL-3.0+", nil, false, []string{"GPL-3.0+ is denied"}},
		{"-only with + is -or-later", denyGPL, "GPL-3.0-only+", nil, false, []string{"GPL-3.0-only+ is denied"}},
		{"deny matches any exception", denyGPL, "GPL-3.0-only WITH GCC-exception-3.1", nil, false,
			[]string{"GPL-3.0-only WITH GCC-exception-3.1 is denied"}},
		{"dual licence escapes deny", denyGPL, "GPL-3.0-or-later OR MIT", nil, true, []string{"MIT"}},
		{"WITH entry beats bare deny", both, "GPL-2.0-only WITH Classpath-exception-2.0", nil, true,
			[]string{"GPL-2.0-only WITH Classpath-exception-2.0"}},
		{"deprecated form of the WITH entry", both, "GPL-2.0 WITH classpath-exception-2.0", nil, true,
			[]string{"GPL-2.0 WITH Classpath-exception-2.0"}},
		{"other exception is denied", both, "GPL-2.0-only WITH GCC-exception-2.0", nil, false,
			[]string{"GPL-2.0-only WITH GCC-exception-2.0 is denied"}},
		{"bare is denied", both, "GPL-2.0-only", nil, false, []string{"GPL-2.0-only is denied"}},
		{"LicenseRef", both, "LicenseRef-ACME", nil, true, []string{"LicenseRef-ACME"}},
		{"other LicenseRef", both, "LicenseRef-other", nil, false, []string{"LicenseRef-other is not allowed"}},
		{"allow entry matches the + form", permissive, "Apache-2.0+", nil, true, []string{"Apache-2.0+"}},
		{"+ entry beats bare deny", plus, "Apache-2.0+", nil, true, []string{"Apache-2.0+"}},
		{"+ entry does not match bare", plus, "Apache-2.0", nil, false, []string{"Apache-2.0 is denied"}},
		{"grant beats deny", denyGPL, "GPL-3.0-only", []string{"GPL-3.0-only"}, true, []string{"GPL-3.0-only (by exception)"}},
		{"grant beats the allow list", permissive, "MPL-2.0 AND MIT", []string{"MPL-2.0"}, true, []string{"MPL-2.0 (by exception)", "MIT"}},
		{"grant for another licence", permissive, "MPL-2.0", []string{"EPL-2.0"}, false, []string{"MPL-2.0 is not allowed"}},
		{"empty lists allow", Lists{}, "AGPL-3.0-only", nil, true, []string{"AGPL-3.0-only"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := Parse(tc.expr)
			if err != nil {
				t.Fatal(err)
			}
			j := tc.lists.Judge(e, mustLicences(t, tc.grants...))
			if j.Allowed != tc.allowed || !slices.Equal(j.Why, tc.why) {
				t.Errorf("Judge(%s) = %v %q, want %v %q", tc.expr, j.Allowed, j.Why, tc.allowed, tc.why)
			}
		})
	}
}

// TestDenyCoversGNUVersion checks a deny entry for a GNU licence version,
// in any of its spellings, refuses every form of that version, while an
// allow entry matches only its own form.
func TestDenyCoversGNUVersion(t *testing.T) {
	forms := []string{"GPL-3.0", "GPL-3.0-only", "GPL-3.0+", "GPL-3.0-or-later", "GPL-3.0-only+",
		"GPL-3.0-or-later WITH GCC-exception-3.1", "GPL-3.0-with-GCC-exception"}
	for _, entry := range []string{"GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later", "GPL-3.0+"} {
		ls := Lists{Deny: mustLicences(t, entry)}
		for _, f := range forms {
			e, err := Parse(f)
			if err != nil {
				t.Fatal(err)
			}
			if j := ls.Judge(e, nil); j.Allowed {
				t.Errorf("deny [%s] allows %s", entry, f)
			}
		}
		other, _ := Parse("GPL-2.0-or-later")
		if !ls.Judge(other, nil).Allowed {
			t.Errorf("deny [%s] refuses GPL-2.0-or-later", entry)
		}
	}
	allowOnly := Lists{Allow: mustLicences(t, "GPL-3.0-only")}
	for f, want := range map[string]bool{"GPL-3.0": true, "GPL-3.0-only": true, "GPL-3.0-or-later": false, "GPL-3.0+": false} {
		e, _ := Parse(f)
		if got := allowOnly.Judge(e, nil).Allowed; got != want {
			t.Errorf("allow [GPL-3.0-only] on %s = %v, want %v", f, got, want)
		}
	}
}

// TestDeprecatedWithIdentifiers checks a deprecated identifier with a
// built-in exception is judged as its replacement expression.
func TestDeprecatedWithIdentifiers(t *testing.T) {
	deny := Lists{Deny: mustLicences(t, "GPL-2.0-only")}
	for _, f := range []string{"GPL-2.0-with-classpath-exception", "GPL-2.0-only WITH Classpath-exception-2.0"} {
		e, _ := Parse(f)
		if j := deny.Judge(e, nil); j.Allowed {
			t.Errorf("deny [GPL-2.0-only] allows %s", f)
		}
	}
	allow := Lists{Allow: mustLicences(t, "GPL-2.0-only WITH Classpath-exception-2.0")}
	e, _ := Parse("GPL-2.0-with-classpath-exception")
	if !allow.Judge(e, nil).Allowed {
		t.Error("the WITH entry does not allow GPL-2.0-with-classpath-exception")
	}
	e, _ = Parse("GPL-2.0-with-font-exception")
	if allow.Judge(e, nil).Allowed {
		t.Error("the Classpath WITH entry allows the font exception")
	}
	ecos, _ := Parse("eCos-2.0")
	if (Lists{Deny: mustLicences(t, "GPL-2.0")}).Judge(ecos, nil).Allowed {
		t.Error("deny [GPL-2.0] allows eCos-2.0 (GPL-2.0-or-later WITH eCos-exception-2.0)")
	}
	if k1, k2 := mustLicences(t, "wxWindows")[0].Key(), mustLicences(t, "LGPL-2.0-or-later WITH WxWindows-exception-3.1")[0].Key(); k1 != k2 {
		t.Errorf("wxWindows key %q, replacement %q", k1, k2)
	}
}

// TestDeprecatedWithTable keeps the table complete and correct: every
// deprecated "-with-" identifier in the embedded list is mapped, and every
// replacement names a listed licence and exception.
func TestDeprecatedWithTable(t *testing.T) {
	for _, id := range licenceIDs {
		if strings.Contains(id, "-with-") {
			if _, ok := deprecatedWith[id]; !ok {
				t.Errorf("%s is not in deprecatedWith", id)
			}
		}
	}
	for id, r := range deprecatedWith {
		if got, ok := LookupLicence(id); !ok || got != id {
			t.Errorf("deprecatedWith key %s is not a listed identifier", id)
		}
		if got, ok := LookupLicence(r.ID); !ok || got != r.ID {
			t.Errorf("%s: replacement %s is not a listed licence", id, r.ID)
		}
		if got, ok := LookupException(r.Exception); !ok || got != r.Exception {
			t.Errorf("%s: replacement exception %s is not listed", id, r.Exception)
		}
	}
}

func TestDenyKey(t *testing.T) {
	for _, tc := range []struct{ a, b string }{
		{"GPL-3.0-only", "GPL-3.0-or-later"},
		{"GPL-3.0", "GPL-3.0+"},
		{"GPL-2.0-with-classpath-exception", "GPL-2.0-or-later WITH Classpath-exception-2.0"},
	} {
		if ka, kb := mustLicences(t, tc.a)[0].DenyKey(), mustLicences(t, tc.b)[0].DenyKey(); ka != kb {
			t.Errorf("DenyKey(%s) = %q, DenyKey(%s) = %q; want equal", tc.a, ka, tc.b, kb)
		}
	}
	if mustLicences(t, "Apache-2.0")[0].DenyKey() == mustLicences(t, "Apache-2.0+")[0].DenyKey() {
		t.Error("Apache-2.0 and Apache-2.0+ share a deny key")
	}
}

func TestKey(t *testing.T) {
	for _, tc := range []struct{ a, b string }{
		{"GPL-2.0", "gpl-2.0-only"},
		{"GPL-2.0+", "GPL-2.0-or-later"},
		{"GPL-2.0-only+", "GPL-2.0-or-later"},
		{"Apache-2.0", "apache-2.0"},
		{"GPL-2.0 WITH Classpath-exception-2.0", "GPL-2.0-only WITH classpath-exception-2.0"},
	} {
		if ka, kb := mustLicences(t, tc.a)[0].Key(), mustLicences(t, tc.b)[0].Key(); ka != kb {
			t.Errorf("Key(%s) = %q, Key(%s) = %q; want equal", tc.a, ka, tc.b, kb)
		}
	}
	for _, tc := range []struct{ a, b string }{
		{"Apache-2.0", "Apache-2.0+"},
		{"GPL-2.0-only", "GPL-2.0-or-later"},
		{"GPL-2.0-only", "GPL-2.0-only WITH Classpath-exception-2.0"},
	} {
		if ka, kb := mustLicences(t, tc.a)[0].Key(), mustLicences(t, tc.b)[0].Key(); ka == kb {
			t.Errorf("Key(%s) = Key(%s) = %q; want different", tc.a, tc.b, ka)
		}
	}
}

func TestNormalizedIdentifiersExist(t *testing.T) {
	for id := range gnuDeprecated {
		for _, plus := range []bool{false, true} {
			n, _ := normalize(id, plus)
			if got, ok := LookupLicence(n); !ok || got != n {
				t.Errorf("normalize(%s, %v) = %s, not in the list", id, plus, n)
			}
		}
		if _, ok := LookupLicence(id); !ok {
			t.Errorf("deprecated %s not in the list", id)
		}
	}
	if n, p := normalize("MIT", true); n != "MIT" || !p {
		t.Errorf("normalize(MIT+) = %s %v", n, p)
	}
}

func TestLists(t *testing.T) {
	if ListVersion == "" || !strings.Contains(licencesTxt, ListVersion) {
		t.Errorf("ListVersion %q", ListVersion)
	}
	for _, id := range []string{"MIT", "Apache-2.0", "GPL-2.0-only", "0BSD", "WTFPL", "BlueOak-1.0.0"} {
		if got, ok := LookupLicence(strings.ToUpper(id)); !ok || got != id {
			t.Errorf("LookupLicence(%s) = %q, %v", id, got, ok)
		}
	}
	if got, ok := LookupException("llvm-exception"); !ok || got != "LLVM-exception" {
		t.Errorf("LookupException = %q, %v", got, ok)
	}
	if _, ok := LookupLicence("LLVM-exception"); ok {
		t.Error("an exception is a licence")
	}
}

func TestLoadList(t *testing.T) {
	v, ids, err := loadList("# SPDX License List 9.9 (released x): licence identifiers.\n# more\nMIT\nisc\n")
	if err != nil || v != "9.9" || ids["mit"] != "MIT" || ids["isc"] != "isc" || len(ids) != 2 {
		t.Errorf("loadList = %q %v %v", v, ids, err)
	}
	for _, bad := range []string{
		"MIT\n",
		"# SPDX License List 1\n",
		"# SPDX License List 1\nMIT\n\nISC\n",
		"# SPDX License List 1\nM IT\n",
	} {
		if _, _, err := loadList(bad); err == nil {
			t.Errorf("loadList(%q) accepted", bad)
		}
	}
}
