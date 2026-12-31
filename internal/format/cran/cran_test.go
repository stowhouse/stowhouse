package cran

import (
	"bytes"
	"strings"
	"testing"
)

func TestParsePath(t *testing.T) {
	good := map[string]string{
		"src/contrib/PACKAGES":                                 "index src/contrib",
		"src/contrib/PACKAGES.gz":                              "index src/contrib",
		"src/contrib/PACKAGES.rds":                             "rds src/contrib",
		"src/contrib/data.table_1.15-4.tar.gz":                 "file src/contrib data.table 1.15-4 ",
		"src/contrib/Archive/A3/A3_1.0.0.tar.gz":               "archive src/contrib A3 1.0.0 ",
		"bin/windows/contrib/4.4/PACKAGES":                     "index bin/windows/contrib/4.4",
		"bin/windows/contrib/4.4/Rcpp_1.0.12.zip":              "file bin/windows/contrib/4.4 Rcpp 1.0.12 windows-4.4",
		"bin/macosx/contrib/4.2/Rcpp_1.0.12.tgz":               "file bin/macosx/contrib/4.2 Rcpp 1.0.12 macosx-4.2",
		"bin/macosx/big-sur-arm64/contrib/4.4/Rcpp_1.0.12.tgz": "file bin/macosx/big-sur-arm64/contrib/4.4 Rcpp 1.0.12 macosx.big-sur-arm64-4.4",
	}
	kinds := map[kind]string{kindIndex: "index", kindRDS: "rds", kindFile: "file", kindArchive: "archive"}
	for p, want := range good {
		f := parsePath(p)
		got := kinds[f.kind] + " " + f.dir.path
		if f.kind == kindFile || f.kind == kindArchive {
			got += " " + f.name + " " + f.version + " " + f.dir.target
			if f.asked() != p {
				t.Errorf("%s: asked() = %s", p, f.asked())
			}
			if d, ok := dirOfTarget(f.dir.target); !ok || d != f.dir {
				t.Errorf("%s: dirOfTarget(%q) = %+v, %v", p, f.dir.target, d, ok)
			}
		}
		if got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
	for _, p := range []string{
		"", "PACKAGES", "src/PACKAGES", "src/contrib", "src/contrib/", "src/contrib/../contrib/PACKAGES",
		"src/contrib/a_1.0.zip", "src/contrib/a_1.tar.gz", "src/contrib/_1.0.tar.gz", "src/contrib/a.b._1.0.tar.gz",
		"src/contrib/1a_1.0.tar.gz", "src/contrib/a_1.0_2.tar.gz", "src/contrib/a_1.0.tar.gz/x", "src/contrib/a/b_1.0.tar.gz",
		"src/contrib/Archive/a/b_1.0.tar.gz", "src/contrib/Archive/a_1.0.tar.gz", "src/contrib/Archive/a/a_1.0.tar.gz/x",
		"bin/windows/contrib/4/a_1.0.zip", "bin/windows/contrib/4.4/a_1.0.tgz", "bin/windows/contrib/4.4/Archive/a/a_1.0.zip",
		"bin/windows/contrib/../../x/4.4/a_1.0.zip", "bin/linux/contrib/4.4/a_1.0.tgz", "bin/macosx/Big_Sur/contrib/4.4/a_1.0.tgz",
		"bin/macosx/contrib/contrib/4.4/a_1.0.tgz", "bin/macosx/a/b/contrib/4.4/a_1.0.tgz", "src/contrib/a_1.0\n.tar.gz",
		"src/contrib/" + strings.Repeat("a", 200) + "_1.0.tar.gz",
	} {
		if f := parsePath(p); f.kind != kindNone {
			t.Errorf("%q is read as %+v", p, f)
		}
	}
	for _, target := range []string{"linux-4.4", "windows", "windows-4", "macosx.-4.4", "macosx.Big-4.4", "macosx.a.b-4.4", "macosx.contrib-4.4", "windows-4.4-4.4"} {
		if d, ok := dirOfTarget(target); ok {
			t.Errorf("dirOfTarget(%q) = %+v", target, d)
		}
	}
}

func TestLicences(t *testing.T) {
	for in, want := range map[string]string{
		"MIT + file LICENSE":            "MIT",
		"GPL-2":                         "GPL-2.0-only",
		"GPL (>= 2)":                    "GPL-2.0-or-later",
		"GPL(>=3)":                      "GPL-3.0-or-later",
		"GPL-2 | GPL-3":                 "GPL-2.0-only OR GPL-3.0-only",
		"LGPL (>= 2.1)":                 "LGPL-2.1-or-later",
		"Apache License 2.0":            "Apache-2.0",
		"Apache License (== 2.0)":       "",
		"BSD_3_clause + file LICENSE":   "BSD-3-Clause",
		"GPL-2 | file LICENSE":          "",
		"file LICENSE":                  "",
		"Artistic-2.0":                  "Artistic-2.0",
		"AGPL (>= 3)":                   "AGPL-3.0-or-later",
		"GPL (>= 2)\n  | BSD_2_clause":  "GPL-2.0-or-later OR BSD-2-Clause",
		"MIT + file LICENSE | Unknown!": "",
	} {
		got := Licences(in)
		if want == "" {
			want = strings.Join(strings.Fields(in), " ")
		}
		if len(got) != 1 || got[0] != want {
			t.Errorf("Licences(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Licences("  "); got != nil {
		t.Errorf("no licence: %q", got)
	}
}

func TestDCF(t *testing.T) {
	in := "Package: a\r\nVersion: 1.0\nImports: x,\n        y (>= 2),\n\tz\nUnknown: kept out\nMD5sum: 0123456789ABCDEF0123456789abcdef\n\n\n" +
		"Package: b\nVersion: 2.0\nPath: ../../elsewhere\n\n" +
		"Package: c\nVersion: 3.0\nFile: other.tar.gz\n\n" +
		"Package: ../d\nVersion: 1.0\n\n" +
		"Package: e\nVersion: one\n\n" +
		"Package: f\nVersion: 1.0\nMD5sum: zz\n\n" +
		"Package: a\nVersion: 1.1\nLicense: GPL-2\n\n" +
		"Package: g\nVersion: 0.1-2\nLicense: MIT\x1b[31m + file LICENSE\nNeedsCompilation: yes"
	x, err := readIndex([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if x.dropped != 5 || len(x.records) != 2 {
		t.Fatalf("dropped %d, kept %d: %v", x.dropped, len(x.records), x.examples)
	}
	// The later entry of a package is the one that counts.
	if a := x.find("a"); a == nil || a.version != "1.1" || a.md5 != "" || a.licence != "GPL-2" {
		t.Fatalf("a: %+v", a)
	}
	s, err := newServed([]*record{x.find("g"), x.find("a")})
	if err != nil {
		t.Fatal(err)
	}
	want := "Package: a\nVersion: 1.1\nLicense: GPL-2\n\nPackage: g\nVersion: 0.1-2\nLicense: MIT [31m + file LICENSE\nNeedsCompilation: yes\n\n"
	if string(s.plain) != want {
		t.Fatalf("written:\n%q\nwant\n%q", s.plain, want)
	}
	// Continuation lines are written as such, and the checksum in lowercase.
	first, _, _ := strings.Cut(in, "Package: b")
	x, err = readIndex([]byte(first))
	if err != nil {
		t.Fatal(err)
	}
	s, _ = newServed([]*record{x.find("a")})
	want = "Package: a\nVersion: 1.0\nImports: x,\n        y (>= 2),\n        z\nMD5sum: 0123456789abcdef0123456789abcdef\n\n"
	if string(s.plain) != want {
		t.Fatalf("written:\n%q\nwant\n%q", s.plain, want)
	}

	for name, bad := range map[string]string{
		"continuation first": " x\nPackage: a\n",
		"no colon":           "Package: a\nVersion 1.0\n",
		"html":               "<html><body>mirror moved</body></html>\n",
		"bad key":            "Pack age: a\n",
		"huge field":         "Package: a\nImports: x\n" + strings.Repeat(" "+strings.Repeat("y", 1000)+"\n", 300),
		"many fields":        strings.Repeat("K: v\n", maxStanzaFields+1),
	} {
		if _, err := readIndex([]byte(bad)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	if err := parseDCF(bytes.Repeat([]byte("Package: a\n\n"), 4), 3, func(stanza) {}); err == nil {
		t.Error("more entries than the bound are read")
	}
}

// dirOfTarget is the directory of the binaries for target.
func dirOfTarget(target string) (dir, bool) {
	var seg []string
	switch os, rest, _ := strings.Cut(target, "-"); {
	case target == "":
		seg = []string{"src", "contrib"}
	case os == "windows" || os == "macosx":
		seg = []string{"bin", os, "contrib", rest}
	case strings.HasPrefix(os, "macosx."):
		// The platform has '-' in it: the R version is after the last.
		i := strings.LastIndexByte(target, '-')
		seg = []string{"bin", "macosx", target[len("macosx."):i], "contrib", target[i+1:]}
	default:
		return dir{}, false
	}
	d, rest, ok := parseDir(seg)
	return d, ok && len(rest) == 0 && d.target == target
}
