package goproxy

import (
	"strings"
	"testing"

	"golang.org/x/mod/module"
)

func TestParsePath(t *testing.T) {
	tests := []struct {
		in   string
		want route
		ok   bool
	}{
		{"/" + tomlEsc + "/@v/list", route{kind: routeList, module: toml, escModule: tomlEsc}, true},
		{"/" + tomlEsc + "/@latest", route{kind: routeLatest, module: toml, escModule: tomlEsc}, true},
		{"/github.com/%21burnt%21sushi/toml/@v/list", route{kind: routeList, module: toml, escModule: tomlEsc}, true},
		{"/" + tomlEsc + "/@v/v0.3.1.info", route{kind: routeInfo, module: toml, escModule: tomlEsc, version: "v0.3.1", escVersion: "v0.3.1", canonical: true}, true},
		{"/" + tomlEsc + "/@v/v0.3.1.mod", route{kind: routeMod, module: toml, escModule: tomlEsc, version: "v0.3.1", escVersion: "v0.3.1", canonical: true}, true},
		{"/" + tomlEsc + "/@v/v0.3.1.zip", route{kind: routeZip, module: toml, escModule: tomlEsc, version: "v0.3.1", escVersion: "v0.3.1", canonical: true}, true},
		{"/" + tomlEsc + "/@v/master.info", route{kind: routeInfo, module: toml, escModule: tomlEsc, version: "master", escVersion: "master"}, true},
		{"/" + tomlEsc + "/@v/!h!e!a!d.info", route{kind: routeInfo, module: toml, escModule: tomlEsc, version: "HEAD", escVersion: "!h!e!a!d"}, true},
		{"/golang.org/x/xerrors/@v/" + pseudo + ".zip", route{kind: routeZip, module: xerrors, escModule: xerrors, version: pseudo, escVersion: pseudo, canonical: true}, true},
		{"/github.com/a/b/@v/v2.0.0+incompatible.zip", route{kind: routeZip, module: "github.com/a/b", escModule: "github.com/a/b", version: "v2.0.0+incompatible", escVersion: "v2.0.0+incompatible", canonical: true}, true},
		{"/github.com/a/b/v2/@v/v2.1.0.mod", route{kind: routeMod, module: "github.com/a/b/v2", escModule: "github.com/a/b/v2", version: "v2.1.0", escVersion: "v2.1.0", canonical: true}, true},
		{"/gopkg.in/yaml.v3/@v/v3.0.1.zip", route{kind: routeZip, module: "gopkg.in/yaml.v3", escModule: "gopkg.in/yaml.v3", version: "v3.0.1", escVersion: "v3.0.1", canonical: true}, true},
		{"/sumdb/sum.golang.org/supported", route{kind: routeSumDB, sumdbName: "sum.golang.org", sumdbPath: "/supported"}, true},
		{"/sumdb/sum.golang.org/tile/8/0/001", route{kind: routeSumDB, sumdbName: "sum.golang.org", sumdbPath: "/tile/8/0/001"}, true},

		{"/github.com/BurntSushi/toml/@v/list", route{}, false},
		{"/" + tomlEsc + "/@v/v0.3.1.tgz", route{}, false},
		{"/" + tomlEsc + "/@v/v0.3.zip", route{}, false},
		{"/" + tomlEsc + "/@v/v1.0.0+meta.zip", route{}, false},
		{"/" + tomlEsc + "/@v/v2.0.0.zip", route{}, false},
		{"/github.com/a/b/v2/@v/v1.0.0.zip", route{}, false},
		{"/" + tomlEsc + "/@v/master.zip", route{}, false},
		{"/" + tomlEsc + "/@v/-x.info", route{}, false},
		{"/" + tomlEsc + "/@v/a%2fb.info", route{}, false},
		{"/" + tomlEsc + "/@v/v1.0.0%zz.info", route{}, false},
		{"/github.com/%2541/@v/list", route{}, false},
		{"/" + tomlEsc + "/@v/.info", route{}, false},
		{"/" + tomlEsc + "/@v/" + strings.Repeat("a", maxQueryLen+1) + ".info", route{}, false},
		{"/" + tomlEsc + "/@v/", route{}, false},
		{"/" + tomlEsc, route{}, false},
		{"/@v/list", route{}, false},
		{"/nodot/@v/list", route{}, false},
		{"/github.com/a/../b/@v/list", route{}, false},
		{"/github.com/a//b/@v/list", route{}, false},
		{"/github.com/!!a/@v/list", route{}, false},
		{"github.com/a/b/@v/list", route{}, false},
		{"/sumdb/", route{}, false},
		{"/sumdb/sum.golang.org", route{}, false},
		{"/sumdb/sum.golang.org/", route{}, false},
		{"/", route{}, false},
		{"", route{}, false},
	}
	for _, tt := range tests {
		got, err := parsePath(tt.in)
		if (err == nil) != tt.ok {
			t.Errorf("parsePath(%q) err = %v, want ok %v", tt.in, err, tt.ok)
			continue
		}
		if got != tt.want {
			t.Errorf("parsePath(%q) = %+v, want %+v", tt.in, got, tt.want)
		}
	}
}

// FuzzParsePath checks that every accepted module route names a valid
// module path in its canonical encoding, and a version that is canonical
// for it or (for .info) a plain query, so nothing unchecked reaches
// upstream or policy.
func FuzzParsePath(f *testing.F) {
	for _, s := range []string{
		"/" + tomlEsc + "/@v/list", "/" + tomlEsc + "/@latest", "/" + tomlEsc + "/@v/v0.3.1.zip",
		"/" + tomlEsc + "/@v/!h!e!a!d.info", "/golang.org/x/xerrors/@v/" + pseudo + ".mod",
		"/github.com/a/b/@v/v2.0.0+incompatible.zip", "/sumdb/sum.golang.org/lookup/x.com/y@v1.0.0",
		"/github.com/a/../b/@v/list", "/%41/@v/list",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		rt, err := parsePath(s)
		if err != nil {
			return
		}
		if rt.kind == routeSumDB {
			if rt.sumdbName == "" || strings.Contains(rt.sumdbName, "/") || !strings.HasPrefix(rt.sumdbPath, "/") {
				t.Fatalf("sumdb route %+v from %q", rt, s)
			}
			return
		}
		if err := module.CheckPath(rt.module); err != nil {
			t.Fatalf("module %q from %q: %v", rt.module, s, err)
		}
		if esc, _ := module.EscapePath(rt.module); esc != rt.escModule {
			t.Fatalf("escaped module %q, want %q", rt.escModule, esc)
		}
		switch rt.kind {
		case routeList, routeLatest:
			if rt.version != "" {
				t.Fatalf("version on %+v", rt)
			}
		case routeMod, routeZip:
			if !rt.canonical || module.Check(rt.module, rt.version) != nil || module.CanonicalVersion(rt.version) != rt.version {
				t.Fatalf("non-canonical artifact version %+v from %q", rt, s)
			}
		case routeInfo:
			if !rt.canonical && !isQuery(rt.version) {
				t.Fatalf("query %q accepted from %q", rt.version, s)
			}
		}
		if rt.version != "" {
			if ev, _ := module.EscapeVersion(rt.version); ev != rt.escVersion {
				t.Fatalf("escaped version %q, want %q", rt.escVersion, ev)
			}
		}
	})
}
