package cargo

import (
	"strings"
	"testing"
)

func TestParsePath(t *testing.T) {
	tests := []struct {
		in   string
		want route
		ok   bool
	}{
		{"/config.json", route{kind: routeConfig}, true},
		{"/1/a", route{kind: routeIndex, name: "a"}, true},
		{"/2/ab", route{kind: routeIndex, name: "ab"}, true},
		{"/3/a/anu", route{kind: routeIndex, name: "anu"}, true},
		{"/it/oa/itoa", route{kind: routeIndex, name: "itoa"}, true},
		{"/cf/g-/cfg-if", route{kind: routeIndex, name: "cfg-if"}, true},
		{"/cf/g_/cfg_aliases", route{kind: routeIndex, name: "cfg_aliases"}, true},
		{"/api/v1/crates/cfg-if/1.0.0/download", route{kind: routeDownload, name: "cfg-if", version: "1.0.0"}, true},
		{"/api/v1/crates/Inflector/0.11.4/download", route{kind: routeDownload, name: "Inflector", version: "0.11.4"}, true},
		{"/api/v1/crates/x/1.0.0-alpha.1+build.5/download", route{kind: routeDownload, name: "x", version: "1.0.0-alpha.1+build.5"}, true},
		// Not canonical index paths.
		{"/in/fl/Inflector", route{}, false},
		{"/IN/FL/inflector", route{}, false},
		{"/3/i/itoa", route{}, false},
		{"/1/ab", route{}, false},
		{"/2/a", route{}, false},
		{"/3/b/anu", route{}, false},
		{"/it/oa/itoa/", route{}, false},
		{"it/oa/itoa", route{}, false},
		{"/it/oa//itoa", route{}, false},
		{"/../oa/itoa", route{}, false},
		{"/it%2Foa/itoa", route{}, false},
		// Not crate names.
		{"/1/1", route{}, false},
		{"/1/_", route{}, false},
		{"/3/-/-ab", route{}, false},
		{"/fo/o./foo.bar", route{}, false},
		{"/" + indexPath(strings.Repeat("a", 65)), route{}, false},
		// Not downloads.
		{"/api/v1/crates/cfg-if/1.0.0", route{}, false},
		{"/api/v1/crates/cfg-if/v1.0.0/download", route{}, false},
		{"/api/v1/crates/cfg-if/1.0/download", route{}, false},
		{"/api/v1/crates/cfg-if/01.0.0/download", route{}, false},
		{"/api/v1/crates/cfg-if/1.0.0/x/download", route{}, false},
		{"/api/v1/crates/cfg.if/1.0.0/download", route{}, false},
		{"/api/v1/crates/cfg-if/1.0.0%2B1/download", route{}, false},
		{"/api/v1/crates//1.0.0/download", route{}, false},
		{"/", route{}, false},
		{"", route{}, false},
		{"/config.json/", route{}, false},
	}
	for _, tt := range tests {
		got, err := parsePath(tt.in)
		if (err == nil) != tt.ok || got != tt.want {
			t.Errorf("parsePath(%q) = %+v, %v; want %+v, ok %v", tt.in, got, err, tt.want, tt.ok)
		}
	}
}

func TestIndexPath(t *testing.T) {
	tests := []struct{ name, path, prefix string }{
		{"a", "1/a", "1"},
		{"ab", "2/ab", "2"},
		{"Abc", "3/a/abc", "3/A"},
		{"Inflector", "in/fl/inflector", "In/fl"},
		{"cfg-if", "cf/g-/cfg-if", "cf/g-"},
	}
	for _, tt := range tests {
		if got := indexPath(tt.name); got != tt.path {
			t.Errorf("indexPath(%q) = %q, want %q", tt.name, got, tt.path)
		}
		if got := prefix(tt.name); got != tt.prefix {
			t.Errorf("prefix(%q) = %q, want %q", tt.name, got, tt.prefix)
		}
	}
}

func TestValidName(t *testing.T) {
	for _, s := range []string{"a", "A", "cfg-if", "cfg_if", "Inflector", "a1", strings.Repeat("x", 64)} {
		if !validName(s) {
			t.Errorf("validName(%q) = false", s)
		}
	}
	for _, s := range []string{"", "1a", "-a", "_a", "a.b", "a/b", "a b", "ä", strings.Repeat("x", 65), "Kelvin"} {
		if validName(s) {
			t.Errorf("validName(%q) = true", s)
		}
	}
}

// FuzzParsePath checks that every accepted path names a valid crate, that
// an index route is its crate's canonical path and that a download route
// round-trips through the dl template.
func FuzzParsePath(f *testing.F) {
	for _, s := range []string{
		"/config.json", "/1/a", "/3/a/anu", "/it/oa/itoa", "/cf/g-/cfg-if",
		"/api/v1/crates/cfg-if/1.0.0/download", "/api/v1/crates/X/1.0.0-rc.1+b/download",
		"/in/fl/Inflector", "/%41/x", "/api/v1/crates/a/1.0/download",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		rt, err := parsePath(s)
		if err != nil {
			return
		}
		switch rt.kind {
		case routeConfig:
			if s != "/config.json" {
				t.Fatalf("config route for %q", s)
			}
		case routeIndex:
			if !validName(rt.name) || "/"+indexPath(rt.name) != s || strings.ToLower(rt.name) != rt.name {
				t.Fatalf("index route %+v for %q", rt, s)
			}
		case routeDownload:
			if !validName(rt.name) || !validVersion(rt.version) {
				t.Fatalf("download route %+v for %q", rt, s)
			}
			e := &entry{name: rt.name, vers: rt.version}
			if got := "/" + expandDL(dlTemplate, e); got != s {
				t.Fatalf("download route %+v for %q expands to %q", rt, s, got)
			}
		}
	})
}
