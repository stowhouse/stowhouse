package npm

import (
	"net/url"
	"testing"

	"github.com/stowhouse/stowhouse/internal/coord"
)

func TestParsePath(t *testing.T) {
	for _, tc := range []struct {
		path string
		want route
		ok   bool
	}{
		{"/is-number", route{kind: routePackument, name: "is-number"}, true},
		{"/@types%2fnode", route{kind: routePackument, name: "@types/node"}, true},
		{"/@types%2Fnode", route{kind: routePackument, name: "@types/node"}, true},
		{"/@types/node", route{kind: routePackument, name: "@types/node"}, true},
		{"/JSONStream", route{kind: routePackument, name: "JSONStream"}, true},
		{"/is-number/-/is-number-7.0.0.tgz", route{kind: routeTarball, name: "is-number", file: "is-number-7.0.0.tgz"}, true},
		{"/@types/node/-/node-22.0.0.tgz", route{kind: routeTarball, name: "@types/node", file: "node-22.0.0.tgz"}, true},
		{"/@types%2fnode/-/node-22.0.0.tgz", route{kind: routeTarball, name: "@types/node", file: "node-22.0.0.tgz"}, true},
		{"/-/ping", route{kind: routePing}, true},
		{"/-/npm/v1/keys", route{kind: routeKeys}, true},
		{"/-/npm/v1/keys/x", route{}, false},
		{"/-/npm/v1", route{}, false},
		{"", route{}, false},
		{"/", route{}, false},
		{"/-/whoami", route{}, false},
		{"/@types", route{}, false},
		{"/@/x", route{}, false},
		{"/%2e%2e", route{}, false},
		{"/.hidden", route{}, false},
		{"/a%2fb", route{}, false},
		{"/a b", route{}, false},
		{"/a%20b", route{}, false},
		{"/is-number/7.0.0", route{}, false},
		{"/is-number/-/x.tar", route{}, false},
		{"/is-number/-/a%2fb.tgz", route{}, false},
		{"/is-number/-/", route{}, false},
		{"/%zz", route{}, false},
	} {
		got, err := parsePath(tc.path)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("parsePath(%q) = %+v, %v; want %+v ok=%v", tc.path, got, err, tc.want, tc.ok)
		}
	}
}

func TestTarballFileRoundTrip(t *testing.T) {
	for _, tc := range []struct{ name, version string }{
		{"is-number", "7.0.0"},
		{"@types/node", "22.0.0-rc.1+build.5"},
		{"a-b", "1.0.0"},
	} {
		f := tarballFile(tc.name, tc.version)
		v, ok := versionFromFile(tc.name, f)
		if !ok || v != tc.version {
			t.Errorf("%s %s: file %q gave %q %v", tc.name, tc.version, f, v, ok)
		}
	}
	if _, ok := versionFromFile("a", "a-.tgz"); ok {
		t.Error("empty version accepted")
	}
	if got := escapedName("@types/node"); got != "@types%2fnode" {
		t.Errorf("escapedName %q", got)
	}
	if got := namePath("@types/node"); got != "@types/node" {
		t.Errorf("namePath %q", got)
	}
}

// FuzzParsePath checks that every accepted path yields a name that is valid
// coordinates and survives the URL forms stowhouse writes, and that tarball
// file names are single path segments.
func FuzzParsePath(f *testing.F) {
	for _, s := range []string{"/is-number", "/@types%2fnode", "/@a/b/-/b-1.0.0.tgz", "/-/ping", "/%2e", "/@x%2F/y"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		rt, err := parsePath(p)
		if err != nil || rt.kind == routePing {
			return
		}
		if err := (coord.Coordinates{Ecosystem: "npm", Name: rt.name}).Validate(); err != nil {
			t.Fatalf("parsePath(%q) name %q: %v", p, rt.name, err)
		}
		for _, form := range []string{"/" + escapedName(rt.name), "/" + namePath(rt.name)} {
			again, err := parsePath(form)
			if err != nil || again.name != rt.name {
				t.Fatalf("name %q via %q: %+v %v", rt.name, form, again, err)
			}
		}
		if rt.kind == routeTarball {
			if u, err := url.PathUnescape(url.PathEscape(rt.file)); err != nil || u != rt.file {
				t.Fatalf("file %q does not round-trip", rt.file)
			}
		}
	})
}
