package api_test

import (
	"maps"
	"net/http"
	"testing"
)

// TestPropertiesContract has answers of the custom property routes, and of
// the listings and the search that show properties, checked against the
// document (e.do does).
func TestPropertiesContract(t *testing.T) {
	e := hostedEnv(t)
	const (
		widget = "/api/v1/hosted/npm-int/packages/@acme%2Fwidget/versions"
		file   = "/api/v1/hosted/files/properties/dist/a.txt"
	)
	type unit struct {
		Repository, Name, Version string
		Properties                map[string]string
	}
	want := map[string]string{"build": "7", "env": "ci"}
	for _, at := range []string{widget + "/1.1.0/properties", file} {
		var got unit
		if r := e.do(t, http.MethodPatch, at, admin(), map[string]any{"build": "7", "env": "ci", "old": nil}); r.StatusCode != http.StatusOK {
			t.Fatalf("PATCH %s = %d %s", at, r.StatusCode, body(r))
		}
		r := e.do(t, http.MethodGet, at, admin(), nil)
		if err := decode(t, r, &got); err != nil || r.StatusCode != http.StatusOK || !maps.Equal(got.Properties, want) {
			t.Errorf("GET %s = %d %s", at, r.StatusCode, body(r))
		}
	}
	var pkg struct {
		Versions []unit
		Files    []unit
	}
	if err := decode(t, e.do(t, http.MethodGet, widget, admin(), nil), &pkg); err != nil {
		t.Fatal(err)
	}
	for _, v := range pkg.Versions {
		if has := len(v.Properties) > 0; has != (v.Version == "1.1.0") {
			t.Errorf("listed version = %+v", v)
		}
	}
	if err := decode(t, e.do(t, http.MethodGet, "/api/v1/hosted/files/files", admin(), nil), &pkg); err != nil || len(pkg.Files) == 0 {
		t.Fatalf("files = %+v, %v", pkg.Files, err)
	}
	for _, q := range []struct {
		query string
		code  int
		paths []string
	}{
		{"property=build%3D7", 200, []string{"dist/a.txt", "@acme/widget/-/widget-1.1.0.tgz"}},
		{"property=build%3D7&property=env%3Dci&format=npm", 200, []string{"@acme/widget/-/widget-1.1.0.tgz"}},
		{"property=build%3D7&property=env%3Dprod", 200, nil},
		{"property=build%3D7&name=a.txt", 200, []string{"dist/a.txt"}},
		{"property=build", 400, nil},
		{"property=a%20b%3Dc", 400, nil},
		{"property=a%3D%0A", 400, nil},
		{"property=a%3D1&property=a%3D2", 400, nil},
		{"property=a%3D1&property=b%3D&property=c%3D&property=d%3D&property=e%3D&property=f%3D", 400, nil},
	} {
		var page struct{ Assets []struct{ Path string } }
		r := e.do(t, http.MethodGet, "/api/v1/search/assets?"+q.query, admin(), nil)
		if err := decode(t, r, &page); err != nil || r.StatusCode != q.code || len(page.Assets) != len(q.paths) {
			t.Errorf("search %s = %d %s", q.query, r.StatusCode, body(r))
			continue
		}
		found := map[string]bool{}
		for _, a := range page.Assets {
			found[a.Path] = true
		}
		for _, p := range q.paths {
			if !found[p] {
				t.Errorf("search %s = %s, without %s", q.query, body(r), p)
			}
		}
	}
	for at, code := range map[string]int{
		widget + "/9.9.9/properties":                                       http.StatusNotFound,
		"/api/v1/hosted/files/packages/dist%2Fa.txt/versions/1/properties": http.StatusBadRequest,
		"/api/v1/hosted/npm-int/properties/x":                              http.StatusBadRequest,
	} {
		for _, m := range []string{http.MethodGet, http.MethodPatch} {
			if r := e.do(t, m, at, admin(), map[string]any{"a": "b"}); r.StatusCode != code {
				t.Errorf("%s %s = %d %s, want %d", m, at, r.StatusCode, body(r), code)
			}
		}
	}
	if r := e.do(t, http.MethodPatch, file, admin(), map[string]any{"a": 1}); r.StatusCode != http.StatusBadRequest {
		t.Errorf("a number = %d %s", r.StatusCode, body(r))
	}
	// A session is no credential of a repository: not even an admin's.
	cookie, csrf := e.signIn(t, "ada", "admins")
	for _, m := range []string{http.MethodGet, http.MethodPatch} {
		if r := e.do(t, m, file, with(nil, "X-CSRF-Token", csrf), map[string]any{"a": "b"}, cookie); r.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s with a session = %d %s", m, r.StatusCode, body(r))
		}
	}
}
