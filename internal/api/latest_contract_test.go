package api_test

import (
	"net/http"
	"testing"
)

// TestLatestVersionContract has answers of the latest version routes
// checked against the document (e.do does).
func TestLatestVersionContract(t *testing.T) {
	e := hostedEnv(t)
	// Not expect: these answers may be kept and revalidated.
	status := func(what string, r *reply, want int) {
		t.Helper()
		if r.StatusCode != want {
			t.Errorf("%s = %d %s, want %d", what, r.StatusCode, body(r), want)
		}
	}
	const widget = "/api/v1/hosted/npm-int/packages/@acme%2Fwidget/latest"
	var v struct {
		Version, Deprecated string
		Files               []struct{ Path, SHA256 string }
	}
	r := e.do(t, http.MethodGet, widget+"?prefix=1.1", admin(), nil)
	status("latest 1.1", r, http.StatusOK)
	if err := decode(t, r, &v); err != nil || v.Version != "1.1.0" || v.Deprecated != "use 2" || len(v.Files) != 1 {
		t.Errorf("latest 1.1 = %s", body(r))
	}
	status("not modified", e.do(t, http.MethodGet, widget+"?prefix=1.1", with(admin(), "If-None-Match", r.Header.Get("ETag")), nil), http.StatusNotModified)
	for path, want := range map[string]int{
		widget + "/download?file=*.zip":                     http.StatusNotFound,
		widget + "/download?arch=amd64":                     http.StatusBadRequest,
		"/api/v1/hosted/py/packages/demo/latest":            http.StatusOK,
		"/api/v1/hosted/files/packages/dist%2Fa.txt/latest": http.StatusBadRequest,
		"/api/v1/hosted/nope/packages/x/latest":             http.StatusNotFound,
	} {
		status(path, e.do(t, http.MethodGet, path, admin(), nil), want)
	}
	// A session is no credential of a repository.
	viewer, _ := e.signIn(t, "victor", "viewers")
	status("with a session", e.do(t, http.MethodGet, widget, nil, nil, viewer), http.StatusUnauthorized)
}
