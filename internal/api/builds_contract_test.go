package api_test

import (
	"net/http"
	"testing"
)

// TestBuildsContract has answers of the build record routes checked against
// the document (e.do does).
func TestBuildsContract(t *testing.T) {
	e := hostedEnv(t)
	const base = "/api/v1/builds"
	widget := map[string]any{"repository": "npm-int", "package": "@acme/widget", "version": "1.1.0"}
	file := map[string]any{"repository": "files", "path": "dist/a.txt"}
	doc := func(artifacts ...any) map[string]any {
		return map[string]any{"started_at": "2026-12-01T10:00:00Z", "url": "https://ci.example/1", "revision": "abc", "artifacts": artifacts}
	}
	for _, step := range []struct {
		method, path string
		body         any
		code         int
	}{
		{http.MethodPut, base + "/acme%2Fweb/1", doc(widget, file), 201},
		{http.MethodPut, base + "/acme%2Fweb/1", doc(widget, file), 200},
		{http.MethodPut, base + "/acme%2Fweb/1", doc(widget), 409},
		{http.MethodPut, base + "/acme%2Fweb/2", doc(map[string]any{"repository": "npm-int", "package": "@acme/widget", "version": "9.9.9"}), 404},
		{http.MethodPut, base + "/acme%2Fweb/2", doc(), 400},
		{http.MethodPut, base + "/acme%2Fweb/2", map[string]any{"artifacts": []any{widget}, "finished_at": "2026-12-01T10:05:00Z", "started_at": "2026-12-01T10:00:00Z",
			"vcs": map[string]any{"url": "https://git.example/web.git", "branch": "main"}, "agent": map[string]any{"name": "ci", "version": "1"},
			"environment": map[string]any{"OS": "linux"}, "issues": []any{map[string]any{"key": "WEB-1"}},
			"dependencies": []any{map[string]any{"package": "left-pad", "version": "1.3.0", "scope": "dev", "module": "ui"}}}, 201},
		{http.MethodGet, base + "/acme%2Fweb/1", nil, 200},
		{http.MethodGet, base + "/acme%2Fweb/9", nil, 404},
		{http.MethodGet, base, nil, 200},
		{http.MethodGet, base + "?limit=1", nil, 200},
		{http.MethodGet, base + "?repository=npm-int&package=@acme/widget&version=1.1.0", nil, 200},
		{http.MethodGet, base + "?limit=x", nil, 400},
		{http.MethodGet, base + "/acme%2Fweb/2/diff?from=1", nil, 200},
		{http.MethodGet, base + "/acme%2Fweb/2/diff?from=9", nil, 404},
		{http.MethodPost, base + "/acme%2Fweb/1/promotions", map[string]any{"promotions": []any{}}, 400},
		{http.MethodPost, base + "/acme%2Fweb/2/promotions", map[string]any{"promotions": []any{map[string]any{"from": "npm-int", "to": "nope"}}}, 404},
		{http.MethodPost, base + "/acme%2Fweb/9/promotions", map[string]any{"promotions": []any{}}, 404},
		{http.MethodDelete, base + "/acme%2Fweb/2", nil, 204},
		{http.MethodDelete, base + "/acme%2Fweb/2", nil, 404},
	} {
		if r := e.do(t, step.method, step.path, admin(), step.body); r.StatusCode != step.code {
			t.Errorf("%s %s = %d %s, want %d", step.method, step.path, r.StatusCode, body(r), step.code)
		}
	}
	// A session is no credential here: not even an admin's.
	cookie, csrf := e.signIn(t, "ada", "admins")
	for _, m := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		if r := e.do(t, m, base+"/acme%2Fweb/1", with(nil, "X-CSRF-Token", csrf), doc(widget), cookie); r.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s with a session = %d %s", m, r.StatusCode, body(r))
		}
	}
}

// TestReleasesContract does the same for releases.
func TestReleasesContract(t *testing.T) {
	e := hostedEnv(t)
	const base = "/api/v1/releases"
	expect(t, "create live", e.do(t, http.MethodPost, "/api/v1/repositories", admin(), map[string]any{"name": "live", "format": "generic", "type": "hosted"}), http.StatusCreated, "")
	widget := map[string]any{"repository": "npm-int", "package": "@acme/widget", "version": "1.1.0"}
	file := map[string]any{"repository": "files", "path": "dist/a.txt"}
	doc := func(entries ...any) map[string]any { return map[string]any{"entries": entries} }
	to := func(repo string) map[string]any {
		return map[string]any{"promotions": []any{map[string]any{"from": "files", "to": repo}}}
	}
	for _, step := range []struct {
		method, path string
		body         any
		code         int
	}{
		{http.MethodPut, base + "/acme%2Fweb/1.0", doc(widget, file), 201},
		{http.MethodPut, base + "/acme%2Fweb/1.0", doc(file, widget), 200},
		{http.MethodPut, base + "/acme%2Fweb/1.0", doc(widget), 409},
		{http.MethodPut, base + "/acme%2Fweb/1.1", doc(map[string]any{"repository": "npm-int", "package": "@acme/widget", "version": "9.9.9"}), 404},
		{http.MethodPut, base + "/acme%2Fweb/1.1", doc(), 400},
		{http.MethodPut, base + "/acme%2Fweb/1.1", doc(file), 201},
		{http.MethodGet, base + "/acme%2Fweb/1.0", nil, 200},
		{http.MethodGet, base + "/acme%2Fweb/9", nil, 404},
		{http.MethodGet, base + "/acme%2Fweb/1.0/manifest", nil, 200},
		{http.MethodGet, base + "/acme%2Fweb/9/manifest", nil, 404},
		{http.MethodGet, base + "/acme%2Fweb/1.0/signature", nil, 404},
		{http.MethodGet, base, nil, 200},
		{http.MethodGet, base + "?limit=1", nil, 200},
		{http.MethodGet, base + "?repository=npm-int", nil, 400},
		{http.MethodPost, base + "/acme%2Fweb/1.0/promotions", to("live"), 400},
		{http.MethodPost, base + "/acme%2Fweb/1.1/promotions", to("files"), 400},
		{http.MethodPost, base + "/acme%2Fweb/1.1/promotions", to("nope"), 404},
		{http.MethodPost, base + "/acme%2Fweb/1.1/promotions", to("live"), 200},
		{http.MethodPost, base + "/acme%2Fweb/1.1/promotions", to("live"), 200},
		{http.MethodGet, base + "/acme%2Fweb/1.1", nil, 200},
		{http.MethodPost, base + "/acme%2Fweb/9/promotions", to("live"), 404},
		{http.MethodDelete, base + "/acme%2Fweb/1.1", nil, 404},
	} {
		r := e.do(t, step.method, step.path, admin(), step.body)
		if r.StatusCode != step.code {
			t.Errorf("%s %s = %d %s, want %d", step.method, step.path, r.StatusCode, body(r), step.code)
		}
	}
	// A session is no credential here: not even an admin's.
	cookie, csrf := e.signIn(t, "ada", "admins")
	for _, m := range []string{http.MethodGet, http.MethodPut} {
		if r := e.do(t, m, base+"/acme%2Fweb/1.0", with(nil, "X-CSRF-Token", csrf), doc(widget), cookie); r.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s with a session = %d %s", m, r.StatusCode, body(r))
		}
	}
}
