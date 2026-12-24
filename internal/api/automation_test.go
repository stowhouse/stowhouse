package api_test

import (
	"net/http"
	"strconv"
	"testing"

	"github.com/stowhouse/stowhouse/internal/api"
)

func viewerToken() map[string]string {
	return map[string]string{"Authorization": "Bearer " + tokenViewer}
}

// expectCode checks a response's status and its error code.
func expectCode(t *testing.T, what string, r *reply, status int, code string) {
	t.Helper()
	if r.StatusCode != status {
		t.Errorf("%s: %d, want %d: %s", what, r.StatusCode, status, body(r))
		return
	}
	var e struct{ Code string }
	if err := decode(t, r, &e); err != nil || e.Code != code {
		t.Errorf("%s: code %q (%v), want %q: %s", what, e.Code, err, code, body(r))
	}
}

// TestViewerToken checks that a token with only the viewer scope reads
// the admin API as a viewer and changes nothing: the read-only automation
// credential (a Terraform plan, a dashboard) ADR 0020 left for later.
func TestViewerToken(t *testing.T) {
	e := newEnv(t, true)
	h := viewerToken()
	r := e.do(t, http.MethodGet, "/api/v1/me", h, nil)
	expect(t, "me", r, http.StatusOK, "")
	var me struct {
		Principal, Role, Auth string
		CanWrite              bool `json:"can_write"`
	}
	if err := decode(t, r, &me); err != nil || me.Principal != "dashboards" || me.Role != "viewer" || me.Auth != "token" || me.CanWrite {
		t.Errorf("me = %+v, %v", me, err)
	}
	for _, path := range []string{"/api/v1/repositories", "/api/v1/repositories/npm", "/api/v1/rules", "/api/v1/federation",
		"/api/v1/tokens", "/api/v1/changes", api.OpenAPIPath} {
		expect(t, "read "+path, e.do(t, http.MethodGet, path, h, nil), http.StatusOK, "")
	}
	expectCode(t, "create", e.do(t, http.MethodPost, "/api/v1/repositories", h, npm2(publicUpstream)), http.StatusForbidden, api.CodeForbidden)
	expectCode(t, "export", e.do(t, http.MethodGet, "/api/v1/export/repositories", h, nil), http.StatusForbidden, api.CodeForbidden)
	expectCode(t, "token", e.do(t, http.MethodPost, "/api/v1/tokens", h, map[string]any{"name": "x", "repositories": []string{"*"}}),
		http.StatusForbidden, api.CodeForbidden)
	// The viewer scope grants no repository action.
	if r := e.do(t, http.MethodGet, "/repository/npm/left-pad", h, nil); r.StatusCode != http.StatusForbidden {
		t.Errorf("repository read with a viewer token = %d, want 403", r.StatusCode)
	}
	// A token with neither admin nor viewer is refused the admin API.
	expectCode(t, "repository token", e.do(t, http.MethodGet, "/api/v1/me", map[string]string{"Authorization": "Bearer " + tokenRead}, nil),
		http.StatusForbidden, api.CodeForbidden)
}

// TestRobotViewerToken checks that a robot token can carry the viewer
// scope, which like admin needs every repository.
func TestRobotViewerToken(t *testing.T) {
	e := newEnv(t, true)
	r := e.do(t, http.MethodPost, "/api/v1/tokens", admin(), map[string]any{"name": "tf-plan", "repositories": []string{"*"}, "scopes": []string{"viewer"}})
	expect(t, "create", r, http.StatusCreated, "")
	var created struct{ Token string }
	if err := decode(t, r, &created); err != nil || created.Token == "" {
		t.Fatalf("created = %+v, %v", created, err)
	}
	h := map[string]string{"Authorization": "Bearer " + created.Token}
	expect(t, "read with the robot viewer", e.do(t, http.MethodGet, "/api/v1/repositories", h, nil), http.StatusOK, "")
	expectCode(t, "write with the robot viewer", e.do(t, http.MethodPost, "/api/v1/rules", h, map[string]any{"name": "x", "type": "osv-malicious"}),
		http.StatusForbidden, api.CodeForbidden)
	expect(t, "viewer on some repositories", e.do(t, http.MethodPost, "/api/v1/tokens", admin(),
		map[string]any{"name": "narrow", "repositories": []string{"npm"}, "scopes": []string{"viewer"}}), http.StatusBadRequest, "scopes[0]")
	expect(t, "viewer with paths", e.do(t, http.MethodPost, "/api/v1/tokens", admin(),
		map[string]any{"name": "patterned", "repositories": []string{"*"}, "scopes": []string{"viewer"}, "paths": []string{"@acme/*"}}),
		http.StatusBadRequest, "paths")
}

// TestErrorCodes checks the stable code of each kind of error, the part
// of an error automation branches on.
func TestErrorCodes(t *testing.T) {
	e := newEnv(t, true)
	h := admin()
	expectCode(t, "anonymous", e.do(t, http.MethodGet, "/api/v1/repositories", nil, nil), http.StatusUnauthorized, api.CodeUnauthenticated)
	expectCode(t, "no route", e.do(t, http.MethodGet, "/api/v1/nothing-here", h, nil), http.StatusNotFound, api.CodeNoSuchEndpoint)
	expectCode(t, "missing", e.do(t, http.MethodGet, "/api/v1/repositories/missing", h, nil), http.StatusNotFound, api.CodeNotFound)
	expectCode(t, "invalid", e.do(t, http.MethodPost, "/api/v1/repositories", h, map[string]any{"name": "Bad Name"}), http.StatusBadRequest, api.CodeInvalid)
	expectCode(t, "not JSON", e.do(t, http.MethodPost, "/api/v1/repositories", with(h, "Content-Type", "text/plain"), "x"),
		http.StatusUnsupportedMediaType, api.CodeUnsupportedMediaType)
	big := `{"name": "` + string(make([]byte, api.MaxBodyBytes)) + `"}`
	expectCode(t, "too large", e.do(t, http.MethodPost, "/api/v1/repositories", h, big), http.StatusRequestEntityTooLarge, api.CodeTooLarge)

	r := e.do(t, http.MethodPost, "/api/v1/repositories", h, npm2(publicUpstream))
	expect(t, "create", r, http.StatusCreated, "")
	tag := r.Header.Get("ETag")
	expectCode(t, "exists", e.do(t, http.MethodPost, "/api/v1/repositories", h, npm2(publicUpstream)), http.StatusConflict, api.CodeExists)
	expectCode(t, "file repository", e.do(t, http.MethodPut, "/api/v1/repositories/npm", with(h, "If-Match", `"1"`), npm2(publicUpstream)),
		http.StatusConflict, api.CodeReadOnly)
	expectCode(t, "no If-Match", e.do(t, http.MethodDelete, "/api/v1/repositories/npm2", h, nil), http.StatusPreconditionRequired, api.CodePreconditionRequired)
	v, _ := strconv.Unquote(tag)
	n, _ := strconv.Atoi(v)
	stale := strconv.Quote(strconv.Itoa(n + 100))
	expectCode(t, "stale", e.do(t, http.MethodDelete, "/api/v1/repositories/npm2", with(h, "If-Match", stale), nil), http.StatusPreconditionFailed, api.CodeStale)

	expect(t, "rule", e.do(t, http.MethodPost, "/api/v1/rules", h, map[string]any{"name": "fortnight", "type": "min-age", "min_age": "14d"}), http.StatusCreated, "")
	upd := npm2(publicUpstream)
	upd["policy"] = []string{"fortnight"}
	expect(t, "use rule", e.do(t, http.MethodPut, "/api/v1/repositories/npm2", with(h, "If-Match", tag), upd), http.StatusOK, "")
	r = e.do(t, http.MethodGet, "/api/v1/rules/fortnight", h, nil)
	expectCode(t, "rule in use", e.do(t, http.MethodDelete, "/api/v1/rules/fortnight", with(h, "If-Match", r.Header.Get("ETag")), nil),
		http.StatusConflict, api.CodeInUse)

	sc, _ := e.signIn(t, "alice", "admins")
	expectCode(t, "no CSRF token", e.do(t, http.MethodPost, "/api/v1/rules", map[string]string{"Origin": e.url}, map[string]any{"name": "x"}, sc),
		http.StatusForbidden, api.CodeCSRF)
}
