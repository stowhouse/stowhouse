package api_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/stowhouse/stowhouse/internal/api"
)

// contract is the OpenAPI document and a ServeMux of the server's admin
// API routes, built once, to find which documented operation a test
// request reached.
var contract struct {
	once sync.Once
	spec *api.Spec
	mux  *http.ServeMux
	err  error
}

// apiRoutes returns the server's routes under /api/v1 as operation keys
// ("GET /api/v1/repositories/{name}"): the ServeMux patterns with a
// method, a trailing-wildcard parameter ({path...}) written as the
// document writes it ({path}). The catch-all, which has no method, is no
// operation.
func apiRoutes(e *env) map[string]string {
	out := map[string]string{}
	for _, p := range e.srv.Endpoints() {
		method, path, ok := strings.Cut(p, " ")
		if ok && strings.HasPrefix(path, api.Prefix) {
			out[method+" "+strings.ReplaceAll(path, "...}", "}")] = p
		}
	}
	return out
}

func contractSpec(t *testing.T, e *env) (*api.Spec, *http.ServeMux) {
	t.Helper()
	contract.once.Do(func() {
		contract.spec, contract.err = api.LoadSpec()
		contract.mux = http.NewServeMux()
		for _, pattern := range apiRoutes(e) {
			contract.mux.Handle(pattern, http.NotFoundHandler())
		}
	})
	if contract.err != nil {
		t.Fatal(contract.err)
	}
	return contract.spec, contract.mux
}

// checkContract holds a response to the admin API to the OpenAPI
// document: the operation the request reached must be documented, with
// the status it answered and, for JSON, a body valid against the schema.
// A request no route takes (the catch-all's 404) reached no operation.
func (e *env) checkContract(t *testing.T, method, target string, resp *reply) {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil || !strings.HasPrefix(u.Path, api.Prefix) || method == http.MethodHead {
		return
	}
	spec, mux := contractSpec(t, e)
	req := httptest.NewRequestWithContext(t.Context(), method, u.RequestURI(), nil)
	_, pattern := mux.Handler(req)
	if pattern == "" {
		if err := spec.CheckCatchAll(resp.StatusCode, resp.Header.Get("Content-Type"), resp.Body); err != nil {
			t.Errorf("contract: %s %s: %v", method, u.Path, err)
		}
		return
	}
	key := strings.ReplaceAll(pattern, "...}", "}")
	if err := spec.CheckResponse(key, resp.StatusCode, resp.Header.Get("Content-Type"), resp.Body); err != nil {
		t.Errorf("contract: %s %s: %v", method, u.Path, err)
	}
}

// TestOpenAPIRoutes checks that every route under /api/v1 is a documented
// operation and every documented operation a route.
func TestOpenAPIRoutes(t *testing.T) {
	e := newEnv(t, true)
	spec, _ := contractSpec(t, e)
	routes := apiRoutes(e)
	ops := spec.Operations()
	for key := range routes {
		if !slices.Contains(ops, key) {
			t.Errorf("route %s is not documented in openapi.yaml", key)
		}
	}
	for _, key := range ops {
		if _, ok := routes[key]; !ok {
			t.Errorf("documented operation %s is no route", key)
		}
	}
	if len(ops) < 50 {
		t.Errorf("only %d operations documented", len(ops))
	}
}

// TestOpenAPIEveryOperationAnswers sends every documented operation once,
// as an admin, against a few real objects, and checks that a route took
// it (not the catch-all) and answered as documented (checkContract).
func TestOpenAPIEveryOperationAnswers(t *testing.T) {
	e := newEnv(t, true)
	spec, _ := contractSpec(t, e)
	h := admin()
	expect(t, "create repository", e.do(t, http.MethodPost, "/api/v1/repositories", h, npm2(publicUpstream)), http.StatusCreated, "")
	expect(t, "create hosted", e.do(t, http.MethodPost, "/api/v1/repositories", h, map[string]any{
		"name": "files", "format": "generic", "type": "hosted"}), http.StatusCreated, "")
	expect(t, "create rule", e.do(t, http.MethodPost, "/api/v1/rules", h, map[string]any{
		"name": "fortnight", "type": "min-age", "min_age": "14d"}), http.StatusCreated, "")
	expect(t, "create token", e.do(t, http.MethodPost, "/api/v1/tokens", h, map[string]any{
		"name": "ci", "repositories": []string{"files"}, "scopes": []string{"read", "write"}}), http.StatusCreated, "")
	put := e.do(t, http.MethodPut, "/repository/files/releases/a.txt", map[string]string{"Authorization": "Bearer " + tokenAdmin}, "hello")
	if put.StatusCode/100 != 2 {
		t.Fatalf("upload = %d %s", put.StatusCode, put.Body)
	}

	params := map[string]string{"{id}": "1", "{user_id}": "1", "{version}": "1.0.0", "{path}": "releases/a.txt", "{repo}": "files", "{number}": "1", "{key}": "pay"}
	names := map[string]string{"repositories": "npm2", "rules": "fortnight", "federation": "missing", "tokens": "ci",
		"hosted": "releases", "packages": "pkg", "webhooks": "ci", "builds": "web", "releases": "web", "jobs": "session-gc", "profiles": "agents", "roles": "reader", "projects": "pay-npm"}
	bodies := map[string]any{
		"POST /api/v1/repositories": npm2(publicUpstream),
		"PUT /api/v1/repositories/{name}": func() map[string]any {
			s := npm2(publicUpstream)
			s["policy"] = []string{"fortnight"}
			return s
		}(),
		"POST /api/v1/rules":                                      map[string]any{"name": "fortnight", "type": "min-age", "min_age": "14d"},
		"PUT /api/v1/rules/{name}":                                map[string]any{"type": "min-age", "min_age": "21d"},
		"POST /api/v1/federation":                                 map[string]any{"name": "gha"},
		"PUT /api/v1/federation/{name}":                           map[string]any{"name": "missing"},
		"POST /api/v1/tokens":                                     map[string]any{"name": "ci"},
		"POST /api/v1/role-bindings":                              map[string]any{"repository": "files", "role": "reader", "user_id": 1},
		"POST /api/v1/gc/runs":                                    map[string]any{"mode": "dry-run"},
		"POST /api/v1/retention/runs":                             map[string]any{},
		"POST /api/v1/agent-runs":                                 map[string]any{"agent_name": "bot", "run_id": "42"},
		"POST /api/v1/promotions":                                 map[string]any{"from": "files", "to": "nope", "package": "x", "version": "1"},
		"POST /api/v1/promotions/files":                           map[string]any{"from": "files", "to": "nope", "path": "releases/", "to_path": "/"},
		"POST /api/v1/policy/evaluate":                            map[string]any{"repo": "npm", "coordinates": []string{"npm:pkg@1.0.0"}},
		"POST /api/v1/policy/nearest":                             map[string]any{"repo": "npm", "coordinates": "npm:pkg@1.0.0"},
		"PUT /api/v1/hosted/{repo}/attestations/{name}/{version}": map[string]any{},
		"POST /api/v1/query":                                      map[string]any{"where": "size >= 0", "select": []string{"repository", "path", "properties", "builds"}},
		"POST /api/v1/query/properties":                           map[string]any{"where": "size >= 0", "set": map[string]string{"a": "b"}},
	}
	// Reads and creates first, deletes last, so that each finds the
	// objects above.
	ops := spec.Operations()
	order := map[string]int{"GET": 0, "POST": 1, "PUT": 2, "DELETE": 3}
	sort.SliceStable(ops, func(i, j int) bool {
		mi, _, _ := strings.Cut(ops[i], " ")
		mj, _, _ := strings.Cut(ops[j], " ")
		return order[mi] < order[mj]
	})
	for _, key := range ops {
		method, path, _ := strings.Cut(key, " ")
		segs := strings.Split(strings.TrimPrefix(path, api.Prefix), "/")
		for k, v := range params {
			path = strings.ReplaceAll(path, k, v)
		}
		path = strings.ReplaceAll(path, "{name}", names[segs[0]])
		hdr := with(h, "If-Match", `"1"`)
		var body any
		if b, ok := bodies[key]; ok {
			body = b
		} else if method == http.MethodPost || method == http.MethodPut {
			body = map[string]any{}
		}
		r := e.do(t, method, path, hdr, body)
		var problem struct{ Code string }
		_ = decode(t, r, &problem)
		if problem.Code == api.CodeNoSuchEndpoint {
			t.Errorf("%s (%s %s) reached no route", key, method, path)
		}
	}
}

// TestOpenAPIServed checks the document is served to every identified
// caller, and to no anonymous one.
func TestOpenAPIServed(t *testing.T) {
	e := newEnv(t, true)
	r := e.do(t, http.MethodGet, api.OpenAPIPath, admin(), nil)
	expect(t, "document", r, http.StatusOK, "")
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/yaml") {
		t.Errorf("Content-Type %q", ct)
	}
	if !bytes.Equal(r.Body, api.OpenAPI()) {
		t.Error("served document differs from api.OpenAPI()")
	}
	viewer, _ := e.signIn(t, "victor", "viewers")
	expect(t, "document for a viewer", e.do(t, http.MethodGet, api.OpenAPIPath, nil, nil, viewer), http.StatusOK, "")
	expect(t, "document anonymously", e.do(t, http.MethodGet, api.OpenAPIPath, nil, nil), http.StatusUnauthorized, "")
	expect(t, "document for a repository token", e.do(t, http.MethodGet, api.OpenAPIPath,
		map[string]string{"Authorization": "Bearer " + tokenRead}, nil), http.StatusForbidden, "")
}
