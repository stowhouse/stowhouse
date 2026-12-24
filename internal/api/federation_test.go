package api_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	adminsvc "github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/session"
)

// publicIssuer is a public address literal, so the write-time address
// check needs no DNS.
const publicIssuer = "https://93.184.215.14"

func fedRule(sub string) map[string]any {
	return map[string]any{"name": "ci", "issuer": publicIssuer, "audience": "stowhouse",
		"claims": map[string]any{"sub": sub}, "repositories": []string{"npm"}, "scopes": []string{"read", "write"}}
}

type fedResp struct {
	Name    string         `json:"name"`
	Source  string         `json:"source"`
	Version int64          `json:"version"`
	Config  map[string]any `json:"config"`
	Problem string         `json:"problem"`
}

// TestFederationLifecycle creates, reads, replaces and deletes a runtime
// federation rule with the admin token, with every If-Match refusal, and
// reads its history and the export.
func TestFederationLifecycle(t *testing.T) {
	e := newEnv(t, true)
	expect(t, "list empty", e.do(t, http.MethodGet, "/api/v1/federation", admin(), nil), http.StatusOK, "")
	r := e.do(t, http.MethodPost, "/api/v1/federation", admin(), fedRule("deployer"))
	expect(t, "create", r, http.StatusCreated, "")
	if loc := r.Header.Get("Location"); loc != "/api/v1/federation/ci" {
		t.Errorf("Location %q", loc)
	}
	tag := r.Header.Get("ETag")
	var created fedResp
	if err := decode(t, r, &created); err != nil || created.Source != "runtime" || created.Version == 0 ||
		created.Config["max_token_lifetime"] != "1h0m0s" || tag != `"1"` {
		t.Fatalf("created = %+v (ETag %s), %v", created, tag, err)
	}
	expect(t, "duplicate", e.do(t, http.MethodPost, "/api/v1/federation", admin(), fedRule("deployer")), http.StatusConflict, "name")

	r = e.do(t, http.MethodGet, "/api/v1/federation/ci", admin(), nil)
	expect(t, "get", r, http.StatusOK, "")
	if r.Header.Get("ETag") != tag {
		t.Errorf("get ETag %q, want %q", r.Header.Get("ETag"), tag)
	}
	expect(t, "get missing", e.do(t, http.MethodGet, "/api/v1/federation/nope", admin(), nil), http.StatusNotFound, "")
	var list struct {
		Rules []fedResp `json:"rules"`
	}
	if err := decode(t, e.do(t, http.MethodGet, "/api/v1/federation", admin(), nil), &list); err != nil || len(list.Rules) != 1 {
		t.Fatalf("list = %+v, %v", list, err)
	}

	upd := fedRule("releaser")
	expect(t, "update without If-Match", e.do(t, http.MethodPut, "/api/v1/federation/ci", admin(), upd), http.StatusPreconditionRequired, "If-Match")
	expect(t, "update with If-Match *", e.do(t, http.MethodPut, "/api/v1/federation/ci", with(admin(), "If-Match", "*"), upd), http.StatusPreconditionRequired, "If-Match")
	expect(t, "update stale", e.do(t, http.MethodPut, "/api/v1/federation/ci", with(admin(), "If-Match", `"99"`), upd), http.StatusPreconditionFailed, "If-Match")
	expect(t, "update bad If-Match", e.do(t, http.MethodPut, "/api/v1/federation/ci", with(admin(), "If-Match", "x"), upd), http.StatusBadRequest, "If-Match")
	missing := fedRule("x")
	missing["name"] = "nope"
	expect(t, "update missing", e.do(t, http.MethodPut, "/api/v1/federation/nope", with(admin(), "If-Match", tag), missing), http.StatusNotFound, "")
	r = e.do(t, http.MethodPut, "/api/v1/federation/ci", with(admin(), "If-Match", tag), upd)
	expect(t, "update", r, http.StatusOK, "")
	newTag := r.Header.Get("ETag")
	if newTag == tag || newTag == "" {
		t.Fatalf("ETag after update %q", newTag)
	}

	expect(t, "delete without If-Match", e.do(t, http.MethodDelete, "/api/v1/federation/ci", admin(), nil), http.StatusPreconditionRequired, "If-Match")
	expect(t, "delete stale", e.do(t, http.MethodDelete, "/api/v1/federation/ci", with(admin(), "If-Match", tag), nil), http.StatusPreconditionFailed, "If-Match")
	r = e.do(t, http.MethodGet, "/api/v1/export/federation", admin(), nil)
	expect(t, "export", r, http.StatusOK, "")
	if !strings.HasPrefix(body(r), "auth:\n  federation:\n    - name: ci\n") || r.Header.Get("Content-Disposition") != `attachment; filename="federation.yaml"` {
		t.Errorf("export: %q %s", r.Header.Get("Content-Disposition"), body(r))
	}
	expect(t, "delete", e.do(t, http.MethodDelete, "/api/v1/federation/ci", with(admin(), "If-Match", newTag), nil), http.StatusNoContent, "")
	expect(t, "delete again", e.do(t, http.MethodDelete, "/api/v1/federation/ci", with(admin(), "If-Match", newTag), nil), http.StatusNotFound, "")

	var hist struct {
		Rule    string `json:"rule"`
		Changes []struct {
			Action       string         `json:"action"`
			Actor        string         `json:"actor"`
			RestoredFrom *int64         `json:"restored_from"`
			Config       map[string]any `json:"config"`
		} `json:"changes"`
	}
	r = e.do(t, http.MethodGet, "/api/v1/federation/ci/history?limit=10", admin(), nil)
	expect(t, "history", r, http.StatusOK, "")
	if err := decode(t, r, &hist); err != nil || hist.Rule != "ci" || len(hist.Changes) != 3 ||
		hist.Changes[0].Action != "delete" || hist.Changes[2].Action != "create" || hist.Changes[2].Actor != "automation" ||
		hist.Changes[0].Config["name"] != "ci" {
		t.Fatalf("history = %+v, %v", hist, err)
	}
	expect(t, "history of nothing", e.do(t, http.MethodGet, "/api/v1/federation/never/history", admin(), nil), http.StatusNotFound, "")
	expect(t, "history bad limit", e.do(t, http.MethodGet, "/api/v1/federation/ci/history?limit=x", admin(), nil), http.StatusBadRequest, "limit")
}

func TestFederationValidationAPI(t *testing.T) {
	e := newEnv(t, true)
	bad := fedRule("deployer")
	bad["audience"] = publicIssuer
	expect(t, "audience", e.do(t, http.MethodPost, "/api/v1/federation", admin(), bad), http.StatusBadRequest, "audience")
	file := fedRule("deployer")
	file["jwks_file"] = "/etc/passwd"
	expect(t, "jwks_file", e.do(t, http.MethodPost, "/api/v1/federation", admin(), file), http.StatusBadRequest, "jwks_file")
	internal := fedRule("deployer")
	internal["issuer"] = "https://127.0.0.1:8443"
	expect(t, "loopback issuer", e.do(t, http.MethodPost, "/api/v1/federation", admin(), internal), http.StatusBadRequest, "issuer")
	unknown := fedRule("deployer")
	unknown["role"] = "admin"
	expect(t, "unknown field", e.do(t, http.MethodPost, "/api/v1/federation", admin(), unknown), http.StatusBadRequest, "")
	expect(t, "not JSON", e.do(t, http.MethodPost, "/api/v1/federation", with(admin(), "Content-Type", "text/plain"), fedRule("x")), http.StatusUnsupportedMediaType, "")
	expect(t, "update not JSON", e.do(t, http.MethodPut, "/api/v1/federation/ci", with(admin(), "Content-Type", "text/plain", "If-Match", `"1"`), fedRule("x")), http.StatusUnsupportedMediaType, "")
	renamed := fedRule("x")
	if r := e.do(t, http.MethodPost, "/api/v1/federation", admin(), fedRule("deployer")); r.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", r.StatusCode, body(r))
	}
	renamed["name"] = "other"
	expect(t, "rename", e.do(t, http.MethodPut, "/api/v1/federation/ci", with(admin(), "If-Match", `"1"`), renamed), http.StatusBadRequest, "name")
}

// TestFederationViewer: a viewer reads federation rules but cannot write
// or export them.
func TestFederationViewer(t *testing.T) {
	e := newEnv(t, true)
	expect(t, "create", e.do(t, http.MethodPost, "/api/v1/federation", admin(), fedRule("deployer")), http.StatusCreated, "")
	viewer, csrf := e.signIn(t, "victor", "viewers")
	same := map[string]string{"Origin": e.url, session.CSRFHeader: csrf}
	for _, p := range []string{"/api/v1/federation", "/api/v1/federation/ci", "/api/v1/federation/ci/history"} {
		expect(t, "viewer GET "+p, e.do(t, http.MethodGet, p, nil, nil, viewer), http.StatusOK, "")
	}
	expect(t, "viewer export", e.do(t, http.MethodGet, "/api/v1/export/federation", nil, nil, viewer), http.StatusForbidden, "")
	expect(t, "viewer create", e.do(t, http.MethodPost, "/api/v1/federation", same, fedRule("x"), viewer), http.StatusForbidden, "")
	expect(t, "viewer update", e.do(t, http.MethodPut, "/api/v1/federation/ci", with(same, "If-Match", `"1"`), fedRule("x"), viewer), http.StatusForbidden, "")
	expect(t, "viewer delete", e.do(t, http.MethodDelete, "/api/v1/federation/ci", with(same, "If-Match", `"1"`), nil, viewer), http.StatusForbidden, "")
	if list, _ := e.srv.Admin().ListFederation(t.Context()); len(list) != 1 || list[0].Config.Claims["sub"][0] != "deployer" {
		t.Errorf("a viewer changed the rules: %+v", list)
	}
}

// TestFederationServiceAuthorizes: every federation operation of Service
// refuses a caller with no role before doing anything, and the writes
// refuse a viewer.
func TestFederationServiceAuthorizes(t *testing.T) {
	e := newEnv(t, true)
	svc, ctx := e.srv.API(), t.Context()
	for _, id := range []session.Identity{{}, {Principal: "v", Role: "viewer"}} {
		forbidden := func(what string, err error) {
			t.Helper()
			if !errors.Is(err, api.ErrForbidden) {
				t.Errorf("%s as %+v: %v, want ErrForbidden", what, id, err)
			}
		}
		_, err := svc.CreateFederation(ctx, id, adminsvc.FederationRule{}.Config)
		forbidden("create", err)
		_, err = svc.UpdateFederation(ctx, id, "ci", 1, adminsvc.FederationRule{}.Config)
		forbidden("update", err)
		forbidden("delete", svc.DeleteFederation(ctx, id, "ci", 1))
		_, err = svc.ExportFederation(ctx, id)
		forbidden("export", err)
		if id.Role != "" {
			continue
		}
		_, err = svc.ListFederation(ctx, id)
		forbidden("list", err)
		_, err = svc.GetFederation(ctx, id, "ci")
		forbidden("get", err)
		_, err = svc.FederationHistory(ctx, id, "ci", 0)
		forbidden("history", err)
	}
}

func TestFederationStatus(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
	}{
		{adminsvc.ErrFederationReadOnly, http.StatusConflict},
		{adminsvc.ErrFederationNotFound, http.StatusNotFound},
		{adminsvc.ErrFederationConflict, http.StatusConflict},
		{api.ErrFederationStale, http.StatusPreconditionFailed},
		{api.ErrFederationPreconditionRequired, http.StatusPreconditionRequired},
		{errors.New("other"), http.StatusInternalServerError},
	} {
		if p := api.Status(tc.err); p.Status != tc.status {
			t.Errorf("Status(%v) = %d, want %d", tc.err, p.Status, tc.status)
		}
	}
	if api.ActionFederation.String() != "change federation rules" {
		t.Errorf("ActionFederation = %q", api.ActionFederation)
	}
	if api.Authorize(session.Identity{Principal: "v", Role: "viewer"}, api.ActionFederation) == nil {
		t.Error("a viewer may change federation rules")
	}
}
