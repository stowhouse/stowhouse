package api_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestReplicatedObjects checks what the API says of objects taken from
// another installation: their origin, that they are read-only, and how
// taking them goes, the error's text to admins alone. The answers are held
// to the OpenAPI document by do.
func TestReplicatedObjects(t *testing.T) {
	const path = "/api/v1/replication/config/status"
	h := map[string]string{"Authorization": "Bearer " + tokenAdmin}
	if r := newEnv(t, true).do(t, http.MethodGet, path, h, nil); r.StatusCode != http.StatusNotFound {
		t.Errorf("without replication.config: %d", r.StatusCode)
	}

	e := newEnvEdit(t, true, func(c string) string {
		return strings.Replace(c, "serve_config: true}", `serve_config: true, config: {source_url: "http://127.0.0.1:1", token_env: STOWHOUSE_T, rules: ["*"], repositories: ["*"], required_policy: []}}`, 1)
	})
	type status struct {
		LastError string               `json:"last_error"`
		Failing   bool                 `json:"failing"`
		Refused   []meta.ConfigRefusal `json:"refused"`
	}
	var got status
	if r := e.do(t, http.MethodGet, path, h, nil); r.StatusCode != http.StatusOK || decode(t, r, &got) != nil || got.Refused == nil {
		t.Errorf("before a round: %d %+v", r.StatusCode, got)
	}
	ctx, now := t.Context(), time.Now()
	if err := e.store.PutConfigReplicationState(ctx, meta.ConfigReplicationState{SourceURL: "http://127.0.0.1:1", SourceInstallID: "a", Generation: 4, LastSuccess: now,
		LastError: "dial secret-host", UpdatedAt: now, Refusals: []meta.ConfigRefusal{{Kind: "rule", Name: "x", Reason: "file", Message: "m", Since: now}}}); err != nil {
		t.Fatal(err)
	}
	for token, text := range map[string]string{tokenAdmin: "dial secret-host", tokenViewer: ""} {
		got = status{}
		r := e.do(t, http.MethodGet, path, map[string]string{"Authorization": "Bearer " + token}, nil)
		if r.StatusCode != http.StatusOK || decode(t, r, &got) != nil || !got.Failing || got.LastError != text || len(got.Refused) != 1 {
			t.Errorf("status = %d %+v, want the error %q", r.StatusCode, got, text)
		}
	}

	if _, err := e.store.CreateRuntimeRule(ctx, meta.RuntimeRuleWrite{Name: "theirs", Spec: []byte(`{"name": "theirs", "type": "min-age", "min_age": "3d"}`), Actor: "a", Time: now, Replicated: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "lib", Actor: "a", Time: now, Replicated: true,
		Spec: []byte(`{"name": "lib", "format": "npm", "type": "proxy", "upstream": {"url": "https://registry.example.com"}}`)}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/repositories/lib", "/api/v1/rules/theirs"} {
		var x struct {
			Replicated bool `json:"replicated"`
		}
		r := e.do(t, http.MethodGet, path, h, nil)
		if r.StatusCode != http.StatusOK || decode(t, r, &x) != nil || !x.Replicated {
			t.Errorf("GET %s = %d %+v", path, r.StatusCode, x)
		}
		var problem struct{ Code, Error string }
		r = e.do(t, http.MethodDelete, path, map[string]string{"Authorization": h["Authorization"], "If-Match": r.Header.Get("ETag")}, nil)
		if r.StatusCode != http.StatusConflict || decode(t, r, &problem) != nil || problem.Code != "read_only" || !strings.Contains(problem.Error, "replication source") {
			t.Errorf("DELETE %s = %d %+v", path, r.StatusCode, problem)
		}
	}
}
