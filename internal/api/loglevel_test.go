package api_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

type logLevelBody struct {
	Default    string            `json:"default"`
	Effective  string            `json:"effective"`
	Components map[string]string `json:"components"`
	Override   bool              `json:"override"`
	Expired    bool              `json:"expired"`
	Level      string            `json:"level"`
	ExpiresAt  *time.Time        `json:"expires_at"`
	UpdatedBy  string            `json:"updated_by"`
	Generation int64             `json:"generation"`
}

// TestLogLevelAPI checks the log level routes: who may read and change,
// what a change answers and stores, and that refusals store nothing.
func TestLogLevelAPI(t *testing.T) {
	e := newEnv(t, true)
	const path = "/api/v1/log-level"
	viewer := map[string]string{"Authorization": "Bearer " + tokenViewer}
	reader := map[string]string{"Authorization": "Bearer " + tokenRead}

	var got logLevelBody
	r := e.do(t, http.MethodGet, path, viewer, nil)
	expect(t, "viewer reads", r, http.StatusOK, "")
	if err := decode(t, r, &got); err != nil || got.Default != "info" || got.Effective != "info" || got.Override || got.Generation != 0 || got.Components == nil {
		t.Fatalf("before any change: %+v, %v: %s", got, err, body(r))
	}
	if r := e.do(t, http.MethodGet, path, nil, nil); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("anonymous read = %d", r.StatusCode)
	}
	expect(t, "read token reads", e.do(t, http.MethodGet, path, reader, nil), http.StatusForbidden, "")
	expect(t, "viewer changes", e.do(t, http.MethodPut, path, viewer, map[string]any{"level": "debug"}), http.StatusForbidden, "")
	expect(t, "viewer resets", e.do(t, http.MethodDelete, path, viewer, nil), http.StatusForbidden, "")

	h := admin()
	for name, tc := range map[string]struct {
		body  any
		field string
	}{
		"unknown level":       {map[string]any{"level": "trace"}, "level"},
		"component level":     {map[string]any{"components": map[string]string{"oidc": "loud"}}, "components"},
		"component name":      {map[string]any{"components": map[string]string{"OIDC:": "debug"}}, "components"},
		"negative expiry":     {map[string]any{"level": "debug", "expires_in_seconds": -1}, "expires_in_seconds"},
		"expiry too far":      {map[string]any{"level": "debug", "expires_in_seconds": 604801}, "expires_in_seconds"},
		"expiry overflows":    {map[string]any{"level": "debug", "expires_in_seconds": int64(1) << 62}, "expires_in_seconds"},
		"expiry of nothing":   {map[string]any{"expires_in_seconds": 60}, "expires_in_seconds"},
		"unknown field":       {map[string]any{"level": "debug", "verbose": true}, ""},
		"not an object":       {`["debug"]`, ""},
		"trailing data":       {`{"level":"debug"} {"level":"error"}`, ""},
		"level of wrong type": {`{"level":5}`, ""},
	} {
		expect(t, name, e.do(t, http.MethodPut, path, h, tc.body), http.StatusBadRequest, tc.field)
	}
	if r := e.do(t, http.MethodPut, path, with(h, "Content-Type", "text/plain"), `{"level":"debug"}`); r.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain = %d", r.StatusCode)
	}
	if stored, err := e.store.GetRuntimeLogLevel(t.Context()); err != nil || stored.Generation != 0 {
		t.Fatalf("a refused change was stored: %+v, %v", stored, err)
	}

	r = e.do(t, http.MethodPut, path, h, map[string]any{"level": "debug", "components": map[string]string{"oidc": "error"}, "expires_in_seconds": 600})
	expect(t, "set", r, http.StatusOK, "")
	if err := decode(t, r, &got); err != nil || !got.Override || got.Effective != "debug" || got.Level != "debug" || got.Components["oidc"] != "error" ||
		got.ExpiresAt == nil || got.Generation != 1 || got.UpdatedBy == "" {
		t.Fatalf("after set: %+v, %v", got, err)
	}
	if d := time.Until(*got.ExpiresAt); d < 9*time.Minute || d > 10*time.Minute {
		t.Errorf("expires in %v, want about ten minutes", d)
	}
	stored, err := e.store.GetRuntimeLogLevel(t.Context())
	if err != nil || stored.Level != "debug" || stored.Generation != 1 {
		t.Fatalf("stored %+v, %v", stored, err)
	}
	if !strings.Contains(e.auditLog.String(), meta.ActionLogLevelSet) {
		t.Errorf("the change is not in the audit log")
	}

	r = e.do(t, http.MethodDelete, path, h, nil)
	expect(t, "reset", r, http.StatusOK, "")
	got = logLevelBody{}
	if err := decode(t, r, &got); err != nil || got.Override || got.Effective != "info" || got.Generation != 2 || got.ExpiresAt != nil {
		t.Fatalf("after reset: %+v, %v", got, err)
	}
}
