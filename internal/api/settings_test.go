package api_test

import (
	"net/http"
	"strings"
	"testing"
)

// TestSettingsRoute reads the global settings through the admin API: an
// admin and a viewer read them, an anonymous caller does not, nothing
// writes them, and neither the name of the variable that holds the OIDC
// client secret nor a static token's digest or name is served.
func TestSettingsRoute(t *testing.T) {
	e := newEnv(t, true)
	r := e.do(t, http.MethodGet, "/api/v1/settings", admin(), nil)
	expect(t, "admin", r, http.StatusOK, "")
	var list struct {
		Settings []struct {
			Key      string `json:"key"`
			Section  string `json:"section"`
			Value    any    `json:"value"`
			Source   string `json:"source"`
			Redacted bool   `json:"redacted"`
		} `json:"settings"`
	}
	if err := decode(t, r, &list); err != nil {
		t.Fatal(err)
	}
	got := map[string]any{}
	redacted := map[string]bool{}
	for _, s := range list.Settings {
		got[s.Key], redacted[s.Key] = s.Value, s.Redacted
		if s.Source != "file" {
			t.Errorf("%s: source %q", s.Key, s.Source)
		}
	}
	for key, want := range map[string]any{
		"server.base_url": e.url, "auth.anonymous_read": false, "policy.dry_run": false, "auth.tokens": float64(3),
		"policy.rules": float64(1), "osv.enabled": true, "runtime_repositories.poll_interval": "1h0m0s",
		"ui.oidc.client_id": "stowhouse", "ui.oidc.client_secret_env": nil, "storage.metadata.postgres.dsn_env": nil,
	} {
		if v, ok := got[key]; !ok || v != want {
			t.Errorf("%s = %v (present %v), want %v", key, v, ok, want)
		}
	}
	if !redacted["ui.oidc.client_secret_env"] || !redacted["storage.metadata.postgres.dsn_env"] || redacted["server.base_url"] {
		t.Errorf("redacted = %v", redacted)
	}
	for _, secret := range []string{secretEnv, "STOWHOUSE_API_TEST_DSN", "automation", "dashboards", "registry.npmjs.org"} {
		if strings.Contains(string(r.Body), secret) {
			t.Errorf("the settings hold %q", secret)
		}
	}

	viewer, _ := e.signIn(t, "victor", "viewers")
	expect(t, "viewer", e.do(t, http.MethodGet, "/api/v1/settings", nil, nil, viewer), http.StatusOK, "")
	expect(t, "anonymous", e.do(t, http.MethodGet, "/api/v1/settings", nil, nil), http.StatusUnauthorized, "")
	expect(t, "read-only", e.do(t, http.MethodPut, "/api/v1/settings", admin(), map[string]any{}), http.StatusNotFound, "")
}
