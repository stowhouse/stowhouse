package ui_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestSettingsLogLevel checks the settings page's log level section: a
// viewer sees the level and no form, an admin changes it, the change is in
// the store for the other replicas and in the audit log, and refusals
// change nothing.
func TestSettingsLogLevel(t *testing.T) {
	e := newEnv(t, true)
	viewer, vcsrf := e.signIn(t, "victor", "viewers")
	admin, csrf := e.signIn(t, "alice", "admins")
	const path = "/ui/settings/log-level"

	r := e.get(t, "/ui/settings", viewer)
	expect(t, "viewer", r, http.StatusOK, `id="log-level-h">Log level</h2>`, "<code>info</code>", ">configuration file</span>")
	opsLacks(t, "viewer", r, `action="/ui/settings/log-level"`)
	expect(t, "admin", e.get(t, "/ui/settings", admin), http.StatusOK, `action="/ui/settings/log-level"`, `name="components"`, `<option value="1h">1 hour</option>`)
	opsLacks(t, "other tab", e.get(t, "/ui/settings?tab=identity", admin), "Log level</h2>")

	set := func(csrf string, kv ...string) url.Values {
		v := url.Values{"csrf": {csrf}}
		for i := 0; i+1 < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}
	expect(t, "viewer post", e.post(t, path, set(vcsrf, "level", "debug", "expires", "1h"), viewer), http.StatusForbidden, "Forbidden")
	expect(t, "no CSRF", e.post(t, path, url.Values{"level": {"debug"}, "expires": {"1h"}}, admin), http.StatusForbidden, "Request refused")
	expect(t, "bad level", e.post(t, path, set(csrf, "level", "loud", "expires", "1h"), admin), http.StatusBadRequest, "must be debug, info, warn or error")
	expect(t, "bad components", e.post(t, path, set(csrf, "components", "oidc", "expires", "1h"), admin), http.StatusBadRequest, "name=level")
	expect(t, "bad component level", e.post(t, path, set(csrf, "components", "oidc=loud", "expires", "1h"), admin), http.StatusBadRequest, "must be debug, info, warn or error")
	expect(t, "bad expiry", e.post(t, path, set(csrf, "level", "debug", "expires", "100y"), admin), http.StatusBadRequest, "listed durations")
	expect(t, "nothing chosen", e.post(t, path, set(csrf, "expires", "1h"), admin), http.StatusBadRequest, "remove the override")
	if got, err := e.store.GetRuntimeLogLevel(t.Context()); err != nil || got.Generation != 0 {
		t.Fatalf("a refused change was stored: %+v, %v", got, err)
	}

	opsRedirect(t, "set", e.post(t, path, set(csrf, "level", "debug", "components", "oidc=error, blob move=warn", "expires", "15m"), admin), "/ui/settings?done=set#log-level")
	got, err := e.store.GetRuntimeLogLevel(t.Context())
	if err != nil || got.Level != "debug" || got.Components["oidc"] != "error" || got.Components["blob move"] != "warn" || got.ExpiresAt.IsZero() || got.UpdatedBy == "" {
		t.Fatalf("stored %+v, %v", got, err)
	}
	r = e.get(t, "/ui/settings?done=set", admin)
	expect(t, "after set", r, http.StatusOK, "The log level was changed.", "<code>debug</code>", ">runtime override</span>", "<code>oidc=error</code>", "<code>blob move=warn</code>",
		`name="reset" value="1"`)
	if !strings.Contains(e.audit.String(), meta.ActionLogLevelSet) {
		t.Errorf("the change is not in the audit log:\n%s", e.audit.String())
	}

	opsRedirect(t, "reset", e.post(t, path, set(csrf, "reset", "1"), admin), "/ui/settings?done=reset#log-level")
	if got, err := e.store.GetRuntimeLogLevel(t.Context()); err != nil || got.Level != "" || len(got.Components) != 0 || got.Generation != 2 {
		t.Fatalf("after reset: %+v, %v", got, err)
	}
	expect(t, "after reset", e.get(t, "/ui/settings?done=reset", admin), http.StatusOK, "override was removed", ">configuration file</span>")
}
