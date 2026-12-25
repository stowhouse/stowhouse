package api_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestReplicationStatusAndPush checks the routes of ADR 0143 against the
// contract (do validates every answer): the status of a replicated
// repository with its lag, the error's text to admins alone, and a push,
// which only an admin may start and which reports a target it cannot
// reach as a result.
func TestReplicationStatusAndPush(t *testing.T) {
	admin := map[string]string{"Authorization": "Bearer " + tokenAdmin, "Content-Type": "application/json"}
	const status, push = "/api/v1/replication/status", "/api/v1/replication/push"

	// A source with no target to tell: an empty status, and nothing to push.
	plain := newEnv(t, true)
	type statusJSON struct {
		Targets []struct {
			Repository string
			Cursor     int64
			Behind     int64
			LagSeconds *float64 `json:"lag_seconds"`
			Failing    bool
			LastError  string `json:"last_error"`
			Notified   bool
		}
		Notify []struct{ Name string }
	}
	var st statusJSON
	if r := plain.do(t, http.MethodGet, status, admin, nil); r.StatusCode != http.StatusOK || decode(t, r, &st) != nil || st.Targets == nil || st.Notify == nil || len(st.Notify) != 0 {
		t.Errorf("status of a plain source: %d %+v", r.StatusCode, st)
	}
	if r := plain.do(t, http.MethodPost, push, admin, `{}`); r.StatusCode != http.StatusNotFound {
		t.Errorf("push with no target: %d", r.StatusCode)
	}

	t.Setenv("STOWHOUSE_T_NOTIFY", "a-secret-of-enough-bytes-for-hmac")
	e := newEnvEdit(t, true, func(c string) string {
		c = strings.Replace(c, "serve_config: true}", `serve_config: true, notify: [{name: eu, url: "http://127.0.0.1:1", repositories: [npm-internal], secret_env: STOWHOUSE_T_NOTIFY, allow_private_addresses: true, check_interval: 10m, timeout: 1s}]}`, 1)
		return strings.Replace(c, "repositories:\n", `repositories:
  - name: mirror
    format: npm
    type: hosted
    replication: {source_url: "http://127.0.0.1:1", source_repo: lib, interval: 1h, notify_secret_env: STOWHOUSE_T_NOTIFY}
`, 1)
	})
	now := time.Now()
	if err := e.store.PutReplicationState(t.Context(), meta.ReplicationState{Repo: "mirror", SourceURL: "http://127.0.0.1:1", SourceRepo: "lib",
		SourceInstallID: "a", Cursor: 40, SourceHead: 45, CaughtUpAt: now.Add(-time.Minute), LastSuccess: now, LastError: "dial secret-host", UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	for token, text := range map[string]string{tokenAdmin: "dial secret-host", tokenViewer: ""} {
		st = statusJSON{}
		r := e.do(t, http.MethodGet, status, map[string]string{"Authorization": "Bearer " + token}, nil)
		if r.StatusCode != http.StatusOK || decode(t, r, &st) != nil || len(st.Targets) != 1 || len(st.Notify) != 1 {
			t.Fatalf("status = %d %+v", r.StatusCode, st)
		}
		if g := st.Targets[0]; g.Repository != "mirror" || g.Cursor != 40 || g.Behind != 5 || g.LagSeconds == nil || *g.LagSeconds < 59 || *g.LagSeconds > 600 ||
			!g.Failing || g.LastError != text || !g.Notified || st.Notify[0].Name != "eu" {
			t.Errorf("status = %+v, want the error %q", st, text)
		}
	}

	var res struct {
		Results []struct {
			Target, Repository, Error string
			Caught                    bool
		}
	}
	r := e.do(t, http.MethodPost, push, admin, `{"repositories": ["npm-internal"]}`)
	if r.StatusCode != http.StatusOK || decode(t, r, &res) != nil || len(res.Results) != 1 || res.Results[0].Target != "eu" ||
		res.Results[0].Repository != "npm-internal" || res.Results[0].Error == "" || res.Results[0].Caught {
		t.Errorf("push to a target that is down: %d %+v", r.StatusCode, res)
	}
	for what, tc := range map[string]struct {
		token, body string
		want        int
	}{
		"a viewer":              {tokenViewer, `{}`, http.StatusForbidden},
		"an unknown repository": {tokenAdmin, `{"repositories": ["mirror"]}`, http.StatusNotFound},
		"a long wait":           {tokenAdmin, `{"wait_seconds": 21}`, http.StatusBadRequest},
		"an unknown field":      {tokenAdmin, `{"now": true}`, http.StatusBadRequest},
	} {
		h := map[string]string{"Authorization": "Bearer " + tc.token, "Content-Type": "application/json"}
		if r := e.do(t, http.MethodPost, push, h, tc.body); r.StatusCode != tc.want {
			t.Errorf("push by %s: %d, want %d", what, r.StatusCode, tc.want)
		}
	}
}
