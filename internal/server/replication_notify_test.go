package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/replication"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/webhook"
)

const (
	notifySecretEnv = "STOWHOUSE_SERVER_TEST_NOTIFY_SECRET"
	notifySecret    = "the-notify-secret-of-the-server-tests" //nolint:gosec // Test secret.
)

// notifyConfig is replicationConfig with the admin API on, for the status
// and push routes.
func notifyConfig(t *testing.T, repos, block string) *config.Config {
	t.Helper()
	t.Setenv(oidcSecretEnv, "server-test-secret")
	cfg := replicationConfig(t, repos, block+
		"ui:\n  enabled: false\n  oidc:\n    issuer: "+testutil.NewOIDCProvider(t, "server-test-secret", false).URL+
		"\n    client_id: stowhouse\n    client_secret_env: "+oidcSecretEnv+"\n    admin_groups: [admins]\n")
	cfg.UI.Enabled, cfg.Server.BaseURL = true, "http://127.0.0.1:1"
	return cfg
}

// TestReplicationNotifiedBetweenServers runs a source that notifies and a
// target whose interval is an hour: a file published on the source through
// its HTTP surface is served by the target within seconds, as is its
// delete; the status and push routes say where the target is; and a forged
// notification is refused.
func TestReplicationNotifiedBetweenServers(t *testing.T) {
	t.Setenv(notifySecretEnv, notifySecret)
	t.Setenv("STOWHOUSE_TEST_REPLICA_TOKEN", tokenReplica)
	replica := "    - {name: replica, sha256: " + auth.Hash(tokenReplica) + ", repositories: [files], scopes: [replicate]}\n"
	tokens := `auth:
  tokens:
    - {name: root, sha256: ` + auth.Hash(tokenCacheAdmin) + `, repositories: ["*"], scopes: [read, admin]}
    - {name: watcher, sha256: ` + auth.Hash(tokenCacheViewer) + `, repositories: ["*"], scopes: [read, viewer]}
    - {name: writer, sha256: ` + auth.Hash(tokenWriter) + `, repositories: ["*"], scopes: [read, write, delete]}
`
	tgtLn := listen(t)
	src := start(t, fakeOptions(notifyConfig(t, "  - {name: files, format: generic, type: hosted}",
		`replication:
  source: true
  notify:
    - {name: eu, url: "http://`+tgtLn.Addr().String()+`", repositories: [files], secret_env: `+notifySecretEnv+`, allow_private_addresses: true, check_interval: 10m}
`+tokens+replica), newFakeStore()))
	src.waitReady(t)
	tgtStore := newFakeStore()
	tgt := startOn(t, tgtLn, fakeOptions(notifyConfig(t, `  - name: mirror
    format: generic
    type: hosted
    replication: {source_url: "`+src.url+`", source_repo: files, token_env: STOWHOUSE_TEST_REPLICA_TOKEN, interval: 1h, notify_secret_env: `+notifySecretEnv+`}`,
		tokens), tgtStore))
	tgt.waitReady(t)
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("%s: timed out\nsource: %s\ntarget: %s", what, src.logs.String(), tgt.logs.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	// The target's first round, at its start; the next is an hour away.
	waitFor("the first round", func() bool {
		st, err := tgtStore.GetReplicationState(t.Context(), "mirror")
		return err == nil && st.Started()
	})

	if code, body := src.send(t, http.MethodPut, "/repository/files/dist/app.tgz", "app", bearer(tokenWriter)...); code != http.StatusCreated {
		t.Fatalf("publish = %d %s", code, body)
	}
	published := time.Now()
	waitFor("the target serves the file", func() bool {
		code, body := tgt.get(t, "/repository/mirror/dist/app.tgz", bearer(tokenWriter)...)
		return code == http.StatusOK && body == "app"
	})
	if took := time.Since(published); took > 5*time.Second {
		t.Errorf("the notified pull took %s", took)
	}

	var status struct {
		Targets []struct {
			Repository string
			Cursor     int64
			SourceHead int64    `json:"source_head"`
			Behind     *int64   `json:"behind"`
			LagSeconds *float64 `json:"lag_seconds"`
			Notified   bool
			LastError  string `json:"last_error"`
		}
		Notify []struct {
			Name         string
			Repositories []string
		}
	}
	code, body := tgt.get(t, "/api/v1/replication/status", bearer(tokenCacheViewer)...)
	if err := json.Unmarshal([]byte(body), &status); code != http.StatusOK || err != nil || len(status.Targets) != 1 {
		t.Fatalf("target status = %d %s", code, body)
	}
	if g := status.Targets[0]; g.Repository != "mirror" || g.Cursor == 0 || g.Cursor != g.SourceHead || g.Behind == nil || *g.Behind != 0 ||
		g.LagSeconds == nil || *g.LagSeconds > 60 || !g.Notified || len(status.Notify) != 0 {
		t.Errorf("target status = %s", body)
	}
	code, body = src.get(t, "/api/v1/replication/status", bearer(tokenCacheViewer)...)
	if err := json.Unmarshal([]byte(body), &status); code != http.StatusOK || err != nil || len(status.Notify) != 1 ||
		status.Notify[0].Name != "eu" || strings.Contains(body, tgtLn.Addr().String()) {
		t.Errorf("source status = %d %s", code, body)
	}

	// Replicate now: the source tells the target and reports its cursor.
	push := func(r *running, token, body string) (int, string) {
		return r.send(t, http.MethodPost, "/api/v1/replication/push", body, append(bearer(token), "Content-Type", "application/json")...)
	}
	var pushed struct {
		Results []struct {
			Target, Repository string
			Head               int64
			Caught             bool
			Repositories       []struct {
				Repository, State string
				Cursor            int64
			}
			Error string
		}
	}
	code, body = push(src, tokenCacheAdmin, `{"repositories": ["files"], "wait_seconds": 10}`)
	if err := json.Unmarshal([]byte(body), &pushed); code != http.StatusOK || err != nil || len(pushed.Results) != 1 {
		t.Fatalf("push = %d %s", code, body)
	}
	if r := pushed.Results[0]; r.Target != "eu" || r.Repository != "files" || !r.Caught || r.Error != "" || len(r.Repositories) != 1 ||
		r.Repositories[0].Repository != "mirror" || r.Repositories[0].Cursor < r.Head || r.Repositories[0].State != replication.NotifyCurrent {
		t.Errorf("push = %s", body)
	}
	for what, tc := range map[string]struct {
		r           *running
		token, body string
		want        int
	}{
		"a viewer":                        {src, tokenCacheViewer, `{}`, http.StatusForbidden},
		"an unknown repository":           {src, tokenCacheAdmin, `{"repositories": ["nope"]}`, http.StatusNotFound},
		"a wait that is too long":         {src, tokenCacheAdmin, `{"wait_seconds": 600}`, http.StatusBadRequest},
		"an unknown field":                {src, tokenCacheAdmin, `{"force": true}`, http.StatusBadRequest},
		"a target, which notifies nobody": {tgt, tokenCacheAdmin, `{}`, http.StatusNotFound},
	} {
		if code, body := push(tc.r, tc.token, tc.body); code != tc.want {
			t.Errorf("push by %s = %d %s, want %d", what, code, body, tc.want)
		}
	}

	// A forged notification, and one for a repository the target does not
	// replicate, get the same refusal.
	notify := func(secret, repo string) (int, string) {
		b, _ := json.Marshal(replication.Notification{InstallID: "x", Repository: repo, Head: 1 << 40})
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, tgt.url+"/api/v1/replication/notify", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		webhook.Sign(req.Header, []byte(secret), "ntf_forged", time.Now(), b)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(out)
	}
	forgedCode, forged := notify("not-the-secret-of-anything-at-all", "files")
	unknownCode, unknown := notify(notifySecret, "other")
	if forgedCode != http.StatusUnauthorized || unknownCode != http.StatusUnauthorized || forged != unknown {
		t.Errorf("forged = %d %s, unknown repository = %d %s", forgedCode, forged, unknownCode, unknown)
	}
	// The source replicates nothing and takes no notification: the admin
	// API answers for the path, as for any it does not know.
	if code, out := src.send(t, http.MethodPost, "/api/v1/replication/notify", "{}"); code == http.StatusOK || strings.Contains(out, "notification") {
		t.Errorf("the source's notify route = %d %s", code, out)
	}

	if code, body := src.send(t, http.MethodDelete, "/repository/files/dist/app.tgz", "", bearer(tokenWriter)...); code/100 != 2 {
		t.Fatalf("delete = %d %s", code, body)
	}
	waitFor("the delete reaches the target", func() bool {
		code, _ := tgt.get(t, "/repository/mirror/dist/app.tgz", bearer(tokenWriter)...)
		return code == http.StatusNotFound
	})
	if code, out := tgt.get(t, "/metrics"); code != http.StatusOK ||
		!strings.Contains(out, `stowhouse_replication_notifications_received_total{repo="mirror",result="pulling"}`) ||
		!strings.Contains(out, `stowhouse_replication_notifications_rejected_total{reason="signature"} 1`) ||
		!strings.Contains(out, `stowhouse_replication_notified_pull_seconds_count{repo="mirror"}`) {
		t.Errorf("target metrics lack the notification series")
	}
	if code, out := src.get(t, "/metrics"); code != http.StatusOK || !strings.Contains(out, `stowhouse_replication_notifications_sent_total{target="eu",result="delivered"}`) {
		t.Errorf("source metrics lack the notification series")
	}
}
