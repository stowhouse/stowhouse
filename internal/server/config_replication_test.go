package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const tokenSiteAdmin = "stw_server_site_admin" //nolint:gosec // Test token.

// until polls ok until it holds, failing after a minute.
func until(t *testing.T, r *running, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within a minute\nlogs: %s", what, r.logs.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestConfigReplicationPostgres runs a source and a target of two replicas,
// each site on a schema of its own: what an admin creates at the source is
// served by both replicas of the target, which may not change it; what the
// target does not allow is listed there with its reason and audited once;
// and what the source deletes goes.
func TestConfigReplicationPostgres(t *testing.T) {
	dsn := postgresDSN(t)
	t.Setenv("STOWHOUSE_SERVER_TEST_DSN", dsn)
	t.Setenv("STOWHOUSE_TEST_REPLICA_TOKEN", tokenReplica)
	w := newWorld(t)
	t.Setenv(oidcSecretEnv, "server-test-secret")
	tokens := `ui:
  enabled: false
  oidc: {issuer: "` + testutil.NewOIDCProvider(t, "server-test-secret", false).URL + `", client_id: stowhouse, client_secret_env: ` + oidcSecretEnv + `, admin_groups: [admins]}
auth:
  anonymous_read: true
  tokens:
    - {name: replica, sha256: ` + auth.Hash(tokenReplica) + `, repositories: ["*"], scopes: [replicate]}
    - {name: admin, sha256: ` + auth.Hash(tokenSiteAdmin) + `, repositories: ["*"], scopes: [admin]}
`
	// The admin API comes with the UI, whose base URL only signing in needs.
	withUI := func(extra string) *config.Config {
		cfg := w.configWith(t, testSchema(t, dsn), tokens+runtimeBlock(true)+extra)
		cfg.UI.Enabled, cfg.Server.BaseURL = true, "http://127.0.0.1"
		return cfg
	}
	src := start(t, Options{Config: withUI("replication: {source: true, serve_config: true}\n")})
	src.waitReady(t)
	tgtCfg := withUI(`replication:
  config:
    source_url: ` + src.url + `
    token_env: STOWHOUSE_TEST_REPLICA_TOKEN
    interval: 50ms
    rules: ["*"]
    repositories: ["*"]
    required_policy: []
    upstream_hosts: ["` + strings.TrimPrefix(w.npm.URL, "http://") + `"]
    allow: [unverified]
`)
	a, b := start(t, Options{Config: tgtCfg}), start(t, Options{Config: tgtCfg})
	a.waitReady(t)
	b.waitReady(t)
	ctx := t.Context()

	if _, err := src.srv.Admin().CreateRule(ctx, "alice", config.Rule{Name: "young", Type: "min-age", MinAge: config.Duration(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := src.srv.Admin().Create(ctx, "alice", w.npm2("young")); err != nil {
		t.Fatal(err)
	}
	open, yes := w.npm2(), true
	open.Name, open.AnonymousRead = "open", &yes
	if _, err := src.srv.Admin().Create(ctx, "alice", open); err != nil {
		t.Fatal(err)
	}
	for _, r := range []*running{a, b} {
		until(t, r, "npm2 served", func() bool { code, _ := r.get(t, "/repository/npm2/is-number"); return code == http.StatusOK })
	}
	got, err := b.srv.Admin().Get(ctx, "npm2")
	if err != nil || !got.Replicated {
		t.Fatalf("npm2 = %+v %v", got, err)
	}
	if err := b.srv.Admin().Delete(ctx, "bob", "npm2", got.Version); !errors.Is(err, admin.ErrReplicated) {
		t.Errorf("delete at the target: %v", err)
	}
	if code, out := a.send(t, http.MethodDelete, "/api/v1/repositories/npm2", "", append(bearer(tokenSiteAdmin), "If-Match", `"`+"1"+`"`)...); code != http.StatusConflict || !strings.Contains(out, "read_only") {
		t.Errorf("DELETE at the target = %d %s", code, out)
	}

	var status struct {
		Failing bool                 `json:"failing"`
		Refused []meta.ConfigRefusal `json:"refused"`
	}
	until(t, a, "the refusal", func() bool {
		_, out := a.get(t, "/api/v1/replication/config/status", bearer(tokenSiteAdmin)...)
		return json.Unmarshal([]byte(out), &status) == nil && len(status.Refused) == 1
	})
	if r := status.Refused[0]; status.Failing || r.Name != "open" || r.Reason != admin.RefusedNotAllowed || !strings.Contains(r.Message, "anonymous_read") {
		t.Errorf("status %+v", status)
	}
	if code, _ := src.get(t, "/api/v1/replication/config/status", bearer(tokenSiteAdmin)...); code != http.StatusNotFound {
		t.Errorf("status at the source = %d", code)
	}

	// The rounds are a background job of the target, which a person can start.
	until(t, b, "the job's last run", func() bool {
		j, err := b.srv.jobs.Get(ctx, jobs.ConfigReplication)
		if err != nil {
			t.Fatal(err)
		}
		return j.Runnable && j.Outcome() == jobs.OutcomeSucceeded && !j.Last.LastSuccessAt.IsZero()
	})
	until(t, b, "the job started by hand", func() bool {
		err := b.srv.jobs.Run(ctx, jobs.ConfigReplication, jobs.Caller{Principal: "bob"})
		if err != nil && !errors.Is(err, jobs.ErrBusy) {
			t.Fatal(err)
		}
		return err == nil
	})
	if j, err := src.srv.jobs.Get(ctx, jobs.ConfigReplication); err != nil || j.Runnable || !strings.Contains(j.Why(), "replication.config") {
		t.Errorf("the job at the source = %+v, %v", j, err)
	}

	if err := src.srv.Admin().Delete(ctx, "alice", "open", mustVersion(t, src, "open")); err != nil {
		t.Fatal(err)
	}
	if err := src.srv.Admin().Delete(ctx, "alice", "npm2", mustVersion(t, src, "npm2")); err != nil {
		t.Fatal(err)
	}
	for _, r := range []*running{a, b} {
		until(t, r, "npm2 gone", func() bool { code, _ := r.get(t, "/repository/npm2/is-number"); return code == http.StatusNotFound })
	}
	events, err := a.srv.meta.ListAudit(ctx, meta.AuditFilter{Repo: "open"})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range events {
		if e.Action == meta.ActionImportRefuse && e.Coordinates.Name == "repository/open" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the refusal was audited %d times, want once", n)
	}
}

func mustVersion(t *testing.T, r *running, name string) int64 {
	t.Helper()
	x, err := r.srv.Admin().Get(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	return x.Version
}

// TestConfigReplicationOptIn: replication.source alone does not serve the
// configuration.
func TestConfigReplicationOptIn(t *testing.T) {
	r := start(t, fakeOptions(replicationConfig(t, "  - {name: npm-internal, format: npm, type: hosted}", `replication: {source: true}
auth:
  tokens:
    - {name: replica, sha256: `+auth.Hash(tokenReplica)+`, repositories: ["*"], scopes: [replicate]}
`), newFakeStore()))
	r.waitReady(t)
	if code, out := r.get(t, "/api/v1/replication/config", bearer(tokenReplica)...); code != http.StatusNotFound {
		t.Errorf("= %d %s", code, out)
	}
}
