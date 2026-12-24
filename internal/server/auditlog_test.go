package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const auditSinkEnv = "STOWHOUSE_SERVER_TEST_AUDIT_SINK" //nolint:gosec // A variable's name.

// TestAuditRetentionPostgres ages a node's whole audit log and starts a
// second replica with audit.retention: what the API says about versions and
// packages stays as it was, and the history is gone.
func TestAuditRetentionPostgres(t *testing.T) {
	dsn := postgresDSN(t)
	t.Setenv("STOWHOUSE_SERVER_TEST_DSN", dsn)
	t.Setenv(auditSinkEnv, "Bearer s3cret-credential")
	sink := httptest.NewServer(http.NotFoundHandler())
	defer sink.Close()
	w := newWorld(t)
	schema := testSchema(t, dsn)
	cfg := w.adminConfig(t, "")
	cfg.Storage.Metadata.Postgres.Schema = schema
	a := start(t, Options{Config: cfg, Version: "test-build"})
	a.waitReady(t)
	admin := bearer(tokenCacheAdmin)
	a.get(t, "/repository/npm/left-pad")
	a.get(t, "/repository/npm/left-pad/-/left-pad-1.3.0.tgz")

	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	table := pgx.Identifier{schema, "audit_log"}.Sanitize()
	count := func(where string) (n int) {
		t.Helper()
		if err := conn.QueryRow(t.Context(), "SELECT count(*) FROM "+table+" WHERE "+where).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	waitFor := func(what string, r *running, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: not in time\n%s", what, r.logs.String())
			}
		}
	}
	waitFor("the first node's rows", a, func() bool { return count("action = 'decision' AND decision = 'deny'") > 0 })
	time.Sleep(200 * time.Millisecond) // Whatever else the requests recorded.
	if _, err := conn.Exec(t.Context(), "UPDATE "+table+" SET occurred_at = occurred_at - interval '60 days'"); err != nil {
		t.Fatal(err)
	}
	// Rows that are history, and one refusal that a later decision replaced.
	if _, err := conn.Exec(t.Context(), "INSERT INTO "+table+` (occurred_at, repo, action, ecosystem, name, version, decision, principal, rule, reason, client_ip, dry_run)
		SELECT now() - interval '40 days', 'npm', a, 'npm', 'left-pad', '0.0.1', d, 'someone', '', '', '192.0.2.1', false
		FROM (VALUES ('serve', ''), ('decision', 'deny'), ('decision', 'allow')) v(a, d)`); err != nil {
		t.Fatal(err)
	}
	type decision struct {
		ID                     int64
		Decision, Rule, Reason string
	}
	state := func(r *running) string {
		t.Helper()
		var v struct {
			Versions []struct {
				Version  string
				Decision *decision
			}
		}
		code, body := r.get(t, "/api/v1/repositories/npm/versions?package=left-pad", admin...)
		if err := json.Unmarshal([]byte(body), &v); code != http.StatusOK || err != nil {
			t.Fatalf("versions: %d %s", code, body)
		}
		refused := []string{}
		for _, x := range v.Versions {
			if x.Decision != nil && x.Decision.Decision != "allow" {
				refused = append(refused, fmt.Sprint(x.Version, *x.Decision))
			}
		}
		if len(refused) == 0 {
			t.Fatalf("no refused version: %s", body)
		}
		code, search := r.get(t, "/api/v1/search?q=left-pad", admin...)
		if code != http.StatusOK {
			t.Fatalf("search: %d %s", code, search)
		}
		return strings.Join(refused, "\n") + "\n" + search
	}
	// Only who asked is taken out of the decisions that stay.
	before := strings.ReplaceAll(state(a), `,"client_ip":"192.0.2.1","principal":"someone"`, "")

	cfg2 := *cfg
	cfg2.Storage.Blob.FS = &config.FSBlob{Path: cfg.Storage.Blob.FS.Path}
	cfg2.Audit.Retention = config.Duration(30 * 24 * time.Hour)
	cfg2.Audit.Forward = []config.AuditSink{{Name: "siem", URL: sink.URL + "/T0KEN", AllowPrivateAddresses: true, Timeout: config.Duration(time.Second)}}
	b := start(t, Options{Config: &cfg2, Version: "test-build"})
	b.waitReady(t)
	waitFor("the end of the run", b, func() bool { return count("action = 'audit_prune' AND reason LIKE 'finished: deleted %'") == 1 })
	old := "occurred_at < now() - interval '30 days'"
	if n := count(old + " AND (action <> 'decision' OR principal <> '' OR client_ip <> '')"); n != 0 {
		t.Errorf("%d old rows are history or say who asked", n)
	}
	if n := count(old + " AND version = '0.0.1' AND decision = 'deny'"); n != 0 {
		t.Error("a refusal that a later decision replaced is still there")
	}
	for _, r := range []*running{a, b} {
		if after := state(r); after != before {
			t.Errorf("the state changed from\n%s\nto\n%s", before, after)
		}
	}
	_, settings := b.get(t, "/api/v1/settings", admin...)
	_, metrics := b.get(t, "/metrics")
	if !strings.Contains(settings, "audit.forward") || !strings.Contains(settings, "audit.retention") ||
		!strings.Contains(metrics, `stowhouse_audit_forwarded_total{sink="siem"} 0`) || !strings.Contains(metrics, `stowhouse_audit_prune_runs_total{result="success"} 1`) {
		t.Errorf("settings or metrics lack the audit log's:\n%s", settings)
	}
	for what, s := range map[string]string{"settings": settings, "metrics": metrics, "log": b.logs.String(), "audit": b.audit.String()} {
		if strings.Contains(s, "T0KEN") {
			t.Errorf("%s has the sink's URL", what)
		}
	}
	for _, r := range []*running{b, a} {
		if err := r.stop(t); err != nil {
			t.Error(err)
		}
	}
}

// TestAuditLogRefusesToStart: a configuration that cannot do what it says
// stops the start.
func TestAuditLogRefusesToStart(t *testing.T) {
	w := newWorld(t)
	for name, audit := range map[string]config.Audit{
		"retention": {Retention: config.Duration(config.MinAuditRetention)},
		"forward":   {Forward: []config.AuditSink{{Name: "siem", URL: "https://siem.example", Timeout: config.Duration(time.Second)}}},
	} {
		cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\n")
		audit.Output = cfg.Audit.Output
		cfg.Audit = audit
		_, err := New(t.Context(), Options{Config: cfg, AuditOutput: &testutil.SyncBuffer{},
			OpenMeta: func(context.Context, config.Metadata) (meta.Store, error) { return testutil.NewStore(), nil }})
		if err == nil || !strings.Contains(err.Error(), "supports neither") {
			t.Errorf("%s: New = %v", name, err)
		}
	}
}

// TestAuditSinkCredentialAtStart: a missing credential is found at the start.
func TestAuditSinkCredentialAtStart(t *testing.T) {
	dsn := postgresDSN(t)
	t.Setenv("STOWHOUSE_SERVER_TEST_DSN", dsn)
	t.Setenv(auditSinkEnv, "")
	cfg := newWorld(t).configWith(t, testSchema(t, dsn), "auth: {anonymous_read: true}\n")
	cfg.Audit.Forward = []config.AuditSink{{Name: "siem", URL: "https://siem.example", AuthorizationEnv: auditSinkEnv, Timeout: config.Duration(time.Second)}}
	if _, err := New(t.Context(), Options{Config: cfg, AuditOutput: &testutil.SyncBuffer{}}); err == nil || !strings.Contains(err.Error(), auditSinkEnv) {
		t.Errorf("New = %v", err)
	}
}
