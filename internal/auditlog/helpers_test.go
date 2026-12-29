package auditlog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/pgtest"
)

const day = 24 * time.Hour

// pgTemplate is the migrated database the Postgres tests copy. TestMain
// drops it.
var pgTemplate = pgtest.Template{Migrate: func(ctx context.Context, dsn string) error {
	s, err := meta.OpenPostgres(ctx, dsn, config.PostgresMetadata{Schema: pgtest.Schema})
	if err != nil {
		return err
	}
	return s.Close()
}}

func TestMain(m *testing.M) {
	code := m.Run()
	if err := pgTemplate.Drop(); err != nil {
		fmt.Fprintf(os.Stderr, "drop template database: %v\n", err)
		code = max(code, 1)
	}
	os.Exit(code)
}

// openStore returns a store in a database of the test's own, and a
// function that opens another one on it, as a second replica does.
func openStore(t *testing.T) (*meta.Postgres, func() *meta.Postgres) {
	t.Helper()
	dsn, schema := pgTemplate.Open(t, "auditlog")
	open := func() *meta.Postgres {
		s, err := meta.OpenPostgres(context.Background(), dsn, config.PostgresMetadata{Schema: schema, MaxConns: 4})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	return open(), open
}

func newRecorder(t *testing.T, store meta.AuditLog) (*audit.Recorder, *testutil.SyncBuffer) {
	t.Helper()
	out := &testutil.SyncBuffer{}
	rec, err := audit.New(audit.Options{Output: out, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	return rec, out
}

func event(at time.Time, action, name, version, decision string) meta.AuditEvent {
	return meta.AuditEvent{Time: at, Repo: "npm", Action: action, Decision: decision,
		Coordinates: coord.Coordinates{Ecosystem: "npm", Name: name, Version: version}, Principal: "ci", ClientIP: "192.0.2.7", OwnerUserID: 3}
}

func appendEvents(t *testing.T, s meta.AuditLog, es ...meta.AuditEvent) {
	t.Helper()
	if err := s.AppendAuditBatch(context.Background(), es); err != nil {
		t.Fatal(err)
	}
}

func listAll(t *testing.T, s meta.AuditLog, f meta.AuditFilter) []meta.AuditEvent {
	t.Helper()
	if f.Limit == 0 {
		f.Limit = 100000
	}
	es, err := s.ListAudit(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func scrape(r *metrics.Registry) string {
	var b bytes.Buffer
	r.WriteTo(&b)
	return b.String()
}

func testLogger(t *testing.T) (*slog.Logger, *testutil.SyncBuffer) {
	t.Helper()
	b := &testutil.SyncBuffer{}
	return slog.New(slog.NewTextHandler(b, nil)), b
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// brokenRecorder cannot write its log lines.
func brokenRecorder(store meta.AuditLog) (*audit.Recorder, error) {
	return audit.New(audit.Options{Output: brokenWriter{}, Store: store})
}
