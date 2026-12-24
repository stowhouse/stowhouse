package meta

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/coord"
)

// TestPostgresAgentEvents: the table the filters by agent run read follows
// the audit log, whichever way its rows are written, stripped or deleted.
func TestPostgresAgentEvents(t *testing.T) {
	ctx := context.Background()
	s := newTestPostgres(t)
	cutoff := time.Now().Add(-24 * time.Hour)
	ev := func(run int64) AuditEvent {
		e := AuditEvent{Time: cutoff.Add(-time.Hour), Repo: "npm", Action: ActionServe, Principal: "ci",
			Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "x", Version: "1"}}
		if run != 0 {
			e.AgentRun, e.AgentName, e.RunID = run, "fixer", "r1"
		}
		return e
	}
	if _, err := s.AppendAudit(ctx, ev(1)); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendAuditBatch(ctx, []AuditEvent{ev(0), ev(1), ev(2)}); err != nil {
		t.Fatal(err)
	}
	ids := func() []int64 {
		t.Helper()
		rows, err := s.pool.Query(ctx, `SELECT audit_id FROM audit_agent_events ORDER BY audit_id`)
		if err != nil {
			t.Fatal(err)
		}
		got, err := collect(rows, func(r pgx.Row) (id int64, err error) { return id, r.Scan(&id) })
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	all, err := s.ListAudit(ctx, AuditFilter{})
	if err != nil || len(all) != 4 {
		t.Fatal(all, err)
	}
	first, second, third := all[0].ID, all[2].ID, all[3].ID
	if got := ids(); !reflect.DeepEqual(got, []int64{first, second, third}) {
		t.Fatalf("events of runs = %v", got)
	}
	// Without a principal, an owner or an address the labels alone still make
	// a row personal, and stripping takes them away.
	if _, err := s.pool.Exec(ctx, `UPDATE audit_log SET principal = ''`); err != nil {
		t.Fatal(err)
	}
	rows, err := s.AuditPruneRows(ctx, cutoff, 0, 10)
	if err != nil || len(rows) != 4 || !rows[0].Personal || rows[1].Personal {
		t.Fatalf("rows to prune = %+v, %v", rows, err)
	}
	if _, err := s.PruneAudit(ctx, cutoff, []int64{first}, []int64{second}); err != nil {
		t.Fatal(err)
	}
	if got := ids(); !reflect.DeepEqual(got, []int64{third}) {
		t.Errorf("events of runs after the prune = %v, want %d", got, third)
	}
	if left, err := s.ListAudit(ctx, AuditFilter{Limit: 2}); err != nil || left[1].ID != second || left[1].AgentRun != 0 || left[1].AgentName != "" || left[1].RunID != "" {
		t.Errorf("stripped = %+v, %v", left, err)
	}
	// The plain delete of a previous release.
	if _, err := s.pool.Exec(ctx, `DELETE FROM audit_log`); err != nil {
		t.Fatal(err)
	}
	if got := ids(); len(got) != 0 {
		t.Errorf("events of runs of an empty log = %v", got)
	}
}
