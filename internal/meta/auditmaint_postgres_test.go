package meta

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
)

func appendAuditAt(t *testing.T, s *Postgres, at time.Time, name, action, decision string) int64 {
	t.Helper()
	id, err := s.AppendAudit(context.Background(), AuditEvent{Time: at, Repo: "npm", Action: action, Decision: decision,
		Coordinates: coord.Coordinates{Ecosystem: "npm", Name: name, Version: "1"}, ClientIP: "192.0.2.1", Principal: "ci", OwnerUserID: 7})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestPostgresPruneAudit(t *testing.T) {
	ctx := context.Background()
	s := newTestPostgres(t)
	const keep = 30 * 24 * time.Hour
	cutoff, last, err := s.AuditExpired(ctx, keep)
	if err != nil || last != 0 || time.Since(cutoff.Add(keep)).Abs() > time.Minute {
		t.Fatalf("AuditExpired = %v, %d, %v", cutoff, last, err)
	}
	old := cutoff.Add(-time.Hour)
	a := appendAuditAt(t, s, old, "a", ActionServe, "")
	b := appendAuditAt(t, s, old, "b", ActionDecision, "deny")
	c := appendAuditAt(t, s, cutoff, "c", ActionServe, "")
	if _, last, err := s.AuditExpired(ctx, time.Since(cutoff.Add(-time.Minute))); last != b || err != nil {
		t.Errorf("last expired ID = %d, %v; want %d", last, err, b)
	}
	rows, err := s.AuditPruneRows(ctx, cutoff, 0, 10)
	want := []AuditPruneRow{
		{ID: a, Repo: "npm", Name: "a", Expired: true, Personal: true},
		{ID: b, Repo: "npm", Name: "b", Expired: true, Decision: true, Personal: true},
		{ID: c, Repo: "npm", Name: "c", Personal: true},
	}
	if err != nil || !reflect.DeepEqual(rows, want) {
		t.Fatalf("AuditPruneRows = %+v, %v; want %+v", rows, err, want)
	}
	if rows, err = s.AuditPruneRows(ctx, cutoff, a, 1); err != nil || len(rows) != 1 || rows[0].ID != b {
		t.Errorf("second page = %+v, %v", rows, err)
	}
	// The row that is not old enough survives being asked for.
	n, err := s.PruneAudit(ctx, cutoff, []int64{a, c}, []int64{b})
	if err != nil || n != 1 {
		t.Fatalf("PruneAudit = %d, %v; want 1", n, err)
	}
	evs, err := s.ListAudit(ctx, AuditFilter{})
	if err != nil || len(evs) != 2 || evs[0].ID != b || evs[1].ID != c {
		t.Fatalf("left %+v, %v", evs, err)
	}
	if e := evs[0]; e.Principal != "" || e.ClientIP != "" || e.OwnerUserID != 0 || e.Decision != "deny" || !e.Time.Equal(old.Truncate(time.Microsecond)) {
		t.Errorf("stripped row = %+v", e)
	}
	if evs[1].Principal != "ci" {
		t.Errorf("young row = %+v", evs[1])
	}
	if n, err := s.PruneAudit(ctx, cutoff, nil, nil); n != 0 || err != nil {
		t.Errorf("empty PruneAudit = %d, %v", n, err)
	}
}

func TestPostgresAuditSinks(t *testing.T) {
	ctx := context.Background()
	s := newTestPostgres(t)
	if id, err := s.AuditSink(ctx, "early"); id != 0 || err != nil {
		t.Fatalf("sink of an empty log = %d, %v", id, err)
	}
	now := time.Now()
	a := appendAuditAt(t, s, now, "a", ActionServe, "")
	b := appendAuditAt(t, s, now.Add(time.Second), "b", ActionServe, "")
	if id, err := s.LastAuditID(ctx); id != b || err != nil {
		t.Errorf("LastAuditID = %d, %v", id, err)
	}
	// A new sink starts at the newest event, one that exists stays.
	for range 2 {
		if id, err := s.AuditSink(ctx, "late"); id != b || err != nil {
			t.Fatalf("new sink = %d, %v; want %d", id, err, b)
		}
	}
	if id, err := s.AuditSink(ctx, "early"); id != 0 || err != nil {
		t.Errorf("known sink = %d, %v", id, err)
	}
	for _, tt := range []struct {
		from, to int64
		want     bool
	}{{0, a, true}, {0, b, false}, {a, 0, false}, {a, a, true}} {
		if ok, err := s.AdvanceAuditSink(ctx, "early", tt.from, tt.to); ok != tt.want || err != nil {
			t.Errorf("advance %d to %d = %v, %v", tt.from, tt.to, ok, err)
		}
	}
	st, err := s.AuditSinks(ctx, []string{"early", "late", "none"})
	want := map[string]AuditSinkState{"early": {LastID: a, Waiting: toDB(now.Add(time.Second))}, "late": {LastID: b}}
	if err != nil || !reflect.DeepEqual(st, want) {
		t.Errorf("AuditSinks = %+v, %v; want %+v", st, err, want)
	}
}
