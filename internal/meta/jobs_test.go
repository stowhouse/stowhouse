package meta

import (
	"context"
	"errors"
	"testing"
	"time"
)

func testJobRuns(t *testing.T, s Store) {
	ctx := t.Context()
	list := func() map[string]JobRun {
		t.Helper()
		m, err := s.ListJobRuns(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := list(); len(m) != 0 {
		t.Fatalf("runs of a new store = %v", m)
	}
	put := func(job, trigger string, took time.Duration, reason string) {
		t.Helper()
		if err := s.PutJobRun(ctx, job, trigger, took, reason); err != nil {
			t.Fatal(err)
		}
	}
	put("a", "schedule", time.Minute, "")
	put("b", "api", -time.Second, "it failed")
	m := list()
	a, b := m["a"], m["b"]
	if len(m) != 2 || a.Job != "a" || a.Trigger != "schedule" || a.Failed || a.Error != "" || a.FinishedAt.Sub(a.StartedAt) != time.Minute || !a.LastSuccessAt.Equal(a.FinishedAt) {
		t.Errorf("a = %+v", a)
	}
	if b.Trigger != "api" || !b.Failed || b.Error != "it failed" || !b.LastSuccessAt.IsZero() || b.FinishedAt.Before(b.StartedAt) {
		t.Errorf("b = %+v", b)
	}
	// A failure keeps the last success, and a success clears the failure.
	put("a", "api", 0, "it failed")
	put("b", "schedule", 0, "")
	m = list()
	if got := m["a"]; len(m) != 2 || !got.Failed || got.Trigger != "api" || !got.LastSuccessAt.Equal(a.FinishedAt) {
		t.Errorf("a after a failure = %+v, want the success of %v", got, a.FinishedAt)
	}
	if got := m["b"]; got.Failed || got.Error != "" || !got.LastSuccessAt.Equal(got.FinishedAt) {
		t.Errorf("b after a success = %+v", got)
	}
	for _, bad := range [][3]string{{"", "api", ""}, {"a", "", ""}, {"a\x00", "api", ""}, {"a", "api", "\xff"}} {
		if err := s.PutJobRun(ctx, bad[0], bad[1], 0, bad[2]); !errors.Is(err, ErrInvalid) {
			t.Errorf("PutJobRun(%q) = %v, want ErrInvalid", bad, err)
		}
	}
}

func testJobHistories(t *testing.T, s Store) {
	ctx := t.Context()
	evictions := []string{"evict", "fill"}
	gcRun := func() JobRun {
		t.Helper()
		r, err := s.LastGCRun(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	ret := func(among bool) JobRun {
		t.Helper()
		r, err := s.LastRetentionRun(ctx, evictions, among)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if gcRun() != (JobRun{}) || ret(true) != (JobRun{}) || ret(false) != (JobRun{}) {
		t.Fatal("a new store has runs")
	}
	startGC := func(trigger string) int64 {
		t.Helper()
		id, err := s.StartGCRun(ctx, GCRun{Mode: GCModeDryRun, Trigger: trigger, Principal: "a"})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	id := startGC("schedule")
	if r := gcRun(); r.Trigger != "schedule" || r.StartedAt.IsZero() || !r.FinishedAt.IsZero() || r.Failed || !r.LastSuccessAt.IsZero() {
		t.Errorf("running GC = %+v", r)
	}
	if err := s.FinishGCRun(ctx, GCRun{ID: id, Mode: GCModeDryRun}); err != nil {
		t.Fatal(err)
	}
	good := gcRun()
	if good.FinishedAt.IsZero() || !good.LastSuccessAt.Equal(good.FinishedAt) {
		t.Errorf("finished GC = %+v", good)
	}
	if err := s.FinishGCRun(ctx, GCRun{ID: startGC("api"), Mode: GCModeDryRun, Error: "dial tcp 10.1.2.3"}); err != nil {
		t.Fatal(err)
	}
	if r := gcRun(); r.Trigger != "api" || !r.Failed || r.Error != "" || !r.LastSuccessAt.Equal(good.FinishedAt) {
		t.Errorf("failed GC = %+v", r)
	}

	for _, tc := range []struct{ trigger, state string }{{"schedule", RetentionDone}, {"fill", RetentionFailed}, {"evict", RetentionRunning}} {
		run := RetentionRun{Mode: RetentionModeDelete, Trigger: tc.trigger, Principal: "a", State: RetentionRunning}
		id, err := s.StartRetentionRun(ctx, run)
		if err != nil {
			t.Fatal(err)
		}
		if tc.state == RetentionRunning {
			continue
		}
		run.ID, run.State = id, tc.state
		if tc.state == RetentionFailed {
			run.Error = "dial tcp 10.1.2.3"
		}
		if err := s.FinishRetentionRun(ctx, run); err != nil {
			t.Fatal(err)
		}
		if tc.state == RetentionFailed {
			if r := ret(true); r.Trigger != "fill" || !r.Failed || r.Error != "" || !r.LastSuccessAt.IsZero() {
				t.Errorf("failed eviction = %+v", r)
			}
		}
	}
	if r := ret(false); r.Trigger != "schedule" || r.Failed || r.LastSuccessAt.IsZero() || !r.LastSuccessAt.Equal(r.FinishedAt) {
		t.Errorf("retention = %+v", r)
	}
	if r := ret(true); r.Trigger != "evict" || !r.FinishedAt.IsZero() || r.Failed {
		t.Errorf("eviction = %+v", r)
	}
}

func testHeldLocks(t *testing.T, s Store) {
	names := []string{LockOSVSync, LockDecisionGC, LockSessionGC}
	want := func(what string, held ...string) {
		t.Helper()
		m, err := s.HeldLocks(t.Context(), names)
		if err != nil || len(m) != len(held) {
			t.Fatalf("%s: HeldLocks = %v, %v; want %v", what, m, err, held)
		}
		for _, n := range held {
			if !m[n] {
				t.Errorf("%s: %s is not held: %v", what, n, m)
			}
		}
	}
	want("none")
	a, ok, err := s.TryLock(t.Context(), LockOSVSync)
	if err != nil || !ok {
		t.Fatalf("TryLock = %v, %v", ok, err)
	}
	b, ok, err := s.TryLock(t.Context(), LockSessionGC)
	if err != nil || !ok {
		t.Fatalf("TryLock = %v, %v", ok, err)
	}
	want("two", LockOSVSync, LockSessionGC)
	a()
	want("one", LockSessionGC)
	b()
	want("released")
	if m, err := s.HeldLocks(t.Context(), nil); err != nil || len(m) != 0 {
		t.Errorf("HeldLocks of nothing = %v, %v", m, err)
	}
}

// TestPostgresHeldLocksAcrossReplicas: a lock is seen by every replica, and
// not by a deployment in another schema of the database.
func TestPostgresHeldLocksAcrossReplicas(t *testing.T) {
	dsn := testDSN(t)
	schema := newTestSchema(t, dsn)
	a, b := openTestPostgres(t, dsn, schema), openTestPostgres(t, dsn, schema)
	other := openTestPostgres(t, dsn, newTestSchema(t, dsn))
	unlock, ok, err := a.TryLock(context.Background(), LockSessionGC)
	if err != nil || !ok {
		t.Fatalf("TryLock = %v, %v", ok, err)
	}
	for name, tc := range map[string]struct {
		s    *Postgres
		want bool
	}{"holder": {a, true}, "other replica": {b, true}, "other deployment": {other, false}} {
		if m, err := tc.s.HeldLocks(t.Context(), []string{LockSessionGC, LockDecisionGC}); err != nil || m[LockSessionGC] != tc.want || m[LockDecisionGC] {
			t.Errorf("%s: HeldLocks = %v, %v; want %v", name, m, err, tc.want)
		}
	}
	unlock()
	if m, err := b.HeldLocks(t.Context(), []string{LockSessionGC}); err != nil || len(m) != 0 {
		t.Errorf("after the release: %v, %v", m, err)
	}
}
