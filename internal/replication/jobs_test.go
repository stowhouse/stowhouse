package replication

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

func jobRun(t *testing.T, s *testutil.Store, id string) (meta.JobRun, bool) {
	t.Helper()
	m, err := s.ListJobRuns(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	r, ok := m[id]
	return r, ok
}

// TestPrunerNow: Now runs before the next-run time, which it moves, and
// still keeps to the retention period and the lock.
func TestPrunerNow(t *testing.T) {
	s := newSource(t)
	now := time.Now()
	s.store.SetGCClock(func() time.Time { return now })
	t.Cleanup(func() { s.store.SetGCClock(time.Now) })
	s.publish("npm", "lib", "1.0.0", nil)
	s.publish("npm", "lib", "2.0.0", nil)
	// A read of the feed numbers the changes, which a tombstone needs.
	if resp, _ := s.get(t, "/api/v1/replication/npm/feed?after=0", tokReplicate); resp.StatusCode != http.StatusOK {
		t.Fatalf("feed = %d", resp.StatusCode)
	}
	if _, err := s.store.DeleteHostedVersion(t.Context(), "npm", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	p := &Pruner{Store: s.store, Retention: 24 * time.Hour, Logger: testLogger(), Jobs: jobs.NewRecorder(s.store, nil)}
	if n, err := p.Now(t.Context()); n != 0 || err != nil {
		t.Fatalf("Now within the retention period = %d, %v", n, err)
	}
	now = now.Add(25 * time.Hour)
	if err := s.store.SetPruneSchedule(t.Context(), meta.PruneSchedule{NextRun: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if n, err := p.Once(t.Context()); n != 0 || err != nil {
		t.Fatalf("Once before the next-run time = %d, %v", n, err)
	}
	held := &Pruner{Store: lockedStore{Store: s.store}, Retention: time.Hour}
	if n, err := held.Now(t.Context()); n != 0 || err != nil {
		t.Fatalf("Now without the lock = %d, %v", n, err)
	}
	if n, err := p.Now(t.Context()); n == 0 || err != nil {
		t.Fatalf("Now = %d, %v", n, err)
	}
	if sc, err := s.store.PruneSchedule(t.Context()); err != nil || !sc.NextRun.After(now.Add(time.Minute)) {
		t.Errorf("schedule = %+v, %v", sc, err)
	}
	if r, ok := jobRun(t, s.store, jobs.TombstonePrune); !ok || r.Failed {
		t.Errorf("recorded %+v, %t", r, ok)
	}
}

// TestPullerCatchUp: CatchUp applies page after page, leaves a round that
// is going on alone, and a source that was never reached is on record as a
// failure although there is no replication state yet.
func TestPullerCatchUp(t *testing.T) {
	s := newSource(t)
	for _, v := range []string{"1.0.0", "2.0.0", "3.0.0"} {
		s.publish("npm", "lib", v, nil)
	}
	tg := newTarget(t, s, func(o *PullerOptions) { o.Repo.Replication.PageSize = 1 })
	tg.p.round.Lock()
	if err := tg.p.CatchUp(t.Context()); err != nil || len(tg.applier.batches) != 0 {
		t.Fatalf("CatchUp during a round = %v, %d batches", err, len(tg.applier.batches))
	}
	tg.p.round.Unlock()
	if err := tg.p.CatchUp(t.Context()); err != nil || len(tg.applier.batches) < 3 {
		t.Fatalf("CatchUp = %v, %d batches", err, len(tg.applier.batches))
	}

	var rec *testutil.Store
	down := newTarget(t, s, func(o *PullerOptions) {
		o.Repo.Replication.SourceURL = "http://127.0.0.1:1"
		rec, _ = o.Store.(*testutil.Store)
		o.Jobs = jobs.NewRecorder(rec, nil)
	})
	if err := down.p.CatchUp(t.Context()); err == nil {
		t.Fatal("a source that is down was pulled")
	}
	if _, err := rec.GetReplicationState(t.Context(), "mirror"); !errors.Is(err, meta.ErrNotFound) {
		t.Fatalf("state = %v", err)
	}
	if r, ok := jobRun(t, rec, "replication:mirror"); !ok || r.Error != jobs.ReasonOther {
		t.Errorf("recorded %+v, %t", r, ok)
	}
}
