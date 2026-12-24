package replication

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestReseedHorizon checks tombstone pruning end to end (ADR 0045
// section 4): a target that applied the deletes before they were pruned
// carries on; one whose cursor is below the horizon gets 410 with the
// code reseed_required, applies nothing, keeps its cursor and reports
// it; a target starting from nothing replicates the current state.
func TestReseedHorizon(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", map[string]string{"latest": "1.0.0"})
	s.publish("npm", "lib", "2.0.0", nil)
	offline, online := newTarget(t, s, nil), newTarget(t, s, nil)
	offline.round(t)
	online.round(t)
	stale := offline.state(t).Cursor
	if _, err := s.store.DeleteHostedVersion(t.Context(), "npm", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	online.round(t)
	if online.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") {
		t.Fatal("the delete did not reach the online target")
	}

	// A pruner whose retention has not passed prunes nothing; once it
	// has, it prunes the tombstones, and not while another replica holds
	// the lock. The period is counted on the database clock, which timed
	// the changes: an hour short of it nothing is pruned, whatever this
	// process's clock says.
	deleted := time.Now()
	dbNow := deleted
	s.store.SetGCClock(func() time.Time { return dbNow })
	t.Cleanup(func() { s.store.SetGCClock(time.Now) })
	p := &Pruner{Store: s.store, Retention: 24 * time.Hour, Logger: testLogger()}
	if n, err := p.Once(t.Context()); n != 0 || err != nil {
		t.Fatalf("Once within the retention period = %d, %v", n, err)
	}
	dbNow = deleted.Add(23 * time.Hour)
	if n, err := p.Once(t.Context()); n != 0 || err != nil {
		t.Fatalf("Once an hour short of the retention period on the database clock = %d, %v", n, err)
	}
	dbNow = deleted.Add(48 * time.Hour)
	held := &Pruner{Store: lockedStore{Store: s.store}, Retention: time.Hour}
	if n, err := held.Once(t.Context()); n != 0 || err != nil {
		t.Fatalf("Once without the lock = %d, %v", n, err)
	}
	if n, err := p.Once(t.Context()); n == 0 || err != nil {
		t.Fatalf("Once = %d, %v", n, err)
	}
	if _, err := (&Pruner{Store: s.store}).Once(t.Context()); err == nil {
		t.Error("a pruner without a retention period ran")
	}
	s.store.SetGCClock(time.Now)

	// The feed refuses the stale cursor, and says why.
	resp, body := s.get(t, "/api/v1/replication/npm/feed?after="+strconv.FormatInt(stale, 10), tokReplicate)
	var answer struct {
		Error, Code string
		Horizon     int64
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		t.Fatalf("body %q: %v", body, err)
	}
	if resp.StatusCode != http.StatusGone || answer.Code != CodeReseedRequired || answer.Horizon <= stale ||
		resp.Header.Get(HeaderHorizon) != strconv.FormatInt(answer.Horizon, 10) || !strings.Contains(answer.Error, "re-seed") {
		t.Fatalf("stale cursor = %d %s", resp.StatusCode, body)
	}
	// The cursor at the horizon has applied every pruned delete.
	resp, _ = s.get(t, "/api/v1/replication/npm/feed?after="+strconv.FormatInt(answer.Horizon, 10), tokReplicate)
	if resp.StatusCode != http.StatusOK || resp.Header.Get(HeaderHorizon) != strconv.FormatInt(answer.Horizon, 10) {
		t.Fatalf("cursor at the horizon = %d %v", resp.StatusCode, resp.Header)
	}

	applied := len(offline.applier.batches)
	if _, err := offline.p.Round(t.Context()); !errors.Is(err, ErrReseedRequired) {
		t.Fatalf("Round below the horizon = %v", err)
	}
	st := offline.state(t)
	if st.Cursor != stale || len(offline.applier.batches) != applied || !strings.Contains(st.LastError, "re-seed") {
		t.Errorf("after the refusal: cursor %d (was %d), %d batches (were %d), last error %q",
			st.Cursor, stale, len(offline.applier.batches), applied, st.LastError)
	}
	if m := offline.metrics(); !strings.Contains(m, `stowhouse_replication_errors_total{repo="mirror",reason="reseed_required"} 1`) {
		t.Errorf("metrics:\n%s", m)
	}

	// The target that kept up carries on past the horizon.
	s.publish("npm", "lib", "3.0.0", nil)
	online.round(t)
	if !online.applier.has(record.KindHostedVersion, "mirror", "lib", "3.0.0") {
		t.Error("the online target stopped after pruning")
	}
	// A target that starts from nothing gets the current state only.
	fresh := newTarget(t, s, nil)
	fresh.round(t)
	if fresh.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") || !fresh.applier.has(record.KindHostedVersion, "mirror", "lib", "2.0.0") {
		t.Error("a fresh target did not converge on the source's state")
	}
}

// TestPrunerStoreError checks a failing store ends the run with its
// error.
func TestPrunerStoreError(t *testing.T) {
	p := &Pruner{Store: pruneFails{testutil.NewStore()}, Retention: time.Hour, Logger: testLogger()}
	if _, err := p.Once(t.Context()); !errors.Is(err, errStore) {
		t.Fatalf("Once = %v", err)
	}
}

// pruneFails fails every prune.
type pruneFails struct{ *testutil.Store }

func (pruneFails) PruneTombstonesAfter(context.Context, time.Time, int64, int) (meta.TombstonePrune, error) {
	return meta.TombstonePrune{}, errStore
}

// TestPrunerClockError checks a run that cannot read the database clock
// fails before it prunes anything: it never falls back on its own.
func TestPrunerClockError(t *testing.T) {
	st := &backlog{Store: testutil.NewStore(), clockErr: errStore}
	p := &Pruner{Store: st, Retention: time.Hour, Logger: testLogger()}
	if n, err := p.Once(t.Context()); n != 0 || !errors.Is(err, errStore) || st.calls != 0 {
		t.Fatalf("Once = %d, %v after %d prunes", n, err, st.calls)
	}
}

// TestPrunerCountsFromTheChange checks the retention period runs from
// when the database clock timed the change, wherever that clock stands:
// a tombstone recorded after the clock moved ahead is not pruned at
// once, and is once the period has passed on that clock.
func TestPrunerCountsFromTheChange(t *testing.T) {
	s := newSource(t)
	dbNow := time.Now().Add(48 * time.Hour)
	s.store.SetGCClock(func() time.Time { return dbNow })
	t.Cleanup(func() { s.store.SetGCClock(time.Now) })
	s.publish("npm", "lib", "1.0.0", nil)
	s.publish("npm", "lib", "2.0.0", nil)
	if resp, _ := s.get(t, "/api/v1/replication/npm/feed?after=0", tokReplicate); resp.StatusCode != http.StatusOK {
		t.Fatalf("feed = %d", resp.StatusCode)
	}
	if _, err := s.store.DeleteHostedVersion(t.Context(), "npm", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	p := &Pruner{Store: s.store, Retention: 24 * time.Hour, Logger: testLogger()}
	if n, err := p.Once(t.Context()); n != 0 || err != nil {
		t.Fatalf("Once just after the delete = %d, %v", n, err)
	}
	dbNow = dbNow.Add(23 * time.Hour)
	if n, err := p.Once(t.Context()); n != 0 || err != nil {
		t.Fatalf("Once 23h after the delete = %d, %v", n, err)
	}
	dbNow = dbNow.Add(2 * time.Hour)
	if n, err := p.Once(t.Context()); n == 0 || err != nil {
		t.Fatalf("Once 25h after the delete = %d, %v", n, err)
	}
}

// TestPrunerReplicasShareTheSchedule checks the replicas of a source,
// each with its own pruner and ticker, make one run an interval between
// them: a run does nothing before the shared next-run time, a run that
// removes nothing moves that time too, the next run carries on from the
// stored position, and a failing read or write of the schedule fails the
// run.
func TestPrunerReplicasShareTheSchedule(t *testing.T) {
	now := time.Now()
	st := &backlog{Store: testutil.NewStore(), left: 5 * maxPruneBatches * pruneBatch, now: func() time.Time { return now }}
	a := &Pruner{Store: st, Retention: time.Hour, Logger: testLogger()}
	b := &Pruner{Store: st, Retention: time.Hour, Logger: testLogger()}
	if n, err := a.Once(t.Context()); n != maxPruneBatches*pruneBatch || err != nil {
		t.Fatalf("the first replica = %d, %v", n, err)
	}
	// Another replica's ticker fires minutes later, then just short of
	// half an interval: a backlog is left, so the wait is half.
	for _, d := range []time.Duration{5 * time.Minute, DefaultPruneInterval/2 - 6*time.Minute} {
		now = now.Add(d)
		if n, err := b.Once(t.Context()); n != 0 || err != nil || st.calls != maxPruneBatches {
			t.Fatalf("a second replica %v later = %d, %v after %d batches in all", d, n, err, st.calls)
		}
	}
	// Half an interval after the run began, any replica may carry on, from
	// the position the first one reached.
	now = now.Add(DefaultPruneInterval / 2)
	if n, err := b.Once(t.Context()); n != maxPruneBatches*pruneBatch || err != nil || st.calls != 2*maxPruneBatches || st.firstAfter != int64(maxPruneBatches*pruneBatch) {
		t.Fatalf("half an interval later = %d, %v after %d batches in all, from %d", n, err, st.calls, st.firstAfter)
	}
	// A run that finds nothing to remove still sets the next-run time:
	// the replicas do not each scan once an interval.
	st.left = 0
	now = now.Add(DefaultPruneInterval / 2)
	calls := st.calls
	if n, err := a.Once(t.Context()); n != 0 || err != nil || st.calls != calls+1 {
		t.Fatalf("a run with nothing to remove = %d, %v after %d batches (was %d)", n, err, st.calls, calls)
	}
	for _, d := range []time.Duration{time.Minute, DefaultPruneInterval - DefaultPruneInterval/scheduleSlack - 2*time.Minute} {
		now = now.Add(d)
		if n, err := b.Once(t.Context()); n != 0 || err != nil || st.calls != calls+1 {
			t.Fatalf("a replica %v after an empty run = %d, %v after %d batches (was %d)", d, n, err, st.calls, calls+1)
		}
	}
	// A replica's own tick, an interval after its run began, is due.
	now = now.Add(DefaultPruneInterval/scheduleSlack + time.Minute)
	if _, err := a.Once(t.Context()); err != nil || st.calls != calls+2 {
		t.Fatalf("the tick an interval later: %v after %d batches (was %d)", err, st.calls, calls+1)
	}
	st.scheduleErr = errStore
	now = now.Add(DefaultPruneInterval)
	if n, err := a.Once(t.Context()); n != 0 || !errors.Is(err, errStore) {
		t.Fatalf("Once without the schedule = %d, %v", n, err)
	}
	st.scheduleErr, st.setErr = nil, errStore
	if _, err := a.Once(t.Context()); !errors.Is(err, errStore) {
		t.Fatalf("Once that cannot store the schedule = %v", err)
	}
}

// TestPrunerBoundsARun checks a run stops after maxPruneBatches full
// batches and leaves the rest of a backlog to the next run, from where it
// stopped; a short batch ends it sooner.
func TestPrunerBoundsARun(t *testing.T) {
	st := &backlog{Store: testutil.NewStore(), left: (maxPruneBatches+1)*pruneBatch + 7}
	now := time.Now()
	st.now = func() time.Time { return now }
	p := &Pruner{Store: st, Retention: time.Hour, Logger: testLogger()}
	if n, err := p.Once(t.Context()); n != maxPruneBatches*pruneBatch || err != nil || st.calls != maxPruneBatches {
		t.Fatalf("first run = %d, %v in %d batches, want %d in %d", n, err, st.calls, maxPruneBatches*pruneBatch, maxPruneBatches)
	}
	now = now.Add(DefaultPruneInterval)
	if n, err := p.Once(t.Context()); n != pruneBatch+7 || err != nil || st.calls != maxPruneBatches+2 || st.firstAfter != int64(maxPruneBatches*pruneBatch) {
		t.Fatalf("second run = %d, %v after %d batches in all, from %d", n, err, st.calls, st.firstAfter)
	}
}

// backlog is a store holding left tombstones old enough to prune, one
// change each at the sequence numbers 1, 2, ..., which counts the batches
// and where the last run began, and can fail the clock or the schedule.
type backlog struct {
	*testutil.Store
	left, calls int
	firstAfter  int64
	sched       meta.PruneSchedule
	now         func() time.Time
	clockErr    error
	scheduleErr error
	setErr      error
}

func (b *backlog) GCClock(ctx context.Context) (time.Time, error) {
	switch {
	case b.clockErr != nil:
		return time.Time{}, b.clockErr
	case b.now != nil:
		return b.now(), nil
	}
	return b.Store.GCClock(ctx)
}

func (b *backlog) PruneSchedule(context.Context) (meta.PruneSchedule, error) {
	return b.sched, b.scheduleErr
}

func (b *backlog) SetPruneSchedule(_ context.Context, s meta.PruneSchedule) error {
	if b.setErr == nil {
		b.sched = s
	}
	return b.setErr
}

func (b *backlog) PruneTombstonesAfter(_ context.Context, _ time.Time, after int64, limit int) (meta.TombstonePrune, error) {
	if b.calls%maxPruneBatches == 0 || after == 0 {
		b.firstAfter = after
	}
	b.calls++
	n := min(limit, b.left)
	b.left -= n
	return meta.TombstonePrune{Pruned: n, Next: after + int64(n), Done: n < limit}, nil
}

// drain runs rounds until the target has caught up, failing the test on
// an error or after too many.
func drain(t *testing.T, tg *target) {
	t.Helper()
	for range 100 {
		if !tg.round(t) {
			return
		}
	}
	t.Fatal("the target never caught up")
}

// TestBootstrapBelowHorizon checks the initial sync of a pruned
// repository in small pages: the surviving changes below the horizon are
// served to the target that started under that horizon, page after page,
// and the cursor ends at the head, past the tombstones pruned above the
// last surviving change.
func TestBootstrapBelowHorizon(t *testing.T) {
	s := newSource(t)
	for _, n := range []string{"a", "b", "c", "d"} {
		s.publish("npm", n, "1.0.0", nil)
	}
	s.get(t, "/api/v1/replication/npm/feed", tokReplicate)
	if _, err := s.store.DeleteHostedVersion(t.Context(), "npm", "b", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	s.get(t, "/api/v1/replication/npm/feed", tokReplicate)
	s.publish("npm", "e", "1.0.0", nil)
	prune := func() int64 {
		t.Helper()
		if n, err := s.store.PruneTombstones(t.Context(), time.Now().Add(time.Hour), 100); n == 0 || err != nil {
			t.Fatalf("PruneTombstones = %d, %v", n, err)
		}
		resp, _ := s.get(t, "/api/v1/replication/npm/feed?limit=1", tokReplicate)
		h, err := strconv.ParseInt(resp.Header.Get(HeaderHorizon), 10, 64)
		if err != nil || h == 0 {
			t.Fatalf("horizon %q", resp.Header.Get(HeaderHorizon))
		}
		return h
	}
	horizon := prune()
	tg := newTarget(t, s, func(o *PullerOptions) { o.Repo.Replication.PageSize = 1 })
	drain(t, tg)
	for _, n := range []string{"a", "c", "d", "e"} {
		if !tg.applier.has(record.KindHostedVersion, "mirror", n, "1.0.0") {
			t.Errorf("%s is missing after the initial sync", n)
		}
	}
	if st := tg.state(t); tg.applier.has(record.KindHostedVersion, "mirror", "b", "1.0.0") || st.BootstrapHorizon != horizon || st.Cursor < horizon {
		t.Fatalf("after the initial sync: state %+v, horizon %d", st, horizon)
	}

	// A pruned tail: the last changes of the feed are tombstones, so the
	// head is the horizon, above every surviving change. A target in the
	// middle of its initial sync under the older horizon is refused; a
	// new one reaches the head and stays there.
	half := newTarget(t, s, func(o *PullerOptions) { o.Repo.Replication.PageSize = 1 })
	half.round(t)
	if _, err := s.store.DeleteHostedVersion(t.Context(), "npm", "e", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	drain(t, tg)
	tail := prune()
	if _, err := half.p.Round(t.Context()); !errors.Is(err, ErrReseedRequired) {
		t.Fatalf("an initial sync the horizon moved under = %v", err)
	}
	fresh := newTarget(t, s, func(o *PullerOptions) { o.Repo.Replication.PageSize = 1 })
	drain(t, fresh)
	if st := fresh.state(t); st.Cursor != tail || st.BootstrapHorizon != tail || fresh.applier.has(record.KindHostedVersion, "mirror", "e", "1.0.0") {
		t.Fatalf("after a pruned tail: state %+v, horizon %d", st, tail)
	}
	drain(t, fresh)
	drain(t, tg)
	if st := tg.state(t); st.Cursor != tail || tg.applier.has(record.KindHostedVersion, "mirror", "e", "1.0.0") {
		t.Fatalf("the target that kept up: state %+v, horizon %d", st, tail)
	}

	for _, tc := range []struct {
		after, bootstrap, horizon int64
		want                      bool
	}{{0, -1, 9, true}, {0, 0, 9, false}, {0, 9, 9, true}, {3, 9, 9, true}, {3, 8, 9, false}, {3, -1, 9, false}, {9, -1, 9, true}, {10, 0, 9, true}, {0, 0, 0, true}} {
		if got := belowHorizonAllowed(tc.after, tc.bootstrap, tc.horizon); got != tc.want {
			t.Errorf("belowHorizonAllowed(%d, %d, %d) = %t", tc.after, tc.bootstrap, tc.horizon, got)
		}
	}
	if resp, _ := s.get(t, "/api/v1/replication/npm/feed?bootstrap=x", tokReplicate); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a bad bootstrap = %d", resp.StatusCode)
	}
}

// progressFails fails storing a page's progress, as a crash between the
// apply and the cursor would lose it.
type progressFails struct{ *testutil.Store }

func (progressFails) PutReplicationProgress(context.Context, meta.ReplicationState, []meta.ReplicationRefusal) error {
	return errStore
}

// TestFirstPageCrash checks a target that applied its first page and
// lost its progress is not taken for an empty one: its state was stored
// before the apply, with the horizon it started under, so once the source
// prunes a delete of what it holds it is refused rather than replayed
// from nothing.
func TestFirstPageCrash(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	shared := testutil.NewStore()
	crashed := newTarget(t, s, func(o *PullerOptions) { o.Store = progressFails{shared} })
	if _, err := crashed.p.Round(t.Context()); !errors.Is(err, errStore) {
		t.Fatalf("Round = %v", err)
	}
	st, err := shared.GetReplicationState(t.Context(), "mirror")
	if err != nil || st.Cursor != 0 || st.SourceInstallID == "" || !crashed.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") {
		t.Fatalf("after the crash: state %+v, %v", st, err)
	}
	if _, err := s.store.DeleteHostedVersion(t.Context(), "npm", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if n, err := s.store.PruneTombstones(t.Context(), time.Now().Add(time.Hour), 100); n == 0 || err != nil {
		t.Fatalf("PruneTombstones = %d, %v", n, err)
	}
	restarted := newTarget(t, s, func(o *PullerOptions) { o.Store = shared; o.Applier = crashed.applier })
	if _, err := restarted.p.Round(t.Context()); !errors.Is(err, ErrReseedRequired) {
		t.Fatalf("Round after the restart = %v", err)
	}
}
