package jobs_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const internal = "dial tcp 10.1.2.3:5432: refused by db.internal"

func runs(t *testing.T, s *testutil.Store) map[string]meta.JobRun {
	t.Helper()
	m, err := s.ListJobRuns(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRecorder(t *testing.T) {
	store := testutil.NewStore()
	rec := jobs.NewRecorder(store, nil)
	ctx := t.Context()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	rec.Done(canceled, "stopped", time.Now(), errors.New(internal))
	rec.Done(canceled, "completed", time.Now(), nil)
	rec.Done(ctx, "ok", time.Now().Add(-time.Minute), nil)
	rec.Done(jobs.WithTrigger(ctx, jobs.TriggerAPI), "failed", time.Now(), errors.New(internal))
	(*jobs.Recorder)(nil).Done(ctx, "nil", time.Now(), nil)
	m := runs(t, store)
	if len(m) != 3 || m["completed"].Failed {
		t.Fatalf("runs = %+v", m)
	}
	if r := m["ok"]; r.Trigger != jobs.TriggerSchedule || r.Failed || r.FinishedAt.Sub(r.StartedAt) < time.Minute {
		t.Errorf("ok = %+v", r)
	}
	if r := m["failed"]; r.Trigger != jobs.TriggerAPI || r.Error != jobs.ReasonOther {
		t.Errorf("failed = %+v", r)
	}
}

func TestReason(t *testing.T) {
	if r := jobs.Reason(nil); r != "" {
		t.Errorf("no error: %q", r)
	}
	for want, err := range map[string]error{
		"timed out":     fmt.Errorf("%s: %w", internal, context.DeadlineExceeded),
		"lost its lock": fmt.Errorf("%s: %w", internal, meta.ErrLockLost),
		"failed":        errors.New(internal),
	} {
		if r := jobs.Reason(err); !strings.Contains(r, want) || strings.Contains(r, "10.1.2.3") || strings.Contains(r, "db.internal") {
			t.Errorf("Reason(%v) = %q", err, r)
		}
	}
}

type audited struct {
	caller jobs.Caller
	id     string
}

func newService(t *testing.T, store *testutil.Store, js ...jobs.Job) (*jobs.Service, *[]audited) {
	t.Helper()
	var log []audited
	s, err := jobs.New(jobs.Options{Store: store, Jobs: func() []jobs.Job { return js },
		Audit: func(_ context.Context, c jobs.Caller, id string) error { log = append(log, audited{c, id}); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	return s, &log
}

func TestStatus(t *testing.T) {
	store := testutil.NewStore()
	now := time.Now()
	run := func(context.Context) error { return nil }
	last := func(l jobs.Last) func(context.Context, meta.JobRun) (jobs.Last, error) {
		return func(context.Context, meta.JobRun) (jobs.Last, error) { return l, nil }
	}
	unfinished := meta.JobRun{StartedAt: now}
	s, _ := newService(t, store,
		jobs.Job{ID: "never", Interval: time.Hour, Run: run},
		jobs.Job{ID: "ran", Interval: time.Hour, Run: run},
		jobs.Job{ID: "off", Interval: time.Hour, Run: run, Disabled: "x.enabled is false", Last: last(jobs.Last{Run: meta.JobRun{StartedAt: now, FinishedAt: now}})},
		jobs.Job{ID: "held", Interval: time.Hour, Run: run, Lock: "l1", Last: last(jobs.Last{Run: unfinished})},
		jobs.Job{ID: "died", Interval: time.Hour, Run: run, Lock: "l2", Last: last(jobs.Last{Run: unfinished})},
		jobs.Job{ID: "paused", Interval: time.Hour, Run: run, Lock: "l2", Last: last(jobs.Last{Run: unfinished, InProgress: true})},
		jobs.Job{ID: "stored", Interval: time.Hour, Run: run, Last: last(jobs.Last{Run: meta.JobRun{StartedAt: now, FinishedAt: now, Failed: true}, Next: now.Add(5 * time.Hour)})},
		jobs.Job{ID: "always", Manual: "it runs all the time"})
	if err := store.PutJobRun(t.Context(), "ran", "schedule", time.Second, ""); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := store.TryLock(t.Context(), "l1"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	all, err := s.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ranAt := runs(t, store)["ran"].StartedAt
	for i, want := range []struct {
		id, outcome, why  string
		running, runnable bool
		next              time.Time
	}{
		{id: "never", runnable: true},
		{id: "ran", outcome: jobs.OutcomeSucceeded, runnable: true, next: ranAt.Add(time.Hour)},
		{id: "off", outcome: jobs.OutcomeSucceeded, why: "x.enabled is false"},
		{id: "held", outcome: jobs.OutcomeRunning, running: true, runnable: true},
		{id: "died", outcome: jobs.OutcomeInterrupted, runnable: true, next: now.Add(time.Hour)},
		{id: "paused", outcome: jobs.OutcomeRunning, runnable: true},
		{id: "stored", outcome: jobs.OutcomeFailed, runnable: true, next: now.Add(5 * time.Hour)},
		{id: "always", why: "it runs all the time"},
	} {
		got := all[i]
		if got.ID != want.id || got.Outcome() != want.outcome || got.Why() != want.why || got.Running != want.running || got.Runnable != want.runnable || !got.NextBy.Equal(want.next) {
			t.Errorf("%s = %+v (outcome %q, why %q), want %+v", want.id, got, got.Outcome(), got.Why(), want)
		}
	}
	if _, err := s.Get(t.Context(), "nope"); !errors.Is(err, jobs.ErrUnknown) {
		t.Errorf("Get(nope) = %v", err)
	}
	if st, err := s.Get(t.Context(), "held"); err != nil || !st.Running {
		t.Errorf("Get(held) = %+v, %v", st, err)
	}
}

func TestRun(t *testing.T) {
	store := testutil.NewStore()
	ran := make(chan string, 8)
	release := make(chan struct{})
	rec := jobs.NewRecorder(store, nil)
	busy := false
	run := func(name string) func(context.Context) error {
		return func(ctx context.Context) error {
			ran <- name
			select {
			case <-release:
			case <-ctx.Done():
			}
			rec.Done(ctx, name, time.Now(), nil)
			return nil
		}
	}
	s, log := newService(t, store,
		jobs.Job{ID: "job", Lock: "l1", Run: run("job")},
		jobs.Job{ID: "off", Run: run("off"), Disabled: "x.enabled is false"},
		jobs.Job{ID: "always", Manual: "it runs all the time"},
		jobs.Job{ID: "starts", Start: func(c jobs.Caller) error {
			if busy {
				return jobs.ErrBusy
			}
			ran <- "starts for " + c.Principal
			return nil
		}})
	ctx := t.Context()
	alice := jobs.Caller{Principal: "alice", OwnerUserID: 7}
	refused := func(what, id string, want error) {
		t.Helper()
		if err := s.Run(ctx, id, alice); !errors.Is(err, want) {
			t.Errorf("%s: Run(%s) = %v, want %v", what, id, err, want)
		}
	}
	refused("not serving", "job", jobs.ErrStopping)
	bg, stop := context.WithCancel(context.Background())
	defer stop()
	s.Bind(bg)
	refused("unknown", "nope", jobs.ErrUnknown)
	refused("disabled", "off", jobs.ErrDisabled)
	refused("continuous", "always", jobs.ErrNotRunnable)
	unlock, ok, err := store.TryLock(ctx, "l1")
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	refused("lock held elsewhere", "job", jobs.ErrBusy)
	unlock()
	busy = true
	refused("start refuses", "starts", jobs.ErrBusy)
	busy = false
	if len(*log) != 0 || len(ran) != 0 {
		t.Fatalf("a refused run was audited or ran: %v, %d", *log, len(ran))
	}

	if err := s.Run(ctx, "job", alice); err != nil {
		t.Fatal(err)
	}
	if got := <-ran; got != "job" {
		t.Fatalf("ran %s", got)
	}
	refused("this replica runs it", "job", jobs.ErrBusy)
	if err := s.Run(ctx, "starts", alice); err != nil || <-ran != "starts for alice" {
		t.Fatalf("starts: %v", err)
	}
	if len(*log) != 2 || (*log)[0] != (audited{alice, "job"}) || (*log)[1] != (audited{alice, "starts"}) {
		t.Errorf("audited %v", *log)
	}
	close(release)
	s.Shutdown()
	if r := runs(t, store)["job"]; r.Trigger != jobs.TriggerAPI {
		t.Errorf("recorded %+v, want the api trigger", r)
	}
	stop()
	refused("stopped", "job", jobs.ErrStopping)
}
