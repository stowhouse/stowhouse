package usage

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestScheduleFollowsTheStore checks the reconcile schedule reads the
// stored reconciled_at, so a process that restarts more often than
// Interval still reconciles when one is overdue, and one that finds a
// recent reconcile (by any replica) waits.
func TestScheduleFollowsTheStore(t *testing.T) {
	ctx := context.Background()
	now := t0.Add(100 * 24 * time.Hour)
	s := testutil.NewStore()
	publish(t, s, "npm-int", "0123456789")
	clock := func() time.Time { return now }

	// Never reconciled: due at once.
	reg := metrics.NewRegistry()
	u := newUsage(t, Options{Store: s, Metrics: reg, Interval: 24 * time.Hour, Now: clock})
	u.scheduled(ctx)
	if !strings.Contains(scrape(reg), `stowhouse_usage_reconcile_runs_total{result="success"} 1`) {
		t.Fatal("a never-reconciled store was not reconciled")
	}
	// A fresh process (a restarted pod) sees the stored reconcile and waits.
	reg2 := metrics.NewRegistry()
	fresh := newUsage(t, Options{Store: s, Metrics: reg2, Interval: 24 * time.Hour, Now: clock})
	fresh.scheduled(ctx)
	if strings.Contains(scrape(reg2), `stowhouse_usage_reconcile_runs_total{`) {
		t.Fatal("a reconcile ran although one was stored within interval")
	}
	// A day later the stored reconcile is overdue: the fresh process runs
	// one, then not again within interval of its own run.
	now = now.Add(25 * time.Hour)
	fresh.scheduled(ctx)
	fresh.scheduled(ctx)
	if !strings.Contains(scrape(reg2), `stowhouse_usage_reconcile_runs_total{result="success"} 1`) {
		t.Fatalf("an overdue reconcile did not run once:\n%s", scrape(reg2))
	}
}

// TestScheduleWithNothingStored runs at most once per interval in a
// process when no repository has usage to stamp.
func TestScheduleWithNothingStored(t *testing.T) {
	ctx := context.Background()
	now := t0
	reg := metrics.NewRegistry()
	u := newUsage(t, Options{Store: testutil.NewStore(), Metrics: reg, Interval: time.Hour,
		Now: func() time.Time { return now }, Repositories: func() []config.Repository { return nil }})
	u.scheduled(ctx)
	u.scheduled(ctx)
	now = now.Add(time.Hour)
	u.scheduled(ctx)
	if !strings.Contains(scrape(reg), `stowhouse_usage_reconcile_runs_total{result="success"} 2`) {
		t.Fatalf("runs:\n%s", scrape(reg))
	}
}

// TestScheduleFailures logs a store that cannot be read and leaves a
// reconcile another replica holds to it.
func TestScheduleFailures(t *testing.T) {
	ctx := context.Background()
	var logs bytes.Buffer
	boom := errors.New("boom")
	u := newUsage(t, Options{Store: &failingStore{Store: testutil.NewStore(), list: boom}, Interval: time.Hour, Logger: testLogger(&logs)})
	u.scheduled(ctx)
	if !strings.Contains(logs.String(), "reading the last reconcile") {
		t.Errorf("logs: %s", logs.String())
	}
	busy := newUsage(t, Options{Store: &failingStore{Store: testutil.NewStore(), busy: true}, Interval: time.Hour, Logger: testLogger(&logs)})
	busy.scheduled(ctx)
	if !busy.ran.IsZero() || !strings.Contains(logs.String(), "another replica is reconciling") {
		t.Errorf("a busy reconcile counted as run here: %s", logs.String())
	}
}

// TestRunReconcilesPromptly checks Run reconciles an overdue store soon
// after it starts, not one Interval later.
func TestRunReconcilesPromptly(t *testing.T) {
	old := firstCheckJitter
	firstCheckJitter = time.Millisecond
	t.Cleanup(func() { firstCheckJitter = old })
	s := testutil.NewStore()
	publish(t, s, "npm-int", "0123456789")
	reg := metrics.NewRegistry()
	u := newUsage(t, Options{Store: s, Metrics: reg, Interval: 24 * time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { u.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(scrape(reg), `stowhouse_usage_reconcile_runs_total{result="success"} 1`) {
		if time.Now().After(deadline) {
			t.Fatal("Run did not reconcile an overdue store promptly")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
