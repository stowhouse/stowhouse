package auditlog

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

func newPruner(t *testing.T, o PrunerOptions) *Pruner {
	t.Helper()
	if o.Keep == 0 {
		o.Keep = 30 * day
	}
	p, err := NewPruner(o)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestPrune checks what a run deletes, keeps and records.
func TestPrune(t *testing.T) {
	ctx := context.Background()
	s, _ := openStore(t)
	rec, lines := newRecorder(t, s)
	reg := metrics.NewRegistry()
	old, young := time.Now().Add(-31*day), time.Now().Add(-29*day)
	appendEvents(t, s,
		event(old, meta.ActionServe, "a", "1", "allow"),
		event(old, meta.ActionDecision, "bad", "1", "deny"),     // Replaced below.
		event(old, meta.ActionDecision, "bad", "2", "deny"),     // The latest on bad 2.
		event(old, meta.ActionDecision, "bad", "3", "hold"),     // The latest on bad 3.
		event(old, meta.ActionDecision, "bad", "4", "allow"),    // The latest on bad 4, no refusal.
		event(old, meta.ActionDecision, "bad", "1", "allow"),    // The latest on bad.
		event(old, meta.ActionDecision, "ok", "1", "allow"),     // The latest on ok.
		event(old, meta.ActionPromoteRefuse, "bad", "2", ""),    // History.
		event(old, meta.ActionTokenCreate, "tok", "", ""),       // History.
		event(old, meta.ActionDecision, "again", "1", "deny"),   // Refused again below.
		event(young, meta.ActionDecision, "again", "1", "deny"), // Young.
		event(young, meta.ActionServe, "a", "1", "allow"),       // Young.
	)
	// Small batches: a refusal and what replaced it are in different ones.
	p := newPruner(t, PrunerOptions{Store: s, Audit: rec, Metrics: NewMetrics(reg), Batch: 2})
	res, ran, err := p.PruneOnce(ctx)
	if err != nil || !ran || res.Deleted != 6 || res.Kept != 4 {
		t.Fatalf("PruneOnce = %+v, %v, %v; want 6 deleted, 4 kept", res, ran, err)
	}
	if err := rec.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range listAll(t, s, meta.AuditFilter{}) {
		who := e.Principal
		if e.ClientIP == "" && e.OwnerUserID == 0 {
			who += "-"
		}
		got = append(got, strings.TrimSpace(e.Action+" "+e.Coordinates.String()+" "+e.Decision)+" "+who)
	}
	want := "decision npm:bad@2 deny -|decision npm:bad@3 hold -|decision npm:bad@1 allow -|decision npm:ok@1 allow -|" +
		"decision npm:again@1 deny ci|serve npm:a@1 allow ci|audit_prune audit:retention system-|audit_prune audit:retention system-"
	if strings.Join(got, "|") != want {
		t.Errorf("left\n%s\nwant\n%s", strings.Join(got, "\n"), strings.ReplaceAll(want, "|", "\n"))
	}
	events := listAll(t, s, meta.AuditFilter{Action: meta.ActionAuditPrune})
	if len(events) != 2 || !strings.HasPrefix(events[0].Reason, "started: deleting events from before ") ||
		!strings.HasPrefix(events[1].Reason, "finished: deleted 6 events from before ") {
		t.Errorf("audited %+v", events)
	}
	if strings.Count(lines.String(), `"action":"audit_prune"`) != 2 {
		t.Errorf("lines: %s", lines.String())
	}
	if m := scrape(reg); !strings.Contains(m, "stowhouse_audit_pruned_total 6") || !strings.Contains(m, `stowhouse_audit_prune_runs_total{result="success"} 1`) {
		t.Errorf("metrics: %s", m)
	}

	// Nothing is left to do, and nothing is audited for it.
	if res, _, err = p.PruneOnce(ctx); err != nil || res.Deleted != 0 || res.Kept != 4 {
		t.Errorf("second run = %+v, %v", res, err)
	}
	if n := strings.Count(lines.String(), `"action":"audit_prune"`); n != 2 {
		t.Errorf("%d events after a run that did nothing, want 2", n)
	}
	// Once a later decision replaces the kept ones, they go.
	appendEvents(t, s, event(young, meta.ActionDecision, "bad", "2", "allow"))
	if res, _, err = p.PruneOnce(ctx); err != nil || res.Deleted != 2 || res.Kept != 2 {
		t.Errorf("third run = %+v, %v; want bad@1 and bad@2 deleted", res, err)
	}
}

// readState is what the API makes of a package's decisions: the newest one
// (search), and the versions whose latest is a refusal (the versions view and
// the gate status of findings).
func readState(t *testing.T, s meta.AuditLog, name string) map[string]string {
	t.Helper()
	out := map[string]string{}
	seen := map[string]bool{}
	for i, e := range listAll(t, s, meta.AuditFilter{Repo: "npm", Name: name, Action: meta.ActionDecision, Newest: true, Limit: meta.RecentDecisions}) {
		v := e.Coordinates.Version
		what := fmt.Sprintf("%d %s %s %s", e.ID, e.Decision, e.Rule, e.Time)
		if i == 0 {
			out["newest"] = v + " " + what
		}
		if !seen[v] && e.Decision != "allow" {
			out[v] = what
		}
		seen[v] = true
	}
	return out
}

// TestPruneKeepsState runs random histories through retention, with runs
// that stop half way, and checks that no state read from the log changes.
func TestPruneKeepsState(t *testing.T) {
	ctx := context.Background()
	s, _ := openStore(t)
	rec, _ := newRecorder(t, s)
	rng := rand.New(rand.NewPCG(35, 6)) //nolint:gosec // A reproducible history.
	for round := range 6 {
		// Packages of its own: in a log, unlike over these rounds, IDs
		// follow the time.
		names := []string{fmt.Sprint("few", round), fmt.Sprint("many", round), fmt.Sprint("hot", round)}
		var es []meta.AuditEvent
		for i := range 700 {
			// From 60 to 20 days ago: the last quarter is young.
			at := time.Now().Add(-60*day + time.Duration(i)*40*day/700)
			n := rng.IntN(len(names))
			name, version := names[n], fmt.Sprint(rng.IntN([]int{3, 150, 40}[n]))
			action, decision := meta.ActionDecision, []string{"allow", "deny", "hold"}[rng.IntN(3)]
			if rng.IntN(4) == 0 {
				action = meta.ActionServe
			}
			e := event(at, action, name, version, decision)
			e.Rule = fmt.Sprint(round, i)
			es = append(es, e)
		}
		appendEvents(t, s, es...)
		before := map[string]map[string]string{}
		for _, n := range names {
			before[n] = readState(t, s, n)
		}
		check := func(when string) {
			t.Helper()
			for _, n := range names {
				if after := readState(t, s, n); !maps.Equal(before[n], after) {
					t.Fatalf("round %d, %s: the state of %s changed from\n%v\nto\n%v", round, when, n, before[n], after)
				}
			}
		}
		st := &stoppingStore{Postgres: s, after: 1 + rng.IntN(5)}
		if _, _, err := newPruner(t, PrunerOptions{Store: st, Audit: rec, Batch: 50}).PruneOnce(ctx); !errors.Is(err, errStopped) {
			t.Fatalf("stopped run: %v", err)
		}
		check("after a run that stopped")
		if _, _, err := newPruner(t, PrunerOptions{Store: s, Audit: rec, Batch: 50}).PruneOnce(ctx); err != nil {
			t.Fatal(err)
		}
		check("after a run")
	}
	cutoff := time.Now().Add(-30 * day)
	for _, e := range listAll(t, s, meta.AuditFilter{}) {
		if e.Time.Before(cutoff) && (e.Action != meta.ActionDecision || e.Principal != "" || e.ClientIP != "") {
			t.Fatalf("left %+v", e)
		}
	}
}

var errStopped = errors.New("stopped")

// stoppingStore fails after a number of batches.
type stoppingStore struct {
	*meta.Postgres
	after int
}

func (s *stoppingStore) PruneAudit(ctx context.Context, cutoff time.Time, remove, strip []int64) (int64, error) {
	if s.after == 0 {
		return 0, errStopped
	}
	s.after--
	return s.Postgres.PruneAudit(ctx, cutoff, remove, strip)
}

// TestPruneAuditsAStoppedRun checks that a run that fails still says what it
// deleted, and that nothing is deleted when it cannot be recorded.
func TestPruneAuditsAStoppedRun(t *testing.T) {
	ctx := context.Background()
	s, _ := openStore(t)
	rec, lines := newRecorder(t, s)
	old := time.Now().Add(-40 * day)
	for i := range 4 {
		appendEvents(t, s, event(old, meta.ActionServe, "a", fmt.Sprint(i), ""))
	}
	p := newPruner(t, PrunerOptions{Store: &stoppingStore{Postgres: s, after: 1}, Audit: rec, Batch: 2})
	if res, _, err := p.PruneOnce(ctx); !errors.Is(err, errStopped) || res.Deleted != 2 {
		t.Fatalf("PruneOnce = %+v, %v", res, err)
	}
	if !strings.Contains(lines.String(), "stopped early: deleted 2 events") {
		t.Errorf("lines: %s", lines.String())
	}

	broken, err := brokenRecorder(s)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = broken.Close(ctx) }()
	if _, _, err := newPruner(t, PrunerOptions{Store: s, Audit: broken}).PruneOnce(ctx); err == nil {
		t.Error("a run whose start cannot be written succeeded")
	}
	if n := len(listAll(t, s, meta.AuditFilter{Action: meta.ActionServe})); n != 2 {
		t.Errorf("%d rows left, want the 2 of before", n)
	}
}

// TestPruneOneReplica runs many at once beside a writer: rows are deleted
// once, only one replica runs at a time, and the writer is not held up.
func TestPruneOneReplica(t *testing.T) {
	ctx := context.Background()
	s, open := openStore(t)
	old := time.Now().Add(-40 * day)
	es := make([]meta.AuditEvent, 0, 3000)
	for i := range 3000 {
		es = append(es, event(old, meta.ActionServe, fmt.Sprint("p", i%50), "1", ""))
	}
	appendEvents(t, s, es...)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var deleted int64
	ran := 0
	for range 3 {
		store := open()
		rec, _ := newRecorder(t, store)
		wg.Go(func() {
			res, ok, err := newPruner(t, PrunerOptions{Store: store, Audit: rec, Batch: 100}).PruneOnce(ctx)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				t.Error(err)
			}
			if ok {
				ran++
			}
			deleted += res.Deleted
		})
	}
	for range 50 {
		wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if err := s.AppendAuditBatch(wctx, []meta.AuditEvent{event(time.Now(), meta.ActionServe, "new", "1", "")}); err != nil {
			t.Errorf("a write during retention: %v", err)
		}
		cancel()
	}
	wg.Wait()
	if deleted != 3000 || ran < 1 {
		t.Errorf("%d rows deleted by %d runs, want 3000", deleted, ran)
	}
	if n := len(listAll(t, s, meta.AuditFilter{Name: "new"})); n != 50 {
		t.Errorf("%d young rows left, want 50", n)
	}
}

// TestPruneCountsLostEvents: retention does not wait for a sink that is
// behind, and says what the sink lost.
func TestPruneCountsLostEvents(t *testing.T) {
	ctx := context.Background()
	s, _ := openStore(t)
	rec, _ := newRecorder(t, s)
	if _, err := s.AuditSink(ctx, "siem"); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-40 * day)
	appendEvents(t, s, event(old, meta.ActionServe, "a", "1", ""), event(old, meta.ActionServe, "a", "2", ""), event(old, meta.ActionServe, "a", "3", ""))
	first := listAll(t, s, meta.AuditFilter{})[0].ID
	if ok, err := s.AdvanceAuditSink(ctx, "siem", 0, first); !ok || err != nil {
		t.Fatal(ok, err)
	}
	reg := metrics.NewRegistry()
	log, logs := testLogger(t)
	p := newPruner(t, PrunerOptions{Store: s, Audit: rec, Sinks: []string{"siem"}, Metrics: NewMetrics(reg), Logger: log})
	if res, _, err := p.PruneOnce(ctx); err != nil || res.Deleted != 3 {
		t.Fatalf("PruneOnce = %+v, %v", res, err)
	}
	if m := scrape(reg); !strings.Contains(m, `stowhouse_audit_forward_lost_total{sink="siem",reason="pruned"} 2`) {
		t.Errorf("metrics: %s", m)
	}
	if !strings.Contains(logs.String(), "had not got yet") {
		t.Errorf("log: %s", logs.String())
	}
}

// TestMinRetentionCoversTheSummary: the vulnerability summary's window of
// refused promotions must fit in the shortest retention.
func TestMinRetentionCoversTheSummary(t *testing.T) {
	if config.MinAuditRetention < 30*day {
		t.Errorf("MinAuditRetention = %s; the summary reads 30 days", config.MinAuditRetention)
	}
}

// TestPruneRecordsRuns: each run is on record, also one that deletes
// nothing, and a skipped one is not.
func TestPruneRecordsRuns(t *testing.T) {
	s, reopen := openStore(t)
	rec, _ := newRecorder(t, s)
	p := newPruner(t, PrunerOptions{Store: s, Audit: rec, Jobs: jobs.NewRecorder(s, nil)})
	release, ok, err := reopen().TryLock(t.Context(), meta.LockAuditRetention)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	for _, want := range []bool{false, true} {
		if _, ran, err := p.PruneOnce(t.Context()); ran != want || err != nil {
			t.Fatalf("PruneOnce = %t, %v; want %t", ran, err, want)
		}
		m, err := s.ListJobRuns(t.Context())
		if r, ok := m[jobs.AuditRetention]; err != nil || ok != want || r.Failed {
			t.Errorf("recorded %+v, %v; want a run: %t", m, err, want)
		}
		release()
	}
}
