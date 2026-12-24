package agentrun

import (
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestGC deletes the runs that expired long ago, and only them, unless another
// replica is at it.
func TestGC(t *testing.T) {
	store := testutil.NewStore()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i, ended := range []time.Duration{KeepEnded + time.Hour, KeepEnded - time.Hour, -time.Hour} {
		if _, err := store.CreateAgentRun(t.Context(), meta.AgentRun{SHA256: digest(i), ParentKey: digest(9), Principal: "ci", AgentName: "bot", RunID: "1",
			Repositories: []string{"*"}, Scopes: []string{"read"}, CreatedAt: now.Add(-ended - time.Hour), ExpiresAt: now.Add(-ended)},
			meta.AgentRunLimits{Active: 10, Created: 10, Window: time.Hour}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewGC(GCOptions{Store: store}); err == nil {
		t.Error("no interval is accepted")
	}
	g, err := NewGC(GCOptions{Store: store, Interval: time.Hour, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	unlock, ok, err := store.TryLock(t.Context(), meta.LockAgentRunGC)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if n, ran, err := g.CollectOnce(t.Context()); n != 0 || ran || err != nil {
		t.Errorf("while another replica collects: %d %t %v", n, ran, err)
	}
	unlock()
	if n, ran, err := g.CollectOnce(t.Context()); n != 1 || !ran || err != nil {
		t.Errorf("collected %d %t %v, want 1", n, ran, err)
	}
	if runs, err := store.ListAgentRuns(t.Context(), meta.AgentRunFilter{}); err != nil || len(runs) != 2 {
		t.Errorf("%d runs left, %v; want 2", len(runs), err)
	}
}
