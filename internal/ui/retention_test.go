package ui_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestRepositoryRetention checks a repository page shows its retention
// block, then its arming state and the last report once a run reported.
func TestRepositoryRetention(t *testing.T) {
	e := newEnv(t, true)
	c, _ := e.signIn(t, "alice", "admins")
	r := e.get(t, "/ui/repositories/npm", c)
	if r.code != http.StatusOK || !strings.Contains(r.body, `id="retention-h"`) || !strings.Contains(r.body, "unused_for: 720h0m0s") ||
		!strings.Contains(r.body, "No retention run has reported") {
		t.Fatalf("before a run: %d\n%s", r.code, r.body)
	}

	ctx := t.Context()
	id, err := e.store.StartRetentionRun(ctx, meta.RetentionRun{Mode: meta.RetentionModeDelete, Trigger: "api", Principal: "alice", State: meta.RetentionRunning})
	if err != nil {
		t.Fatal(err)
	}
	var items []meta.RetentionItem
	for i := range 51 {
		items = append(items, meta.RetentionItem{RunID: id, Repo: "npm", Ecosystem: "npm", Kind: meta.RetentionKindCached, Name: "left-pad",
			Version: fmt.Sprintf("1.0.%d", i), Action: meta.RetentionWouldDelete, Reason: "unused_for 720h0m0s: last used 2026-01-01"})
	}
	if err := e.store.AddRetentionItems(ctx, items); err != nil {
		t.Fatal(err)
	}
	if err := e.store.FinishRetentionRun(ctx, meta.RetentionRun{ID: id, Mode: meta.RetentionModeDelete, Trigger: "api", Principal: "alice", State: meta.RetentionDone,
		Summary: meta.RetentionSummary{Repos: []meta.RetentionRepoSummary{{Repo: "npm", Hash: "h", ArmedSince: time.Now(), DryRun: true,
			Considered: 60, Delete: 51, Brake: "would delete 51 of 60 (85%): over max_delete_fraction 0.5"}}}}); err != nil {
		t.Fatal(err)
	}
	r = e.get(t, "/ui/repositories/npm", c)
	for _, want := range []string{"not armed", fmt.Sprintf(`<a href="/ui/retention/%d">run #%d</a>`, id, id), `<a href="/ui/retention">All retention runs</a>`, "reported only", "60 considered", "braked", "left-pad", "1.0.49",
		fmt.Sprintf("/api/v1/retention/runs/%d/items?repo=npm", id)} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(r.body, "1.0.50<") {
		t.Error("the page lists more than 50 items")
	}

	// The proxy has a cache.evict_interval. A newer eviction run, armed
	// under eviction's own key, is shown apart: the block above is still
	// reported as not armed, from the retention run.
	if !strings.Contains(r.body, "No eviction run has reported") {
		t.Error("the page does not say no eviction run reported")
	}
	evict, err := e.store.StartRetentionRun(ctx, meta.RetentionRun{Mode: meta.RetentionModeDelete, Trigger: "evict", Principal: "system", State: meta.RetentionRunning})
	if err != nil {
		t.Fatal(err)
	}
	since := time.Now().Add(-48 * time.Hour)
	if err := e.store.FinishRetentionRun(ctx, meta.RetentionRun{ID: evict, Mode: meta.RetentionModeDelete, Trigger: "evict", Principal: "system", State: meta.RetentionDone,
		Summary: meta.RetentionSummary{Repos: []meta.RetentionRepoSummary{{Repo: "npm", Hash: "e", Armed: true, ArmedSince: since,
			Considered: 7, Delete: 2, Deleted: 2}}}}); err != nil {
		t.Fatal(err)
	}
	r = e.get(t, "/ui/repositories/npm", c)
	block, eviction, ok := strings.Cut(r.body, `id="eviction-h"`)
	if !ok {
		t.Fatalf("no eviction section:\n%s", r.body)
	}
	_, arming, _ := strings.Cut(block, "<dt>Arming</dt>")
	arming, _, _ = strings.Cut(arming, "</dd>")
	if !strings.Contains(arming, "not armed") || !strings.Contains(block, fmt.Sprintf("run #%d", id)) || strings.Contains(block, fmt.Sprintf("run #%d<", evict)) {
		t.Errorf("the eviction run stands in for the block's report: %s", arming)
	}
	for _, want := range []string{"<dt>Eviction arming</dt><dd>armed since", fmt.Sprintf(`<a href="/ui/retention/%d">run #%d</a>`, evict, evict), "trigger evict", "7 considered", "2 evicted"} {
		if !strings.Contains(eviction, want) {
			t.Errorf("the eviction section lacks %q", want)
		}
	}
}
