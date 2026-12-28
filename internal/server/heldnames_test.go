package server

import (
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var tarballURL = regexp.MustCompile(`"tarball":"([^"]+)"`)

// TestHeldNameApproval serves an npm proxy whose dependency-confusion rule
// holds acme-tol, one edit from the internal acme-tool, on two replicas
// sharing one store. The hold lands in the queue naming the rule; an
// approval on one replica serves the packument and the tarball there at
// once and on the other within its poll interval; a refusal refuses it
// again, and both decisions are audited with the rule.
func TestHeldNameApproval(t *testing.T) {
	w := newWorld(t)
	w.npm.Add(t, "acme-tol", "1.0.0", nil, time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC))
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\nruntime_repositories: {poll_interval: 100ms}\n")
	cfg.Policy.Rules = append(cfg.Policy.Rules, config.Rule{Name: "confusion", Type: config.RuleDependencyConfusion, OnError: config.FailClosed,
		Params: &config.DependencyConfusion{InternalNames: []string{"acme-tool"}}})
	for i := range cfg.Repositories {
		if cfg.Repositories[i].Name == "npm" {
			cfg.Repositories[i].Policy = []string{"confusion"}
		}
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	a := start(t, fakeOptions(cfg, store))
	b := start(t, fakeOptions(cfg, store))
	a.waitReady(t)
	b.waitReady(t)
	ctx := t.Context()

	served := func(r *running) bool {
		t.Helper()
		code, body := r.get(t, "/repository/npm/acme-tol")
		if code != http.StatusOK || !strings.Contains(body, `"1.0.0"`) {
			return false
		}
		m := tarballURL.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("packument without a tarball: %s", body)
		}
		_, rest, ok := strings.Cut(m[1], "/repository/")
		if !ok {
			t.Fatalf("tarball URL outside the proxy: %s", m[1])
		}
		code, _ = r.get(t, "/repository/"+rest)
		return code == http.StatusOK
	}
	if served(a) {
		t.Fatal("a held name was served")
	}
	if !auditHas(t, a.audit, "npm:acme-tol@1.0.0", "confusion", "held until an operator approves it") {
		t.Errorf("audit log lacks the hold naming the rule: %s", a.audit.String())
	}
	var held meta.HeldName
	deadline := time.Now().Add(10 * time.Second)
	for {
		hs, err := store.ListHeldNames(ctx, meta.HeldNameFilter{})
		if err != nil {
			t.Fatal(err)
		}
		if len(hs) == 1 {
			held = hs[0]
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("held names = %+v", hs)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if held.Rule != "confusion" || held.Ecosystem != "npm" || held.Name != "acme-tol" || held.Repo != "npm" || held.SimilarTo != "acme-tool" {
		t.Fatalf("held name = %+v", held)
	}
	if served(b) {
		t.Fatal("a held name was served by the other replica")
	}

	if _, err := a.srv.admin.DecideHeldName(ctx, "alice", held.ID, meta.HeldApproved, "the public CLI"); err != nil {
		t.Fatal(err)
	}
	if !served(a) {
		t.Fatal("an approved name is not served by the replica that took the approval")
	}
	waitFor(t, "the other replica to serve the approved name", func() bool { return served(b) })

	if _, err := b.srv.admin.DecideHeldName(ctx, "bob", held.ID, meta.HeldRefused, ""); err != nil {
		t.Fatal(err)
	}
	if served(b) {
		t.Fatal("a refused name is served by the replica that took the refusal")
	}
	waitFor(t, "the other replica to refuse the name", func() bool { return !served(a) })
	if !auditHas(t, a.audit, "npm:acme-tol@1.0.0", "confusion", "refused by bob") {
		t.Errorf("audit log lacks the refusal naming the rule: %s", a.audit.String())
	}
	for _, r := range []struct {
		run    *running
		action string
	}{{a, meta.ActionHeldNameApprove}, {b, meta.ActionHeldNameRefuse}} {
		found := false
		for _, l := range r.run.audit.Lines(t) {
			if l["action"] == r.action && l["rule"] == "confusion" && l["repo"] == "npm" && l["name"] == "acme-tol" {
				found = true
			}
		}
		if !found {
			t.Errorf("audit log lacks %s: %s", r.action, r.run.audit.String())
		}
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestHeldNamesBoundedRecorded(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	h := newHeldNames(newFakeStore(), time.Minute, slog.New(slog.DiscardHandler))
	h.now = func() time.Time { return now }
	h.maxRecorded = 3

	for i := range 5 {
		h.Held(meta.HeldNameRecord{Rule: "confusion", Ecosystem: "npm", Name: fmt.Sprintf("pkg-%d", i)})
	}
	if got := len(h.recorded); got != 3 {
		t.Fatalf("recorded len = %d, want 3 (bounded by maxRecorded)", got)
	}
	if got := len(h.queue); got != 3 {
		t.Fatalf("queued holds = %d, want 3", got)
	}

	// Duplicate of an already-recorded name within heldRecordInterval is suppressed.
	h.Held(meta.HeldNameRecord{Rule: "confusion", Ecosystem: "npm", Name: "pkg-0"})
	if got := len(h.queue); got != 3 {
		t.Fatalf("queued holds after duplicate = %d, want 3", got)
	}

	// After heldRecordInterval passes, expired entries are pruned so new names fit.
	now = now.Add(heldRecordInterval)
	h.Held(meta.HeldNameRecord{Rule: "confusion", Ecosystem: "npm", Name: "pkg-new"})
	if got := len(h.recorded); got != 1 {
		t.Fatalf("recorded len after prune = %d, want 1", got)
	}
	if got := len(h.queue); got != 4 {
		t.Fatalf("queued holds after prune = %d, want 4", got)
	}
}
