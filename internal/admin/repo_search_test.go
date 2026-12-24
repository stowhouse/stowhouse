package admin

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// dropFailingStore fails DeleteSearchEntries.
type dropFailingStore struct{ *hostedStore }

func (dropFailingStore) DeleteSearchEntries(context.Context, string) error { return errors.New("down") }

// TestRepositoryLifecycleDropsSearch checks that deleting a runtime
// repository, and creating one, removes every search entry of its name.
func TestRepositoryLifecycleDropsSearch(t *testing.T) {
	e := newHostedEnv(t)
	ctx := context.Background()
	seed := func(repo string) {
		t.Helper()
		if err := e.store.PutSearchEntry(ctx, meta.SearchEntry{Repo: repo, Ecosystem: "npm", Name: "old-" + repo, UpdatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	count := func(repo string) int {
		t.Helper()
		got, err := e.store.SearchPackages(ctx, meta.SearchQuery{Repos: []string{repo}})
		if err != nil {
			t.Fatal(err)
		}
		return len(got)
	}
	seed("npm-int")
	seed("py")
	r, err := e.svc.Get(ctx, "npm-int")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Delete(ctx, "alice", "npm-int", r.Version); err != nil {
		t.Fatal(err)
	}
	if count("npm-int") != 0 || count("py") != 1 {
		t.Errorf("after delete: npm-int %d, py %d", count("npm-int"), count("py"))
	}
	// Entries written under the name while no repository has it (a
	// replica that had not yet seen the delete) go when it is created.
	seed("npm-int")
	h := config.DefaultHosted()
	if _, err := e.svc.Create(ctx, "alice", config.Repository{Name: "npm-int", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h}); err != nil {
		t.Fatal(err)
	}
	if count("npm-int") != 0 {
		t.Errorf("after create: %d entries", count("npm-int"))
	}

	// A failing index is logged; the delete succeeds.
	var logs bytes.Buffer
	e.svc.search = dropFailingStore{e.store}
	e.svc.log = slog.New(slog.NewTextHandler(&logs, nil))
	r, _ = e.svc.Get(ctx, "npm-int")
	if err := e.svc.Delete(ctx, "alice", "npm-int", r.Version); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "admin: search index") {
		t.Errorf("failure not logged: %s", logs.String())
	}
}
