package promote

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// indexed is the version and description search has of name in repo, or "".
func (e *env) indexed(repo, name string) string {
	e.t.Helper()
	es, err := e.store.SearchPackages(e.t.Context(), meta.SearchQuery{Repos: []string{repo}, Limit: 100})
	if err != nil {
		e.t.Fatal(err)
	}
	for _, s := range es {
		if s.Name == name {
			return s.Version + " " + s.Description
		}
	}
	return ""
}

// TestPromoteReleaseIndexes: every package a release brings into a
// repository is found there.
func TestPromoteReleaseIndexes(t *testing.T) {
	e := newEnv(t)
	var items []BuildItem
	for _, name := range []string{"a", "b"} {
		files := e.publishMeta("staging", name, "1.0.0", `{"name":"`+name+`","description":"about `+name+`"}`, npmTarball(name, "1.0.0"))
		items = append(items, buildItem("staging", "redeploy", name, files))
	}
	if _, _, err := e.svc.PromoteRelease(t.Context(), admin, e.release("app", items...)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b"} {
		if got := e.indexed("redeploy", name); got != "1.0.0 about "+name {
			t.Errorf("entry of %s = %q", name, got)
		}
	}
}

// indexDown fails every write to the search index.
type indexDown struct{ *faultyStore }

func (indexDown) PutSearchEntry(context.Context, meta.SearchEntry) error {
	return errors.New("index down")
}
func (indexDown) DeleteSearchEntry(context.Context, string, string) error {
	return errors.New("index down")
}

// TestPromoteIndexFails: a promotion succeeds, and logs it, when the index
// cannot be written.
func TestPromoteIndexFails(t *testing.T) {
	e := newEnv(t)
	e.publish("staging", "lib", "1.0.0", npmTarball("lib", "1.0.0"))
	var logs testutil.SyncBuffer
	svc := New(Options{Repositories: e.repos, Store: indexDown{e.store}, Blobs: e.blobs, Audit: e.rec, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	if _, err := svc.Promote(t.Context(), admin, Request{From: "staging", To: "redeploy", Package: "lib", Version: "1.0.0", Move: true}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(logs.String(), "index down") != 2 {
		t.Errorf("want the target's and the source's failure logged: %s", logs.String())
	}
	if got := e.indexed("redeploy", "lib"); got != "" {
		t.Errorf("entry = %q", got)
	}
}
