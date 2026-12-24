package admin

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestDeleteHostedContentPrunesSearch checks that deleting hosted content
// through the admin API removes a package from search once nothing of it
// is left, and only then.
func TestDeleteHostedContentPrunesSearch(t *testing.T) {
	e := newHostedEnv(t)
	ctx := context.Background()
	e.put(t, meta.HostedPublish{Repo: "py", Name: "demo", Version: &meta.HostedVersion{Version: "2.0"},
		Files: []meta.HostedFile{hostedTestFile("demo/2.0/demo-2.0.tar.gz", "s"), hostedTestFile("demo/2.0/demo-2.0-py3-none-any.whl", "w")}})
	e.put(t, meta.HostedPublish{Repo: "files", Name: "a/b.txt", Files: []meta.HostedFile{hostedTestFile("a/b.txt", "x")}})
	for _, x := range []meta.SearchEntry{{Repo: "py", Ecosystem: "pypi", Name: "demo"}, {Repo: "files", Ecosystem: "generic", Name: "a/b.txt"}} {
		x.UpdatedAt = time.Now()
		if err := e.store.PutSearchEntry(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	indexed := func() []string {
		t.Helper()
		got, err := e.store.SearchPackages(ctx, meta.SearchQuery{Repos: []string{"py", "files"}})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, x := range got {
			out = append(out, x.Repo+":"+x.Name)
		}
		return out
	}
	if _, err := e.svc.DeleteHostedFile(ctx, "bob", "py", "demo/2.0/demo-2.0.tar.gz"); err != nil {
		t.Fatal(err)
	}
	if got := indexed(); !slices.Equal(got, []string{"files:a/b.txt", "py:demo"}) {
		t.Errorf("after deleting one file: %q", got)
	}
	if _, err := e.svc.DeleteHostedVersion(ctx, "bob", "py", "demo", "2.0"); err != nil {
		t.Fatal(err)
	}
	if got := indexed(); !slices.Equal(got, []string{"files:a/b.txt"}) {
		t.Errorf("after deleting the last version: %q", got)
	}
	// A failing check leaves the entry and does not fail the delete.
	e.store.versionsErr = errors.New("boom")
	if _, err := e.svc.DeleteHostedFile(ctx, "bob", "files", "a/b.txt"); err != nil {
		t.Fatal(err)
	}
	if got := indexed(); !slices.Equal(got, []string{"files:a/b.txt"}) {
		t.Errorf("after a failed check: %q", got)
	}
	e.store.versionsErr = nil

	// Without a search index, deletes work as before.
	e.svc.search = nil
	e.put(t, meta.HostedPublish{Repo: "files", Name: "c.txt", Files: []meta.HostedFile{hostedTestFile("c.txt", "y")}})
	if _, err := e.svc.DeleteHostedFile(ctx, "bob", "files", "c.txt"); err != nil {
		t.Fatal(err)
	}
}
