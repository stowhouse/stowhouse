package hosted

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// brokenIndex fails every search index write.
type brokenIndex struct{ meta.Search }

func (brokenIndex) PutSearchEntry(context.Context, meta.SearchEntry) error { return errors.New("down") }
func (brokenIndex) DeleteSearchEntry(context.Context, string, string) error {
	return errors.New("down")
}

func searchRepo(t *testing.T, store *testutil.Store, index meta.Search, logs io.Writer) *Repo {
	t.Helper()
	h := newRepo(t, repoConfig(config.DeployAllowRedeploy, 10), store, &fakeBlobs{}, io.Discard, logs)
	h.search = index
	return h
}

func indexed(t *testing.T, s *testutil.Store) []string {
	t.Helper()
	got, err := s.SearchPackages(t.Context(), meta.SearchQuery{Repos: []string{"h"}})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range got {
		out = append(out, e.Ecosystem+":"+e.Name+"@"+e.Version)
	}
	return out
}

// TestIndexAndPrune checks a publish indexes the package and a deletion
// that leaves nothing of it removes it, and that index failures are
// logged, never returned.
func TestIndexAndPrune(t *testing.T) {
	ctx := t.Context()
	store := testutil.NewStore()
	h := searchRepo(t, store, store, nil)
	req := httptest.NewRequestWithContext(ctx, http.MethodPut, "/repository/h/a.txt", nil)
	f := meta.HostedFile{Path: "a.txt", Digest: blob.Sum([]byte("a")), Size: 1, SHA1: make([]byte, 20),
		Pin: testutil.PinBlob(t, store, blob.Sum([]byte("a")))}
	c := coord.Coordinates{Ecosystem: config.FormatGeneric, Name: "a.txt"}
	if _, err := h.Publish(ctx, req, c, meta.HostedPublish{Name: "a.txt", Files: []meta.HostedFile{f}}); err != nil {
		t.Fatal(err)
	}
	h.Index(ctx, format.Description{Name: "a.txt", Description: "a file"})
	if got := indexed(t, store); len(got) != 1 || got[0] != "generic:a.txt@" {
		t.Fatalf("after publish: %q", got)
	}
	// Deleting while the file is still there keeps the entry.
	h.Deleted(ctx, req, c, nil)
	if got := indexed(t, store); len(got) != 1 {
		t.Fatalf("after a delete that left the file: %q", got)
	}
	if _, err := store.DeleteHostedFile(ctx, "h", "a.txt"); err != nil {
		t.Fatal(err)
	}
	h.Deleted(ctx, req, c, []meta.HostedFile{f})
	if got := indexed(t, store); len(got) != 0 {
		t.Fatalf("after the last file went: %q", got)
	}

	// A failing index is logged.
	logs := &testutil.SyncBuffer{}
	b := searchRepo(t, store, brokenIndex{}, logs)
	b.Index(ctx, format.Description{Name: "x"})
	b.Deleted(ctx, req, c, nil)
	if n := strings.Count(logs.String(), "hosted: search index"); n != 2 {
		t.Errorf("%d index failures logged, want 2:\n%s", n, logs.String())
	}

	// Without an index, both do nothing.
	n := searchRepo(t, store, nil, nil)
	n.Index(ctx, format.Description{Name: "y"})
	n.Deleted(ctx, req, c, nil)
	if got := indexed(t, store); len(got) != 0 {
		t.Errorf("indexed without an index: %q", got)
	}
}
