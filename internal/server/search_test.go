package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// failingPutSearch is a fakeStore whose search index refuses writes.
type failingPutSearch struct{ *fakeStore }

func (failingPutSearch) PutSearchEntry(context.Context, meta.SearchEntry) error {
	return errors.New("index down")
}

// TestProxyIndexesFetchedMetadata checks that metadata a proxy fetches
// from upstream lands in the search index, for npm (described from the
// packument) and PyPI (from the key alone), and that a failing index
// never fails the fetch.
func TestProxyIndexesFetchedMetadata(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	r := start(t, fakeOptions(w.config(t, "public"), store))
	r.waitReady(t)
	if code, body := r.get(t, "/repository/npm/is-number"); code != 200 {
		t.Fatalf("packument = %d %.200s", code, body)
	}
	if code, _ := r.get(t, "/repository/pypi/simple/six/", "Accept", "application/vnd.pypi.simple.v1+json"); code != 200 {
		t.Fatalf("pypi page = %d", code)
	}
	// Indexing runs in the background: wait for it.
	r.srv.search.wait()
	got, err := store.SearchPackages(t.Context(), meta.SearchQuery{Repos: []string{"npm", "pypi"}})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range got {
		names = append(names, e.Repo+":"+e.Name)
		if e.Repo == "npm" && (e.Version != "7.0.0" || e.Ecosystem != "npm" || e.Description == "") {
			t.Errorf("npm entry %+v", e)
		}
	}
	if !slices.Equal(names, []string{"npm:is-number", "pypi:six"}) {
		t.Fatalf("index holds %q", names)
	}

	// A failing index is logged, and the fetch succeeds.
	w2 := newWorld(t)
	o := fakeOptions(w2.config(t, "public"), nil)
	failing := failingPutSearch{newFakeStore()}
	o.OpenMeta = func(context.Context, config.Metadata) (meta.Store, error) { return failing, nil }
	r2 := start(t, o)
	r2.waitReady(t)
	if code, _ := r2.get(t, "/repository/npm/is-number"); code != 200 {
		t.Fatalf("packument with a failing index = %d", code)
	}
	r2.srv.search.wait()
	if !strings.Contains(r2.logs.String(), "search: index upstream metadata") {
		t.Errorf("index failure not logged:\n%s", r2.logs.String())
	}
}

// describeFunc is a format.Format and format.Describer from a function.
type describeFunc func(key string, body func() (io.ReadCloser, error)) (format.Description, bool, error)

func (describeFunc) Name() string { return "npm" }
func (describeFunc) NewHandler(config.Repository, format.Deps) (http.Handler, error) {
	return nil, errors.New("unused")
}

func (f describeFunc) Describe(key string, body func() (io.ReadCloser, error)) (format.Description, bool, error) {
	return f(key, body)
}

// readingDescriber reads the whole body and names the package after key.
var readingDescriber = describeFunc(func(key string, body func() (io.ReadCloser, error)) (format.Description, bool, error) {
	rc, err := body()
	if err != nil {
		return format.Description{}, false, err
	}
	defer rc.Close()
	if _, err := io.Copy(io.Discard, rc); err != nil {
		return format.Description{}, false, err
	}
	return format.Description{Name: key}, true, nil
})

func newIndexServer(t *testing.T) (*Server, *fakeStore, *testutil.SyncBuffer) {
	t.Helper()
	blobs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	logs := &testutil.SyncBuffer{}
	store := newFakeStore()
	s := &Server{meta: store, blobs: blobs, search: newSearchIndexer(),
		log: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	return s, store, logs
}

// TestIndexerDetachedAndBounded checks the OnStored hook: it indexes on
// a context the request's cancellation does not reach, skips a body over
// maxIndexedDocumentBytes, and skips documents while every indexer slot
// is busy, logging both skips at debug level.
func TestIndexerDetachedAndBounded(t *testing.T) {
	s, store, logs := newIndexServer(t)
	repo := config.Repository{Name: "npm", Format: config.FormatNPM}
	info, err := s.blobs.Put(t.Context(), strings.NewReader("body"), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	hook := s.indexer(readingDescriber, repo)
	if s.indexer(plainFormat{}, repo) != nil {
		t.Error("a format without Describer has a hook")
	}

	// The request's context is cancelled as the hook returns; the
	// indexing still completes.
	ctx, cancel := context.WithCancel(t.Context())
	hook(ctx, "small", meta.Document{Digest: info.Digest, Size: info.Size})
	cancel()
	s.search.wait()
	// Too large to read: skipped, at debug level.
	hook(t.Context(), "big", meta.Document{Digest: info.Digest, Size: maxIndexedDocumentBytes + 1})
	s.search.wait()
	got, err := store.SearchPackages(t.Context(), meta.SearchQuery{Repos: []string{"npm"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "small" {
		t.Errorf("indexed %+v, want only small", got)
	}
	if !strings.Contains(logs.String(), "document too large to index") || strings.Contains(logs.String(), "level=WARN") {
		t.Errorf("logs:\n%s", logs.String())
	}

	// Every slot busy: the document is skipped without blocking.
	release := make(chan struct{})
	for range maxIndexers {
		if !s.search.spawn(func(context.Context) { <-release }) {
			t.Fatal("a slot was not free")
		}
	}
	hook(t.Context(), "skipped", meta.Document{Digest: info.Digest, Size: info.Size})
	close(release)
	s.search.wait()
	if !strings.Contains(logs.String(), "indexing busy") {
		t.Errorf("busy skip not logged:\n%s", logs.String())
	}
	if got, _ := store.SearchPackages(t.Context(), meta.SearchQuery{Text: "skipped", Repos: []string{"npm"}}); len(got) != 0 {
		t.Errorf("indexed while busy: %+v", got)
	}
}

// plainFormat is a Format without Describer.
type plainFormat struct{}

func (plainFormat) Name() string { return "generic" }
func (plainFormat) NewHandler(config.Repository, format.Deps) (http.Handler, error) {
	return nil, errors.New("unused")
}

// indexCounts is an indexObserver recording what the indexer reports.
type indexCounts struct {
	mu      sync.Mutex
	results map[string]int
	pending int
}

func (c *indexCounts) ObserveSearchIndex(repo, result string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.results == nil {
		c.results = map[string]int{}
	}
	c.results[repo+" "+result]++
}

func (c *indexCounts) SetSearchIndexPending(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pending = n
}

func (c *indexCounts) get(result string) (n, pending int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.results["npm "+result], c.pending
}

// recordingSearch is a fakeStore recording the version of every search
// entry written, in order.
type recordingSearch struct {
	*fakeStore
	mu       sync.Mutex
	versions []string
}

func (r *recordingSearch) PutSearchEntry(ctx context.Context, e meta.SearchEntry) error {
	r.mu.Lock()
	r.versions = append(r.versions, e.Version)
	r.mu.Unlock()
	return r.fakeStore.PutSearchEntry(ctx, e)
}

func (r *recordingSearch) written() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.versions)
}

// versionDescriber names the package "pkg" and gives it the document body
// as its version, so an entry shows which body it was indexed from. A body
// read waits on hold, when set, and calls are counted.
func versionDescriber(calls *atomic.Int64, hold <-chan struct{}) describeFunc {
	return func(_ string, body func() (io.ReadCloser, error)) (format.Description, bool, error) {
		calls.Add(1)
		if hold != nil {
			<-hold
		}
		rc, err := body()
		if err != nil {
			return format.Description{}, false, err
		}
		defer rc.Close()
		b, err := io.ReadAll(rc)
		if err != nil {
			return format.Description{}, false, err
		}
		return format.Description{Name: "pkg", Version: string(b)}, true, nil
	}
}

// saturate fills every indexer slot until the returned function is called.
func saturate(t *testing.T, s *Server) (release func()) {
	t.Helper()
	ch := make(chan struct{})
	for range maxIndexers {
		if !s.search.spawn(func(context.Context) { <-ch }) {
			t.Fatal("a slot was not free")
		}
	}
	return sync.OnceFunc(func() { close(ch) })
}

func searchVersions(t *testing.T, store meta.Search) []string {
	t.Helper()
	got, err := store.SearchPackages(t.Context(), meta.SearchQuery{Repos: []string{"npm"}})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range got {
		out = append(out, e.Name+"@"+e.Version)
	}
	return out
}

// TestSkippedIndexingRetriedOnRevalidation is the recovery from a skipped
// indexing: with every slot busy a stored document is not indexed, and
// when upstream then answers only 304 for it, the revalidation indexes it,
// once, whatever the number of later 304s.
func TestSkippedIndexingRetriedOnRevalidation(t *testing.T) {
	s, store, logs := newIndexServer(t)
	counts := &indexCounts{}
	s.search.obs = counts
	repo := config.Repository{Name: "npm", Format: config.FormatNPM}
	var calls atomic.Int64
	desc := versionDescriber(&calls, nil)
	// A stored document's body must be pinned, as in a running server.
	s.blobs.(blob.PinnerSetter).SetPinner(StorePinner(store, time.Hour))

	var requests, notModified atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("If-None-Match") == `"v1"` {
			notModified.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = io.WriteString(w, "1.0.0")
	}))
	t.Cleanup(up.Close)
	var offset atomic.Int64
	cfg := config.DefaultUpstream()
	cfg.URL = up.URL
	c, err := upstream.New(upstream.Options{
		Repo: "npm", Config: cfg, Blobs: s.blobs, Meta: store, HTTPClient: up.Client(),
		Now: func() time.Time {
			return time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC).Add(time.Duration(offset.Load()))
		},
		OnStored: s.indexer(desc, repo), OnRevalidated: s.revalidated(desc, repo),
	})
	if err != nil {
		t.Fatal(err)
	}
	fetch := func() {
		t.Helper()
		d, err := c.Document(t.Context(), upstream.DocumentRequest{Key: "/pkg", URL: "/pkg"})
		if err != nil {
			t.Fatal(err)
		}
		_ = d.Body.Close()
	}
	expire := func() { offset.Add(int64(cfg.MetadataTTL.Std() + time.Second)) }

	// Every slot busy while the document is stored: it is skipped, and
	// stays pending after the slots free.
	release := saturate(t, s)
	fetch()
	release()
	s.search.wait()
	if got := searchVersions(t, store); len(got) != 0 {
		t.Fatalf("indexed while busy: %q", got)
	}
	if n, pending := counts.get("skipped"); n != 1 || pending != 1 {
		t.Fatalf("skipped %d, pending %d, want 1 and 1", n, pending)
	}

	// Upstream now only answers 304: the first one indexes the document.
	expire()
	fetch()
	s.search.wait()
	if got := searchVersions(t, store); !slices.Equal(got, []string{"pkg@1.0.0"}) {
		t.Fatalf("after the 304 the index holds %q", got)
	}
	if n, pending := counts.get("retried"); n != 1 || pending != 0 {
		t.Errorf("retried %d, pending %d, want 1 and 0", n, pending)
	}

	// Later 304s do not index it again.
	for range 3 {
		expire()
		fetch()
		s.search.wait()
	}
	if notModified.Load() != 4 || requests.Load() != 5 {
		t.Fatalf("upstream saw %d requests, %d of them 304; want 5 and 4", requests.Load(), notModified.Load())
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("document described %d times, want 1", got)
	}
	if got := searchVersions(t, store); !slices.Equal(got, []string{"pkg@1.0.0"}) {
		t.Errorf("index holds %q, want one entry", got)
	}
	if strings.Contains(logs.String(), "level=WARN") {
		t.Errorf("logs:\n%s", logs.String())
	}
}

// TestOlderDigestNeverOverwritesNewer checks that of two bodies stored for
// one document the newer is the one indexed, whether the older is still
// being indexed or still waiting for a slot when the newer arrives, and
// that a 304 for the older digest after that changes nothing.
func TestOlderDigestNeverOverwritesNewer(t *testing.T) {
	store := &recordingSearch{fakeStore: newFakeStore()}
	s, _, _ := newIndexServer(t)
	s.meta = store
	repo := config.Repository{Name: "npm", Format: config.FormatNPM}
	put := func(body string) meta.Document {
		info, err := s.blobs.Put(t.Context(), strings.NewReader(body), blob.Digest{})
		if err != nil {
			t.Fatal(err)
		}
		return meta.Document{Repo: "npm", Key: "/pkg", Digest: info.Digest, Size: info.Size}
	}
	older, newer := put("1.0.0"), put("2.0.0")

	t.Run("older running", func(t *testing.T) {
		hold := make(chan struct{})
		var calls atomic.Int64
		hook := s.indexer(versionDescriber(&calls, hold), repo)
		hook(t.Context(), "/pkg", older)
		for calls.Load() == 0 { // the older indexing is in flight
			time.Sleep(time.Millisecond)
		}
		hook(t.Context(), "/pkg", newer)
		close(hold)
		s.search.wait()
		if got := searchVersions(t, store); !slices.Equal(got, []string{"pkg@2.0.0"}) {
			t.Errorf("index holds %q, want the newer body", got)
		}
		if got := store.written(); !slices.Equal(got, []string{"2.0.0"}) {
			t.Errorf("entries written %q, the older body must never be written", got)
		}
	})

	t.Run("older waiting", func(t *testing.T) {
		s.meta = &recordingSearch{fakeStore: newFakeStore()}
		fresh := s.meta.(*recordingSearch)
		var calls atomic.Int64
		desc := versionDescriber(&calls, nil)
		hook, retry := s.indexer(desc, repo), s.revalidated(desc, repo)
		release := saturate(t, s)
		hook(t.Context(), "/pkg", older) // skipped
		release()
		s.search.wait()
		hook(t.Context(), "/pkg", newer)
		s.search.wait()
		retry(t.Context(), "/pkg", older) // a 304 for the replaced digest
		s.search.wait()
		if got := searchVersions(t, fresh); !slices.Equal(got, []string{"pkg@2.0.0"}) {
			t.Errorf("index holds %q, want the newer body", got)
		}
		if got := fresh.written(); !slices.Equal(got, []string{"2.0.0"}) {
			t.Errorf("entries written %q, the older body must never be written", got)
		}
		if s.search.pendingLocked() != 0 {
			t.Errorf("%d documents still pending", s.search.pendingLocked())
		}
	})
}

// TestPendingIndexesBounded checks that skipped documents are kept up to
// maxPendingIndexes, that the oldest is given up beyond that and counted,
// and that a retry for one given up does nothing.
func TestPendingIndexesBounded(t *testing.T) {
	s, store, _ := newIndexServer(t)
	counts := &indexCounts{}
	s.search.obs = counts
	repo := config.Repository{Name: "npm", Format: config.FormatNPM}
	info, err := s.blobs.Put(t.Context(), strings.NewReader("1.0.0"), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	desc := versionDescriber(&calls, nil)
	hook, retry := s.indexer(desc, repo), s.revalidated(desc, repo)
	release := saturate(t, s)
	defer release()
	doc := meta.Document{Repo: "npm", Digest: info.Digest, Size: info.Size}
	for i := range maxPendingIndexes + 2 {
		hook(t.Context(), "/pkg"+strconv.Itoa(i), doc)
	}
	if n, pending := counts.get("dropped"); n != 2 || pending != maxPendingIndexes {
		t.Fatalf("dropped %d, pending %d, want 2 and %d", n, pending, maxPendingIndexes)
	}
	release()
	s.search.wait()
	retry(t.Context(), "/pkg0", doc) // given up
	retry(t.Context(), "/pkg1", doc) // given up
	s.search.wait()
	if calls.Load() != 0 {
		t.Fatalf("a document given up was indexed (%d calls)", calls.Load())
	}
	retry(t.Context(), "/pkg2", doc)
	s.search.wait()
	if calls.Load() != 1 || len(searchVersions(t, store)) != 1 {
		t.Errorf("retry of a kept document: %d calls, index %q", calls.Load(), searchVersions(t, store))
	}
}

type blockingPutSearch struct {
	*fakeStore
	started  chan struct{}
	canceled atomic.Bool
}

func (b *blockingPutSearch) PutSearchEntry(ctx context.Context, _ meta.SearchEntry) error {
	select {
	case b.started <- struct{}{}:
	default:
	}
	<-ctx.Done()
	b.canceled.Store(true)
	return ctx.Err()
}

// TestSearchIndexerCloseCancelsInFlight verifies that close() cancels the
// context of in-flight indexing promptly and stops accepting new work.
func TestSearchIndexerCloseCancelsInFlight(t *testing.T) {
	s, store, _ := newIndexServer(t)
	blocking := &blockingPutSearch{fakeStore: store, started: make(chan struct{}, 1)}
	s.meta = blocking
	repo := config.Repository{Name: "npm", Format: config.FormatNPM}
	info, err := s.blobs.Put(t.Context(), strings.NewReader("body"), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	hook := s.indexer(readingDescriber, repo)
	hook(t.Context(), "slow", meta.Document{Digest: info.Digest, Size: info.Size})
	<-blocking.started

	done := make(chan struct{})
	go func() { s.search.close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("close did not cancel in-flight search indexing")
	}
	if !blocking.canceled.Load() {
		t.Error("in-flight PutSearchEntry did not observe cancellation")
	}
	// Work queued after close is ignored.
	hook(t.Context(), "late", meta.Document{Digest: info.Digest, Size: info.Size})
	s.search.wait()
	if got, _ := store.SearchPackages(t.Context(), meta.SearchQuery{Repos: []string{"npm"}}); len(got) != 0 {
		t.Errorf("indexed after close: %+v", got)
	}
}

// wait blocks until every indexing started has finished.
func (x *searchIndexer) wait() { x.wg.Wait() }
