package osv

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// feedServer serves one archive per ecosystem with an ETag and answers
// conditional requests the way the OSV bucket does.
type feedServer struct {
	mu       sync.Mutex
	archives map[string][]byte
	etags    map[string]string
	status   int // when non-zero, answer every request with it
	lieLen   bool
	requests []*http.Request
}

func (f *feedServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Clone(context.Background()))
	if f.status != 0 {
		http.Error(w, "boom \xff\x00", f.status)
		return
	}
	eco, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/all.zip")
	data, found := f.archives[eco]
	if !ok || !found {
		http.NotFound(w, r)
		return
	}
	etag := f.etags[eco]
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("ETag", etag)
	w.Header().Set("Last-Modified", "Sat, 21 Nov 2026 23:18:21 GMT")
	if f.lieLen {
		w.Header().Set("Content-Length", strconv.Itoa(len(data)+10))
	}
	_, _ = w.Write(data)
}

func (f *feedServer) set(eco string, data []byte, etag string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.archives[eco] = data
	f.etags[eco] = etag
}

func (f *feedServer) last() *http.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[len(f.requests)-1]
}

func (f *feedServer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type recordingObserver struct {
	mu      sync.Mutex
	results []Result
}

func (o *recordingObserver) ObserveSync(r Result) {
	o.mu.Lock()
	o.results = append(o.results, r)
	o.mu.Unlock()
}

func newTestSyncer(t *testing.T, mutate func(*Options)) (*Syncer, *feedServer, *fakeStore, *clock, *recordingObserver) {
	t.Helper()
	fs := &feedServer{archives: map[string][]byte{}, etags: map[string]string{}}
	srv := httptest.NewServer(fs)
	t.Cleanup(srv.Close)
	store := newFakeStore()
	clk := &clock{t: time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)}
	obs := &recordingObserver{}
	o := Options{
		Config: config.OSV{
			Enabled:      true,
			URL:          srv.URL + "/",
			Ecosystems:   []string{EcosystemNPM, EcosystemPyPI},
			SyncInterval: config.Duration(time.Hour),
			Timeout:      config.Duration(10 * time.Second),
		},
		Store:    store,
		Now:      clk.now,
		TempDir:  t.TempDir(),
		Version:  "1.2.3",
		Observer: obs,
	}
	if mutate != nil {
		mutate(&o)
	}
	s, err := NewSyncer(o)
	if err != nil {
		t.Fatal(err)
	}
	return s, fs, store, clk, obs
}

func TestSyncLifecycle(t *testing.T) {
	ctx := context.Background()
	s, fs, store, clk, obs := newTestSyncer(t, nil)
	fs.set(EcosystemNPM, buildZip(t, recorded(t, "npm")), `"v1"`)

	// First sync: unconditional download, three MAL records stored.
	r, err := s.SyncOnce(ctx, EcosystemNPM)
	if err != nil || r.Outcome != OutcomeUpdated || r.Records != 3 {
		t.Fatalf("first sync = %+v, %v", r, err)
	}
	req := fs.last()
	if req.Header.Get("If-None-Match") != "" || req.Header.Get("User-Agent") != "stowhouse/1.2.3" || req.URL.Path != "/npm/all.zip" {
		t.Errorf("first request headers %v path %s", req.Header, req.URL.Path)
	}
	st := store.feed(EcosystemNPM)
	if st.ETag != `"v1"` || st.Records != 3 || !st.LastSuccess.Equal(clk.now()) || st.LastError != "" {
		t.Errorf("feed state after first sync = %+v", st)
	}
	recs, _ := store.MaliciousFor(ctx, EcosystemNPM, "wdpr-ra-node-csp")
	if len(recs) != 1 || recs[0].ID != "MAL-2024-100" {
		t.Errorf("MaliciousFor = %+v", recs)
	}

	// Unchanged feed: conditional GET, 304, LastSuccess advances.
	clk.add(2 * time.Hour)
	r, err = s.SyncOnce(ctx, EcosystemNPM)
	if err != nil || r.Outcome != OutcomeNotModified || r.Records != 3 {
		t.Fatalf("second sync = %+v, %v", r, err)
	}
	if got := fs.last().Header.Get("If-None-Match"); got != `"v1"` {
		t.Errorf("If-None-Match = %q", got)
	}
	if got := fs.last().Header.Get("If-Modified-Since"); got == "" {
		t.Error("If-Modified-Since not sent")
	}
	st = store.feed(EcosystemNPM)
	if !st.LastSuccess.Equal(clk.now()) || st.ETag != `"v1"` || st.Records != 3 {
		t.Errorf("feed state after 304 = %+v", st)
	}

	// Upstream fails: data and validators kept, error recorded sanitised.
	clk.add(2 * time.Hour)
	lastGood := st.LastSuccess
	fs.mu.Lock()
	fs.status = http.StatusBadGateway
	fs.mu.Unlock()
	r, err = s.SyncOnce(ctx, EcosystemNPM)
	if err == nil || r.Outcome != OutcomeFailed || r.Records != 3 {
		t.Fatalf("failing sync = %+v, %v", r, err)
	}
	st = store.feed(EcosystemNPM)
	if !st.LastSuccess.Equal(lastGood) || !st.LastAttempt.Equal(clk.now()) || st.ETag != `"v1"` || st.Records != 3 {
		t.Errorf("feed state after failure = %+v", st)
	}
	if !strings.Contains(st.LastError, "502") || !storable(st.LastError) {
		t.Errorf("LastError = %q", st.LastError)
	}
	if recs, _ := store.MaliciousFor(ctx, EcosystemNPM, "wdpr-ra-node-csp"); len(recs) != 1 {
		t.Error("records lost after a failed sync")
	}

	// Recovery with new data replaces the records and clears the error.
	fs.mu.Lock()
	fs.status = 0
	fs.mu.Unlock()
	fs.set(EcosystemNPM, buildZip(t, map[string][]byte{
		"MAL-2026-1.json": []byte(`{"id":"MAL-2026-1","affected":[{"package":{"ecosystem":"npm","name":"fresh"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`),
	}), `"v2"`)
	r, err = s.SyncOnce(ctx, EcosystemNPM)
	if err != nil || r.Outcome != OutcomeUpdated || r.Records != 1 {
		t.Fatalf("recovery sync = %+v, %v", r, err)
	}
	st = store.feed(EcosystemNPM)
	if st.ETag != `"v2"` || st.LastError != "" || st.Records != 1 {
		t.Errorf("feed state after recovery = %+v", st)
	}
	if recs, _ := store.MaliciousFor(ctx, EcosystemNPM, "wdpr-ra-node-csp"); len(recs) != 0 {
		t.Error("old records survived a replace")
	}

	obs.mu.Lock()
	defer obs.mu.Unlock()
	var outcomes []Outcome
	for _, r := range obs.results {
		outcomes = append(outcomes, r.Outcome)
	}
	want := []Outcome{OutcomeUpdated, OutcomeNotModified, OutcomeFailed, OutcomeUpdated}
	if len(outcomes) != len(want) {
		t.Fatalf("observed %v, want %v", outcomes, want)
	}
	for i := range want {
		if outcomes[i] != want[i] || obs.results[i].Ecosystem != EcosystemNPM {
			t.Errorf("observed %v, want %v", outcomes, want)
		}
	}
}

func TestSyncPyPINormalisesNames(t *testing.T) {
	ctx := context.Background()
	s, fs, store, _, _ := newTestSyncer(t, nil)
	files := recorded(t, "PyPI")
	files["MAL-2026-2.json"] = []byte(`{"id":"MAL-2026-2","affected":[{"package":{"ecosystem":"PyPI","name":"Requests_Toolbelt.X"},"versions":["1.0"]}]}`)
	fs.set(EcosystemPyPI, buildZip(t, files), `"p1"`)
	r, err := s.SyncOnce(ctx, EcosystemPyPI)
	if err != nil || r.Records != 4 {
		t.Fatalf("sync = %+v, %v", r, err)
	}
	recs, _ := store.MaliciousFor(ctx, EcosystemPyPI, NormalizeName(EcosystemPyPI, "requests.toolbelt-x"))
	if len(recs) != 1 || recs[0].Name != "requests-toolbelt-x" {
		t.Errorf("MaliciousFor normalised name = %+v", recs)
	}
}

func TestSyncFailuresKeepData(t *testing.T) {
	good := func(t *testing.T) []byte { return buildZip(t, recorded(t, "npm")) }
	tests := []struct {
		name   string
		mutate func(*Options)
		setup  func(t *testing.T, fs *feedServer, store *fakeStore)
		target error
	}{
		{
			name:   "too large",
			mutate: func(o *Options) { o.MaxDownloadBytes = 100 },
			setup:  func(t *testing.T, fs *feedServer, _ *fakeStore) { fs.set(EcosystemNPM, good(t), `"x"`) },
			target: ErrTooLarge,
		},
		{
			name:   "too large by config",
			mutate: func(o *Options) { o.Config.MaxDownloadBytes = 100 },
			setup:  func(t *testing.T, fs *feedServer, _ *fakeStore) { fs.set(EcosystemNPM, good(t), `"x"`) },
			target: ErrTooLarge,
		},
		{
			name:   "empty archive",
			setup:  func(t *testing.T, fs *feedServer, _ *fakeStore) { fs.set(EcosystemNPM, buildZip(t, nil), `"x"`) },
			target: ErrEmptyArchive,
		},
		{
			name:  "not a zip",
			setup: func(_ *testing.T, fs *feedServer, _ *fakeStore) { fs.set(EcosystemNPM, []byte("<html>"), `"x"`) },
		},
		{
			name: "store refuses",
			setup: func(t *testing.T, fs *feedServer, store *fakeStore) {
				fs.set(EcosystemNPM, good(t), `"x"`)
				store.failNext = errors.New("database gone")
			},
		},
		{
			name:  "not found",
			setup: func(*testing.T, *feedServer, *fakeStore) {},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			s, fs, store, _, _ := newTestSyncer(t, tt.mutate)
			// Seed last good data directly.
			seed := mustParse(t, recorded(t, "npm")["MAL-2024-10.json"])
			if err := store.ReplaceMalicious(ctx, EcosystemNPM, seed, feedStateFor(EcosystemNPM, `"old"`)); err != nil {
				t.Fatal(err)
			}
			tt.setup(t, fs, store)
			r, err := s.SyncOnce(ctx, EcosystemNPM)
			if err == nil || r.Outcome != OutcomeFailed {
				t.Fatalf("sync = %+v, %v; want failure", r, err)
			}
			if tt.target != nil && !errors.Is(err, tt.target) {
				t.Errorf("error %v does not wrap %v", err, tt.target)
			}
			st := store.feed(EcosystemNPM)
			if st.Records != 1 || st.ETag != `"old"` || st.LastError == "" {
				t.Errorf("feed state = %+v", st)
			}
			if recs, _ := store.MaliciousFor(ctx, EcosystemNPM, "@msmg-money/vue-datadog"); len(recs) != 1 {
				t.Error("last good data lost")
			}
		})
	}
}

func TestSyncCutShort(t *testing.T) {
	s, fs, _, _, _ := newTestSyncer(t, nil)
	fs.set(EcosystemNPM, buildZip(t, recorded(t, "npm")), `"x"`)
	fs.lieLen = true
	if r, err := s.SyncOnce(context.Background(), EcosystemNPM); err == nil || r.Outcome != OutcomeFailed {
		t.Fatalf("sync = %+v, %v; want failure", r, err)
	}
}

func TestSyncSkipsWhenLockHeld(t *testing.T) {
	s, fs, store, _, obs := newTestSyncer(t, nil)
	fs.set(EcosystemNPM, buildZip(t, recorded(t, "npm")), `"x"`)
	unlock, ok, _ := store.TryLock(context.Background(), LockName(EcosystemNPM))
	if !ok {
		t.Fatal("could not take lock")
	}
	r, err := s.SyncOnce(context.Background(), EcosystemNPM)
	if err != nil || r.Outcome != OutcomeSkipped {
		t.Fatalf("sync with lock held = %+v, %v", r, err)
	}
	if fs.count() != 0 {
		t.Error("a non-leader downloaded the feed")
	}
	unlock()
	if r, _ := s.SyncOnce(context.Background(), EcosystemNPM); r.Outcome != OutcomeUpdated {
		t.Fatalf("sync after unlock = %+v", r)
	}
	if len(obs.results) != 2 {
		t.Errorf("observed %d results, want 2", len(obs.results))
	}
}

func TestSyncSkipsRecentAttempt(t *testing.T) {
	ctx := context.Background()
	s, fs, _, clk, _ := newTestSyncer(t, nil)
	fs.set(EcosystemNPM, buildZip(t, recorded(t, "npm")), `"x"`)
	if r, _ := s.sync(ctx, EcosystemNPM, false); r.Outcome != OutcomeUpdated {
		t.Fatalf("first = %+v", r)
	}
	// Another replica ticking shortly after does nothing.
	clk.add(10 * time.Minute)
	if r, _ := s.sync(ctx, EcosystemNPM, false); r.Outcome != OutcomeSkipped {
		t.Fatalf("recent = %+v", r)
	}
	if fs.count() != 1 {
		t.Errorf("requests = %d, want 1", fs.count())
	}
	clk.add(30 * time.Minute)
	if r, _ := s.sync(ctx, EcosystemNPM, false); r.Outcome != OutcomeNotModified {
		t.Fatalf("after half an interval = %+v", r)
	}
}

func TestRunSyncsAllAndStops(t *testing.T) {
	s, fs, store, _, _ := newTestSyncer(t, func(o *Options) {
		o.Config.SyncInterval = config.Duration(time.Hour)
	})
	fs.set(EcosystemNPM, buildZip(t, recorded(t, "npm")), `"n"`)
	fs.set(EcosystemPyPI, buildZip(t, recorded(t, "PyPI")), `"p"`)
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan struct{})
	go func() {
		s.Run(ctx)
		close(finished)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for store.feed(EcosystemPyPI).Records == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if store.feed(EcosystemNPM).Records != 3 || store.feed(EcosystemPyPI).Records != 3 {
		t.Errorf("records npm=%d pypi=%d", store.feed(EcosystemNPM).Records, store.feed(EcosystemPyPI).Records)
	}
	cancel()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestNewSyncerRejects(t *testing.T) {
	base := config.OSV{URL: "https://example.com", SyncInterval: config.Duration(time.Hour), Timeout: config.Duration(time.Minute)}
	for name, o := range map[string]Options{
		"no store":    {Config: base},
		"no interval": {Config: config.OSV{URL: base.URL, Timeout: base.Timeout}, Store: newFakeStore()},
		"bad url":     {Config: config.OSV{URL: "ftp://x", SyncInterval: base.SyncInterval, Timeout: base.Timeout}, Store: newFakeStore()},
	} {
		if _, err := NewSyncer(o); err == nil {
			t.Errorf("%s: NewSyncer succeeded", name)
		}
	}
}

func mustParse(t *testing.T, data []byte) []meta.MaliciousRecord {
	t.Helper()
	recs, err := ParseEntry(data, EcosystemNPM)
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

func feedStateFor(eco, etag string) meta.FeedState {
	at := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	return meta.FeedState{Ecosystem: eco, ETag: etag, LastAttempt: at, LastSuccess: at}
}

// lostLockStore is a fakeStore whose locks are reported lost as soon as
// they are taken, as if the session holding them died at once.
type lostLockStore struct{ *fakeStore }

func (s lostLockStore) TryLockWatched(ctx context.Context, name string) (<-chan struct{}, func(), bool, error) {
	unlock, ok, err := s.TryLock(ctx, name)
	if !ok {
		return nil, nil, false, err
	}
	lost := make(chan struct{})
	close(lost)
	return lost, unlock, true, nil
}

// TestSyncStopsWhenLockLost checks a sync whose lock is lost stops without
// storing anything, not even the failure: the feed state belongs to the
// replica that took the lock over.
func TestSyncStopsWhenLockLost(t *testing.T) {
	var store lostLockStore
	s, fs, _, _, _ := newTestSyncer(t, func(o *Options) {
		store = lostLockStore{o.Store.(*fakeStore)}
		o.Store = store
	})
	fs.set(EcosystemNPM, buildZip(t, recorded(t, "npm")), `"x"`)
	r, err := s.SyncOnce(context.Background(), EcosystemNPM)
	if r.Outcome != OutcomeFailed || !errors.Is(err, meta.ErrLockLost) {
		t.Fatalf("sync = %+v, %v; want failure with ErrLockLost", r, err)
	}
	if st := store.feed(EcosystemNPM); !st.LastAttempt.IsZero() || st.Records != 0 {
		t.Errorf("feed state written after the lock was lost: %+v", st)
	}
	if store.held[LockName(EcosystemNPM)] {
		t.Error("lock not released")
	}
}
