package replication

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

// refuseVersion makes the mirror refuse lib@1.0.0 while *admit is false.
func refuseVersion(admit *bool) func(record.Line) string {
	return func(l record.Line) string {
		if v, ok := l.Rec.(*record.HostedVersion); ok && v.Version == "1.0.0" && !*admit {
			return "min-age: too new"
		}
		return ""
	}
}

// TestPullerRetriesRefused checks the Applier contract on refusals: a
// refused version and the dist-tag that depends on it are skipped and
// reported, not an error; the cursor moves on; the puller retries them
// each round, so they are applied once the target's rule admits them.
func TestPullerRetriesRefused(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", map[string]string{"latest": "1.0.0"})
	tg := newTarget(t, s, nil)
	admit := false
	tg.applier.refuse = refuseVersion(&admit)
	tg.round(t)
	if tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") || tg.applier.has(record.KindHostedDistTag, "mirror", "lib", "latest") {
		t.Fatal("a refused version, or its dist-tag, was applied")
	}
	if !tg.applier.has(record.KindHostedName, "mirror", "lib") || tg.state(t).Cursor == 0 {
		t.Fatalf("the page did not complete: state %+v", tg.state(t))
	}
	if m := tg.metrics(); !strings.Contains(m, `stowhouse_replication_retry_records{repo="mirror"} 2`) {
		t.Errorf("metrics:\n%s", m)
	}
	// Still too new: retried and refused again, kept.
	tg.round(t)
	if len(tg.p.retry) != 2 || tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") {
		t.Fatalf("retry list %v", retryNames(tg.p))
	}
	pinned := tg.p.retryPinned
	admit = true
	tg.now = tg.now.Add(time.Minute)
	tg.round(t)
	if !tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") || !tg.applier.has(record.KindHostedDistTag, "mirror", "lib", "latest") {
		t.Fatal("the admitted records were not applied")
	}
	if len(tg.p.retry) != 0 || tg.p.retryPins != nil || !pinned.Equal(t0) {
		t.Errorf("retry list %v, pins %v, pinned at %v", retryNames(tg.p), tg.p.retryPins, pinned)
	}
	if m := tg.metrics(); !strings.Contains(m, `stowhouse_replication_retry_records{repo="mirror"} 0`) {
		t.Errorf("metrics:\n%s", m)
	}
}

// TestRenderPageCap checks the source never renders a page past the
// bounds the target reads: a change whose closure would take the page
// past them ends the page before it, and a first change that cannot fit
// is refused, which the endpoint reports as a 500 with its reason and a
// metric, never as a page the target would refuse.
func TestRenderPageCap(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "a", "1.0.0", nil)
	s.publish("npm", "b", "1.0.0", nil)
	oldBody, oldLines := maxPageBody, maxPageLines
	t.Cleanup(func() { maxPageBody, maxPageLines = oldBody, oldLines })
	var first *Page
	render := func() (p *Page, err error) {
		ferr := s.store.ReplicationFeed(t.Context(), "npm", 0, 100, func(h meta.FeedHead, cs []meta.Change, snap meta.FeedSnapshot) error {
			p, err = Render(t.Context(), snap, "npm", h, 0, cs, maxPageBytes)
			return nil
		})
		if ferr != nil {
			t.Fatal(ferr)
		}
		return p, err
	}
	maxPageLines = 3
	first, err := render()
	if err != nil || first.Puts != 3 || len(lines(t, first.Body)) != 3 || first.Next >= first.Head {
		t.Fatalf("a page of three lines: %+v %v", first, err)
	}
	maxPageLines = oldLines
	maxPageBody = 10
	if _, err := render(); !errors.Is(err, ErrPageTooLarge) {
		t.Fatalf("a first change past the bound = %v", err)
	}
	reg := metrics.NewRegistry()
	src := &Source{Store: s.store, Blobs: s.blobs, Logger: testLogger(), Repository: hostedRepos, Metrics: NewSourceMetrics(reg)}
	mux := http.NewServeMux()
	src.Mount(func(p string, h http.Handler) { mux.Handle(p, h) })
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/replication/npm/feed", nil))
	var b bytes.Buffer
	reg.WriteTo(&b)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "does not fit in a page") ||
		!strings.Contains(b.String(), `stowhouse_replication_feed_too_large_total{repo="npm"} 1`) {
		t.Fatalf("feed %d %s, metrics:\n%s", w.Code, w.Body, b.String())
	}
}

// busyStore answers every feed read as busy.
type busyStore struct{ Store }

func (busyStore) ReplicationFeed(context.Context, string, int64, int, func(meta.FeedHead, []meta.Change, meta.FeedSnapshot) error) error {
	return meta.ErrFeedBusy
}

// TestFeedBusy checks a feed read that cannot take the feed's lock
// promptly answers 503 with Retry-After, as an enable that cannot does.
func TestFeedBusy(t *testing.T) {
	s := newSource(t)
	for name, st := range map[string]Store{
		"feed":   busyStore{s.store},
		"enable": enablingStore{Store: s.store, err: meta.ErrFeedBusy},
	} {
		src := &Source{Store: st, Blobs: s.blobs, Logger: testLogger(), Repository: hostedRepos}
		mux := http.NewServeMux()
		src.Mount(func(p string, h http.Handler) { mux.Handle(p, h) })
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/replication/npm/feed", nil))
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
			t.Errorf("%s: %d %v %s", name, w.Code, w.Header(), w.Body)
		}
	}
}

// retryNames lists p's retry list as names does.
func retryNames(p *Puller) []string {
	ls := make([]record.Line, len(p.retry))
	for i, e := range p.retry {
		ls[i] = e.line
	}
	return names(ls)
}

// TestRetrySurvivesRestart checks the refusals are stored with the
// cursor: a new puller (a restart, or another replica taking the lock)
// retries them and applies them once the target's rule admits them,
// although the source sends nothing new; the first refusal time and page
// are kept.
func TestRetrySurvivesRestart(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", map[string]string{"latest": "1.0.0"})
	tg := newTarget(t, s, nil)
	admit := false
	tg.applier.refuse = refuseVersion(&admit)
	tg.round(t)
	stored, err := tg.store.GetReplicationRefusals(t.Context(), "mirror")
	if err != nil || len(stored) != 2 || stored[0].Kind != record.KindHostedVersion || stored[0].Seq != tg.state(t).Cursor ||
		!stored[0].FirstRefusedAt.Equal(t0) || stored[0].Reason != "min-age: too new" {
		t.Fatalf("stored refusals %+v, %v", stored, err)
	}
	// A new puller on the same store and applier: its list starts empty.
	o := tg.p.o
	o.Now = func() time.Time { return t0.Add(time.Hour) }
	restarted, err := NewPuller(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Round(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := retryNames(restarted); len(got) != 2 {
		t.Fatalf("restarted retry list %q", got)
	}
	if stored, _ := tg.store.GetReplicationRefusals(t.Context(), "mirror"); len(stored) != 2 || !stored[0].FirstRefusedAt.Equal(t0) {
		t.Fatalf("refusals after a second refusal %+v", stored)
	}
	admit = true
	if _, err := restarted.Round(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") || !tg.applier.has(record.KindHostedDistTag, "mirror", "lib", "latest") {
		t.Fatal("the restarted puller did not apply the admitted records")
	}
	if stored, _ := tg.store.GetReplicationRefusals(t.Context(), "mirror"); len(stored) != 0 {
		t.Fatalf("refusals left %+v", stored)
	}
}

// TestRetrySupersededAndBounded checks a newer change of a refused key
// (here its delete) drops it from the retry list, so a deleted version
// is never applied later; that the list is bounded, the excess counted;
// and that the retry pins are taken again once half their life is gone.
func TestRetrySupersededAndBounded(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", map[string]string{"latest": "1.0.0"})
	tg := newTarget(t, s, nil)
	admit := false
	tg.applier.refuse = refuseVersion(&admit)
	old := maxRetry
	maxRetry = 1
	t.Cleanup(func() { maxRetry = old })
	tg.round(t)
	if len(tg.p.retry) != 1 {
		t.Fatalf("retry list %v", retryNames(tg.p))
	}
	if m := tg.metrics(); !strings.Contains(m, `stowhouse_replication_retry_dropped_total{repo="mirror"} 1`) {
		t.Errorf("metrics:\n%s", m)
	}
	tg.now = tg.now.Add(DefaultPinTTL)
	tg.round(t)
	if !tg.p.retryPinned.Equal(tg.now) {
		t.Errorf("retry pins taken at %v, want %v", tg.p.retryPinned, tg.now)
	}
	if _, err := s.store.DeleteHostedVersion(t.Context(), "npm", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	admit = true
	tg.round(t)
	if len(tg.p.retry) != 0 || tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") {
		t.Fatalf("a deleted version was retried: %v", retryNames(tg.p))
	}
}

// TestPullerIdleTimeout checks a source that stops sending mid-body
// fails the round instead of holding it (and the cluster lock) forever.
func TestPullerIdleTimeout(t *testing.T) {
	s := newSource(t)
	id := installID(t, s)
	s.failWith(func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set(HeaderInstallID, id)
		w.Header().Set(HeaderNext, "1")
		w.Header().Set(HeaderHead, "1")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"kind":"hosted_name"`))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		return true
	})
	tg := newTarget(t, s, func(o *PullerOptions) { o.IdleTimeout = 50 * time.Millisecond })
	start := time.Now()
	_, err := tg.p.Round(t.Context())
	if !errors.Is(err, errIdle) || time.Since(start) > 10*time.Second {
		t.Fatalf("Round = %v after %v", err, time.Since(start))
	}
}

// TestPullerIdleTimeoutOnErrorBody checks a source that answers with an
// error status and then stops sending fails the round at the idle timeout,
// not at the caller's deadline.
func TestPullerIdleTimeoutOnErrorBody(t *testing.T) {
	s := newSource(t)
	s.failWith(func(w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("busy"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		return true
	})
	tg := newTarget(t, s, func(o *PullerOptions) { o.IdleTimeout = 50 * time.Millisecond })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	start := time.Now()
	_, err := tg.p.Round(ctx)
	if err == nil || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil || time.Since(start) > 5*time.Second {
		t.Fatalf("Round = %v after %v", err, time.Since(start))
	}
}

// TestDecodePageBounds checks a page past the body or line bound is
// refused.
func TestDecodePageBounds(t *testing.T) {
	s := newSource(t)
	tg := newTarget(t, s, nil)
	line := `{"kind":"hosted_name","v":1,"op":"delete","rec":{"key":["npm","x"]}}` + "\n"
	oldBody, oldLines := maxPageBody, maxPageLines
	t.Cleanup(func() { maxPageBody, maxPageLines = oldBody, oldLines })
	maxPageLines = 2
	if _, _, err := tg.p.decodePage(strings.NewReader(strings.Repeat(line, 2)), 0); err != nil {
		t.Fatalf("two lines: %v", err)
	}
	if _, reason, err := tg.p.decodePage(strings.NewReader(strings.Repeat(line, 3)), 0); err == nil || reason != ReasonDecode ||
		!strings.Contains(err.Error(), "more than 2 lines") {
		t.Fatalf("three lines = %s %v", reason, err)
	}
	maxPageLines, maxPageBody = oldLines, int64(len(line))
	if _, _, err := tg.p.decodePage(strings.NewReader(line), 0); err != nil {
		t.Fatalf("a body at the bound: %v", err)
	}
	if _, reason, err := tg.p.decodePage(strings.NewReader(line+line), 0); err == nil || reason != ReasonDecode ||
		!strings.Contains(err.Error(), "larger than") {
		t.Fatalf("a body past the bound = %s %v", reason, err)
	}
}

// TestFeedDeletesDependantsFirst checks a page's deletes come before its
// puts, a dist-tag's before its version's, and that the target's delete
// of a version takes its dist-tags with it.
func TestFeedDeletesDependantsFirst(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", map[string]string{"latest": "1.0.0"})
	tg := newTarget(t, s, nil)
	tg.round(t)
	// The version is deleted (its dist-tag with it), then another
	// published: one page holds both deletes and the puts.
	if _, err := s.store.DeleteHostedVersion(t.Context(), "npm", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	s.publish("npm", "lib", "2.0.0", nil)
	tg.round(t)
	got := names(tg.applier.batches[len(tg.applier.batches)-1].Lines)
	tagAt := slices.Index(got, "delete hosted_dist_tag mirror|lib|latest")
	versionAt := slices.Index(got, "delete hosted_version mirror|lib|1.0.0")
	putAt := slices.IndexFunc(got, func(n string) bool { return strings.HasPrefix(n, "put ") })
	if tagAt < 0 || versionAt < 0 || tagAt > versionAt || putAt < versionAt {
		t.Fatalf("lines %q", got)
	}
	if tg.applier.has(record.KindHostedDistTag, "mirror", "lib", "latest") || !tg.applier.has(record.KindHostedVersion, "mirror", "lib", "2.0.0") {
		t.Fatalf("mirror rows %v", tg.applier.rows)
	}
}

// TestFeedFactsOfOtherEcosystems checks the feed of an npm repository
// carries the facts of its versions in npm only: a PyPI attestation with
// the same name and version is not the repository's.
func TestFeedFactsOfOtherEcosystems(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	s.attest("pypi:lib@1.0.0", "pypi bundle")
	att := s.attest("npm:lib@1.0.0", "npm bundle")
	_, body := s.get(t, "/api/v1/replication/npm/feed", tokReplicate)
	var facts []string
	for _, l := range lines(t, body) {
		if a, ok := l.Rec.(*record.Attestation); ok {
			facts = append(facts, a.Ecosystem+" "+a.BundleDigest.String())
		}
	}
	if !slices.Equal(facts, []string{"npm " + att.String()}) {
		t.Fatalf("attestations %q", facts)
	}
}

// enablingStore answers EnableReplicationSource as told.
type enablingStore struct {
	Store
	ready bool
	err   error
}

func (e enablingStore) EnableReplicationSource(context.Context) (bool, error) { return e.ready, e.err }

// TestSourceEnable checks the first feed request makes the installation
// a source; a backfill still running answers 503 with Retry-After, a
// failure 500, and the feed size metric follows the feed.
func TestSourceEnable(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	for _, tc := range []struct {
		name  string
		store enablingStore
		want  int
	}{
		{"backfilling", enablingStore{Store: s.store}, http.StatusServiceUnavailable},
		{"deadline", enablingStore{Store: s.store, err: context.DeadlineExceeded}, http.StatusServiceUnavailable},
		{"failed", enablingStore{Store: s.store, err: errStore}, http.StatusInternalServerError},
		{"ready", enablingStore{Store: s.store, ready: true}, http.StatusOK},
	} {
		src := &Source{Store: tc.store, Blobs: s.blobs, Logger: testLogger(), Repository: hostedRepos}
		mux := http.NewServeMux()
		src.Mount(func(p string, h http.Handler) { mux.Handle(p, h) })
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/replication/npm/feed", nil)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != tc.want || (tc.want == http.StatusServiceUnavailable && w.Header().Get("Retry-After") == "") {
			t.Errorf("%s: %d %v %s", tc.name, w.Code, w.Header(), w.Body)
		}
	}
	reg := metrics.NewRegistry()
	src := &Source{Store: s.store, Blobs: s.blobs, Logger: testLogger(), Repository: hostedRepos, Metrics: NewSourceMetrics(reg)}
	mux := http.NewServeMux()
	src.Mount(func(p string, h http.Handler) { mux.Handle(p, h) })
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/replication/npm/feed", nil))
	var b bytes.Buffer
	reg.WriteTo(&b)
	if w.Code != http.StatusOK || !strings.Contains(b.String(), "stowhouse_replication_feed_keys 2") {
		t.Errorf("feed %d, metrics:\n%s", w.Code, b.String())
	}
}
