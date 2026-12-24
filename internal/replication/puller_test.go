package replication

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// target is a target installation replicating "mirror" from a source's
// "npm" (or "oci").
type target struct {
	store    *testutil.Store
	blobs    *blob.FS
	applier  *mirror
	registry *metrics.Registry
	p        *Puller
	now      time.Time
}

func newTarget(t *testing.T, s *source, edit func(*PullerOptions)) *target {
	t.Helper()
	tg := &target{store: testutil.NewStore(), applier: newMirror(), registry: metrics.NewRegistry(), now: t0}
	tg.blobs = testutil.PinnedFS(t, tg.store)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte(tokReplicate+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := PullerOptions{
		Repo: config.Repository{Name: "mirror", Format: config.FormatNPM, Type: config.TypeHosted,
			Replication: &config.Replication{SourceURL: s.srv.URL + "/", SourceRepo: "npm", TokenFile: tokenFile,
				Interval: config.Duration(time.Millisecond), PageSize: 500}},
		Store: tg.store, Blobs: tg.blobs, Applier: tg.applier, Client: s.srv.Client(),
		Metrics: NewMetrics(tg.registry), Now: func() time.Time { return tg.now },
	}
	if edit != nil {
		edit(&o)
	}
	p, err := NewPuller(o)
	if err != nil {
		t.Fatal(err)
	}
	tg.p = p
	return tg
}

// round runs one round and fails the test on an error.
func (tg *target) round(t *testing.T) bool {
	t.Helper()
	more, err := tg.p.Round(t.Context())
	if err != nil {
		t.Fatalf("Round: %v", err)
	}
	return more
}

func (tg *target) state(t *testing.T) meta.ReplicationState {
	t.Helper()
	st, err := tg.store.GetReplicationState(t.Context(), "mirror")
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func (tg *target) metrics() string {
	var b bytes.Buffer
	tg.registry.WriteTo(&b)
	return b.String()
}

// TestPullerReplicates checks a round applies the source's page under
// the target's name, fetches the blobs the target lacks (and only
// those), stores the cursor and the source's install id, and reports
// metrics; a second round with nothing new applies nothing.
func TestPullerReplicates(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", map[string]string{"latest": "1.0.0"})
	att := s.attest("npm:lib@1.0.0", "bundle bytes")
	tg := newTarget(t, s, nil)
	// The target holds the attestation bundle already: it is pinned, not
	// fetched.
	if _, err := tg.blobs.Put(t.Context(), strings.NewReader("bundle bytes"), att); err != nil {
		t.Fatal(err)
	}
	if more := tg.round(t); more {
		t.Error("more after a full catch-up")
	}
	if !tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") || !tg.applier.has(record.KindHostedDistTag, "mirror", "lib", "latest") ||
		!tg.applier.has(record.KindHostedName, "mirror", "lib") || tg.applier.has(record.KindHostedVersion, "npm", "lib", "1.0.0") {
		t.Fatalf("mirror rows %v", tg.applier.rows)
	}
	file := blob.Sum([]byte("npmlib1.0.0"))
	if ok, _ := tg.blobs.Exists(t.Context(), file); !ok {
		t.Error("file blob not fetched")
	}
	b := tg.applier.batches[0]
	if b.Repo != "mirror" || b.Pins[file] == 0 || b.Pins[att] == 0 || b.Actor != "replication:"+s.srv.URL+"/#npm" || b.SkipPublishPolicy {
		t.Errorf("batch %+v", b)
	}
	st := tg.state(t)
	if st.Cursor == 0 || st.SourceInstallID == "" || st.LastError != "" || !st.LastSuccess.Equal(t0) || st.SourceRepo != "npm" {
		t.Errorf("state %+v", st)
	}
	m := tg.metrics()
	for _, want := range []string{`stowhouse_replication_records_total{repo="mirror",op="put"} 4`, `stowhouse_replication_lag_changes{repo="mirror"} 0`,
		`stowhouse_replication_blob_bytes_total{repo="mirror"} 11`, `stowhouse_replication_lag_seconds{repo="mirror"} 0`} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics lack %s:\n%s", want, m)
		}
	}
	tg.round(t)
	if len(tg.applier.batches) != 1 {
		t.Errorf("an empty page was applied: %d batches", len(tg.applier.batches))
	}
}

// TestFeedDeleteNeverResurrects checks that a version deleted on the
// source (unpublished or by retention) is deleted on the target, and
// that re-reading the feed from the start never brings it back.
func TestFeedDeleteNeverResurrects(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", map[string]string{"latest": "1.0.0"})
	s.publish("npm", "lib", "2.0.0", nil)
	tg := newTarget(t, s, nil)
	tg.round(t)
	if !tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") {
		t.Fatal("not replicated")
	}
	v, err := s.store.GetHostedVersion(t.Context(), "npm", "lib", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.DeleteHostedVersionIf(t.Context(), meta.HostedVersionCond{Repo: "npm", Name: "lib", Version: "1.0.0",
		CreatedAt: v.CreatedAt, AgeBefore: time.Now().Add(time.Hour), KeepNewer: 1, ProtectTag: func(string) bool { return false }}); err != nil {
		t.Fatal(err)
	}
	tg.round(t)
	if tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") || tg.applier.has(record.KindHostedDistTag, "mirror", "lib", "latest") {
		t.Fatal("retention's delete did not reach the target")
	}
	// A target re-seeded from cursor 0 never sees the version as a put.
	fresh := newTarget(t, s, nil)
	fresh.round(t)
	for _, b := range fresh.applier.batches {
		for _, l := range b.Lines {
			if l.Op == record.OpPut && l.Kind == record.KindHostedVersion && l.Rec.Key()[2] == "1.0.0" {
				t.Fatal("a deleted version was sent as a put")
			}
		}
	}
	if !fresh.applier.has(record.KindHostedVersion, "mirror", "lib", "2.0.0") {
		t.Error("the kept version is missing")
	}
}

// TestPullerPages checks a page smaller than the backlog reports more,
// and Run follows at once until caught up, then stops with its context.
func TestPullerPages(t *testing.T) {
	s := newSource(t)
	for _, n := range []string{"a", "b", "c"} {
		s.publish("npm", n, "1.0.0", nil)
	}
	tg := newTarget(t, s, func(o *PullerOptions) { o.Repo.Replication.PageSize = 2 })
	if !tg.round(t) {
		t.Fatal("no more after a partial page")
	}
	if m := tg.metrics(); !strings.Contains(m, `stowhouse_replication_lag_changes{repo="mirror"} 4`) {
		t.Errorf("lag:\n%s", m)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); tg.p.Run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for !tg.applier.has(record.KindHostedVersion, "mirror", "c", "1.0.0") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if !tg.applier.has(record.KindHostedVersion, "mirror", "c", "1.0.0") {
		t.Fatal("Run did not catch up")
	}
}

// TestPullerSourceChanged checks a source answering as another
// installation, or a configuration naming another source than the
// state, stops the round with ErrSourceChanged and applies nothing.
func TestPullerSourceChanged(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	tg := newTarget(t, s, nil)
	st := meta.ReplicationState{Repo: "mirror", SourceURL: s.srv.URL + "/", SourceRepo: "npm", SourceInstallID: "another", Cursor: 0, UpdatedAt: t0}
	if err := tg.store.PutReplicationState(t.Context(), st); err != nil {
		t.Fatal(err)
	}
	if _, err := tg.p.Round(t.Context()); !errors.Is(err, ErrSourceChanged) {
		t.Fatalf("Round = %v", err)
	}
	if len(tg.applier.batches) != 0 || !strings.Contains(tg.state(t).LastError, "answers as installation") {
		t.Errorf("applied %d, state %+v", len(tg.applier.batches), tg.state(t))
	}
	st.SourceURL = "https://elsewhere.example"
	if err := tg.store.PutReplicationState(t.Context(), st); err != nil {
		t.Fatal(err)
	}
	if _, err := tg.p.Round(t.Context()); !errors.Is(err, ErrSourceChanged) || !strings.Contains(err.Error(), "stowhouse replication reseed") {
		t.Fatalf("Round with another source URL = %v", err)
	}
	if m := tg.metrics(); !strings.Contains(m, `stowhouse_replication_errors_total{repo="mirror",reason="source_changed"} 2`) {
		t.Errorf("metrics:\n%s", m)
	}
}

// TestPullerFailures checks each failure: the cursor does not move,
// nothing is applied (or applied again), the error is recorded and
// counted by reason.
func TestPullerFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		setup  func(t *testing.T, s *source, tg *target)
		edit   func(*PullerOptions)
		reason string
		want   string
	}{
		{name: "401", reason: ReasonFetch, want: "401",
			edit: func(o *PullerOptions) { o.Repo.Replication.TokenFile = ""; o.Repo.Replication.TokenEnv = "" }},
		{name: "500", reason: ReasonFetch, want: "500", setup: func(_ *testing.T, s *source, _ *target) {
			s.failWith(func(w http.ResponseWriter, _ *http.Request) bool {
				http.Error(w, "down", http.StatusInternalServerError)
				return true
			})
		}},
		{name: "no install id", reason: ReasonFetch, want: "no install id", setup: func(_ *testing.T, s *source, _ *target) {
			s.failWith(func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(http.StatusOK); return true })
		}},
		{name: "bad line", reason: ReasonDecode, want: "line 1", setup: func(t *testing.T, s *source, _ *target) {
			s.failWith(feedReply(installID(t, s), `{"kind":"hosted_name","v":9,"op":"put","rec":{}}`+"\n"))
		}},
		{name: "foreign repository", reason: ReasonDecode, want: `repository "other"`, setup: func(t *testing.T, s *source, _ *target) {
			s.failWith(feedReply(installID(t, s), `{"kind":"hosted_version","v":1,"op":"delete","rec":{"key":["other","x","1"]}}`+"\n"))
		}},
		{name: "kind not carried", reason: ReasonDecode, want: "does not carry", setup: func(t *testing.T, s *source, _ *target) {
			line, _ := record.Encode(&record.RuntimeRule{Name: "r", Spec: []byte(`{"type":"min-age"}`), CreatedAt: t0, CreatedBy: "a", UpdatedAt: t0, UpdatedBy: "a"})
			s.failWith(feedReply(installID(t, s), string(line)))
		}},
		{name: "truncated", reason: ReasonFetch, want: "unexpected EOF", setup: func(t *testing.T, s *source, _ *target) {
			s.failWith(feedReply(installID(t, s), `{"kind":"hosted_name"`))
		}},
		{name: "blob gone", reason: ReasonBlob, want: "404", setup: func(_ *testing.T, s *source, _ *target) {
			s.publish("npm", "lib", "1.0.0", nil)
			s.failWith(func(w http.ResponseWriter, r *http.Request) bool {
				if strings.Contains(r.URL.Path, "/blobs/") {
					http.NotFound(w, r)
					return true
				}
				return false
			})
		}},
		{name: "blob corrupt", reason: ReasonBlob, want: "digest", setup: func(_ *testing.T, s *source, _ *target) {
			s.publish("npm", "lib", "1.0.0", nil)
			s.failWith(func(w http.ResponseWriter, r *http.Request) bool {
				if strings.Contains(r.URL.Path, "/blobs/") {
					_, _ = w.Write([]byte("npmlib9.9.9"))
					return true
				}
				return false
			})
		}},
		{name: "blob longer than declared", reason: ReasonBlob, want: "13 bytes, 11 expected", setup: func(_ *testing.T, s *source, _ *target) {
			s.publish("npm", "lib", "1.0.0", nil)
			s.failWith(func(w http.ResponseWriter, r *http.Request) bool {
				if strings.Contains(r.URL.Path, "/blobs/") {
					_, _ = w.Write([]byte("not the bytes"))
					return true
				}
				return false
			})
		}},
		{name: "blob streamed past declared", reason: ReasonBlob, want: "digest", setup: func(_ *testing.T, s *source, _ *target) {
			s.publish("npm", "lib", "1.0.0", nil)
			s.failWith(func(w http.ResponseWriter, r *http.Request) bool {
				if strings.Contains(r.URL.Path, "/blobs/") {
					// No Content-Length: the limit stops the copy at the
					// declared size, whose bytes are not the record's.
					w.(http.Flusher).Flush()
					_, _ = w.Write([]byte("npmlib1.0.1 and more"))
					return true
				}
				return false
			})
		}},
		{name: "no progress", reason: ReasonFetch, want: "no changes after 0", setup: func(t *testing.T, s *source, _ *target) {
			id := installID(t, s)
			s.failWith(func(w http.ResponseWriter, _ *http.Request) bool {
				w.Header().Set(HeaderInstallID, id)
				w.Header().Set(HeaderNext, "0")
				w.Header().Set(HeaderHead, "5")
				return writeFeed(w, "")
			})
		}},
		{name: "fact of no version", reason: ReasonDecode, want: "no version or manifest", setup: func(t *testing.T, s *source, _ *target) {
			line, _ := record.Encode(&record.Attestation{Ecosystem: "npm", Name: "lib", Version: "1.0.0", ArtifactDigest: "sha512:" + strings.Repeat("ab", 64),
				PredicateType: "https://slsa.dev/provenance/v1", BundleDigest: blob.Sum([]byte("b")), BundleSize: 1, Source: "upload",
				Result: []byte(`{"error":"x"}`), CreatedAt: t0})
			s.failWith(feedReply(installID(t, s), string(line)))
		}},
		{name: "apply", reason: ReasonApply, want: "applier down", setup: func(_ *testing.T, s *source, tg *target) {
			s.publish("npm", "lib", "1.0.0", nil)
			tg.applier.err = errors.New("applier down")
		}},
		{name: "token env unset", reason: ReasonFetch, want: "SRC_TOKEN", edit: func(o *PullerOptions) {
			o.Repo.Replication.TokenFile, o.Repo.Replication.TokenEnv = "", "SRC_TOKEN"
			o.Getenv = func(string) string { return "" }
		}},
		{name: "token file missing", reason: ReasonFetch, want: "token_file", edit: func(o *PullerOptions) {
			o.ReadFile = func(string) ([]byte, error) { return nil, os.ErrNotExist }
		}},
		{name: "token file too large", reason: ReasonFetch, want: "larger than", edit: func(o *PullerOptions) {
			o.ReadFile = func(string) ([]byte, error) { return make([]byte, maxTokenBytes+1), nil }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSource(t)
			tg := newTarget(t, s, tc.edit)
			// A known source, so the failure is recorded on the state.
			st := meta.ReplicationState{Repo: "mirror", SourceURL: s.srv.URL + "/", SourceRepo: "npm", SourceInstallID: installID(t, s), Cursor: 0, UpdatedAt: t0}
			if err := tg.store.PutReplicationState(t.Context(), st); err != nil {
				t.Fatal(err)
			}
			if tc.setup != nil {
				tc.setup(t, s, tg)
			}
			_, err := tg.p.Round(t.Context())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Round = %v, want %q", err, tc.want)
			}
			got := tg.state(t)
			if got.Cursor != 0 || !strings.Contains(got.LastError, tc.want) {
				t.Errorf("state %+v", got)
			}
			if tc.reason != ReasonApply && len(tg.applier.batches) != 0 {
				t.Errorf("applied %d batches", len(tg.applier.batches))
			}
			if m := tg.metrics(); !strings.Contains(m, fmt.Sprintf(`stowhouse_replication_errors_total{repo="mirror",reason=%q} 1`, tc.reason)) {
				t.Errorf("metrics:\n%s", m)
			}
		})
	}
}

// installID returns the source's install id.
func installID(t *testing.T, s *source) string {
	t.Helper()
	st, err := s.store.GCState(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return st.InstallID
}

// feedReply answers a feed request as installation install with body as
// a page ending at 1.
func feedReply(install, body string) func(w http.ResponseWriter, r *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.Contains(r.URL.Path, "/feed") {
			return false
		}
		w.Header().Set(HeaderInstallID, install)
		w.Header().Set(HeaderNext, "1")
		w.Header().Set(HeaderHead, "1")
		return writeFeed(w, body)
	}
}

func writeFeed(w http.ResponseWriter, body string) bool {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
	return true
}

// lockedStore never grants a lock, or fails taking one.
type lockedStore struct {
	*testutil.Store
	err error
}

func (l lockedStore) TryLock(context.Context, string) (func(), bool, error) { return nil, false, l.err }

// stateFails fails the state read.
type stateFails struct{ *testutil.Store }

func (stateFails) GetReplicationState(context.Context, string) (meta.ReplicationState, error) {
	return meta.ReplicationState{}, errStore
}

// TestPullerLockAndState checks a round another replica's lock blocks
// does nothing, a lock or state error fails it, and NewPuller's checks.
func TestPullerLockAndState(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	held := newTarget(t, s, func(o *PullerOptions) { o.Store = lockedStore{Store: testutil.NewStore()} })
	if more, err := held.p.Round(t.Context()); more || err != nil || len(held.applier.batches) != 0 {
		t.Errorf("held lock: %t %v", more, err)
	}
	broken := newTarget(t, s, func(o *PullerOptions) { o.Store = lockedStore{Store: testutil.NewStore(), err: errStore} })
	if _, err := broken.p.Round(t.Context()); !errors.Is(err, errStore) {
		t.Errorf("lock error: %v", err)
	}
	state := newTarget(t, s, func(o *PullerOptions) { o.Store = stateFails{testutil.NewStore()} })
	if _, err := state.p.Round(t.Context()); !errors.Is(err, errStore) {
		t.Errorf("state error: %v", err)
	}
	if _, err := NewPuller(PullerOptions{Repo: config.Repository{Name: "x"}}); err == nil {
		t.Error("no replication block accepted")
	}
	if _, err := NewPuller(PullerOptions{Repo: config.Repository{Name: "x", Replication: &config.Replication{}}}); err == nil {
		t.Error("no stores accepted")
	}
	// Defaults: a token from the environment, the default client.
	p, err := NewPuller(PullerOptions{Repo: config.Repository{Name: "x", Replication: &config.Replication{SourceURL: "https://s.example", TokenEnv: "STOWHOUSE_TEST_REPL_TOKEN"}},
		Store: testutil.NewStore(), Blobs: held.blobs, Applier: newMirror()})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("STOWHOUSE_TEST_REPL_TOKEN", "tok")
	if tok, err := p.token(); tok != "tok" || err != nil || p.source != "x" || p.o.PinTTL != DefaultPinTTL {
		t.Errorf("token %q %v, source %q", tok, err, p.source)
	}
}

// TestReadLine checks the NDJSON line reader: lines, a missing final
// newline, a line over the bound, and a reader error.
func TestReadLine(t *testing.T) {
	br := bufio.NewReaderSize(strings.NewReader("a\nbb\n"), 16)
	if l, err := readLine(br); string(l) != "a" || err != nil {
		t.Fatalf("%q %v", l, err)
	}
	if l, err := readLine(br); string(l) != "bb" || err != nil {
		t.Fatalf("%q %v", l, err)
	}
	if _, err := readLine(br); !errors.Is(err, io.EOF) {
		t.Fatalf("end: %v", err)
	}
	long := bufio.NewReaderSize(strings.NewReader(strings.Repeat("x", 40)+"\n"), 16)
	if l, err := readLine(long); len(l) != 40 || err != nil {
		t.Fatalf("long line %d %v", len(l), err)
	}
	if _, err := readLine(bufio.NewReaderSize(errReader{}, 16)); !errors.Is(err, errStore) {
		t.Fatalf("reader error: %v", err)
	}
	if got := truncate("ab\x00c\xffd", 5); got != "abc" {
		t.Errorf("truncate = %q", got)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errStore }
