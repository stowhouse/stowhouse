package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// fakeStore is an in-memory meta.AuditLog. When gate is non-nil every
// AppendAudit waits for a value on it (or its context).
type fakeStore struct {
	mu     sync.Mutex
	events []meta.AuditEvent
	gate   chan struct{}
	err    error
	// batches counts AppendAuditBatch calls.
	batches int
}

// invalidReason makes the fake store refuse an event as meta.ErrInvalid.
const invalidReason = "\x00invalid"

func (s *fakeStore) AppendAudit(ctx context.Context, e meta.AuditEvent) (int64, error) {
	if s.gate != nil {
		select {
		case <-s.gate:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return 0, s.err
	}
	if e.Reason == invalidReason {
		return 0, fmt.Errorf("%w: test event", meta.ErrInvalid)
	}
	e.ID = int64(len(s.events) + 1)
	s.events = append(s.events, e)
	return e.ID, nil
}

func (s *fakeStore) AppendAuditBatch(ctx context.Context, es []meta.AuditEvent) error {
	if s.gate != nil {
		select {
		case <-s.gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batches++
	if s.err != nil {
		return s.err
	}
	for _, e := range es {
		if e.Reason == invalidReason {
			return fmt.Errorf("%w: test event", meta.ErrInvalid)
		}
	}
	for _, e := range es {
		e.ID = int64(len(s.events) + 1)
		s.events = append(s.events, e)
	}
	return nil
}

func (s *fakeStore) ListRefused(context.Context, meta.RefusedFilter) (meta.RefusedVersions, error) {
	return meta.RefusedVersions{}, errors.New("not used")
}

func (s *fakeStore) ListAudit(context.Context, meta.AuditFilter) ([]meta.AuditEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]meta.AuditEvent(nil), s.events...), nil
}

func (s *fakeStore) list() []meta.AuditEvent {
	evs, _ := s.ListAudit(context.Background(), meta.AuditFilter{})
	return evs
}

type countingObserver struct {
	dropped, storeErrs atomic.Int64
}

func (o *countingObserver) ObserveAuditDropped(n int) { o.dropped.Add(int64(n)) }
func (o *countingObserver) ObserveAuditStoreError()   { o.storeErrs.Add(1) }

// syncBuffer is a bytes.Buffer safe for concurrent writers.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) lines(t *testing.T) []map[string]any {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []map[string]any
	sc := bufio.NewScanner(bytes.NewReader(b.b.Bytes()))
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("log line is not JSON: %v: %s", err, sc.Bytes())
		}
		out = append(out, m)
	}
	return out
}

var (
	fixedNow = time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	evil     = coord.Coordinates{Ecosystem: "npm", Name: "evil-pkg", Version: "1.0.0"}
	young    = coord.Coordinates{Ecosystem: "pypi", Name: "requests", Version: "9.9.9"}
)

func newRecorder(t *testing.T, store meta.AuditLog, obs Observer, queue int) (*Recorder, *syncBuffer) {
	t.Helper()
	out := &syncBuffer{}
	r, err := New(Options{Output: out, Store: store, Observer: obs, QueueSize: queue, BatchSize: 4,
		Now: func() time.Time { return fixedNow }})
	if err != nil {
		t.Fatal(err)
	}
	return r, out
}

func TestNewRequiresOutput(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("New without Output succeeded")
	}
}

func TestDecisionAndServe(t *testing.T) {
	store := &fakeStore{}
	r, out := newRecorder(t, store, nil, 0)
	req := Request{Repo: "npm", ClientIP: "192.0.2.10", Principal: "ci"}
	ctx := t.Context()

	deny := policy.Result{Coordinates: evil, Verdict: policy.Deny, Rule: "malware",
		Reason: "MAL-2026-1: malicious code", Rules: []policy.RuleResult{{Rule: "malware", Outcome: policy.Deny, Verdict: policy.Deny}}}
	dryAllow := policy.Result{Coordinates: young, Verdict: policy.Allow, Reason: "age (dry run) would deny: published 1h ago",
		DryRunFindings: []string{"age"},
		Rules: []policy.RuleResult{
			{Rule: "malware", Outcome: policy.Allow, Verdict: policy.Allow},
			{Rule: "age", Outcome: policy.Deny, Verdict: policy.Allow, DryRun: true},
		}}
	cached := policy.Result{Coordinates: evil, Verdict: policy.Deny, Rule: "malware", Reason: "cached reason", FromCache: true}
	cachedDry := policy.Result{Coordinates: young, Verdict: policy.Allow, Reason: "cached dry", DryRunFindings: []string{"age"}, FromCache: true, Listed: true}
	for _, res := range []policy.Result{deny, dryAllow, cached, cachedDry} {
		if err := r.Decision(ctx, req, res); err != nil {
			t.Fatal(err)
		}
	}
	allowed := policy.Result{Coordinates: young, Verdict: policy.Allow}
	if err := r.Serve(ctx, req, Serve{Coordinates: young, Policy: &allowed, Size: 42, Digest: "sha256:ab", Cache: "hit"}); err != nil {
		t.Fatal(err)
	}
	if err := r.Serve(ctx, req, Serve{Coordinates: young, Policy: &cachedDry}); err != nil {
		t.Fatal(err)
	}
	if err := r.Serve(ctx, req, Serve{Coordinates: evil}); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(ctx); err != nil {
		t.Fatal(err)
	}

	lines := out.lines(t)
	if len(lines) != 7 {
		t.Fatalf("got %d log lines, want 7", len(lines))
	}
	l := lines[0]
	for k, v := range map[string]any{
		"msg": "audit", "level": "INFO", "action": "decision", "repo": "npm", "coords": "npm:evil-pkg@1.0.0",
		"ecosystem": "npm", "name": "evil-pkg", "version": "1.0.0", "decision": "deny", "rule": "malware",
		"reason": "MAL-2026-1: malicious code", "dry_run": false, "client_ip": "192.0.2.10", "principal": "ci", "cached": false,
		"time": "2026-11-21T12:00:00Z",
	} {
		if l[k] != v {
			t.Errorf("line 0 %s = %v, want %v", k, l[k], v)
		}
	}
	if l := lines[1]; l["dry_run"] != true || l["rule"] != "" || len(l["dry_run_rules"].([]any)) != 1 || l["dry_run_rules"].([]any)[0] != "age" {
		t.Errorf("dry-run line = %v", l)
	}
	if l := lines[2]; l["cached"] != true || l["reason"] != "cached reason" {
		t.Errorf("cached line = %v", l)
	}
	if l := lines[3]; l["cached"] != true || l["dry_run"] != true || len(l["dry_run_rules"].([]any)) != 1 {
		t.Errorf("cached dry-run line = %v", l)
	}
	if l := lines[4]; l["action"] != "serve" || l["size"] != float64(42) || l["digest"] != "sha256:ab" || l["cache"] != "hit" || l["decision"] != "allow" {
		t.Errorf("serve line = %v", l)
	}

	evs := store.list()
	if len(evs) != 7 {
		t.Fatalf("store has %d events, want 7", len(evs))
	}
	wantEv := []meta.AuditEvent{
		{ID: 1, Time: fixedNow, Repo: "npm", Action: meta.ActionDecision, Coordinates: evil, Decision: "deny", Rule: "malware", Reason: deny.Reason, ClientIP: "192.0.2.10", Principal: "ci", Asked: meta.AskedVersion},
		{ID: 2, Time: fixedNow, Repo: "npm", Action: meta.ActionDecision, Coordinates: young, Decision: "allow", Rule: "age", Reason: dryAllow.Reason, DryRun: true, ClientIP: "192.0.2.10", Principal: "ci", Asked: meta.AskedVersion},
		{ID: 3, Time: fixedNow, Repo: "npm", Action: meta.ActionDecision, Coordinates: evil, Decision: "deny", Rule: "malware", Reason: "cached reason", ClientIP: "192.0.2.10", Principal: "ci", Asked: meta.AskedVersion},
		{ID: 4, Time: fixedNow, Repo: "npm", Action: meta.ActionDecision, Coordinates: young, Decision: "allow", Rule: "age", Reason: "cached dry", DryRun: true, ClientIP: "192.0.2.10", Principal: "ci", Asked: meta.AskedListing},
		{ID: 5, Time: fixedNow, Repo: "npm", Action: meta.ActionServe, Coordinates: young, Decision: "allow", ClientIP: "192.0.2.10", Principal: "ci"},
		{ID: 6, Time: fixedNow, Repo: "npm", Action: meta.ActionServe, Coordinates: young, Decision: "allow", Reason: "cached dry", DryRun: true, ClientIP: "192.0.2.10", Principal: "ci"},
		{ID: 7, Time: fixedNow, Repo: "npm", Action: meta.ActionServe, Coordinates: evil, ClientIP: "192.0.2.10", Principal: "ci"},
	}
	for i := range wantEv {
		if evs[i] != wantEv[i] {
			t.Errorf("event %d = %+v\nwant %+v", i, evs[i], wantEv[i])
		}
	}
}

func TestActivity(t *testing.T) {
	store := &fakeStore{}
	r, out := newRecorder(t, store, nil, 0)
	tok := coord.Coordinates{Ecosystem: meta.AuditEcosystemToken, Name: "ci-bot"}
	err := r.Activity(t.Context(), Request{Principal: "alice"}, Activity{
		Action: meta.ActionTokenCreate, Coordinates: tok, Reason: "scopes=read",
		Attrs: []slog.Attr{slog.Any("scopes", []string{"read"})},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	lines := out.lines(t)
	if len(lines) != 1 || lines[0]["action"] != "token_create" || lines[0]["coords"] != "token:ci-bot" ||
		lines[0]["principal"] != "alice" || lines[0]["reason"] != "scopes=read" || len(lines[0]["scopes"].([]any)) != 1 {
		t.Errorf("lines = %v", lines)
	}
	want := meta.AuditEvent{ID: 1, Time: fixedNow, Action: meta.ActionTokenCreate, Coordinates: tok, Reason: "scopes=read", Principal: "alice"}
	if evs := store.list(); len(evs) != 1 || evs[0] != want {
		t.Errorf("events = %+v, want %+v", evs, want)
	}
}

func TestLogOnlyWithoutStore(t *testing.T) {
	r, out := newRecorder(t, nil, nil, 0)
	if err := r.Decision(t.Context(), Request{Repo: "npm"}, policy.Result{Coordinates: evil, Verdict: policy.Deny}); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := len(out.lines(t)); n != 1 {
		t.Errorf("lines = %d", n)
	}
}

func TestQueueFullDropsAndCounts(t *testing.T) {
	store := &fakeStore{gate: make(chan struct{})}
	obs := &countingObserver{}
	r, out := newRecorder(t, store, obs, 2)
	res := policy.Result{Coordinates: evil, Verdict: policy.Deny, Rule: "malware", Reason: "bad"}
	// The writer takes up to a batch (4) and blocks in the store; two more
	// fill the queue; the rest must be dropped without blocking.
	start := time.Now()
	for range 10 {
		if err := r.Decision(t.Context(), Request{Repo: "npm"}, res); err != nil {
			t.Fatal(err)
		}
	}
	if time.Since(start) > 2*time.Second {
		t.Error("Decision blocked on a stalled store")
	}
	if n := len(out.lines(t)); n != 10 {
		t.Errorf("log lines = %d, want 10 (lines are never dropped)", n)
	}
	close(store.gate)
	if err := r.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	stored := int64(len(store.list()))
	if stored+obs.dropped.Load() != 10 || obs.dropped.Load() < 4 {
		t.Errorf("stored %d + dropped %d, want 10 with at least 4 dropped", stored, obs.dropped.Load())
	}
}

func TestCloseDeadlineDropsRest(t *testing.T) {
	store := &fakeStore{gate: make(chan struct{})} // never opened
	obs := &countingObserver{}
	r, _ := newRecorder(t, store, obs, 100)
	for range 5 {
		_ = r.Serve(t.Context(), Request{Repo: "npm"}, Serve{Coordinates: evil})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	err := r.Close(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close = %v, want deadline exceeded", err)
	}
	// The in-flight write is abandoned by the deadline: its rows are
	// dropped like the queued ones, not store errors.
	if obs.dropped.Load() != 5 || obs.storeErrs.Load() != 0 {
		t.Errorf("dropped %d, store errors %d; want 5 and 0", obs.dropped.Load(), obs.storeErrs.Load())
	}
	// After Close, lines are still written and rows dropped.
	before := obs.dropped.Load()
	_ = r.Serve(t.Context(), Request{Repo: "npm"}, Serve{Coordinates: evil})
	if obs.dropped.Load() != before+1 {
		t.Error("row after Close not counted as dropped")
	}
	if err := r.Close(t.Context()); err != nil {
		t.Errorf("second Close = %v", err)
	}
}

// TestFlush waits for queued rows without closing the Recorder: it returns
// at once with nothing queued or no store, waits for a stalled store until
// its context ends, returns once the rows are written or failed, and leaves
// the Recorder recording.
func TestFlush(t *testing.T) {
	t.Run("no store", func(t *testing.T) {
		r, _ := newRecorder(t, nil, nil, 0)
		_ = r.Serve(t.Context(), Request{Repo: "npm"}, Serve{Coordinates: evil})
		if err := r.Flush(t.Context()); err != nil {
			t.Errorf("Flush = %v", err)
		}
	})
	t.Run("nothing queued", func(t *testing.T) {
		r, _ := newRecorder(t, &fakeStore{gate: make(chan struct{})}, nil, 0)
		defer func() { _ = r.Close(t.Context()) }()
		if err := r.Flush(t.Context()); err != nil {
			t.Errorf("Flush = %v", err)
		}
	})
	t.Run("waits for the store", func(t *testing.T) {
		store := &fakeStore{gate: make(chan struct{})}
		obs := &countingObserver{}
		r, _ := newRecorder(t, store, obs, 100)
		for range 6 {
			_ = r.Serve(t.Context(), Request{Repo: "npm"}, Serve{Coordinates: evil})
		}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		if err := r.Flush(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Flush on a stalled store = %v, want deadline exceeded", err)
		}
		if n := len(store.list()); n != 0 {
			t.Fatalf("%d rows written through a closed gate", n)
		}
		close(store.gate)
		// Six rows at a batch size of 4 take at least two writes, so
		// Flush must wait past the first batch's progress.
		if err := r.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := len(store.list()); n != 6 {
			t.Errorf("rows after Flush = %d, want 6", n)
		}
		_ = r.Serve(t.Context(), Request{Repo: "npm"}, Serve{Coordinates: young})
		if err := r.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		if evs := store.list(); len(evs) != 7 || evs[6].Coordinates != young {
			t.Errorf("rows after a second Flush = %+v, want 7 ending with %s", evs, young)
		}
		if err := r.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		if obs.dropped.Load() != 0 || obs.storeErrs.Load() != 0 {
			t.Errorf("dropped %d, store errors %d; want none", obs.dropped.Load(), obs.storeErrs.Load())
		}
	})
	t.Run("store errors", func(t *testing.T) {
		obs := &countingObserver{}
		r, _ := newRecorder(t, &fakeStore{err: errors.New("db down")}, obs, 0)
		defer func() { _ = r.Close(t.Context()) }()
		_ = r.Serve(t.Context(), Request{Repo: "npm"}, Serve{Coordinates: evil})
		if err := r.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		if obs.storeErrs.Load() != 1 {
			t.Errorf("store errors after Flush = %d, want 1", obs.storeErrs.Load())
		}
	})
	t.Run("after close", func(t *testing.T) {
		store := &fakeStore{}
		r, _ := newRecorder(t, store, nil, 0)
		_ = r.Serve(t.Context(), Request{Repo: "npm"}, Serve{Coordinates: evil})
		if err := r.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		_ = r.Serve(t.Context(), Request{Repo: "npm"}, Serve{Coordinates: evil})
		if err := r.Flush(t.Context()); err != nil {
			t.Errorf("Flush after Close = %v", err)
		}
		if n := len(store.list()); n != 1 {
			t.Errorf("rows = %d, want 1", n)
		}
	})
}

func TestStoreErrorCounted(t *testing.T) {
	store := &fakeStore{err: errors.New("db down")}
	obs := &countingObserver{}
	r, _ := newRecorder(t, store, obs, 0)
	_ = r.Serve(t.Context(), Request{Repo: "npm"}, Serve{Coordinates: evil})
	_ = r.Serve(t.Context(), Request{Repo: "npm"}, Serve{Coordinates: evil})
	if err := r.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if obs.storeErrs.Load() != 2 {
		t.Errorf("store errors = %d, want 2", obs.storeErrs.Load())
	}
}

func TestBatchWriteAndInvalidFallback(t *testing.T) {
	store := &fakeStore{gate: make(chan struct{})}
	obs := &countingObserver{}
	r, _ := newRecorder(t, store, obs, 100)
	// The first event takes the writer into the gated store; the next four
	// queue behind it and go out together, one of them invalid.
	_ = r.Serve(t.Context(), Request{Repo: "npm"}, Serve{Coordinates: evil})
	for i := range 4 {
		reason := "ok"
		if i == 2 {
			reason = invalidReason
		}
		res := policy.Result{Coordinates: evil, Verdict: policy.Allow, Reason: reason}
		_ = r.Serve(t.Context(), Request{Repo: "npm"}, Serve{Coordinates: evil, Policy: &res})
	}
	close(store.gate)
	if err := r.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := len(store.list()); got != 4 {
		t.Errorf("stored %d events, want 4 (all but the invalid one)", got)
	}
	if obs.storeErrs.Load() != 1 || obs.dropped.Load() != 0 {
		t.Errorf("store errors %d, dropped %d; want 1, 0", obs.storeErrs.Load(), obs.dropped.Load())
	}
	store.mu.Lock()
	batches := store.batches
	store.mu.Unlock()
	if batches > 3 {
		t.Errorf("%d AppendAuditBatch calls for 5 events; want them batched", batches)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestLogWriteErrorReturned(t *testing.T) {
	store := &fakeStore{}
	r, err := New(Options{Output: failWriter{}, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Decision(t.Context(), Request{}, policy.Result{Coordinates: evil, Verdict: policy.Allow}); err == nil {
		t.Error("Decision hid the log write error")
	}
	if err := r.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(store.list()) != 1 {
		t.Error("store row not written when the log line failed")
	}
}

func TestConcurrentRecording(t *testing.T) {
	store := &fakeStore{}
	r, out := newRecorder(t, store, nil, 10_000)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				_ = r.Decision(context.Background(), Request{Repo: "npm"}, policy.Result{Coordinates: evil, Verdict: policy.Allow})
			}
		})
	}
	wg.Wait()
	if err := r.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(out.lines(t)) != 800 || len(store.list()) != 800 {
		t.Errorf("lines %d, rows %d, want 800 each", len(out.lines(t)), len(store.list()))
	}
}

func TestOpenOutput(t *testing.T) {
	for _, o := range []string{config.AuditStderr, config.AuditStdout} {
		w, err := OpenOutput(o)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Errorf("closing %s: %v", o, err)
		}
	}
	if _, err := OpenOutput("relative.log"); err == nil {
		t.Error("relative path accepted")
	}
	if _, err := OpenOutput(filepath.Join(t.TempDir(), "missing", "audit.log")); err == nil {
		t.Error("missing directory accepted")
	}

	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte("existing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := OpenOutput(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("appended\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	if string(got) != "existing\nappended\n" {
		t.Errorf("file = %q, want append", got)
	}

	fresh := filepath.Join(t.TempDir(), "new.log")
	w, err = OpenOutput(fresh)
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	st, err := os.Stat(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Errorf("new file mode = %o, want 600", perm)
	}
}

func TestMultiObserver(t *testing.T) {
	a, b := &countingObserver{}, &countingObserver{}
	m := MultiObserver(a, nil, b)
	m.ObserveAuditDropped(2)
	m.ObserveAuditStoreError()
	for _, o := range []*countingObserver{a, b} {
		if o.dropped.Load() != 2 || o.storeErrs.Load() != 1 {
			t.Errorf("observer got dropped=%d storeErrs=%d", o.dropped.Load(), o.storeErrs.Load())
		}
	}
}

// TestServeRedirected: a serve whose bytes the client was sent to the blob
// store for says so, in the line and in the row, unless policy had a reason.
func TestServeRedirected(t *testing.T) {
	store := &fakeStore{}
	r, out := newRecorder(t, store, nil, 0)
	dry := policy.Result{Coordinates: young, Verdict: policy.Allow, Reason: "dry"}
	for _, s := range []Serve{{Coordinates: young, Redirected: true}, {Coordinates: young, Redirected: true, Policy: &dry}, {Coordinates: young}} {
		if err := r.Serve(t.Context(), Request{Repo: "images"}, s); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	lines, evs := out.lines(t), store.list()
	for i, want := range []struct {
		redirected any
		reason     string
	}{{true, redirectedReason}, {true, "dry"}, {nil, ""}} {
		if lines[i]["redirected"] != want.redirected || evs[i].Reason != want.reason {
			t.Errorf("serve %d: line %v, reason %q", i, lines[i], evs[i].Reason)
		}
	}
}
