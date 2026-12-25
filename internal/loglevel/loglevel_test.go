package loglevel

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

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
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type auditLog struct{ got []audit.Activity }

func (a *auditLog) Activity(_ context.Context, _ audit.Request, act audit.Activity) error {
	a.got = append(a.got, act)
	return nil
}

// replica is a Controller with the logger it filters, writing to out.
type replica struct {
	c   *Controller
	log *slog.Logger
	out *bytes.Buffer
}

func newReplica(def slog.Level, ck *clock, store meta.RuntimeLogLevels, rec Auditor) *replica {
	out := &bytes.Buffer{}
	c := New(Options{Default: def, Now: ck.now})
	log := slog.New(c.Handler(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.Level(-100)})))
	if store != nil {
		c.Attach(store, rec, nil, 0)
	}
	return &replica{c: c, log: log, out: out}
}

// logged emits one line per level and component and returns which of them
// came out, as "component/level" words.
func (r *replica) logged() string {
	r.out.Reset()
	r.log.Debug("oidc: d")
	r.log.Info("oidc: i")
	r.log.Warn("oidc: w")
	r.log.Debug("upstream request")
	r.log.Info("upstream reply")
	r.log.Error("builds: e")
	var got []string
	for _, w := range []string{"oidc: d", "oidc: i", "oidc: w", "upstream request", "upstream reply", "builds: e"} {
		if strings.Contains(r.out.String(), `msg="`+w+`"`) {
			got = append(got, strings.ReplaceAll(w, " ", "_"))
		}
	}
	return strings.Join(got, " ")
}

func TestDefaultLevelFilters(t *testing.T) {
	ck := &clock{t: time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)}
	r := newReplica(slog.LevelWarn, ck, nil, nil)
	if got := r.logged(); got != "oidc:_w builds:_e" {
		t.Fatalf("at warn: %q", got)
	}
	if r.log.Enabled(context.Background(), slog.LevelInfo) {
		t.Fatal("info is enabled at warn")
	}
	if _, err := r.c.Set(context.Background(), "alice", Change{Level: "debug"}); !errors.Is(err, ErrNoStore) {
		t.Fatalf("Set without a store: %v", err)
	}
	if r.c.Enabled() {
		t.Fatal("Enabled without a store")
	}
}

func TestSetAppliesOnEveryReplicaAndExpires(t *testing.T) {
	ctx := context.Background()
	ck := &clock{t: time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)}
	store := testutil.NewStore()
	rec := &auditLog{}
	a := newReplica(slog.LevelInfo, ck, store, rec)
	b := newReplica(slog.LevelWarn, ck, store, nil)

	st, err := a.c.Set(ctx, "alice", Change{Level: "debug", TTL: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if !st.Override || st.Effective != "debug" || st.Default != "info" || st.Generation != 1 || !st.ExpiresAt.Equal(ck.now().Add(10*time.Minute)) {
		t.Fatalf("status after set: %+v", st)
	}
	if got := a.logged(); got != "oidc:_d oidc:_i oidc:_w upstream_request upstream_reply builds:_e" {
		t.Fatalf("replica that took the change: %q", got)
	}
	// The other replica has it after its next load, not before.
	if got := b.logged(); got != "oidc:_w builds:_e" {
		t.Fatalf("other replica before its poll: %q", got)
	}
	if err := b.c.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if got := b.logged(); got != "oidc:_d oidc:_i oidc:_w upstream_request upstream_reply builds:_e" {
		t.Fatalf("other replica after its poll: %q", got)
	}
	if len(rec.got) != 1 || rec.got[0].Action != meta.ActionLogLevelSet || !strings.Contains(rec.got[0].Reason, "level debug, until 2026-12-25T09:10:00Z") {
		t.Fatalf("audit: %+v", rec.got)
	}

	// At the expiry each replica is back at its own file's level, with no
	// write and no poll.
	ck.add(10 * time.Minute)
	if got := a.logged(); got != "oidc:_i oidc:_w upstream_reply builds:_e" {
		t.Fatalf("after expiry, info replica: %q", got)
	}
	if got := b.logged(); got != "oidc:_w builds:_e" {
		t.Fatalf("after expiry, warn replica: %q", got)
	}
	if st := a.c.Status(); st.Override || !st.Expired || st.Effective != "info" {
		t.Fatalf("status after expiry: %+v", st)
	}
	a.out.Reset()
	a.c.Attach(store, rec, a.log, 0)
	a.c.noteExpiry(ctx)
	a.c.noteExpiry(ctx)
	if n := strings.Count(a.out.String(), "runtime override expired"); n != 1 {
		t.Fatalf("expiry logged %d times, want once:\n%s", n, a.out)
	}
}

func TestComponentLevels(t *testing.T) {
	ctx := context.Background()
	ck := &clock{t: time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)}
	store := testutil.NewStore()
	r := newReplica(slog.LevelInfo, ck, store, nil)

	// One component at debug, another quietened; the rest at the file's.
	st, err := r.c.Set(ctx, "alice", Change{Components: map[string]string{"upstream": "debug", "oidc": "error"}})
	if err != nil {
		t.Fatal(err)
	}
	if st.Effective != "info" || st.Components["upstream"] != "debug" || st.Components["oidc"] != "error" || !st.ExpiresAt.IsZero() {
		t.Fatalf("status: %+v", st)
	}
	if got := r.logged(); got != "upstream_request upstream_reply builds:_e" {
		t.Fatalf("with component levels: %q", got)
	}
	// Removing the override.
	st, err = r.c.Set(ctx, "alice", Change{})
	if err != nil {
		t.Fatal(err)
	}
	if st.Override || st.Expired || st.Generation != 2 {
		t.Fatalf("status after reset: %+v", st)
	}
	if got := r.logged(); got != "oidc:_i oidc:_w upstream_reply builds:_e" {
		t.Fatalf("after reset: %q", got)
	}
}

func TestSetRefusals(t *testing.T) {
	ck := &clock{t: time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)}
	store := testutil.NewStore()
	r := newReplica(slog.LevelInfo, ck, store, nil)
	many := map[string]string{}
	for i := range meta.MaxLogLevelComponents + 1 {
		many["c"+string(rune('a'+i))] = "debug"
	}
	for name, tc := range map[string]struct {
		ch    Change
		field string
	}{
		"level":            {Change{Level: "trace"}, "level"},
		"level case":       {Change{Level: "Debug"}, "level"},
		"component name":   {Change{Components: map[string]string{"A B": "debug"}}, "components"},
		"component level":  {Change{Components: map[string]string{"oidc": "verbose"}}, "components"},
		"too many":         {Change{Components: many}, "components"},
		"negative ttl":     {Change{Level: "debug", TTL: -time.Second}, "expires_in_seconds"},
		"ttl too long":     {Change{Level: "debug", TTL: MaxTTL + time.Second}, "expires_in_seconds"},
		"ttl too short":    {Change{Level: "debug", TTL: time.Millisecond}, "expires_in_seconds"},
		"ttl with nothing": {Change{TTL: time.Minute}, "expires_in_seconds"},
	} {
		var inv *InvalidError
		if _, err := r.c.Set(context.Background(), "alice", tc.ch); !errors.As(err, &inv) || inv.Field != tc.field {
			t.Errorf("%s: err = %v, want an InvalidError of %s", name, err, tc.field)
		}
	}
	if st := r.c.Status(); st.Generation != 0 || st.Override {
		t.Fatalf("a refused change applied: %+v", st)
	}
}

type failingStore struct{ err error }

func (f failingStore) GetRuntimeLogLevel(context.Context) (meta.RuntimeLogLevel, error) {
	return meta.RuntimeLogLevel{}, f.err
}

func (f failingStore) SetRuntimeLogLevel(context.Context, meta.RuntimeLogLevel) (meta.RuntimeLogLevel, error) {
	return meta.RuntimeLogLevel{}, f.err
}

func TestStoreFailureKeepsLevel(t *testing.T) {
	ctx := context.Background()
	ck := &clock{t: time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)}
	r := newReplica(slog.LevelInfo, ck, nil, nil)
	r.c.Attach(failingStore{errors.New("database is down")}, nil, r.log, time.Second)
	if _, err := r.c.Set(ctx, "alice", Change{Level: "debug"}); err == nil {
		t.Fatal("Set succeeded against a failing store")
	}
	for range 3 {
		if err := r.c.Load(ctx); err == nil {
			t.Fatal("Load succeeded against a failing store")
		}
	}
	if n := strings.Count(r.out.String(), "load failed"); n != 1 {
		t.Fatalf("load failure logged %d times, want once", n)
	}
	if st := r.c.Status(); st.Override || st.Effective != "info" {
		t.Fatalf("status: %+v", st)
	}
}

func TestComponent(t *testing.T) {
	for msg, want := range map[string]string{
		"oidc: key set refresh failed":  "oidc",
		"blob move: two stores":         "blob move",
		"upstream request":              "upstream",
		"Retention: x":                  "retention",
		"startup failed":                "startup",
		"":                              "",
		strings.Repeat("x", 80) + ": y": "",
	} {
		if got := Component(msg); got != want {
			t.Errorf("Component(%q) = %q, want %q", msg, got, want)
		}
	}
}

func TestRunPolls(t *testing.T) {
	ck := &clock{t: time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)}
	store := testutil.NewStore()
	a := newReplica(slog.LevelInfo, ck, store, nil)
	b := newReplica(slog.LevelInfo, ck, nil, nil)
	b.c.Attach(store, nil, nil, 10*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { b.c.Run(ctx); close(done) }()
	if _, err := a.c.Set(ctx, "alice", Change{Level: "error"}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for b.c.Status().Effective != "error" {
		if time.Now().After(deadline) {
			t.Fatal("the polling replica never took the change")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
}
