package auditlog

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

func tlsServer(c net.Conn, cfg *tls.Config) *tls.Conn {
	cfg = cfg.Clone()
	cfg.NextProtos = nil
	return tls.Server(c, cfg)
}

// fakeSender takes events unless fail says otherwise.
type fakeSender struct {
	mu   sync.Mutex
	got  []int64
	fail func(events []meta.AuditEvent) error
}

func (f *fakeSender) send(_ context.Context, events []meta.AuditEvent) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		if err := f.fail(events); err != nil {
			return len(events), err
		}
	}
	for _, e := range events {
		f.got = append(f.got, e.ID)
	}
	return len(events), nil
}

func (f *fakeSender) ids() []int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.got)
}

func newForwarder(t *testing.T, store meta.AuditMaintenance, s sender, reg *metrics.Registry) *Forwarder {
	t.Helper()
	f, err := NewForwarder(ForwarderOptions{Store: store, Sinks: []config.AuditSink{sinkConfig("https://siem.example")},
		Metrics: NewMetrics(reg), Poll: 10 * time.Millisecond, Settle: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	f.sinks[0].s = s
	return f
}

// settleAll moves the horizon to the newest event.
func settleAll(t *testing.T, f *Forwarder) {
	t.Helper()
	now := time.Now()
	for i := range 2 {
		if err := f.settle(t.Context(), now.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	f.marked = time.Time{}
}

func appendN(t *testing.T, s meta.AuditLog, n int) []int64 {
	t.Helper()
	before := listAll(t, s, meta.AuditFilter{})
	es := make([]meta.AuditEvent, n)
	for i := range es {
		es[i] = event(time.Now(), meta.ActionServe, "a", fmt.Sprint(i), "")
	}
	appendEvents(t, s, es...)
	var ids []int64
	for _, e := range listAll(t, s, meta.AuditFilter{})[len(before):] {
		ids = append(ids, e.ID)
	}
	return ids
}

func TestForward(t *testing.T) {
	ctx := t.Context()
	s, _ := openStore(t)
	appendN(t, s, 3) // From before the sink: not forwarded.
	fs := &fakeSender{}
	reg := metrics.NewRegistry()
	f := newForwarder(t, s, fs, reg)
	if err := f.drain(ctx, f.sinks[0]); err != nil {
		t.Fatal(err)
	}
	want := appendN(t, s, 1234)
	if err := f.drain(ctx, f.sinks[0]); err != nil || len(fs.ids()) != 0 {
		t.Fatalf("forwarded %v before the IDs settled, %v", fs.ids(), err)
	}
	settleAll(t, f)
	if err := f.drain(ctx, f.sinks[0]); err != nil || !slices.Equal(fs.ids(), want) {
		t.Fatalf("forwarded %d events, %v; want %d in order", len(fs.ids()), err, len(want))
	}
	if m := scrape(reg); !strings.Contains(m, `stowhouse_audit_forwarded_total{sink="siem"} 1234`) {
		t.Errorf("metrics: %s", m)
	}
	// Another start goes on where this one ended.
	more := appendN(t, s, 2)
	f2 := newForwarder(t, s, fs, metrics.NewRegistry())
	settleAll(t, f2)
	if err := f2.drain(ctx, f2.sinks[0]); err != nil || !slices.Equal(fs.ids(), append(want, more...)) {
		t.Errorf("after a restart: %v, %v", fs.ids()[len(want):], err)
	}
}

// TestForwardOutage: a receiver that fails gets everything later, the
// attempts get rarer, and the lag shows.
func TestForwardOutage(t *testing.T) {
	ctx := t.Context()
	s, _ := openStore(t)
	down := true
	fs := &fakeSender{fail: func([]meta.AuditEvent) error {
		if down {
			return errors.New("down")
		}
		return nil
	}}
	reg := metrics.NewRegistry()
	f := newForwarder(t, s, fs, reg)
	sk := f.sinks[0]
	if err := f.drain(ctx, sk); err != nil {
		t.Fatal(err)
	}
	want := appendN(t, s, 5)
	settleAll(t, f)
	if err := f.drain(ctx, sk); err == nil || sk.failures != 1 || time.Until(sk.next) < 3*time.Second {
		t.Fatalf("drain = %v, %d failures, next %s", err, sk.failures, sk.next)
	}
	if err := f.drain(ctx, sk); err != nil || sk.failures != 1 {
		t.Errorf("an attempt before its time: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	f.report(ctx)
	if m := scrape(reg); !strings.Contains(m, `stowhouse_audit_forward_errors_total{sink="siem"} 1`) || strings.Contains(m, `stowhouse_audit_forward_lag_seconds{sink="siem"} 0`+"\n") {
		t.Errorf("metrics: %s", m)
	}
	down, sk.next = false, time.Time{}
	if err := f.drain(ctx, sk); err != nil || !slices.Equal(fs.ids(), want) || sk.failures != 0 {
		t.Errorf("after the outage: %v, %v", fs.ids(), err)
	}
	f.report(ctx)
	if m := scrape(reg); !strings.Contains(m, `stowhouse_audit_forward_lag_seconds{sink="siem"} 0`+"\n") {
		t.Errorf("metrics: %s", m)
	}
	for n, w := range map[int]time.Duration{0: 5 * time.Second, 1: 10 * time.Second, 5: 160 * time.Second, 6: 5 * time.Minute, 1000: 5 * time.Minute} {
		if d := forwardBackoff(n); d < w*8/10 || d > w*12/10 {
			t.Errorf("wait after %d failures = %s, want about %s", n, d, w)
		}
	}
}

// TestForwardTooLarge: a refused size halves the batch, and one event that
// no request can hold is skipped and counted.
func TestForwardTooLarge(t *testing.T) {
	ctx := t.Context()
	s, _ := openStore(t)
	var big int64
	fs := &fakeSender{fail: func(es []meta.AuditEvent) error {
		if len(es) > 4 || slices.ContainsFunc(es, func(e meta.AuditEvent) bool { return e.ID == big }) {
			return errTooLarge
		}
		return nil
	}}
	reg := metrics.NewRegistry()
	f := newForwarder(t, s, fs, reg)
	if err := f.drain(ctx, f.sinks[0]); err != nil {
		t.Fatal(err)
	}
	ids := appendN(t, s, 30)
	big = ids[10]
	settleAll(t, f)
	if err := f.drain(ctx, f.sinks[0]); err != nil {
		t.Fatal(err)
	}
	if want := slices.Delete(slices.Clone(ids), 10, 11); !slices.Equal(fs.ids(), want) {
		t.Errorf("forwarded %v, want %v", fs.ids(), want)
	}
	if m := scrape(reg); !strings.Contains(m, `stowhouse_audit_forward_lost_total{sink="siem",reason="too_large"} 1`) {
		t.Errorf("metrics: %s", m)
	}
}

// crashingStore loses the write of the sink's position once, as a crash
// after the receiver took the events does.
type crashingStore struct {
	*meta.Postgres
	crash bool
}

func (c *crashingStore) AdvanceAuditSink(ctx context.Context, sink string, from, to int64) (bool, error) {
	if c.crash {
		c.crash = false
		return false, errors.New("crashed")
	}
	return c.Postgres.AdvanceAuditSink(ctx, sink, from, to)
}

func TestForwardRepeatsAfterACrash(t *testing.T) {
	ctx := t.Context()
	s, _ := openStore(t)
	cs := &crashingStore{Postgres: s}
	fs := &fakeSender{}
	f := newForwarder(t, cs, fs, metrics.NewRegistry())
	if err := f.drain(ctx, f.sinks[0]); err != nil {
		t.Fatal(err)
	}
	ids := appendN(t, s, 3)
	settleAll(t, f)
	cs.crash = true
	if err := f.drain(ctx, f.sinks[0]); err == nil {
		t.Fatal("the lost position is no error")
	}
	if err := f.drain(ctx, f.sinks[0]); err != nil || !slices.Equal(fs.ids(), append(slices.Clone(ids), ids...)) {
		t.Errorf("forwarded %v, %v; want %v twice", fs.ids(), err, ids)
	}
}

// TestForwardLateCommit: an event whose insert started before others, and
// ended after them, is not skipped.
func TestForwardLateCommit(t *testing.T) {
	ctx := t.Context()
	s, _ := openStore(t)
	fs := &fakeSender{}
	f := newForwarder(t, s, fs, metrics.NewRegistry())
	if err := f.drain(ctx, f.sinks[0]); err != nil {
		t.Fatal(err)
	}
	first := appendN(t, s, 1)
	now := time.Now()
	if err := f.settle(ctx, now); err != nil {
		t.Fatal(err)
	}
	second := appendN(t, s, 1)
	if err := f.settle(ctx, now.Add(f.o.Settle/2)); err != nil || f.horizon.Load() != 0 {
		t.Fatalf("horizon %d too early, %v", f.horizon.Load(), err)
	}
	if err := f.settle(ctx, now.Add(f.o.Settle)); err != nil || f.horizon.Load() != first[0] {
		t.Fatalf("horizon %d, %v; want %d, not yet %d", f.horizon.Load(), err, first[0], second[0])
	}
}

// TestForwardReplicas runs the whole thing on three replicas while events
// come in: each is sent, and none twice.
func TestForwardReplicas(t *testing.T) {
	s, open := openStore(t)
	fs := &fakeSender{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if _, err := s.AuditSink(ctx, "siem"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 3 {
		f := newForwarder(t, open(), fs, metrics.NewRegistry())
		wg.Go(func() { f.Run(ctx) })
	}
	var want []int64
	for range 20 {
		want = append(want, appendN(t, s, 7)...)
		time.Sleep(10 * time.Millisecond)
	}
	for deadline := time.Now().Add(20 * time.Second); len(fs.ids()) < len(want) && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	wg.Wait()
	if got := fs.ids(); !slices.Equal(got, want) {
		t.Errorf("forwarded %d events %v, want %d", len(got), got, len(want))
	}
}
