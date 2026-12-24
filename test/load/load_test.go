package load

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		err  error
		want Outcome
	}{
		{nil, OK},
		{&StatusError{Code: 409}, Failed},
		{fmt.Errorf("wrapped: %w", &StatusError{Code: 500}), Failed},
		{&StatusError{Code: 502, Balancer: true}, Ambiguous},
		{&MismatchError{Path: "/x"}, Failed},
		{errors.New("connection reset"), Ambiguous},
	} {
		if got := Classify(c.err); got != c.want {
			t.Errorf("Classify(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

func TestOutcomeString(t *testing.T) {
	for o, want := range map[Outcome]string{OK: "ok", Failed: "failed", Ambiguous: "ambiguous", Outcome(9): "Outcome(9)"} {
		if got := o.String(); got != want {
			t.Errorf("%d.String() = %q, want %q", int(o), got, want)
		}
	}
}

func TestErrorMessages(t *testing.T) {
	se := &StatusError{Method: "GET", Path: "/p", Code: 503, Body: "down"}
	if got := se.Error(); got != "GET /p: stowhouse answered 503: down" {
		t.Errorf("StatusError = %q", got)
	}
	se.Balancer = true
	if !strings.Contains(se.Error(), "load balancer answered 503") {
		t.Errorf("balancer StatusError = %q", se.Error())
	}
	me := &MismatchError{Path: "/p", Want: "aa", Got: "bb"}
	if got := me.Error(); got != "GET /p: content sha256 bb, want aa" {
		t.Errorf("MismatchError = %q", got)
	}
}

func TestRunValidates(t *testing.T) {
	do := func(context.Context, *Worker) error { return nil }
	for name, c := range map[string]struct {
		cfg  Config
		want []string
	}{
		"empty": {Config{}, []string{"Workers must be positive", "Duration must be positive", "Ops is empty"}},
		"ops": {Config{Workers: 1, Duration: time.Second, Ops: []Op{
			{Weight: 1, Do: do},
			{Name: "a", Weight: 0, Do: do},
			{Name: "a", Weight: 1},
		}}, []string{"Ops[0] has no name", "Ops[1] (a): Weight must be positive", `Ops[2]: name "a" is used twice`, "Ops[2] (a): Do is nil"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Run(t.Context(), c.cfg)
			if err == nil {
				t.Fatal("Run accepted an invalid config")
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q lacks %q", err, w)
				}
			}
		})
	}
}

func TestRunMixAndAccounting(t *testing.T) {
	var reads, writes atomic.Int64
	ops := []Op{
		{Name: "read", Idempotent: true, Weight: 3, Do: func(_ context.Context, w *Worker) error {
			reads.Add(1)
			if w.Next()%10 == 0 {
				return &StatusError{Code: 500}
			}
			return nil
		}},
		{Name: "write", Weight: 1, Do: func(_ context.Context, w *Worker) error {
			writes.Add(1)
			if w.Client == nil {
				return errors.New("no client")
			}
			if w.Next()%7 == 0 {
				return errors.New("connection reset")
			}
			return nil
		}},
	}
	r, err := Run(t.Context(), Config{Workers: 4, Duration: 100 * time.Millisecond, Ops: ops, Seed: 1, MaxErrorSamples: 3})
	if err != nil {
		t.Fatal(err)
	}
	read, write := r.Op("read"), r.Op("write")
	if read == nil || write == nil || r.Op("missing") != nil {
		t.Fatalf("Op lookup: %v %v", read, write)
	}
	if read.Total() != reads.Load() || write.Total() != writes.Load() {
		t.Fatalf("counted %d reads, %d writes; ran %d, %d", read.Total(), write.Total(), reads.Load(), writes.Load())
	}
	if read.Total() < write.Total() {
		t.Errorf("weights 3:1 ran %d reads and %d writes", read.Total(), write.Total())
	}
	if read.Failed == 0 || read.Ambiguous != 0 || write.Ambiguous == 0 || write.Failed != 0 {
		t.Errorf("outcomes: read %+v write %+v", read, write)
	}
	if got := r.IdempotentFailures(); got != read.Failed {
		t.Errorf("IdempotentFailures = %d, want %d", got, read.Failed)
	}
	fl := r.IdempotentFailureList()
	if int64(len(fl)) != min(read.Failed, MaxFailures) || len(write.Failures) != 0 {
		t.Errorf("%d failures listed, want %d (and none for writes: %d)", len(fl), read.Failed, len(write.Failures))
	}
	for _, f := range fl {
		if f.Outcome != Failed || f.Start.IsZero() || f.End.Before(f.Start) || f.Err == "" {
			t.Errorf("failure %+v", f)
		}
	}
	if len(read.Errors) != 3 || !strings.HasPrefix(read.Errors[0], "failed: ") {
		t.Errorf("read error samples = %q", read.Errors)
	}
	if got := r.Latency(nil).Count(); got != read.Total()+write.Total() {
		t.Errorf("all latency count %d", got)
	}
	if got := r.Latency(func(o *OpReport) bool { return o.Idempotent }).Count(); got != read.Total() {
		t.Errorf("idempotent latency count %d, want %d", got, read.Total())
	}
	if r.Elapsed < 100*time.Millisecond {
		t.Errorf("Elapsed %v", r.Elapsed)
	}
	s := r.String()
	for _, want := range []string{"op", "read", "write", "p99"} {
		if !strings.Contains(s, want) {
			t.Errorf("report lacks %q:\n%s", want, s)
		}
	}
	if (&Report{Ops: r.Ops}).String() == "" {
		t.Error("report without elapsed is empty")
	}
}

func TestRunStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var n atomic.Int64
	op := Op{Name: "slow", Idempotent: true, Weight: 1, Do: func(ctx context.Context, _ *Worker) error {
		if n.Add(1) == 3 {
			cancel()
		}
		<-ctx.Done()
		return ctx.Err()
	}}
	r, err := Run(ctx, Config{Workers: 3, Duration: time.Hour, Ops: []Op{op}})
	if err != nil {
		t.Fatal(err)
	}
	// Operations cut off by the context are not counted.
	if got := r.Op("slow").Total(); got != 0 || r.IdempotentFailures() != 0 {
		t.Errorf("counted %d operations ended by the context", got)
	}
}

func TestPick(t *testing.T) {
	ops := []Op{{Weight: 2}, {Weight: 1}}
	for n, want := range map[int]int{0: 0, 1: 0, 2: 1, 5: 1} {
		if got := pick(ops, n); got != want {
			t.Errorf("pick(%d) = %d, want %d", n, got, want)
		}
	}
}

func TestBurst(t *testing.T) {
	var started, running, peak atomic.Int64
	op := Op{Name: "b", Do: func(_ context.Context, w *Worker) error {
		started.Add(1)
		cur := running.Add(1)
		for {
			p := peak.Load()
			if cur <= p || peak.CompareAndSwap(p, cur) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		running.Add(-1)
		if w.ID == 0 {
			return errors.New("first")
		}
		if w.Client != http.DefaultClient {
			return errors.New("not the default client")
		}
		return nil
	}}
	errs := Burst(t.Context(), 8, op, nil)
	if len(errs) != 8 || started.Load() != 8 {
		t.Fatalf("%d errors, %d started", len(errs), started.Load())
	}
	if errs[0] == nil || errs[1] != nil {
		t.Errorf("errors = %v", errs)
	}
	if peak.Load() < 2 {
		t.Errorf("at most %d ran at once", peak.Load())
	}
}
