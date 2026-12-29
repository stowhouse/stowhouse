// Package load drives a mixed client load against a stowhouse cluster and
// accounts for every operation's outcome and latency. It is the load
// generator of the HA exit test (test/e2e/ha_test.go, ADR 0028), written
// with the standard library only and without a command: a test builds the
// operations it wants (Get, NPMPublish, NPMContended, RepositoryEdit, or
// its own Op), runs them with Run, and asserts on the Report.
//
// Outcomes are counted in three classes, because what a client may assume
// after a failure depends on it:
//
//   - OK: the operation did what it should.
//   - Failed: stowhouse answered with a status the operation did not want
//     (a StatusError). The request reached a replica and was refused or
//     failed there, so a write was not applied.
//   - Ambiguous: no answer from stowhouse, so a write may or may not have
//     been applied: a connection error, a body cut short, or a 502 the
//     Balancer made because no replica answered.
//
// For an idempotent operation (a GET) every outcome other than OK is a
// failure the HA test counts; the client retries nothing itself, so what
// it sees is what remains after the load balancer's single retry. A
// non-idempotent operation (a publish, a repository edit) may fail cleanly
// or ambiguously, and the test checks the stored state against the
// outcomes recorded in a PublishLog or EditLog.
//
// Balancer is the in-test load balancer: round robin over replicas,
// ejecting one whose /readyz fails and retrying an idempotent request once
// on another replica when the connection fails, as ingress-nginx's
// proxy_next_upstream does.
package load

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Op is one kind of client operation.
type Op struct {
	// Name identifies the operation in the Report.
	Name string
	// Idempotent marks an operation that is safe to repeat (a read).
	Idempotent bool
	// Weight is the operation's relative frequency in the mix; it must be
	// positive.
	Weight int
	// Do performs one operation as worker w. A nil error is OK; see the
	// package documentation for how an error is classified.
	Do func(ctx context.Context, w *Worker) error
}

// Worker is the state of one load goroutine, passed to every Op it runs.
type Worker struct {
	// ID numbers the workers from 0.
	ID int
	// Client is the HTTP client every operation should use.
	Client *http.Client

	seq int
}

// Next returns 1, 2, 3, ... on successive calls: a per-worker sequence
// number for building unique names.
func (w *Worker) Next() int {
	w.seq++
	return w.seq
}

// Config is one load run.
type Config struct {
	// Workers is the number of concurrent workers.
	Workers int
	// Duration is how long the workers start new operations. Operations
	// in flight at the end are finished and counted.
	Duration time.Duration
	// Ops is the mix.
	Ops []Op
	// Client is the HTTP client the workers use; http.DefaultClient when
	// nil.
	Client *http.Client
	// Seed makes the choice of operations reproducible.
	Seed uint64
	// MaxErrorSamples is how many error messages each OpReport keeps;
	// 20 when zero.
	MaxErrorSamples int
}

// Outcome classifies the result of one operation.
type Outcome int

// The outcomes, as the package documentation describes them.
const (
	OK Outcome = iota
	Failed
	Ambiguous
)

func (o Outcome) String() string {
	switch o {
	case OK:
		return "ok"
	case Failed:
		return "failed"
	case Ambiguous:
		return "ambiguous"
	}
	return fmt.Sprintf("Outcome(%d)", int(o))
}

// Classify returns the outcome of an operation that returned err.
func Classify(err error) Outcome {
	if err == nil {
		return OK
	}
	var se *StatusError
	if errors.As(err, &se) && !se.Balancer {
		return Failed
	}
	if _, ok := errors.AsType[*MismatchError](err); ok {
		return Failed
	}
	return Ambiguous
}

// StatusError is an answer with a status the operation did not want.
type StatusError struct {
	Method, Path string
	Code         int
	// Body is the start of the response body.
	Body string
	// Balancer is set when the Balancer, not a replica, answered: no
	// replica could be reached.
	Balancer bool
}

func (e *StatusError) Error() string {
	from := "stowhouse"
	if e.Balancer {
		from = "load balancer"
	}
	return fmt.Sprintf("%s %s: %s answered %d: %s", e.Method, e.Path, from, e.Code, e.Body)
}

// MismatchError is a response whose content is not what was expected.
type MismatchError struct {
	Path, Want, Got string
}

func (e *MismatchError) Error() string {
	return fmt.Sprintf("GET %s: content sha256 %s, want %s", e.Path, e.Got, e.Want)
}

// Report is the result of a Run.
type Report struct {
	// Elapsed is the run's wall time, including the operations finished
	// after Duration.
	Elapsed time.Duration
	// Ops has one entry per Config.Ops entry, in the same order.
	Ops []*OpReport
}

// OpReport is the account of one operation.
type OpReport struct {
	Name       string
	Idempotent bool
	// Counts by outcome.
	OK, Failed, Ambiguous int64
	// Latency of every operation, whatever its outcome.
	Latency Histogram
	// Errors are the first error messages, prefixed with their outcome.
	Errors []string
	// Failures has every failed operation of an idempotent kind, with its
	// times, up to MaxFailures: what a test needs to tell a failure in a
	// moment it provoked from one outside it.
	Failures []Failure
}

// MaxFailures is the most Failures one OpReport keeps.
const MaxFailures = 1000

// Failure is one failed idempotent operation.
type Failure struct {
	Start, End time.Time
	Outcome    Outcome
	Err        string
}

// IdempotentFailureList returns every recorded idempotent failure, of all
// operations.
func (r *Report) IdempotentFailureList() []Failure {
	var out []Failure
	for _, o := range r.Ops {
		out = append(out, o.Failures...)
	}
	return out
}

// Total is the number of operations run.
func (o *OpReport) Total() int64 { return o.OK + o.Failed + o.Ambiguous }

// Op returns the report of the operation named name, or nil.
func (r *Report) Op(name string) *OpReport {
	for _, o := range r.Ops {
		if o.Name == name {
			return o
		}
	}
	return nil
}

// IdempotentFailures is the number of idempotent operations that did not
// succeed.
func (r *Report) IdempotentFailures() int64 {
	var n int64
	for _, o := range r.Ops {
		if o.Idempotent {
			n += o.Failed + o.Ambiguous
		}
	}
	return n
}

// Latency merges the latency of the operations for which include returns
// true (every operation when include is nil).
func (r *Report) Latency(include func(*OpReport) bool) *Histogram {
	h := &Histogram{}
	for _, o := range r.Ops {
		if include == nil || include(o) {
			h.Merge(&o.Latency)
		}
	}
	return h
}

// String is a table of every operation's counts and latency quantiles.
func (r *Report) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-22s %5s %8s %7s %9s %9s %9s %9s %9s\n", "op", "idem", "ok", "failed", "ambiguous", "p50", "p99", "max", "ops/s")
	for _, o := range r.Ops {
		rate := 0.0
		if r.Elapsed > 0 {
			rate = float64(o.Total()) / r.Elapsed.Seconds()
		}
		fmt.Fprintf(&b, "%-22s %5t %8d %7d %9d %9s %9s %9s %9.1f\n", o.Name, o.Idempotent, o.OK, o.Failed, o.Ambiguous,
			o.Latency.Quantile(0.50).Round(time.Microsecond), o.Latency.Quantile(0.99).Round(time.Microsecond),
			o.Latency.Max().Round(time.Microsecond), rate)
	}
	return b.String()
}

// Run runs cfg until its Duration has passed or ctx ends, and reports. An
// operation that fails because ctx ended is not counted.
func Run(ctx context.Context, cfg Config) (*Report, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	client := cfg.Client
	if client == nil {
		client = http.DefaultClient
	}
	samples := cfg.MaxErrorSamples
	if samples <= 0 {
		samples = 20
	}
	total := 0
	for _, op := range cfg.Ops {
		total += op.Weight
	}

	start := time.Now()
	deadline := start.Add(cfg.Duration)
	reports := make([][]*OpReport, cfg.Workers)
	var wg sync.WaitGroup
	for i := range cfg.Workers {
		reports[i] = newReports(cfg.Ops)
		w := &Worker{ID: i, Client: client}
		rng := rand.New(rand.NewPCG(cfg.Seed, uint64(i))) //nolint:gosec // Choosing operations, not secrets.
		wg.Go(func() {
			for ctx.Err() == nil && time.Now().Before(deadline) {
				k := pick(cfg.Ops, rng.IntN(total))
				t0 := time.Now()
				err := cfg.Ops[k].Do(ctx, w)
				d := time.Since(t0)
				if err != nil && ctx.Err() != nil {
					return
				}
				reports[i][k].record(err, t0, d, samples)
			}
		})
	}
	wg.Wait()

	out := &Report{Elapsed: time.Since(start), Ops: newReports(cfg.Ops)}
	for _, rs := range reports {
		for k, r := range rs {
			out.Ops[k].merge(r, samples)
		}
	}
	return out, nil
}

func (c Config) validate() error {
	var problems []string
	if c.Workers <= 0 {
		problems = append(problems, "Workers must be positive")
	}
	if c.Duration <= 0 {
		problems = append(problems, "Duration must be positive")
	}
	if len(c.Ops) == 0 {
		problems = append(problems, "Ops is empty")
	}
	seen := map[string]bool{}
	for i, op := range c.Ops {
		switch {
		case op.Name == "":
			problems = append(problems, fmt.Sprintf("Ops[%d] has no name", i))
		case seen[op.Name]:
			problems = append(problems, fmt.Sprintf("Ops[%d]: name %q is used twice", i, op.Name))
		}
		seen[op.Name] = true
		if op.Weight <= 0 {
			problems = append(problems, fmt.Sprintf("Ops[%d] (%s): Weight must be positive", i, op.Name))
		}
		if op.Do == nil {
			problems = append(problems, fmt.Sprintf("Ops[%d] (%s): Do is nil", i, op.Name))
		}
	}
	if len(problems) > 0 {
		return errors.New("load: " + strings.Join(problems, "; "))
	}
	return nil
}

// pick returns the index of the operation that n (in [0, total weight))
// falls on.
func pick(ops []Op, n int) int {
	for i, op := range ops {
		if n < op.Weight {
			return i
		}
		n -= op.Weight
	}
	return len(ops) - 1
}

func newReports(ops []Op) []*OpReport {
	out := make([]*OpReport, len(ops))
	for i, op := range ops {
		out[i] = &OpReport{Name: op.Name, Idempotent: op.Idempotent}
	}
	return out
}

func (o *OpReport) record(err error, start time.Time, d time.Duration, samples int) {
	o.Latency.Record(d)
	if err != nil && o.Idempotent && len(o.Failures) < MaxFailures {
		o.Failures = append(o.Failures, Failure{Start: start, End: start.Add(d), Outcome: Classify(err), Err: err.Error()})
	}
	switch c := Classify(err); c {
	case OK:
		o.OK++
	case Failed:
		o.Failed++
	default:
		o.Ambiguous++
	}
	if err != nil && len(o.Errors) < samples {
		o.Errors = append(o.Errors, Classify(err).String()+": "+err.Error())
	}
}

func (o *OpReport) merge(x *OpReport, samples int) {
	o.OK += x.OK
	o.Failed += x.Failed
	o.Ambiguous += x.Ambiguous
	o.Latency.Merge(&x.Latency)
	for _, f := range x.Failures {
		if len(o.Failures) < MaxFailures {
			o.Failures = append(o.Failures, f)
		}
	}
	for _, e := range x.Errors {
		if len(o.Errors) < samples {
			o.Errors = append(o.Errors, e)
		}
	}
}

// Burst runs op n times at once, released together after every goroutine
// has started, and returns the n errors in no particular order: a
// deliberately contended moment, such as n clients publishing one version.
func Burst(ctx context.Context, n int, op Op, client *http.Client) []error {
	if client == nil {
		client = http.DefaultClient
	}
	errs := make([]error, n)
	var ready, done sync.WaitGroup
	release := make(chan struct{})
	ready.Add(n)
	for i := range n {
		done.Go(func() {
			w := &Worker{ID: i, Client: client}
			ready.Done()
			<-release
			errs[i] = op.Do(ctx, w)
		})
	}
	ready.Wait()
	close(release)
	done.Wait()
	return errs
}

// sortedKeys returns m's keys in order.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
