package auditlog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	// forwardPoll is the time between looks at the log.
	forwardPoll = 5 * time.Second
	// forwardSettle is how old an ID must be before events up to it are
	// forwarded. IDs are given when an insert starts, so a smaller one can
	// become visible after a larger one; every insert of audit.Recorder has
	// ended, one way or the other, after its WriteTimeout.
	forwardSettle = 2 * audit.DefaultWriteTimeout
	// forwardBatch and forwardBytes bound what one attempt sends.
	forwardBatch = 500
	forwardBytes = 1 << 20

	forwardFirstRetry = 5 * time.Second
	forwardMaxRetry   = 5 * time.Minute

	forwardStats = 30 * time.Second
)

// errTooLarge is wrapped by a sender's error when the receiver refuses the
// size of what was sent.
var errTooLarge = errors.New("the receiver refused the size of the request")

// sender sends events to a receiver, in order.
type sender interface {
	// send makes one attempt with some of events, from the first one on,
	// and returns how many it was made with. Without an error the receiver
	// has them.
	send(ctx context.Context, events []meta.AuditEvent) (n int, err error)
}

// ForwarderOptions configure a Forwarder.
type ForwarderOptions struct {
	// Store and Sinks (config.Audit.Forward) are required.
	Store meta.AuditMaintenance
	// Chain is the store again when audit.chain is on, and nil otherwise:
	// with it an event is forwarded with its place in the hash chain (ADR
	// 0146), and so not before it has one.
	Chain   meta.AuditChain
	Sinks   []config.AuditSink
	Metrics *Metrics
	Logger  *slog.Logger

	// Getenv replaces os.Getenv, and Poll and Settle forwardPoll and
	// forwardSettle, in tests.
	Getenv       func(string) string
	Poll, Settle time.Duration
}

// Forwarder sends the audit log's rows to the configured sinks (ADR 0077).
// The table is its queue: a sink's position in it is stored, and moves only
// after the receiver took the events. So a request never waits for a
// receiver, an outage delays events and loses none until retention deletes
// them, and a crash at the wrong moment sends some twice. On every replica
// one runs; for each sink one of them works at a time.
type Forwarder struct {
	o     ForwarderOptions
	sinks []*sink
	// horizon is the ID up to which no event can appear any more.
	horizon atomic.Int64
	// mark is the newest ID as of marked; it becomes the horizon.
	mark   int64
	marked time.Time
}

type sink struct {
	name string
	s    sender
	// batch is how many events an attempt takes: fewer than forwardBatch
	// while a receiver that refuses large requests catches up.
	batch int
	// failures counts the attempts that failed in a row, and next is when
	// this replica tries again.
	failures int
	next     time.Time
}

// NewForwarder returns a Forwarder. It fails when a sink's credential or CA
// file cannot be read, so that stops the start and not the forwarding.
func NewForwarder(o ForwarderOptions) (*Forwarder, error) {
	if o.Store == nil {
		return nil, errors.New("auditlog: ForwarderOptions.Store is required")
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.Poll <= 0 {
		o.Poll = forwardPoll
	}
	if o.Settle <= 0 {
		o.Settle = forwardSettle
	}
	f := &Forwarder{o: o}
	for _, c := range o.Sinks {
		s, err := newSender(c, o.Getenv)
		if err != nil {
			return nil, fmt.Errorf("auditlog: sink %s: %w", c.Name, err)
		}
		f.sinks = append(f.sinks, &sink{name: c.Name, s: s, batch: forwardBatch})
		o.Metrics.sink(c.Name)
	}
	return f, nil
}

func newSender(c config.AuditSink, getenv func(string) string) (sender, error) {
	u, err := url.Parse(c.URL)
	if err != nil {
		return nil, errors.New("the sink's URL is not valid")
	}
	switch u.Scheme {
	case config.AuditSinkSyslogTLS, config.AuditSinkSyslogTCP:
		return newSyslogSender(c, u)
	}
	return newHTTPSender(c, getenv)
}

// Run forwards until ctx ends. What it has not sent by then is sent by
// another replica, or after the next start.
func (f *Forwarder) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, s := range f.sinks {
		wg.Go(func() {
			every(ctx, f.o.Poll, func() {
				if err := f.drain(ctx, s); err != nil && ctx.Err() == nil {
					f.o.Logger.Warn("audit forwarding", "sink", s.name, "err", err)
				}
			})
		})
	}
	wg.Go(func() {
		every(ctx, f.o.Poll, func() {
			if err := f.settle(ctx, time.Now()); err != nil && ctx.Err() == nil {
				f.o.Logger.Warn("audit forwarding", "err", err)
			}
		})
	})
	wg.Go(func() { every(ctx, forwardStats, func() { f.report(ctx) }) })
	wg.Wait()
}

// every calls f now and each interval until ctx ends.
func every(ctx context.Context, interval time.Duration, f func()) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for ctx.Err() == nil {
		f()
		select {
		case <-ctx.Done():
		case <-t.C:
		}
	}
}

// settle moves the horizon to an ID that has been given for Settle.
func (f *Forwarder) settle(ctx context.Context, now time.Time) error {
	if !f.marked.IsZero() && now.Sub(f.marked) < f.o.Settle {
		return nil
	}
	id, err := f.o.Store.LastAuditID(ctx)
	if err != nil {
		return err
	}
	if !f.marked.IsZero() {
		f.horizon.Store(f.mark)
	}
	f.mark, f.marked = id, now
	return nil
}

// drain forwards what the sink has not got yet.
func (f *Forwarder) drain(ctx context.Context, s *sink) error {
	if time.Now().Before(s.next) {
		return nil
	}
	// A new sink's position is made here, so it starts with the events after
	// the server's start.
	last, err := f.o.Store.AuditSink(ctx, s.name)
	if err != nil {
		return err
	}
	if last >= f.horizon.Load() {
		return nil
	}
	ctx, unlock, ok, err := meta.TryLockContext(ctx, f.o.Store, meta.LockAuditForwardPrefix+s.name)
	if err != nil || !ok {
		return err
	}
	defer unlock()
	if last, err = f.o.Store.AuditSink(ctx, s.name); err != nil {
		return err
	}
	for ctx.Err() == nil {
		horizon := f.horizon.Load()
		if last >= horizon {
			s.batch = forwardBatch
			return nil
		}
		events, err := f.o.Store.ListAudit(ctx, meta.AuditFilter{AfterID: last, BeforeID: horizon + 1, Limit: s.batch})
		if err != nil {
			return err
		}
		to, sent, lost := horizon, 0, 0
		listed := len(events)
		if events, err = f.chained(ctx, events); err != nil {
			return err
		}
		if listed > 0 && len(events) == 0 {
			return nil // The first waits for its link; the sealer is seconds behind.
		}
		waiting := len(events) < listed
		if len(events) > 0 {
			n, err := s.s.send(ctx, events)
			switch {
			case err == nil:
				sent = n
			case errors.Is(err, errTooLarge) && n > 1:
				s.batch = max(n/2, 1)
				continue
			case errors.Is(err, errTooLarge):
				lost = 1
				f.o.Logger.Error("audit forwarding: a sink refused the size of one event, which is skipped", "sink", s.name, "id", events[0].ID)
			default:
				if ctx.Err() != nil {
					return context.Cause(ctx)
				}
				f.o.Metrics.forwardError(s.name)
				wait := forwardBackoff(s.failures)
				s.failures++
				s.next = time.Now().Add(wait)
				return fmt.Errorf("sending failed, the next attempt is in %s: %w", wait.Round(time.Second), err)
			}
			if n = sent + lost; n < len(events) || len(events) == s.batch || waiting {
				to = events[n-1].ID
			}
		}
		s.failures = 0
		moved, err := f.o.Store.AdvanceAuditSink(ctx, s.name, last, to)
		if err != nil {
			return fmt.Errorf("%d events will be sent again: %w", sent, err)
		}
		if !moved {
			return errors.New("another replica forwarded the same events; some were sent twice")
		}
		f.o.Metrics.forward(s.name, sent)
		f.o.Metrics.lose(s.name, lostTooLarge, lost)
		last = to
	}
	return nil
}

// chained puts each event's place in the hash chain into it and cuts the
// events before the first that still waits for one. An event the sealer
// has passed without giving it a link goes without.
func (f *Forwarder) chained(ctx context.Context, events []meta.AuditEvent) ([]meta.AuditEvent, error) {
	if f.o.Chain == nil || len(events) == 0 {
		return events, nil
	}
	ids := make([]int64, len(events))
	for i, e := range events {
		ids[i] = e.ID
	}
	links, low, err := f.o.Chain.AuditChainLinks(ctx, ids)
	if err != nil {
		return nil, err
	}
	for i := range events {
		l, ok := links[events[i].ID]
		if !ok && events[i].ID > low {
			return events[:i], nil
		}
		events[i].ChainSeq, events[i].ChainHash = l.Seq, l.Hash
	}
	return events, nil
}

// forwardBackoff is the wait after a failure that follows n others: 5s,
// doubling to 5 minutes, give or take a fifth.
func forwardBackoff(n int) time.Duration {
	d := forwardMaxRetry
	if n < 6 {
		d = min(forwardFirstRetry<<n, forwardMaxRetry)
	}
	return time.Duration(float64(d) * (0.8 + 0.4*rand.Float64())) //nolint:gosec // Jitter, not a secret.
}

func (f *Forwarder) report(ctx context.Context) {
	names := make([]string, len(f.sinks))
	for i, s := range f.sinks {
		names[i] = s.name
	}
	st, err := f.o.Store.AuditSinks(ctx, names)
	if err != nil {
		if ctx.Err() == nil {
			f.o.Logger.Warn("audit forwarding: read the sinks' positions", "err", err)
		}
		return
	}
	for name, v := range st {
		f.o.Metrics.setLag(name, v.Waiting, time.Now())
	}
}

// forwarded is an event as a sink gets it: the fields of its log line (see
// package audit) that its row has, and the row's ID.
type forwarded struct {
	ID        int64     `json:"id"`
	Time      time.Time `json:"time"`
	Msg       string    `json:"msg"`
	Action    string    `json:"action"`
	Repo      string    `json:"repo"`
	Coords    string    `json:"coords"`
	Ecosystem string    `json:"ecosystem"`
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	Decision  string    `json:"decision"`
	Rule      string    `json:"rule"`
	Reason    string    `json:"reason"`
	DryRun    bool      `json:"dry_run"`
	ClientIP  string    `json:"client_ip"`
	Principal string    `json:"principal"`
	Owner     int64     `json:"owner,omitempty"`
	AgentRun  int64     `json:"agent_run,omitempty"`
	AgentName string    `json:"agent_name,omitempty"`
	RunID     string    `json:"run_id,omitempty"`
	// ChainSeq and ChainHash are the event's place in the audit log's
	// hash chain (ADR 0146), when audit.chain is on.
	ChainSeq  int64  `json:"chain_seq,omitempty"`
	ChainHash string `json:"chain_hash,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

func toForwarded(e meta.AuditEvent) forwarded {
	c := e.Coordinates
	return forwarded{ID: e.ID, Time: e.Time.UTC(), Msg: "audit", Action: e.Action, Repo: e.Repo, Coords: c.String(),
		Ecosystem: c.Ecosystem, Name: c.Name, Version: c.Version, Decision: e.Decision, Rule: e.Rule, Reason: e.Reason,
		DryRun: e.DryRun, ClientIP: e.ClientIP, Principal: e.Principal, Owner: e.OwnerUserID,
		AgentRun: e.AgentRun, AgentName: e.AgentName, RunID: e.RunID, ChainSeq: e.ChainSeq, ChainHash: e.ChainHash}
}

// appendJSON writes v and a newline to b. JSON escapes every control
// character, so an event is one line whatever a client put in it.
func appendJSON(b *bytes.Buffer, v forwarded) {
	enc := json.NewEncoder(b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v) // No field of forwarded can fail.
}
