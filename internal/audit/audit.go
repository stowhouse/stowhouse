// Package audit records who was served what, and why versions were refused.
//
// ADR 0003 puts policy in the request path, and the M1 exit test requires
// the reason for every refusal to be in the log. The Recorder writes every
// policy decision and every artifact serve to two places:
//
//   - a JSON log line (log/slog) on the configured output (config.Audit:
//     stderr, stdout or a file opened for append with mode 0600). The line
//     is written synchronously, before Decision or Serve returns, and is the
//     source of truth: a line exists for every event even if the metadata
//     store is down.
//   - a row in meta.AuditLog, so the log can be queried across replicas.
//     The row is written asynchronously through a bounded queue drained by
//     one background goroutine, which writes what it finds queued as one
//     meta.AuditLog.AppendAuditBatch (up to Options.BatchSize rows), so a
//     slow or unavailable database never blocks a request and a busy
//     replica costs one round trip per batch rather than per event. When the queue is full the event's row is dropped
//     and counted (Observer.ObserveAuditDropped, exported as
//     stowhouse_audit_dropped_total); its log line has already been
//     written. Close flushes the queue; Flush waits for the rows queued so
//     far without closing it.
//
// Request context design: the policy Engine's Observer has no request, so
// it cannot know the client. Format handlers, which do, call Decision once
// per policy.Engine.Evaluate they make on a request path (every version
// they list or serve) and Serve once per artifact response, passing a
// Request built from the HTTP request (ClientIP decides the address). The
// Recorder therefore does not implement policy.Observer; metrics attach to
// the Engine through that interface instead.
package audit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// Defaults for Options.
const (
	DefaultQueueSize    = 4096
	DefaultBatchSize    = 128
	DefaultWriteTimeout = 5 * time.Second
)

// Request is what the Recorder needs to know about the HTTP request an event
// belongs to.
type Request struct {
	// Repo is the repository name the request was routed to.
	Repo string
	// ClientIP is the client's address, normally from ClientIP.
	ClientIP string
	// Principal is who the request authenticated as: a token name, or
	// "anonymous" (internal/auth sets it; format.AuditRequest reads it).
	// It is recorded on every event. Never a credential.
	Principal string
}

// Serve describes one artifact response.
type Serve struct {
	// Coordinates identify the version served.
	Coordinates coord.Coordinates
	// Policy is the verdict that allowed the version, or nil when no policy
	// was evaluated for it.
	Policy *policy.Result
	// Size is the number of bytes sent, Digest the blob's sha256 digest;
	// both optional.
	Size   int64
	Digest string
	// Cache says how the artifact was obtained (an upstream.CacheResult
	// such as "hit" or "miss"); optional.
	Cache string
	// Redirected says that the client was sent to the blob store for the
	// bytes (ADR 0126): whether it read them is not known, and Size is 0.
	Redirected bool
}

// Observer receives the Recorder's own failures, so that metrics attach
// without this package depending on them. Methods are called concurrently
// and must be fast.
type Observer interface {
	// ObserveAuditDropped is called with the number of events whose
	// metadata-store row was dropped: the queue was full, the Recorder was
	// closed, or Close's deadline passed before they were written.
	ObserveAuditDropped(n int)
	// ObserveAuditStoreError is called once per row the store failed to
	// write.
	ObserveAuditStoreError()
}

// redirectedReason is the reason of a serve whose bytes the client was sent
// to the blob store for.
const redirectedReason = "redirected to the blob store"

// NopObserver ignores every event.
type NopObserver struct{}

// ObserveAuditDropped implements Observer.
func (NopObserver) ObserveAuditDropped(int) {}

// ObserveAuditStoreError implements Observer.
func (NopObserver) ObserveAuditStoreError() {}

// Options configure a Recorder.
type Options struct {
	// Output receives one JSON line per event. Required; see OpenOutput.
	// The Recorder does not close it.
	Output io.Writer
	// Store receives one row per event. Nil writes log lines only.
	Store meta.AuditLog
	// QueueSize bounds events waiting for the store. Zero means
	// DefaultQueueSize.
	QueueSize int
	// BatchSize is the most events the writer takes from the queue per
	// pass. Zero means DefaultBatchSize.
	BatchSize int
	// WriteTimeout bounds one store write. Zero means DefaultWriteTimeout.
	WriteTimeout time.Duration
	// Now is the clock for event times. Nil means time.Now.
	Now func() time.Time
	// Logger receives store write failures (not audit events). Nil
	// discards.
	Logger *slog.Logger
	// Observer receives drops and store errors. Nil means NopObserver.
	Observer Observer
	// Sink, when set, also receives every event, on the goroutine that
	// records it (often a request's): it must be fast and must not block.
	Sink func(meta.AuditEvent)
}

// Recorder writes audit events. It is safe for concurrent use.
//
// Invariants: queue is nil exactly when there is no store; once closed is
// set, nothing is sent on queue and queue is closed. queued counts the rows
// sent on queue and handled those the writer has finished with (written,
// failed or dropped); progress is closed and replaced whenever handled
// grows.
type Recorder struct {
	out     slog.Handler
	store   meta.AuditLog
	now     func() time.Time
	log     *slog.Logger
	obs     Observer
	sink    func(meta.AuditEvent)
	batch   int
	timeout time.Duration

	mu     sync.RWMutex
	closed bool
	queue  chan meta.AuditEvent

	writeCtx     context.Context
	cancelWrites context.CancelFunc
	done         chan struct{}

	queued   atomic.Uint64
	pmu      sync.Mutex
	handled  uint64
	progress chan struct{}
}

// New returns a Recorder and, when o.Store is set, starts its background
// writer. Call Close to stop it.
func New(o Options) (*Recorder, error) {
	if o.Output == nil {
		return nil, errors.New("audit: Options.Output is required")
	}
	r := &Recorder{
		out:      slog.NewJSONHandler(o.Output, nil),
		store:    o.Store,
		now:      o.Now,
		log:      o.Logger,
		obs:      o.Observer,
		sink:     o.Sink,
		batch:    o.BatchSize,
		timeout:  o.WriteTimeout,
		done:     make(chan struct{}),
		progress: make(chan struct{}),
	}
	if r.now == nil {
		r.now = time.Now
	}
	if r.log == nil {
		r.log = slog.New(slog.DiscardHandler)
	}
	if r.obs == nil {
		r.obs = NopObserver{}
	}
	if r.batch <= 0 {
		r.batch = DefaultBatchSize
	}
	if r.timeout <= 0 {
		r.timeout = DefaultWriteTimeout
	}
	if r.store == nil {
		close(r.done)
		return r, nil
	}
	size := o.QueueSize
	if size <= 0 {
		size = DefaultQueueSize
	}
	r.queue = make(chan meta.AuditEvent, size)
	r.writeCtx, r.cancelWrites = context.WithCancel(context.Background())
	go r.run()
	return r, nil
}

// Decision records one policy evaluation: the final verdict, the deciding
// rule, the reason, and the dry-run rules that would have refused the
// version. Call it once per Engine.Evaluate made on a request path.
//
// The log line is written before Decision returns and its error, if any, is
// returned; the store row is queued. ctx names the token's owner, if any
// (WithOwner), and is passed to the log handler; the row is written even
// if ctx ends.
//
// In the store row, DryRun is set when a dry-run rule would have refused
// (res.DryRunFindings, which a cached result carries too), and for an
// allowed version Rule then names the first such rule. Asked says whether
// the version was judged as one of a listing (res.Listed).
func (r *Recorder) Decision(ctx context.Context, req Request, res policy.Result) error {
	if inquiry.Active(ctx) {
		return nil // Nobody was refused or served anything (ADR 0091).
	}
	dry := res.DryRunFindings
	e := meta.AuditEvent{
		Time:        r.now(),
		Repo:        req.Repo,
		Action:      meta.ActionDecision,
		Coordinates: res.Coordinates,
		Decision:    string(res.Verdict),
		Rule:        res.Rule,
		Reason:      res.Reason,
		DryRun:      len(dry) > 0,
		ClientIP:    req.ClientIP,
		Principal:   req.Principal,
		OwnerUserID: ownerOf(ctx, req.Principal),
		Asked:       meta.AskedVersion,
	}
	setRun(ctx, &e)
	if res.Listed {
		e.Asked = meta.AskedListing
	}
	if e.Rule == "" && len(dry) > 0 {
		e.Rule = dry[0]
	}
	attrs := append(eventAttrs(e, res.Rule),
		slog.Any("dry_run_rules", nonNil(dry)),
		slog.Bool("cached", res.FromCache))
	err := r.writeLine(ctx, e.Time, attrs)
	r.enqueue(e)
	return err
}

// Serve records one artifact response. Like Decision, the log line is
// synchronous and the store row queued. DryRun is set when the allowing
// result carries a dry-run finding.
func (r *Recorder) Serve(ctx context.Context, req Request, s Serve) error {
	if inquiry.Active(ctx) {
		return nil // Nobody was refused or served anything (ADR 0091).
	}
	e := meta.AuditEvent{
		Time:        r.now(),
		Repo:        req.Repo,
		Action:      meta.ActionServe,
		Coordinates: s.Coordinates,
		ClientIP:    req.ClientIP,
		Principal:   req.Principal,
		OwnerUserID: ownerOf(ctx, req.Principal),
	}
	setRun(ctx, &e)
	if p := s.Policy; p != nil {
		e.Decision, e.Rule, e.Reason = string(p.Verdict), p.Rule, p.Reason
		e.DryRun = len(p.DryRunFindings) > 0
	}
	if s.Redirected && e.Reason == "" {
		e.Reason = redirectedReason
	}
	attrs := append(eventAttrs(e, e.Rule),
		slog.Int64("size", s.Size),
		slog.String("digest", s.Digest),
		slog.String("cache", s.Cache))
	if s.Redirected {
		attrs = append(attrs, slog.Bool("redirected", true))
	}
	err := r.writeLine(ctx, e.Time, attrs)
	r.enqueue(e)
	return err
}

// Activity describes an event that is neither a policy decision nor an
// artifact serve: a robot token created or revoked, and later a hosted
// publish or delete.
type Activity struct {
	// Action is the meta action (meta.ActionTokenCreate, ...). Required.
	Action string
	// Coordinates identify what the event concerns. Required.
	Coordinates coord.Coordinates
	// Reason summarises the event for the store row (its log line has
	// Attrs too).
	Reason string
	// Rule is the policy rule the event concerns, or "" (a held name's
	// decision names the rule that held it).
	Rule string
	// Attrs are extra fields of the log line only. Never a credential.
	Attrs []slog.Attr
}

// Activity records one event that is neither a decision nor a serve. Like
// Decision, the log line is synchronous and the store row queued.
func (r *Recorder) Activity(ctx context.Context, req Request, a Activity) error {
	if inquiry.Active(ctx) {
		return nil // Nobody was refused or served anything (ADR 0091).
	}
	e := meta.AuditEvent{
		Time:        r.now(),
		Repo:        req.Repo,
		Action:      a.Action,
		Coordinates: a.Coordinates,
		Rule:        a.Rule,
		Reason:      a.Reason,
		ClientIP:    req.ClientIP,
		Principal:   req.Principal,
		OwnerUserID: ownerOf(ctx, req.Principal),
	}
	setRun(ctx, &e)
	err := r.writeLine(ctx, e.Time, append(eventAttrs(e, a.Rule), a.Attrs...))
	r.enqueue(e)
	return err
}

// eventAttrs returns the attributes every line has, and after them "owner"
// and what names the agent run (Run.Attrs) when the event has them. rule is the deciding rule as the policy reported
// it (the log keeps it separate from dry-run rules).
func eventAttrs(e meta.AuditEvent, rule string) []slog.Attr {
	c := e.Coordinates
	attrs := []slog.Attr{
		slog.String("action", e.Action),
		slog.String("repo", e.Repo),
		slog.String("coords", c.String()),
		slog.String("ecosystem", c.Ecosystem),
		slog.String("name", c.Name),
		slog.String("version", c.Version),
		slog.String("decision", e.Decision),
		slog.String("rule", rule),
		slog.String("reason", e.Reason),
		slog.Bool("dry_run", e.DryRun),
		slog.String("client_ip", e.ClientIP),
		slog.String("principal", e.Principal),
	}
	if e.OwnerUserID != 0 {
		attrs = append(attrs, slog.Int64("owner", e.OwnerUserID))
	}
	return append(attrs, Run{e.AgentRun, e.AgentName, e.RunID}.Attrs()...)
}

type ownerKey struct{}

// owner is what WithOwner stores: the principal whose credential has an
// owner, and the owner's user ID.
type owner struct {
	principal string
	userID    int64
}

// WithOwner returns ctx recording that principal's credential, a robot
// token, is owned by user userID (ADR 0062). Every event recorded with
// ctx whose principal is principal then carries an "owner" attribute,
// the user ID, right after "principal" in its log line, and has it as
// OwnerUserID in its store row; the principal stays the token's name. An
// event of another principal under the same ctx (stowhouse acting as
// "system", say) carries none. A userID of 0 leaves ctx as it is, so the
// events of service tokens, sessions and federated workloads are
// unchanged.
func WithOwner(ctx context.Context, principal string, userID int64) context.Context {
	if userID == 0 {
		return ctx
	}
	return context.WithValue(ctx, ownerKey{}, owner{principal: principal, userID: userID})
}

// ownerOf returns the user ID WithOwner recorded in ctx for principal, or
// 0 when ctx names no owner for that principal.
func ownerOf(ctx context.Context, principal string) int64 {
	if o, ok := ctx.Value(ownerKey{}).(owner); ok && o.principal == principal {
		return o.userID
	}
	return 0
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (r *Recorder) writeLine(ctx context.Context, t time.Time, attrs []slog.Attr) error {
	rec := slog.NewRecord(t, slog.LevelInfo, "audit", 0)
	rec.AddAttrs(attrs...)
	if err := r.out.Handle(ctx, rec); err != nil {
		return fmt.Errorf("audit: write log line: %w", err)
	}
	return nil
}

// enqueue passes e to the sink and queues it for the store without
// blocking, dropping it when the queue is full or the Recorder is closed.
func (r *Recorder) enqueue(e meta.AuditEvent) {
	if r.sink != nil {
		r.sink(e)
	}
	if r.store == nil {
		return
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if !r.closed {
		select {
		case r.queue <- e:
			r.queued.Add(1)
			return
		default:
		}
	}
	r.obs.ObserveAuditDropped(1)
}

// run drains the queue in batches until it is closed and empty.
func (r *Recorder) run() {
	defer close(r.done)
	batch := make([]meta.AuditEvent, 0, r.batch)
	for e := range r.queue {
		batch = append(batch[:0], e)
	fill:
		for len(batch) < r.batch {
			select {
			case e, ok := <-r.queue:
				if !ok {
					break fill
				}
				batch = append(batch, e)
			default:
				break fill
			}
		}
		r.flush(batch)
		r.pmu.Lock()
		r.handled += uint64(len(batch))
		close(r.progress)
		r.progress = make(chan struct{})
		r.pmu.Unlock()
	}
}

// Flush waits until every row queued before it was called has been handled
// by the background writer: written, or counted as a store error or a drop
// as described on Observer. It returns ctx's error if ctx ends first (the
// rows stay queued) and nil at once without a store. Unlike Close it leaves
// the Recorder open, and it never drops a row. Callers (tests, mainly) use
// it to read the metadata store after an event without racing the queue.
//
// The writer handles every row sent to it before it stops (Close only stops
// it once the queue is empty), so the wait always ends.
func (r *Recorder) Flush(ctx context.Context) error {
	if r.store == nil {
		return nil
	}
	target := r.queued.Load()
	for {
		r.pmu.Lock()
		handled, progress := r.handled, r.progress
		r.pmu.Unlock()
		if handled >= target {
			return nil
		}
		select {
		case <-progress:
		case <-ctx.Done():
			return fmt.Errorf("audit: flush: %w", ctx.Err())
		}
	}
}

// flush writes a batch with one AppendAuditBatch. If the store refuses the
// batch as invalid (one bad event fails the whole batch), the rows are
// written one at a time so that only the bad ones are lost. Once Close has
// given up waiting, the rest are dropped.
func (r *Recorder) flush(batch []meta.AuditEvent) {
	if r.writeCtx.Err() != nil {
		r.obs.ObserveAuditDropped(len(batch))
		return
	}
	ctx, cancel := context.WithTimeout(r.writeCtx, r.timeout)
	err := r.store.AppendAuditBatch(ctx, batch)
	cancel()
	switch {
	case err == nil:
		return
	case r.writeCtx.Err() != nil:
		// Close's deadline passed and cancelled this write: the rows were
		// abandoned, not refused by the store.
		r.obs.ObserveAuditDropped(len(batch))
		return
	case errors.Is(err, meta.ErrInvalid) && len(batch) > 1:
		r.flushEach(batch)
		return
	}
	for range batch {
		r.obs.ObserveAuditStoreError()
	}
	r.log.Warn("audit: store write failed", "events", len(batch), "err", err)
}

// flushEach writes a batch row by row.
func (r *Recorder) flushEach(batch []meta.AuditEvent) {
	for i, e := range batch {
		if r.writeCtx.Err() != nil {
			r.obs.ObserveAuditDropped(len(batch) - i)
			return
		}
		ctx, cancel := context.WithTimeout(r.writeCtx, r.timeout)
		_, err := r.store.AppendAudit(ctx, e)
		cancel()
		if err != nil && r.writeCtx.Err() != nil {
			r.obs.ObserveAuditDropped(len(batch) - i)
			return
		}
		if err != nil {
			r.obs.ObserveAuditStoreError()
			r.log.Warn("audit: store write failed", "action", e.Action, "repo", e.Repo,
				"coords", e.Coordinates.String(), "err", err)
		}
	}
}

// Close stops accepting store rows and waits until the queued ones are
// written or ctx ends. On ctx's end it abandons the in-flight write, counts
// the unwritten rows as dropped and returns ctx's error. Log lines are
// still written after Close; only their rows are dropped. Close is
// idempotent.
func (r *Recorder) Close(ctx context.Context) error {
	if r.store == nil {
		return nil
	}
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		close(r.queue)
	}
	r.mu.Unlock()
	select {
	case <-r.done:
		r.cancelWrites()
		return nil
	case <-ctx.Done():
		r.cancelWrites()
		<-r.done
		return fmt.Errorf("audit: flush on close: %w", ctx.Err())
	}
}

// MultiObserver returns an Observer that passes every event to each of obs
// in order, skipping nil entries.
func MultiObserver(obs ...Observer) Observer {
	var m multiObserver
	for _, o := range obs {
		if o != nil {
			m = append(m, o)
		}
	}
	return m
}

type multiObserver []Observer

func (m multiObserver) ObserveAuditDropped(n int) {
	for _, o := range m {
		o.ObserveAuditDropped(n)
	}
}

func (m multiObserver) ObserveAuditStoreError() {
	for _, o := range m {
		o.ObserveAuditStoreError()
	}
}
