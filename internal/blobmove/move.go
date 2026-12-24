package blobmove

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var (
	// ErrBusy says that another process holds the lock.
	ErrBusy = errors.New("another copy or check is running")
	// ErrNoMove says that the configuration names one store.
	ErrNoMove = errors.New("the configuration has no storage.blob_move, so there is nothing to move")
	// ErrStoreFailing says that so many blobs in a row failed that the
	// stores, not the blobs, are taken to be at fault.
	ErrStoreFailing = errors.New("one of the blob stores is failing")

	errStalled = errors.New("the blob store sent no data")
)

const (
	// maxNamed is the most blobs a report names; the rest are counted.
	maxNamed = 100
	// maxUsedBy is the most users of a blob a report names.
	maxUsedBy = 10
	// maxFailing is how many blobs in a row may fail before a copy stops.
	maxFailing = 10
	// attempts is how often a blob is tried.
	attempts = 3
	// checkWorkers is how many blobs a check looks up at once.
	checkWorkers = 16
	// refPage is how many references are listed at a time: each page scans
	// every reference column.
	refPage = 10000
)

// Timings; variables for tests.
var (
	retryDelay = 2 * time.Second
	// stall ends a read that gets no data for this long.
	stall = 5 * time.Minute
)

// Phases of a move, from the configuration.
const (
	// BeforeSwitch: storage.blob is the old store (storage.blob_move.to).
	BeforeSwitch = "before-switch"
	// AfterSwitch: storage.blob is the new store (storage.blob_move.from).
	AfterSwitch = "after-switch"
)

// Mover copies blobs from the old store of a move to the new one.
type Mover struct {
	meta     Store
	dual     *blob.Dual
	from, to blob.FullStore
	fromAt   string
	toAt     string
	phase    string
}

// NewMover returns a Mover over bs, which Open returned for storage.
func NewMover(storage *config.Storage, ms Store, bs blob.Store) (*Mover, error) {
	d, ok := bs.(*blob.Dual)
	if !ok {
		return nil, ErrNoMove
	}
	b := storage.Blobs()
	m := &Mover{meta: ms, dual: d, phase: AfterSwitch,
		from: d.Second(), fromAt: b[1].Location(), to: d.First(), toAt: b[0].Location()}
	if storage.BlobMove.To != nil {
		m.phase, m.from, m.fromAt, m.to, m.toAt = BeforeSwitch, m.to, m.toAt, m.from, m.fromAt
	}
	return m, nil
}

// Request asks for one run.
type Request struct {
	// CheckOnly leaves out the copy.
	CheckOnly bool
	// Parallel is how many blobs are copied at once; at least 1.
	Parallel int
	// BytesPerSecond limits what is read from the old store, over all of
	// them; 0 is no limit.
	BytesPerSecond int64
	// Progress, when set, is called every ProgressEvery while blobs are
	// copied.
	Progress      func(Progress)
	ProgressEvery time.Duration
}

// Progress is how far a copy is. The totals are what the new store lacked
// when the copy began.
type Progress struct {
	Blobs, TotalBlobs int64
	Bytes, TotalBytes int64
	Failed            int64
}

// Problem is a blob that could not be copied or found.
type Problem struct {
	Digest blob.Digest `json:"digest"`
	// Problem is meta.BlobMismatch (the old store's copy is damaged),
	// BlobUnreadable, BlobMissing (in neither store) or "not-written".
	Problem string `json:"problem"`
	Detail  string `json:"detail,omitempty"`
	// UsedBy names what the blob belongs to, at most ten; empty when
	// nothing references it.
	UsedBy     []meta.BlobReferrer `json:"used_by"`
	UsedByMore bool                `json:"used_by_more,omitempty"`
}

// notWritten is the Problem of a blob the new store did not take.
const notWritten = "not-written"

// Report is the outcome of a run.
type Report struct {
	Phase string `json:"phase"`
	From  string `json:"from"`
	To    string `json:"to"`
	// Copied and Failed are of this run.
	Copied      int64 `json:"copied"`
	CopiedBytes int64 `json:"copied_bytes"`
	Failed      int64 `json:"failed"`
	// Remaining is what the old store has and the new one does not, after
	// the copy.
	Remaining      int64 `json:"remaining"`
	RemainingBytes int64 `json:"remaining_bytes"`
	// Referenced counts the blobs the database references, and Missing
	// those of them in neither store.
	Referenced int64 `json:"referenced"`
	Missing    int64 `json:"missing"`
	// Problems names blobs behind Failed and Missing, at most maxNamed.
	Problems []Problem `json:"problems"`
	// OtherWriters are the sessions of processes that may write to another
	// store than the new one (AfterSwitch only).
	OtherWriters []string `json:"other_writers,omitempty"`
	// OK is the verdict: BeforeSwitch, that the replicas can be switched;
	// AfterSwitch, that the old store is no longer needed.
	OK      bool   `json:"ok"`
	Verdict string `json:"verdict"`
}

func (r *Report) name(p Problem) {
	if len(r.Problems) < maxNamed {
		r.Problems = append(r.Problems, p)
	}
}

// Run copies, unless req.CheckOnly, and then checks. It never deletes a
// blob, and a run that was interrupted is simply run again: what the new
// store has is not copied twice. The Report is what is known so far when the
// error is not nil.
func (m *Mover) Run(ctx context.Context, req Request) (Report, error) {
	rep := Report{Phase: m.phase, From: m.fromAt, To: m.toAt, Problems: []Problem{}, Verdict: "not finished"}
	ctx, unlock, ok, err := meta.TryLockContext(ctx, m.meta, meta.LockBlobMove)
	if err != nil {
		return rep, fmt.Errorf("taking the lock: %w", err)
	}
	if !ok {
		return rep, ErrBusy
	}
	defer unlock()
	before, err := readMarker(ctx, m.to)
	if err != nil {
		return rep, err
	}
	// First: a process that wrote elsewhere until just now may have left a
	// blob behind any part of what follows.
	if rep.OtherWriters, err = m.otherWriters(ctx); err != nil {
		return rep, err
	}
	if !req.CheckOnly {
		if err := m.copy(ctx, req, &rep); err != nil {
			return rep, err
		}
	}
	if err := m.check(ctx, &rep); err != nil {
		return rep, err
	}
	return rep, m.settle(ctx, before, &rep)
}

// diff calls visit with each blob the old store lists that the new one does
// not list with the same size. The listings are read one after the other, so
// a blob may have been stored or deleted since: see lacks.
func (m *Mover) diff(ctx context.Context, visit func(blob.Info) error) error {
	from, to := blob.NewPager(m.from, blob.Digest{}), blob.NewPager(m.to, blob.Digest{})
	for {
		want, ok, err := from.Peek(ctx)
		if err != nil {
			return fmt.Errorf("listing %s: %w", m.fromAt, err)
		}
		if !ok {
			return nil
		}
		from.Next()
		same, err := pass(ctx, to, want)
		if err != nil {
			return fmt.Errorf("listing %s: %w", m.toAt, err)
		}
		if !same {
			if err := visit(want); err != nil {
				return err
			}
		}
	}
}

// pass moves p past want and reports whether it was there with its size.
func pass(ctx context.Context, p *blob.Pager, want blob.Info) (bool, error) {
	for {
		have, ok, err := p.Peek(ctx)
		if err != nil {
			return false, err
		}
		c := have.Digest.Compare(want.Digest)
		if !ok || c > 0 {
			return false, nil
		}
		p.Next()
		if c == 0 {
			return have.Size == want.Size, nil
		}
	}
}

// lacks reports whether the new store needs the blob want of the old one,
// and whether it has a damaged copy that must be written over.
func (m *Mover) lacks(ctx context.Context, want blob.Info) (lacks, damaged bool, err error) {
	have, err := m.to.Stat(ctx, want.Digest)
	switch {
	case errors.Is(err, blob.ErrNotFound):
		return true, false, nil
	case err != nil:
		return false, false, err
	case have.Size == want.Size:
		return false, false, nil
	}
	// One of the two copies is damaged. Reading the new one tells which.
	rc, _, err := m.to.Get(ctx, want.Digest)
	if err != nil {
		return false, false, err
	}
	defer rc.Close() //nolint:errcheck // Read only.
	switch _, err = io.Copy(io.Discard, rc); {
	case errors.Is(err, blob.ErrDigestMismatch):
		return true, true, nil
	default:
		return false, false, err
	}
}

// copy copies what the new store lacks.
func (m *Mover) copy(ctx context.Context, req Request, rep *Report) error {
	c := &copier{m: m, limit: &throttle{perSecond: req.BytesPerSecond}, rep: rep}
	if err := m.diff(ctx, func(i blob.Info) error {
		c.total.Blobs++
		c.total.Bytes += i.Size
		return nil
	}); err != nil {
		return err
	}
	if req.Progress != nil && req.ProgressEvery > 0 {
		done, stopped := make(chan struct{}), make(chan struct{})
		defer func() { close(done); <-stopped }()
		go func() {
			defer close(stopped)
			t := time.NewTicker(req.ProgressEvery)
			defer t.Stop()
			for {
				select {
				case <-done:
					return
				case <-t.C:
					req.Progress(c.progress())
				}
			}
		}()
	}
	return m.eachDiff(ctx, max(req.Parallel, 1), c.one)
}

// eachDiff is diff with several calls of visit at once.
func (m *Mover) eachDiff(ctx context.Context, workers int, visit func(context.Context, blob.Info) error) error {
	g, gctx := errgroup.WithContext(ctx)
	todo := make(chan blob.Info)
	g.Go(func() error {
		defer close(todo)
		return m.diff(gctx, func(i blob.Info) error {
			select {
			case todo <- i:
				return nil
			case <-gctx.Done():
				return context.Cause(gctx)
			}
		})
	})
	for range workers {
		g.Go(func() error {
			for i := range todo {
				if err := visit(gctx, i); err != nil {
					return err
				}
			}
			return nil
		})
	}
	return g.Wait()
}

// copier is one copy. mu guards rep and failing.
type copier struct {
	m     *Mover
	limit *throttle
	total struct{ Blobs, Bytes int64 }
	// read counts the bytes read, also of blobs in progress.
	read atomic.Int64

	mu  sync.Mutex
	rep *Report
	// failing counts the blobs that failed since one was copied.
	failing int
}

func (c *copier) progress() Progress {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Progress{Blobs: c.rep.Copied, TotalBlobs: c.total.Blobs, Bytes: c.read.Load(), TotalBytes: c.total.Bytes, Failed: c.rep.Failed}
}

// one copies one blob and records the outcome. The error ends the copy.
func (c *copier) one(ctx context.Context, i blob.Info) error {
	var problem string
	var err error
	for attempt := 1; ; attempt++ {
		var copied bool
		copied, problem, err = c.try(ctx, i)
		if err == nil {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.failing = 0
			if copied {
				c.rep.Copied++
				c.rep.CopiedBytes += i.Size
			}
			return nil
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if attempt == attempts || problem == meta.BlobMismatch {
			break
		}
		if err := sleep(ctx, retryDelay); err != nil {
			return context.Cause(ctx)
		}
	}
	p, derr := c.m.describe(ctx, i.Digest, problem, err.Error())
	if derr != nil {
		return derr
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rep.Failed++
	c.rep.name(p)
	if problem == meta.BlobMismatch {
		return nil // The blob's fault.
	}
	if c.failing++; c.failing >= maxFailing {
		return fmt.Errorf("%w: %d blobs in a row could not be copied, the last with: %w", ErrStoreFailing, c.failing, err)
	}
	return nil
}

// try copies one blob. copied is false without an error when the new store
// has it by now, or garbage collection deleted it.
func (c *copier) try(ctx context.Context, i blob.Info) (copied bool, problem string, err error) {
	lacks, damaged, err := c.m.lacks(ctx, i)
	if err != nil {
		return false, notWritten, fmt.Errorf("%s: %w", c.m.toAt, err)
	}
	if !lacks {
		return false, "", nil
	}
	rctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	rc, _, err := c.m.from.Get(rctx, i.Digest)
	if errors.Is(err, blob.ErrNotFound) {
		return false, "", nil
	}
	if err != nil {
		return false, meta.BlobUnreadable, fmt.Errorf("%s: %w", c.m.fromAt, err)
	}
	src := &source{ctx: rctx, cancel: cancel, rc: rc, c: c}
	defer rc.Close() //nolint:errcheck // Read only.
	if damaged {
		rctx = blob.WithRewrite(rctx)
	}
	// Without a pin: the copy adds no reference. A blob that nothing
	// references is garbage in the new store as it was in the old one, and
	// a write that needs a blob collected meanwhile stores it itself.
	// Put hashes what it stores and compares it with the digest.
	_, err = c.m.to.Put(rctx, src, i.Digest)
	switch {
	case err == nil:
		return true, "", nil
	case errors.Is(src.err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrDigestMismatch):
		return false, meta.BlobMismatch, fmt.Errorf("%s: %w", c.m.fromAt, err)
	case src.err != nil:
		return false, meta.BlobUnreadable, fmt.Errorf("%s: %w", c.m.fromAt, src.err)
	default:
		return false, notWritten, fmt.Errorf("%s: %w", c.m.toAt, err)
	}
}

// source reads a blob for a copy: at the limited rate, and not for ever
// from a store that sends nothing.
type source struct {
	ctx    context.Context
	cancel context.CancelCauseFunc
	rc     io.Reader
	c      *copier
	// err is the error reading ended with, other than io.EOF.
	err error
}

func (s *source) Read(p []byte) (int, error) {
	t := time.AfterFunc(stall, func() { s.cancel(errStalled) })
	n, err := s.rc.Read(p)
	t.Stop()
	s.c.read.Add(int64(n))
	if err != nil {
		if errors.Is(context.Cause(s.ctx), errStalled) {
			err = fmt.Errorf("%w for %v", errStalled, stall)
		}
		if !errors.Is(err, io.EOF) {
			s.err = err
		}
		return n, err
	}
	return n, s.c.limit.wait(s.ctx, n)
}

// throttle holds several readers together to an average rate.
type throttle struct {
	perSecond int64
	mu        sync.Mutex
	next      time.Time
}

func (t *throttle) wait(ctx context.Context, n int) error {
	if t.perSecond <= 0 {
		return ctx.Err()
	}
	t.mu.Lock()
	now := time.Now()
	if t.next.Before(now) {
		t.next = now
	}
	t.next = t.next.Add(time.Duration(float64(n) / float64(t.perSecond) * float64(time.Second)))
	d := t.next.Sub(now)
	t.mu.Unlock()
	return sleep(ctx, d)
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (m *Mover) describe(ctx context.Context, d blob.Digest, problem, detail string) (Problem, error) {
	refs, more, err := m.meta.BlobReferrers(ctx, d, maxUsedBy)
	if err != nil {
		return Problem{}, fmt.Errorf("naming what uses %s: %w", d, err)
	}
	if refs == nil {
		refs = []meta.BlobReferrer{}
	}
	return Problem{Digest: d, Problem: problem, Detail: detail, UsedBy: refs, UsedByMore: more}, nil
}

// check counts what the old store has and the new one lacks, and looks for
// every blob the database references.
func (m *Mover) check(ctx context.Context, rep *Report) error {
	var mu sync.Mutex // Guards rep.
	err := m.eachDiff(ctx, checkWorkers, func(ctx context.Context, i blob.Info) error {
		lacks, _, err := m.lacks(ctx, i)
		if err != nil || !lacks {
			return err
		}
		// Garbage collection may have deleted it from both.
		if _, err := m.from.Stat(ctx, i.Digest); errors.Is(err, blob.ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		rep.Remaining++
		rep.RemainingBytes += i.Size
		return nil
	})
	if err != nil {
		return err
	}
	// What was stored or deleted since the listing is looked up.
	have := blob.NewPager(m.dual, blob.Digest{})
	var after blob.Digest
	for {
		refs, err := m.meta.ListReferencedDigests(ctx, after, refPage)
		if err != nil {
			return fmt.Errorf("listing the referenced blobs: %w", err)
		}
		if len(refs) == 0 {
			return nil
		}
		for _, d := range refs {
			rep.Referenced++
			there, err := listed(ctx, have, d)
			if err != nil {
				return err
			}
			if !there {
				if err := m.find(ctx, d, rep); err != nil {
					return err
				}
			}
		}
		after = refs[len(refs)-1]
	}
}

func listed(ctx context.Context, p *blob.Pager, d blob.Digest) (bool, error) {
	for {
		i, ok, err := p.Peek(ctx)
		if err != nil {
			return false, err
		}
		if c := i.Digest.Compare(d); !ok || c > 0 {
			return false, nil
		} else if c == 0 {
			return true, nil
		}
		p.Next()
	}
}

// find looks for a referenced blob the listing did not have. A reference
// commits only while its blob is present (ADR 0038), so one that is
// referenced and then not found is lost, and not a write in progress.
func (m *Mover) find(ctx context.Context, d blob.Digest, rep *Report) error {
	for look := 1; ; look++ {
		ok, err := m.dual.Exists(ctx, d)
		if err != nil || ok {
			return err
		}
		if look == 2 {
			break
		}
		x, err := m.meta.ExplainBlob(ctx, d)
		if err != nil {
			return fmt.Errorf("reading the references of %s: %w", d, err)
		}
		if len(x.References) == 0 {
			return nil
		}
	}
	p, err := m.describe(ctx, d, meta.BlobMissing, "in neither store")
	if err != nil {
		return err
	}
	rep.Missing++
	rep.name(p)
	return nil
}

// otherWriters names the processes that may write to another store than the
// new one. Before the switch every replica does.
func (m *Mover) otherWriters(ctx context.Context) ([]string, error) {
	if m.phase == BeforeSwitch {
		return nil, nil
	}
	ss, err := m.meta.BlobStoreSessions(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range ss {
		if s.Store != meta.BlobStoreID(m.toAt) {
			out = append(out, s.Application)
		}
	}
	return out, nil
}

// settle gives the verdict and, when the old store is no longer needed,
// marks the new one complete, which lets a process start with it alone.
// before is the new store's marker from before the check.
func (m *Mover) settle(ctx context.Context, before marker, rep *Report) error {
	switch {
	case rep.Missing > 0:
		rep.Verdict = "not safe: blobs that the database references are in neither store; restore them, or delete what uses them, and run this again"
	case m.phase == BeforeSwitch && rep.Failed > 0:
		rep.Verdict = "not yet: some blobs could not be copied; see the problems, and run this again"
	case m.phase == BeforeSwitch:
		rep.OK = true
		rep.Verdict = "safe to switch: make " + m.toAt + " storage.blob and " + m.fromAt + " storage.blob_move.from, then copy again"
	case rep.Remaining > 0:
		rep.Verdict = "not yet: the old store has blobs that the new one does not; keep both stores configured and run stowhouse blobs copy"
	case len(rep.OtherWriters) > 0:
		rep.Verdict = "not yet: a process that may write to another store is connected; finish the rollout, or stop it, and run stowhouse blobs copy again"
	default:
		return m.finish(ctx, before, rep)
	}
	return nil
}

func (m *Mover) finish(ctx context.Context, before marker, rep *Report) error {
	now, err := readMarker(ctx, m.to)
	if err != nil {
		return err
	}
	if now.ID != before.ID {
		// Something started that writes to the old store, and may be gone.
		rep.Verdict = "not yet: a process that writes to the old store started meanwhile; run stowhouse blobs copy again"
		return nil
	}
	// Delete runs of garbage collection want the ownership marker (ADR
	// 0038) in the store they find when the old one is gone.
	if _, err := m.to.ReadMarker(ctx); errors.Is(err, blob.ErrNotFound) {
		b, err := m.from.ReadMarker(ctx)
		if err == nil {
			err = m.to.WriteMarker(ctx, b)
		}
		if err != nil && !errors.Is(err, blob.ErrNotFound) {
			return fmt.Errorf("copying the garbage collection marker: %w", err)
		}
	} else if err != nil {
		return err
	}
	now.Other = cmp.Or(now.Other, m.fromAt)
	now.State = complete
	if err := writeMarker(ctx, m.to, now); err != nil {
		return err
	}
	// A process opens its database session before it marks and writes to a
	// store, so one that started since the marker was read shows here.
	others, err := m.otherWriters(ctx)
	if err == nil && len(others) == 0 {
		rep.OK = true
		rep.Verdict = "the old store is no longer needed: remove storage.blob_move from every replica; nothing was deleted from " + m.fromAt
		return nil
	}
	now.State = incomplete
	rep.OtherWriters = others
	rep.Verdict = "not yet: a process that may write to another store started meanwhile; run stowhouse blobs copy again"
	return errors.Join(err, writeMarker(context.WithoutCancel(ctx), m.to, now))
}
