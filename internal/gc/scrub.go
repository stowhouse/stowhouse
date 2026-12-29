package gc

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// The blob integrity scrub (ADR 0080): it reads referenced blobs back and
// compares their content with their digest, on demand (Verify) or in the
// background (RunScrub). It reports what it finds and never writes or
// deletes a blob.

// ErrStoreFailing means that so many blobs in a row could not be read that
// the blob store, not the blobs, is taken to be at fault. Nothing is
// recorded for them.
var ErrStoreFailing = errors.New("gc: the blob store is failing")

// errStalled is why a read that got no byte for scrubStall ended.
var errStalled = errors.New("gc: the blob store sent no data")

const (
	// maxFindings is the most open findings stored. A store that lost
	// everything is counted in full and named up to here.
	maxFindings = 1000
	// maxUsedBy is the most names a report gives for one blob.
	maxUsedBy = 10
	// maxUnreadable is how many blobs in a row may be unreadable before a
	// walk stops with ErrStoreFailing.
	maxUnreadable = 10
	// maxRecheck is the most open findings read again at a time.
	maxRecheck = 100
	// scrubPage is how many digests a walk lists at a time. Listing scans
	// every reference column, so the pages are as large as the store allows.
	scrubPage = 10000
	// scrubBuffer is the size of one read.
	scrubBuffer = 256 << 10
)

// Timings of the scrub; variables for tests.
var (
	// scrubPoll is how often a replica looks whether there is work.
	scrubPoll = time.Minute
	// scrubSaveEvery is how often a running cycle saves its position: what
	// a killed replica makes the next one read again.
	scrubSaveEvery = 30 * time.Second
	// scrubRecheckPoll is how often a running cycle looks for findings to
	// read again, and scrubRecheckAge how long one waits for that, so a
	// repaired blob stops alerting within about a day.
	scrubRecheckPoll = time.Hour
	scrubRecheckAge  = 24 * time.Hour
	// scrubRetryDelay is the pause before a failed blob is read again.
	scrubRetryDelay = time.Second
	// scrubStall ends a read that gets no data for this long.
	scrubStall = 5 * time.Minute
)

// Problem is one referenced blob found damaged, missing or unreadable.
type Problem struct {
	Digest blob.Digest `json:"digest"`
	// Problem is meta.BlobMismatch, BlobMissing or BlobUnreadable.
	Problem string `json:"problem"`
	// Detail is the blob store's error.
	Detail string `json:"detail"`
	// CachedOnly reports that only proxy caches use the blob, so an
	// upstream has it too.
	CachedOnly bool `json:"cached_only"`
	// UsedBy names what the blob belongs to, at most maxUsedBy;
	// UsedByMore reports that there are others.
	UsedBy     []meta.BlobReferrer `json:"used_by"`
	UsedByMore bool                `json:"used_by_more"`
}

// throttle holds a reader to an average rate. The zero value has no limit.
type throttle struct {
	perSecond int64
	next      time.Time
}

// wait accounts for n bytes read and sleeps while that is ahead of the rate.
func (t *throttle) wait(ctx context.Context, n int) error {
	if t.perSecond <= 0 {
		return ctx.Err()
	}
	now := time.Now()
	if t.next.Before(now) {
		t.next = now
	}
	t.next = t.next.Add(time.Duration(float64(n) / float64(t.perSecond) * float64(time.Second)))
	return sleep(ctx, t.next.Sub(now))
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// verdict is what verify found out about one blob.
type verdict struct {
	// problem is one of meta.BlobProblems, or empty for a sound blob.
	problem string
	detail  string
	// unreferenced: the blob failed and nothing references it any more, so
	// garbage collection may have deleted it. It is no problem.
	unreferenced bool
	// cachedOnly is Problem.CachedOnly.
	cachedOnly bool
	bytes      int64
}

// verifier reads blobs back at a limited rate. It is not safe for
// concurrent use.
type verifier struct {
	g     *GC
	limit throttle
	buf   []byte
}

func (g *GC) newVerifier(bytesPerSecond int64) *verifier {
	return &verifier{g: g, limit: throttle{perSecond: bytesPerSecond}, buf: make([]byte, scrubBuffer)}
}

// read streams d through the store's verifying reader and returns how many
// bytes it read. The error is the reader's: blob.ErrDigestMismatch at the
// end of damaged content.
func (v *verifier) read(ctx context.Context, d blob.Digest) (int64, error) {
	rctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	rc, _, err := v.g.blobs.Get(rctx, d)
	if err != nil {
		return 0, err
	}
	defer rc.Close() //nolint:errcheck // Read only.
	stall := time.AfterFunc(scrubStall, func() { cancel(errStalled) })
	defer stall.Stop()
	var total int64
	for {
		stall.Reset(scrubStall)
		n, err := rc.Read(v.buf)
		stall.Stop()
		total += int64(n)
		v.g.metrics.scrubRead(n)
		switch {
		case errors.Is(err, io.EOF):
			return total, nil
		case err != nil && errors.Is(context.Cause(rctx), errStalled):
			return total, fmt.Errorf("%w for %v after %d bytes of %s", errStalled, scrubStall, total, d)
		case err != nil:
			return total, err
		}
		if err := v.limit.wait(ctx, n); err != nil {
			return total, err
		}
	}
}

// problemOf classifies a read's error.
func problemOf(err error) string {
	switch {
	case errors.Is(err, blob.ErrDigestMismatch):
		return meta.BlobMismatch
	case errors.Is(err, blob.ErrNotFound):
		return meta.BlobMissing
	default:
		return meta.BlobUnreadable
	}
}

// verify judges d. A failed read is no verdict yet: garbage collection may
// have deleted the blob since d was listed, a proxy may be storing it anew,
// or the store may have failed for a moment. So a blob is a problem only
// when it was referenced, then failed a second read, and is referenced
// still. A referenced blob is present (ADR 0038), and one whose reference
// is new was stored before the reference committed, so the second read
// comes after the first look at the references, never before it.
//
// The error is not about the blob: ctx ended, or the metadata store failed.
func (v *verifier) verify(ctx context.Context, d blob.Digest) (verdict, error) {
	var out verdict
	for attempt := 1; ; attempt++ {
		n, err := v.read(ctx, d)
		out.bytes += n
		if err == nil {
			return out, nil
		}
		if ctx.Err() != nil {
			return out, context.Cause(ctx)
		}
		x, xerr := v.g.store.ExplainBlob(ctx, d)
		if xerr != nil {
			return out, fmt.Errorf("gc: reading the references of %s: %w", d, xerr)
		}
		if len(x.References) == 0 {
			out.unreferenced = true
			return out, nil
		}
		if attempt == 2 {
			out.problem, out.detail, out.cachedOnly = problemOf(err), err.Error(), cachedOnly(x.References)
			return out, nil
		}
		if err := sleep(ctx, scrubRetryDelay); err != nil {
			return out, context.Cause(ctx)
		}
	}
}

// cachedOnly reports whether every column of refs is a proxy cache's.
func cachedOnly(refs []string) bool {
	for _, r := range refs {
		if r != "documents.digest" && r != "artifacts.digest" {
			return false
		}
	}
	return true
}

// describe names what a damaged blob belongs to.
func (g *GC) describe(ctx context.Context, d blob.Digest, problem, detail string, cached bool) (Problem, error) {
	refs, more, err := g.store.BlobReferrers(ctx, d, maxUsedBy)
	if err != nil {
		return Problem{}, fmt.Errorf("gc: naming what uses %s: %w", d, err)
	}
	if refs == nil {
		refs = []meta.BlobReferrer{}
	}
	return Problem{Digest: d, Problem: problem, Detail: meta.BlobScrubDetail(detail), CachedOnly: cached, UsedBy: refs, UsedByMore: more}, nil
}

// walk verifies digests in order and keeps the count and the findings.
type walk struct {
	v      *verifier
	counts meta.BlobScrubCounts
	// unreferenced counts failed blobs nothing references any more.
	unreferenced int64
	// position is the last digest the walk is done with. Unreadable blobs
	// wait in pending until a later blob shows the store works.
	position blob.Digest
	pending  []pendingBlob
	// open are the digests with an open finding, to close when sound.
	open map[blob.Digest]bool
	// full is set once maxFindings refused a finding.
	full bool
	// report receives each problem. Optional.
	report func(Problem) error
}

type pendingBlob struct {
	d blob.Digest
	v verdict
}

func (g *GC) newWalk(ctx context.Context, v *verifier) (*walk, error) {
	fs, err := g.store.BlobScrubFindings(ctx, time.Time{}, maxFindings)
	if err != nil {
		return nil, fmt.Errorf("gc: reading open findings: %w", err)
	}
	w := &walk{v: v, open: make(map[blob.Digest]bool, len(fs))}
	for _, f := range fs {
		w.open[f.Digest] = true
	}
	return w, nil
}

// check verifies d and settles it, unless it is unreadable: then it waits
// for the next verdict (see walk.pending).
func (w *walk) check(ctx context.Context, d blob.Digest) error {
	r, err := w.v.verify(ctx, d)
	if err != nil {
		return err
	}
	if r.problem == meta.BlobUnreadable {
		w.pending = append(w.pending, pendingBlob{d, r})
		if len(w.pending) >= maxUnreadable {
			return fmt.Errorf("%w: %d blobs in a row are unreadable, the last with: %s", ErrStoreFailing, len(w.pending), r.detail)
		}
		return nil
	}
	if err := w.flush(ctx); err != nil {
		return err
	}
	return w.settle(ctx, d, r)
}

// flush settles the unreadable blobs that wait.
func (w *walk) flush(ctx context.Context) error {
	for len(w.pending) > 0 {
		p := w.pending[0]
		if err := w.settle(ctx, p.d, p.v); err != nil {
			return err
		}
		w.pending = w.pending[1:]
	}
	return nil
}

// settle counts d, opens, updates or closes its finding, and moves on.
func (w *walk) settle(ctx context.Context, d blob.Digest, r verdict) error {
	g := w.v.g
	switch {
	case r.problem != "":
		if err := w.record(ctx, d, r); err != nil {
			return err
		}
	case w.open[d]:
		if err := w.resolve(ctx, d); err != nil {
			return err
		}
	}
	w.counts.Bytes += r.bytes
	switch {
	case r.unreferenced:
		w.unreferenced++
	case r.problem == "" || r.problem == meta.BlobMismatch:
		w.counts.Blobs++
		g.metrics.scrubbed()
	}
	if r.problem != "" {
		w.counts.Add(r.problem)
		g.metrics.scrubProblem(r.problem)
	}
	w.position = d
	return nil
}

func (w *walk) record(ctx context.Context, d blob.Digest, r verdict) error {
	g := w.v.g
	p, err := g.describe(ctx, d, r.problem, r.detail, r.cachedOnly)
	if err != nil {
		return err
	}
	stored, fresh, err := g.store.RecordBlobProblem(ctx, d, r.problem, r.detail, maxFindings)
	if err != nil {
		return fmt.Errorf("gc: recording the problem of %s: %w", d, err)
	}
	switch {
	case !stored && !w.full:
		w.full = true
		g.log.LogAttrs(ctx, slog.LevelError, "gc: scrub: too many damaged blobs to name; the rest are only counted", slog.Int("findings", maxFindings))
	case stored:
		w.open[d] = true
		if fresh {
			g.log.LogAttrs(ctx, slog.LevelError, "gc: scrub: damaged blob", slog.String("digest", d.String()), slog.String("problem", p.Problem),
				slog.String("detail", p.Detail), slog.Any("used_by", p.UsedBy), slog.Bool("used_by_more", p.UsedByMore), slog.Bool("cached_only", p.CachedOnly))
		}
	}
	if w.report != nil {
		return w.report(p)
	}
	return nil
}

func (w *walk) resolve(ctx context.Context, d blob.Digest) error {
	g := w.v.g
	was, err := g.store.ResolveBlobProblem(ctx, d)
	if err != nil {
		return fmt.Errorf("gc: closing the finding of %s: %w", d, err)
	}
	delete(w.open, d)
	if was {
		g.log.LogAttrs(ctx, slog.LevelInfo, "gc: scrub: blob is sound again, or no longer used", slog.String("digest", d.String()))
	}
	return nil
}

// recheck reads the findings not checked for scrubRecheckAge again, so
// that a repair shows without waiting for the next cycle. They are not
// counted as part of the cycle.
func (w *walk) recheck(ctx context.Context) error {
	g := w.v.g
	now, err := g.store.GCClock(ctx)
	if err != nil {
		return fmt.Errorf("gc: reading the database clock: %w", err)
	}
	fs, err := g.store.BlobScrubFindings(ctx, now.Add(-scrubRecheckAge), maxRecheck)
	if err != nil {
		return fmt.Errorf("gc: reading open findings: %w", err)
	}
	for _, f := range fs {
		r, err := w.v.verify(ctx, f.Digest)
		switch {
		case err != nil:
			return err
		case r.problem == "":
			err = w.resolve(ctx, f.Digest)
		case r.problem == meta.BlobUnreadable && f.Problem != r.problem:
			// Not being able to read it now says nothing new.
			_, _, err = g.store.RecordBlobProblem(ctx, f.Digest, f.Problem, f.Detail, maxFindings)
		default:
			err = w.record(ctx, f.Digest, r)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// VerifyRequest asks for one Verify.
type VerifyRequest struct {
	// Digests are the blobs to verify; empty means every referenced one.
	Digests []blob.Digest
	// BytesPerSecond limits the read rate; 0 is no limit.
	BytesPerSecond int64
	// Principal is recorded in the audit log; default "system".
	Principal string
	// Report receives each problem as it is found. Optional.
	Report func(Problem) error
}

// VerifyReport is what Verify did.
type VerifyReport struct {
	meta.BlobScrubCounts
	// Unreferenced counts blobs that failed but that nothing references
	// any more: garbage, no problem.
	Unreferenced int64
}

// Verify is Check that also reads every referenced blob and compares its
// content with its digest. It opens and closes the same findings as the
// background scrub, whose position it leaves alone, and needs no lock: both
// may run at once. Like Check it sets the dangling block or clears the one
// that was there when it began, unless it was given digests; a blob that
// was unreadable leaves an earlier block in place.
func (g *GC) Verify(ctx context.Context, req VerifyRequest) (VerifyReport, error) {
	if g.blobs == nil {
		return VerifyReport{}, ErrUnsupported
	}
	if req.Principal == "" {
		req.Principal = "system"
	}
	var seq int64
	if len(req.Digests) == 0 {
		var err error
		if seq, err = g.danglingSeq(ctx); err != nil {
			return VerifyReport{}, err
		}
	}
	w, err := g.newWalk(ctx, g.newVerifier(req.BytesPerSecond))
	if err != nil {
		return VerifyReport{}, err
	}
	var missing []blob.Digest
	w.report = func(p Problem) error {
		if p.Problem == meta.BlobMissing {
			missing = append(missing, p.Digest)
		}
		if req.Report != nil {
			return req.Report(p)
		}
		return nil
	}
	if len(req.Digests) > 0 {
		for _, d := range req.Digests {
			if err = w.check(ctx, d); err != nil {
				break
			}
		}
	} else {
		err = g.eachReferenced(ctx, blob.Digest{}, scrubPage, func(ds []blob.Digest) error {
			for _, d := range ds {
				if err := w.check(ctx, d); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err == nil {
		err = w.flush(ctx)
	}
	rep := VerifyReport{BlobScrubCounts: w.counts, Unreferenced: w.unreferenced}
	if err == nil && len(req.Digests) == 0 && (len(missing) > 0 || rep.Unreadable == 0) {
		err = g.settleDangling(ctx, missing, seq)
	}
	reason := fmt.Sprintf("verify digests=%d %s", len(req.Digests), countsText(rep.BlobScrubCounts))
	if err != nil {
		reason += " error=" + err.Error()
	}
	g.auditEvent(context.WithoutCancel(ctx), req.Principal, "verify", reason)
	return rep, err
}

func countsText(c meta.BlobScrubCounts) string {
	return fmt.Sprintf("blobs=%d bytes=%d mismatched=%d missing=%d unreadable=%d", c.Blobs, c.Bytes, c.Mismatched, c.Missing, c.Unreadable)
}

// RunScrub scrubs in the background until ctx ends, when gc.scrub.enabled
// is set. Every replica runs it; the lock lets one scrub at a time, and
// each reports the shared findings in its metrics.
func (g *GC) RunScrub(ctx context.Context) {
	if !g.cfg.Scrub.Enabled || g.blobs == nil {
		return
	}
	g.every(ctx, scrubPoll, func(ctx context.Context) {
		err := g.scrubPass(ctx)
		if err != nil && ctx.Err() == nil {
			g.metrics.scrubFailed()
			g.log.LogAttrs(ctx, slog.LevelError, "gc: scrub stopped; it goes on from its position", slog.String("error", err.Error()))
		}
		if err := g.scrubGauges(ctx); err != nil && ctx.Err() == nil {
			g.log.LogAttrs(ctx, slog.LevelWarn, "gc: scrub: reading the state for metrics", slog.String("error", err.Error()))
		}
	})
}

// ScrubNow runs a scrub cycle to its end, at the configured rate, without
// waiting for the next one to be due; a cycle that was stopped is carried on
// instead. It does nothing while another replica holds the lock.
func (g *GC) ScrubNow(ctx context.Context) error {
	if g.blobs == nil {
		return ErrUnsupported
	}
	err := g.scrub(ctx, true)
	if err != nil && ctx.Err() == nil {
		g.metrics.scrubFailed()
	}
	return err
}

// scrubPass rechecks old findings and then runs the current cycle to its
// end, or starts one that is due. It does nothing while another replica
// holds the lock.
func (g *GC) scrubPass(ctx context.Context) error { return g.scrub(ctx, false) }

// scrub is scrubPass, with now set for a cycle that is not due too.
func (g *GC) scrub(runCtx context.Context, now bool) (err error) {
	start := time.Now()
	ctx, unlock, ok, err := meta.TryLockContext(runCtx, g.store, meta.LockBlobScrub)
	if err != nil {
		return fmt.Errorf("gc: taking the scrub lock: %w", err)
	}
	if !ok {
		return nil
	}
	defer unlock()
	w, err := g.newWalk(ctx, g.newVerifier(g.cfg.Scrub.BytesPerSecond))
	if err != nil {
		return err
	}
	if err := w.recheck(ctx); err != nil {
		return err
	}
	st, err := g.store.BlobScrubState(ctx)
	if err != nil {
		return fmt.Errorf("gc: reading the scrub state: %w", err)
	}
	clock, err := g.store.GCClock(ctx)
	if err != nil {
		return fmt.Errorf("gc: reading the database clock: %w", err)
	}
	if st.StartedAt.IsZero() {
		if !now && !st.LastStartedAt.IsZero() && clock.Sub(st.LastStartedAt) < g.cfg.Scrub.Interval.Std() {
			return nil
		}
		st.StartedAt, st.Position, st.Counts = clock, blob.Digest{}, meta.BlobScrubCounts{}
		if err := g.saveScrub(ctx, st); err != nil {
			return err
		}
	}
	defer func() { g.jobs.Done(runCtx, jobs.BlobScrub, start, err) }()
	g.log.LogAttrs(ctx, slog.LevelInfo, "gc: scrub running", slog.Time("cycle_started", st.StartedAt),
		slog.Float64("progress", scrubProgress(st)), slog.Int64("bytes_per_second", g.cfg.Scrub.BytesPerSecond))
	w.position, w.counts = st.Position, st.Counts
	err = g.scrubCycle(ctx, w, &st)
	st.Position, st.Counts = w.position, w.counts
	if err != nil {
		// Keep what was done, unless another replica may be scrubbing now.
		if !errors.Is(context.Cause(ctx), meta.ErrLockLost) {
			sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			err = errors.Join(err, g.saveScrub(sctx, st))
		}
		return err
	}
	return g.finishScrub(ctx, st)
}

// scrubCycle walks from w's position to the last referenced digest.
func (g *GC) scrubCycle(ctx context.Context, w *walk, st *meta.BlobScrubState) error {
	saved, rechecked := time.Now(), time.Now()
	err := g.eachReferenced(ctx, w.position, scrubPage, func(ds []blob.Digest) error {
		for _, d := range ds {
			if err := w.check(ctx, d); err != nil {
				return err
			}
			if time.Since(saved) < scrubSaveEvery {
				continue
			}
			st.Position, st.Counts = w.position, w.counts
			if err := g.saveScrub(ctx, *st); err != nil {
				return err
			}
			if err := g.scrubGauges(ctx); err != nil {
				return err
			}
			if time.Since(rechecked) >= scrubRecheckPoll {
				if err := w.recheck(ctx); err != nil {
					return err
				}
				rechecked = time.Now()
			}
			saved = time.Now()
		}
		return nil
	})
	if err != nil {
		return err
	}
	return w.flush(ctx)
}

func (g *GC) saveScrub(ctx context.Context, st meta.BlobScrubState) error {
	if err := g.store.SaveBlobScrubState(ctx, st); err != nil {
		return fmt.Errorf("gc: saving the scrub state: %w", err)
	}
	return nil
}

// finishScrub records that the cycle reached the end.
func (g *GC) finishScrub(ctx context.Context, st meta.BlobScrubState) error {
	now, err := g.store.GCClock(ctx)
	if err != nil {
		return fmt.Errorf("gc: reading the database clock: %w", err)
	}
	done := meta.BlobScrubState{LastStartedAt: st.StartedAt, LastCompletedAt: now, Last: st.Counts}
	if err := g.saveScrub(ctx, done); err != nil {
		return err
	}
	took := now.Sub(st.StartedAt)
	level := slog.LevelInfo
	if st.Counts.Problems() > 0 {
		level = slog.LevelError
	}
	g.log.LogAttrs(ctx, level, "gc: scrub cycle finished", slog.Duration("took", took), slog.Int64("blobs", st.Counts.Blobs),
		slog.Int64("bytes", st.Counts.Bytes), slog.Int64("mismatched", st.Counts.Mismatched), slog.Int64("missing", st.Counts.Missing),
		slog.Int64("unreadable", st.Counts.Unreadable))
	if interval := g.cfg.Scrub.Interval.Std(); took > interval {
		g.log.LogAttrs(ctx, slog.LevelWarn, "gc: scrub: a cycle takes longer than gc.scrub.interval; raise gc.scrub.bytes_per_second to keep to it",
			slog.Duration("took", took), slog.Duration("interval", interval))
	}
	g.auditEvent(ctx, "system", "scrub", fmt.Sprintf("cycle finished after %v: %s", took.Round(time.Second), countsText(st.Counts)))
	return nil
}

// scrubGauges sets the gauges from the shared state, so that every replica
// reports the same.
func (g *GC) scrubGauges(ctx context.Context) error {
	st, err := g.store.BlobScrubState(ctx)
	if err != nil {
		return err
	}
	fs, err := g.store.BlobScrubFindings(ctx, time.Time{}, maxFindings)
	if err != nil {
		return err
	}
	g.metrics.scrubState(st, fs)
	return nil
}

// scrubProgress is the share of the digest space the running cycle has
// passed, 0 when none runs. Digests are spread evenly, so it is about the
// share of the blobs.
func scrubProgress(st meta.BlobScrubState) float64 {
	return float64(binary.BigEndian.Uint64(st.Position[:8])) / math.MaxUint64
}

// ScrubStatus is where the background scrub stands and what is damaged.
type ScrubStatus struct {
	// Enabled is gc.scrub.enabled.
	Enabled bool `json:"enabled"`
	// Running is the cycle in progress, nil when none is.
	Running *ScrubCycle `json:"running"`
	// Last is the last cycle that reached the end, nil when none did.
	Last *ScrubCycle `json:"last"`
	// Findings are the open problems, the longest unchecked first.
	Findings []ScrubFinding `json:"findings"`
}

// ScrubCycle is one pass over every referenced blob.
type ScrubCycle struct {
	StartedAt   time.Time  `json:"started_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	// Progress is about the share of the blobs done, from 0 to 1.
	Progress float64 `json:"progress"`
	meta.BlobScrubCounts
}

// ScrubFinding is an open problem.
type ScrubFinding struct {
	Problem
	FoundAt   time.Time `json:"found_at"`
	CheckedAt time.Time `json:"checked_at"`
}

// ScrubStatus reports the background scrub's state and the open findings.
func (g *GC) ScrubStatus(ctx context.Context) (ScrubStatus, error) {
	st, err := g.store.BlobScrubState(ctx)
	if err != nil {
		return ScrubStatus{}, fmt.Errorf("gc: reading the scrub state: %w", err)
	}
	out := ScrubStatus{Enabled: g.cfg.Scrub.Enabled, Findings: []ScrubFinding{}}
	if !st.StartedAt.IsZero() {
		out.Running = &ScrubCycle{StartedAt: st.StartedAt, Progress: scrubProgress(st), BlobScrubCounts: st.Counts}
	}
	if !st.LastCompletedAt.IsZero() {
		out.Last = &ScrubCycle{StartedAt: st.LastStartedAt, CompletedAt: &st.LastCompletedAt, Progress: 1, BlobScrubCounts: st.Last}
	}
	fs, err := g.store.BlobScrubFindings(ctx, time.Time{}, maxFindings)
	if err != nil {
		return ScrubStatus{}, fmt.Errorf("gc: reading open findings: %w", err)
	}
	for _, f := range fs {
		x, err := g.store.ExplainBlob(ctx, f.Digest)
		if err != nil {
			return ScrubStatus{}, fmt.Errorf("gc: reading the references of %s: %w", f.Digest, err)
		}
		p, err := g.describe(ctx, f.Digest, f.Problem, f.Detail, len(x.References) > 0 && cachedOnly(x.References))
		if err != nil {
			return ScrubStatus{}, err
		}
		out.Findings = append(out.Findings, ScrubFinding{Problem: p, FoundAt: f.FoundAt, CheckedAt: f.CheckedAt})
	}
	return out, nil
}
