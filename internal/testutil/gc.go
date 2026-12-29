package testutil

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"

	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// gcMem is the in-memory half of blob GC (meta.BlobGC) of MemStore, with
// the semantics meta's GC conformance suite checks on Postgres. One mutex,
// mu, stands for every digest's GC lock: TP, the guard with its write, M,
// A and B each run under it, so each is atomic with respect to the others
// as the Postgres transactions are. It is always taken before the mutex of
// any table, never while one is held.
type gcMem struct {
	mu         sync.Mutex
	now        func() time.Time
	nextPin    blob.PinID
	pins       map[blob.PinID]memPin
	candidates map[blob.Digest]meta.GCCandidate
	runs       []meta.GCRun
	deleted    []memDeleted
	takeovers  []memTakeover
	state      meta.GCState
	schema     [2]int
	untagged   []string
	blobStores []meta.BlobStoreSession
	// deleteHook, when set, runs inside DecideBlobDelete after the lock
	// and before the decision: tests interleave writers there.
	deleteHook func(d blob.Digest)
	// older and olderUntil are what OlderTransactions reports; pinWait is
	// the PinWaitObserver hook.
	older      int
	olderUntil time.Time
	pinWait    func()
	// scrub is the blob scrub's state (scrub.go).
	scrub scrubMem
}

type memPin struct {
	digest  blob.Digest
	expires time.Time
	owner   string
}

type memDeleted struct {
	runID     int64
	digest    blob.Digest
	size      int64
	state     string
	attempted time.Time
}

type memTakeover struct {
	digest blob.Digest
	taken  time.Time
}

func newGCMem() gcMem {
	var id [16]byte
	_, _ = rand.Read(id[:])
	return gcMem{
		now:        time.Now,
		pins:       map[blob.PinID]memPin{},
		candidates: map[blob.Digest]meta.GCCandidate{},
		state: meta.GCState{InstallID: hex.EncodeToString(id[:]), SystemIdentifier: "memstore",
			DatabaseOID: "0", Schema: "memory"},
		schema: [2]int{1, 1},
	}
}

// SetGCClock replaces the clock the GC methods use (clock_timestamp() in
// Postgres), for tests that move time.
func (s *MemStore) SetGCClock(now func() time.Time) {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	s.gc.now = now
}

// SetGCIdentity sets the database identity GCState reports, for tests of
// the ownership marker.
func (s *MemStore) SetGCIdentity(systemID, databaseOID, schema string) {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	s.gc.state.SystemIdentifier, s.gc.state.DatabaseOID, s.gc.state.Schema = systemID, databaseOID, schema
}

// SetGCSchemaVersion sets what GCSchemaVersion reports.
func (s *MemStore) SetGCSchemaVersion(current, latest int) {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	s.gc.schema = [2]int{current, latest}
}

// SetUntaggedSessions sets what UntaggedSessions reports.
func (s *MemStore) SetUntaggedSessions(names ...string) {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	s.gc.untagged = slices.Clone(names)
}

// SetGCDeleteHook sets a function DecideBlobDelete calls with the digest
// after taking the GC lock and before deciding.
func (s *MemStore) SetGCDeleteHook(f func(d blob.Digest)) {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	s.gc.deleteHook = f
}

// refExists reports whether any table references d. MemStore knows its
// documents and artifacts; Store adds its own tables through refsHook.
func (s *MemStore) refExists(d blob.Digest) bool {
	for _, x := range s.referenced() {
		if x == d {
			return true
		}
	}
	return false
}

// referenced lists every digest a table references, with repeats.
func (s *MemStore) referenced() []blob.Digest {
	s.mu.Lock()
	var out []blob.Digest
	for _, doc := range s.docs {
		if !doc.Digest.IsZero() {
			out = append(out, doc.Digest)
		}
	}
	for _, a := range s.arts {
		out = append(out, a.Digest)
	}
	hook := s.refsHook
	s.mu.Unlock()
	if hook != nil {
		out = append(out, hook()...)
	}
	return out
}

// referencedBy names the tables ("table.column") referencing d.
func (s *MemStore) referencedBy(d blob.Digest) []string {
	s.mu.Lock()
	var out []string
	for _, doc := range s.docs {
		if doc.Digest == d {
			out = append(out, "documents.digest")
			break
		}
	}
	for _, a := range s.arts {
		if a.Digest == d {
			out = append(out, "artifacts.digest")
			break
		}
	}
	hook := s.refsByHook
	s.mu.Unlock()
	if hook != nil {
		out = append(out, hook(d)...)
	}
	return out
}

// guardRefs runs the guard for refs and returns with the GC lock held for
// the caller's write; release unlocks it. A zero digest is skipped.
func (s *MemStore) guardRefs(refs ...meta.BlobRef) (release func(), err error) {
	g := &s.gc
	g.mu.Lock()
	now := g.now()
	for _, r := range refs {
		if r.Digest.IsZero() {
			continue
		}
		if c, ok := g.candidates[r.Digest]; ok && c.State == meta.GCDeleting {
			g.mu.Unlock()
			return nil, fmt.Errorf("%w: %s is being deleted", meta.ErrBlobUnpinned, r.Digest)
		}
		if r.Pin != 0 {
			p, ok := g.pins[r.Pin]
			if !ok || p.digest != r.Digest || !p.expires.After(now) {
				g.mu.Unlock()
				return nil, fmt.Errorf("%w: %s: pin %d is not this blob's live pin", meta.ErrBlobUnpinned, r.Digest, r.Pin)
			}
		} else if !s.refExists(r.Digest) {
			g.mu.Unlock()
			return nil, fmt.Errorf("%w: %s: nothing references it and no pin was given", meta.ErrBlobUnpinned, r.Digest)
		}
	}
	for _, r := range refs {
		if c, ok := g.candidates[r.Digest]; ok && c.State == meta.GCMarked {
			delete(g.candidates, r.Digest)
		}
	}
	return g.mu.Unlock, nil
}

// PinBlobs implements meta.BlobGC: the in-memory store pins each digest
// in turn, every pin atomic on its own.
func (s *MemStore) PinBlobs(ctx context.Context, ds []blob.Digest, ttl time.Duration) ([]blob.PinID, []bool, error) {
	if len(ds) > meta.MaxPinBatch {
		return nil, nil, fmt.Errorf("gc: pin %d digests: %w", len(ds), meta.ErrInvalid)
	}
	seen := make(map[blob.Digest]bool, len(ds))
	for _, d := range ds {
		if seen[d] {
			return nil, nil, fmt.Errorf("gc: pin %s: listed twice: %w", d, meta.ErrInvalid)
		}
		seen[d] = true
	}
	pins := make([]blob.PinID, len(ds))
	force := make([]bool, len(ds))
	for i, d := range ds {
		var err error
		if pins[i], force[i], err = s.PinBlob(ctx, d, ttl); err != nil {
			return nil, nil, err
		}
	}
	return pins, force, nil
}

// PinBlob implements meta.BlobGC (TP).
func (s *MemStore) PinBlob(ctx context.Context, d blob.Digest, ttl time.Duration) (blob.PinID, bool, error) {
	owner := meta.PinOwner(ctx)
	if d.IsZero() || ttl <= 0 || len(owner) > meta.MaxPinOwner {
		return 0, false, fmt.Errorf("gc: pin %s for %s by %.32q: %w", d, ttl, owner, meta.ErrInvalid)
	}
	g := &s.gc
	wait := time.Millisecond
	waited := false
	for {
		g.mu.Lock()
		now := g.now()
		c, ok := g.candidates[d]
		if ok && c.State == meta.GCDeleting && c.Deadline.After(now) {
			hook := g.pinWait
			g.mu.Unlock()
			if !waited && hook != nil {
				hook()
			}
			waited = true
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return 0, false, fmt.Errorf("gc: pin %s: waiting for its deletion to finish: %w", d, context.Cause(ctx))
			case <-t.C:
			}
			wait = min(2*wait, 50*time.Millisecond)
			continue
		}
		var force bool
		switch {
		case ok && c.State == meta.GCDeleting:
			delete(g.candidates, d)
			g.takeovers = append(g.takeovers, memTakeover{digest: d, taken: now})
			force = true
		default:
			delete(g.candidates, d)
			force = slices.ContainsFunc(g.deleted, func(x memDeleted) bool { return x.digest == d })
		}
		g.nextPin++
		g.pins[g.nextPin] = memPin{digest: d, expires: now.Add(ttl), owner: owner}
		id := g.nextPin
		g.mu.Unlock()
		return id, force, nil
	}
}

// GCClock implements meta.BlobGC.
func (s *MemStore) GCClock(context.Context) (time.Time, error) {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	return dbTime(s.gc.now()), nil
}

func (g *gcMem) livePin(d blob.Digest, now time.Time) bool {
	for _, p := range g.pins {
		if p.digest == d && p.expires.After(now) {
			return true
		}
	}
	return false
}

// MarkBlobs implements meta.BlobGC (M).
func (s *MemStore) MarkBlobs(_ context.Context, marks []meta.GCMark) (int, error) {
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	now := dbTime(g.now())
	n := 0
	for _, m := range marks {
		if m.Digest.IsZero() || m.Size < 0 {
			return n, fmt.Errorf("gc: mark %s: %w", m.Digest, meta.ErrInvalid)
		}
		if _, ok := g.candidates[m.Digest]; ok || s.refExists(m.Digest) || g.livePin(m.Digest, now) {
			continue
		}
		g.candidates[m.Digest] = meta.GCCandidate{Digest: m.Digest, Size: m.Size, MTime: dbTime(m.MTime),
			MarkedAt: now, State: meta.GCMarked}
		n++
	}
	return n, nil
}

// eligibleAt reports whether c was eligible as of asOf, as
// EligibleBlobCandidates selects.
func eligibleAt(c meta.GCCandidate, sweepDelay time.Duration, asOf time.Time) bool {
	if c.State == meta.GCDeleting {
		return c.Deadline.Before(asOf)
	}
	return !c.MarkedAt.After(asOf.Add(-sweepDelay))
}

func (g *gcMem) eligible(c meta.GCCandidate, sweepDelay time.Duration, now time.Time) bool {
	if c.State == meta.GCDeleting {
		return c.Deadline.Before(now)
	}
	return !c.MarkedAt.After(now.Add(-sweepDelay))
}

// EligibleBlobCandidates implements meta.BlobGC.
func (s *MemStore) EligibleBlobCandidates(_ context.Context, asOf time.Time, sweepDelay time.Duration, after blob.Digest, limit int) ([]meta.GCCandidate, error) {
	if limit < 1 || limit > 10000 {
		return nil, fmt.Errorf("gc: limit %d: %w", limit, meta.ErrInvalid)
	}
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []meta.GCCandidate
	for _, c := range g.candidates {
		if bytes.Compare(c.Digest[:], after[:]) > 0 && eligibleAt(c, sweepDelay, asOf) {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b meta.GCCandidate) int { return bytes.Compare(a.Digest[:], b.Digest[:]) })
	return out[:min(len(out), limit)], nil
}

// CountEligibleBlobCandidates implements meta.BlobGC.
func (s *MemStore) CountEligibleBlobCandidates(_ context.Context, asOf time.Time, sweepDelay time.Duration) (int64, int64, error) {
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	var n, b int64
	for _, c := range g.candidates {
		if eligibleAt(c, sweepDelay, asOf) {
			n++
			b += c.Size
		}
	}
	return n, b, nil
}

// ClearMarkedCandidates implements meta.BlobGC.
func (s *MemStore) ClearMarkedCandidates(context.Context) (int64, error) {
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	var n int64
	for d, c := range g.candidates {
		if c.State == meta.GCMarked {
			delete(g.candidates, d)
			n++
		}
	}
	return n, nil
}

// OlderTransactions implements meta.BlobGC: the count set by
// SetOlderTransactions, until before passes the time it was set to clear
// (the database clock), then zero.
func (s *MemStore) OlderTransactions(_ context.Context, before time.Time) (int, error) {
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.olderUntil.IsZero() || before.After(g.olderUntil) {
		return 0, nil
	}
	return g.older, nil
}

// SetOlderTransactions makes OlderTransactions report n transactions that
// began before until (a database time): a caller asking about a later
// time sees none.
func (s *MemStore) SetOlderTransactions(n int, until time.Time) {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	s.gc.older, s.gc.olderUntil = n, until
}

// SetPinWaitHook implements meta.PinWaitObserver.
func (s *MemStore) SetPinWaitHook(f func()) {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	s.gc.pinWait = f
}

// sameCandidate reports whether stored is c as the caller read it.
func sameCandidate(stored, c meta.GCCandidate) bool {
	if stored.State != c.State {
		return false
	}
	if c.State == meta.GCDeleting {
		return stored.Deadline.Equal(dbTime(c.Deadline))
	}
	return stored.MarkedAt.Equal(dbTime(c.MarkedAt))
}

// DecideBlobDelete implements meta.BlobGC (A).
func (s *MemStore) DecideBlobDelete(_ context.Context, c meta.GCCandidate, runID int64, sweepDelay, fence time.Duration) (meta.GCDecision, error) {
	if c.Digest.IsZero() || (c.State != meta.GCMarked && c.State != meta.GCDeleting) || fence <= 0 || runID <= 0 {
		return meta.GCDecision{}, fmt.Errorf("gc: decide %s: %w", c.Digest, meta.ErrInvalid)
	}
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.deleteHook != nil {
		g.deleteHook(c.Digest)
	}
	now := g.now()
	stored, ok := g.candidates[c.Digest]
	if !ok || !sameCandidate(stored, c) {
		return meta.GCDecision{Reason: meta.GCSkipChanged}, nil
	}
	eligible := g.eligible(stored, sweepDelay, now)
	referenced, pinned := s.refExists(c.Digest), g.livePin(c.Digest, now)
	switch {
	case referenced || pinned:
		if stored.State == meta.GCDeleting && !eligible {
			return meta.GCDecision{Reason: meta.GCSkipDeadline}, nil
		}
		delete(g.candidates, c.Digest)
		if referenced {
			return meta.GCDecision{Reason: meta.GCSkipReferenced}, nil
		}
		return meta.GCDecision{Reason: meta.GCSkipPinned}, nil
	case !eligible && stored.State == meta.GCDeleting:
		return meta.GCDecision{Reason: meta.GCSkipDeadline}, nil
	case !eligible:
		return meta.GCDecision{Reason: meta.GCSkipNotYet}, nil
	}
	if !slices.ContainsFunc(g.deleted, func(x memDeleted) bool { return x.runID == runID && x.digest == c.Digest }) {
		g.deleted = append(g.deleted, memDeleted{runID: runID, digest: c.Digest, size: stored.Size, state: "attempted", attempted: now})
	}
	stored.State, stored.RunID, stored.Deadline = meta.GCDeleting, runID, dbTime(now.Add(fence))
	g.candidates[c.Digest] = stored
	return meta.GCDecision{Proceed: true, Deadline: stored.Deadline}, nil
}

// FinishBlobDelete implements meta.BlobGC (B).
func (s *MemStore) FinishBlobDelete(_ context.Context, runID int64, d blob.Digest, deadline time.Time) error {
	if d.IsZero() {
		return fmt.Errorf("gc: finish: %w", meta.ErrInvalid)
	}
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, x := range g.deleted {
		if x.runID == runID && x.digest == d {
			g.deleted[i].state = "done"
		}
	}
	if c, ok := g.candidates[d]; ok && c.State == meta.GCDeleting && c.RunID == runID && c.Deadline.Equal(dbTime(deadline)) {
		delete(g.candidates, d)
	}
	return nil
}

// DropMarkedCandidate implements meta.BlobGC.
func (s *MemStore) DropMarkedCandidate(_ context.Context, c meta.GCCandidate) error {
	if c.Digest.IsZero() {
		return fmt.Errorf("gc: drop: %w", meta.ErrInvalid)
	}
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	if stored, ok := g.candidates[c.Digest]; ok && stored.State == meta.GCMarked && stored.MarkedAt.Equal(dbTime(c.MarkedAt)) {
		delete(g.candidates, c.Digest)
	}
	return nil
}

// PurgeExpiredPins implements meta.BlobGC.
func (s *MemStore) PurgeExpiredPins(context.Context) (int64, error) {
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	var n int64
	for id, p := range g.pins {
		if !p.expires.After(now) {
			delete(g.pins, id)
			n++
		}
	}
	return n, nil
}

// ReleasePins implements meta.BlobGC.
func (s *MemStore) ReleasePins(_ context.Context, owner string) (int64, error) {
	if owner == "" || len(owner) > meta.MaxPinOwner {
		return 0, fmt.Errorf("gc: release the pins of %.32q: %w", owner, meta.ErrInvalid)
	}
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	var n int64
	for id, p := range g.pins {
		if p.owner == owner {
			delete(g.pins, id)
			n++
		}
	}
	return n, nil
}

// LivePinCount implements meta.BlobGC.
func (s *MemStore) LivePinCount(context.Context) (int64, error) {
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	var n int64
	for _, p := range g.pins {
		if p.expires.After(now) {
			n++
		}
	}
	return n, nil
}

// GCState implements meta.BlobGC.
func (s *MemStore) GCState(context.Context) (meta.GCState, error) {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	return s.gc.state, nil
}

// BumpGCEpoch implements meta.BlobGC.
func (s *MemStore) BumpGCEpoch(context.Context) (int64, error) {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	s.gc.state.Epoch++
	return s.gc.state.Epoch, nil
}

// SetGCMarkerWritten implements meta.BlobGC.
func (s *MemStore) SetGCMarkerWritten(_ context.Context, written bool) error {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	s.gc.state.MarkerWritten = written
	return nil
}

// SetGCEnforce implements meta.BlobGC.
func (s *MemStore) SetGCEnforce(_ context.Context, on bool) error {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	s.gc.state.Enforce = on
	return nil
}

// SetGCDangling implements meta.BlobGC.
func (s *MemStore) SetGCDangling(_ context.Context, reason string) error {
	if reason == "" {
		return fmt.Errorf("gc: dangling reason is empty: %w", meta.ErrInvalid)
	}
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	s.gc.state.Dangling = reason
	s.gc.state.DanglingSeq++
	return nil
}

// ClearGCDangling implements meta.BlobGC.
func (s *MemStore) ClearGCDangling(_ context.Context, seq int64) (bool, error) {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	if s.gc.state.Dangling == "" || s.gc.state.DanglingSeq != seq {
		return false, nil
	}
	s.gc.state.Dangling = ""
	return true, nil
}

// GCSchemaVersion implements meta.BlobGC.
func (s *MemStore) GCSchemaVersion(context.Context) (int, int, error) {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	return s.gc.schema[0], s.gc.schema[1], nil
}

// SetBlobStoreSessions sets what BlobStoreSessions reports.
func (s *MemStore) SetBlobStoreSessions(x ...meta.BlobStoreSession) {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	s.gc.blobStores = slices.Clone(x)
}

// BlobStoreSessions implements meta.BlobStoreSessions.
func (s *MemStore) BlobStoreSessions(context.Context) ([]meta.BlobStoreSession, error) {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	return slices.Clone(s.gc.blobStores), nil
}

// UntaggedSessions implements meta.BlobGC.
func (s *MemStore) UntaggedSessions(context.Context) ([]string, error) {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	return slices.Clone(s.gc.untagged), nil
}

// StartGCRun implements meta.BlobGC.
func (s *MemStore) StartGCRun(_ context.Context, r meta.GCRun) (int64, error) {
	if r.Mode != meta.GCModeDryRun && r.Mode != meta.GCModeDelete {
		return 0, fmt.Errorf("gc run: mode %q: %w", r.Mode, meta.ErrInvalid)
	}
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	r.ID = int64(len(g.runs) + 1)
	r.StartedAt = dbTime(g.now())
	r.FinishedAt = time.Time{}
	r.Skipped = maps.Clone(r.Skipped)
	g.runs = append(g.runs, r)
	return r.ID, nil
}

// FinishGCRun implements meta.BlobGC.
func (s *MemStore) FinishGCRun(_ context.Context, r meta.GCRun) error {
	if r.Mode != meta.GCModeDryRun && r.Mode != meta.GCModeDelete {
		return fmt.Errorf("gc run: mode %q: %w", r.Mode, meta.ErrInvalid)
	}
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	if r.ID < 1 || r.ID > int64(len(g.runs)) {
		return fmt.Errorf("gc run %d: %w", r.ID, meta.ErrNotFound)
	}
	prev := g.runs[r.ID-1]
	r.StartedAt, r.Trigger, r.Principal = prev.StartedAt, prev.Trigger, prev.Principal
	r.FinishedAt = dbTime(g.now())
	if r.Skipped == nil {
		r.Skipped = map[string]int64{}
	}
	r.Skipped = maps.Clone(r.Skipped)
	g.runs[r.ID-1] = r
	return nil
}

// ListGCRuns implements meta.BlobGC.
func (s *MemStore) ListGCRuns(_ context.Context, limit int) ([]meta.GCRun, error) {
	if limit < 1 || limit > 10000 {
		return nil, fmt.Errorf("gc: limit %d: %w", limit, meta.ErrInvalid)
	}
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	out := slices.Clone(g.runs)
	slices.Reverse(out)
	out = out[:min(len(out), limit)]
	for i := range out {
		out[i].Skipped = maps.Clone(out[i].Skipped)
	}
	return out, nil
}

// GetGCRun implements meta.BlobGC.
func (s *MemStore) GetGCRun(_ context.Context, id int64) (meta.GCRun, error) {
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	if id < 1 || id > int64(len(g.runs)) {
		return meta.GCRun{}, fmt.Errorf("gc run %d: %w", id, meta.ErrNotFound)
	}
	r := g.runs[id-1]
	r.Skipped = maps.Clone(r.Skipped)
	return r, nil
}

// GCDeletedSince implements meta.BlobGC.
func (s *MemStore) GCDeletedSince(_ context.Context, since time.Time) (int64, int64, error) {
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	var n, b int64
	for _, x := range g.deleted {
		if !x.attempted.Before(since) {
			n++
			b += x.size
		}
	}
	return n, b, nil
}

// GCRecheckDigests implements meta.BlobGC.
func (s *MemStore) GCRecheckDigests(_ context.Context, since time.Time) ([]blob.Digest, error) {
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	set := map[blob.Digest]bool{}
	for _, x := range g.deleted {
		if !x.attempted.Before(since) {
			set[x.digest] = true
		}
	}
	for _, x := range g.takeovers {
		if !x.taken.Before(since) {
			set[x.digest] = true
		}
	}
	var out []blob.Digest
	for d := range set {
		if s.refExists(d) {
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b blob.Digest) int { return bytes.Compare(a[:], b[:]) })
	return out, nil
}

// PurgeGCHistory implements meta.BlobGC.
func (s *MemStore) PurgeGCHistory(_ context.Context, before time.Time) error {
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	g.deleted = slices.DeleteFunc(g.deleted, func(x memDeleted) bool { return x.attempted.Before(before) && x.state == "done" })
	g.takeovers = slices.DeleteFunc(g.takeovers, func(x memTakeover) bool { return x.taken.Before(before) })
	return nil
}

// ExplainBlob implements meta.BlobGC.
func (s *MemStore) ExplainBlob(_ context.Context, d blob.Digest) (meta.GCExplanation, error) {
	if d.IsZero() {
		return meta.GCExplanation{}, fmt.Errorf("gc: explain: %w", meta.ErrInvalid)
	}
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	e := meta.GCExplanation{Digest: d, References: s.referencedBy(d)}
	if e.References == nil {
		e.References = []string{}
	}
	now := g.now()
	for _, p := range g.pins {
		if p.digest == d {
			e.Pins++
			if p.expires.After(now) {
				e.LivePins++
			}
		}
	}
	if c, ok := g.candidates[d]; ok {
		e.Candidate = &c
	}
	for _, x := range g.deleted {
		if x.digest == d {
			e.Deleted++
		}
	}
	for _, x := range g.takeovers {
		if x.digest == d {
			e.Takeovers++
		}
	}
	return e, nil
}

// ListReferencedDigests implements meta.BlobGC.
func (s *MemStore) ListReferencedDigests(_ context.Context, after blob.Digest, limit int) ([]blob.Digest, error) {
	if limit < 1 || limit > 10000 {
		return nil, fmt.Errorf("gc: limit %d: %w", limit, meta.ErrInvalid)
	}
	all := s.referenced()
	slices.SortFunc(all, func(a, b blob.Digest) int { return bytes.Compare(a[:], b[:]) })
	all = slices.Compact(all)
	i, _ := slices.BinarySearchFunc(all, after, func(a, b blob.Digest) int { return cmp.Compare(string(a[:]), string(b[:])) })
	for i < len(all) && all[i] == after {
		i++
	}
	all = all[i:]
	return all[:min(len(all), limit)], nil
}
