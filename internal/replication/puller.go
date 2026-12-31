package replication

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/provenance"
)

// Applier writes a page of replicated records into the target (ADR 0045
// section 7). It is the import apply path of M5-BUNDLE-2 (ADR 0039
// sections 4 to 6) run with --on-conflict=replace: the store's import
// methods with their invariant checks and GC guard, the target's
// promote- and publish-stage rules unless SkipPublishPolicy, the quota
// check, claims and audit. Its contract:
//
//   - Lines are applied in order. A page's deletes come first,
//     dependants before what they depend on; then its puts, each after
//     what it depends on.
//   - A put the target's policy or quota refuses is skipped and reported
//     in ApplyReport.Refused, never an error; so is every put that
//     depends on a refused or skipped record (a dist-tag naming a
//     refused version, a tag naming a refused manifest). The puller
//     retries the reported records each round, so a time-based rule
//     (min-age) admits them once it allows them.
//   - Deleting a hosted version deletes its files and dist-tags, and
//     deleting a manifest its tags, as the source's store does; deleting
//     a key the target does not hold is a no-op.
//   - Apply is idempotent: a page is applied again after a crash, and a
//     record may arrive in several pages.
type Applier interface {
	Apply(ctx context.Context, b Batch) (ApplyReport, error)
}

// Batch is one page for an Applier.
type Batch struct {
	// Repo is the target repository. Every record that names a
	// repository names it.
	Repo string
	// Lines are the page's decoded lines in order: puts (attestations
	// and SBOMs among them) and deletes (*record.Deleted).
	Lines []record.Line
	// Pins are the pins replication holds on every digest the puts
	// reference (ADR 0038 rule P), to pass to the store's writes.
	Pins map[blob.Digest]blob.PinID
	// Actor is who the writes are attributed to.
	Actor string
	// SkipPublishPolicy turns the promote and publish stages off.
	SkipPublishPolicy bool
	// Retried is nil for a page. For the retry list it returns the
	// reason a line was last refused with, so the applier need not audit
	// again a record refused again only because what it depends on still
	// is (a bare claim refused with its version).
	Retried func(kind string, key []string) (reason string, ok bool)
}

// ApplyReport is what an Applier did.
type ApplyReport struct {
	// Refused lists the puts the target's policy or quota refused, and
	// those skipped because they depend on one.
	Refused []Refusal
	// Kept lists the deletes the target could not apply because
	// something of its own still refers to the key; the puller logs and
	// counts them (stowhouse_replication_deletes_kept_total), so a target
	// that diverges from its source shows it.
	Kept []Refusal
}

// Refusal is a put an Applier did not apply.
type Refusal struct {
	Kind   string
	Key    []string
	Reason string
}

// ErrSourceChanged is wrapped by the error of a round whose source is
// not the installation the stored cursor belongs to.
var ErrSourceChanged = errors.New("replication: the source is not the installation the cursor belongs to")

// ErrReseedRequired is wrapped by the error of a round whose cursor is
// below the source's re-seed horizon (ADR 0045 section 4): the source
// pruned deletes the target has not applied. The round applies nothing
// and the cursor stays, so the target keeps nothing new that the source
// deleted; an operator re-seeds it.
var ErrReseedRequired = errors.New("replication: the cursor is below the source's re-seed horizon")

// ErrTargetNotEmpty is wrapped by the error of a first pull (a target
// with no state) into a repository that already holds content. A pull
// from cursor 0 is sent the source's current state and no delete for
// anything else, so the target would keep what the source never had and
// what it deleted (ADR 0045 section 4). The round applies nothing; an
// operator re-seeds the repository in place (Puller.Reseed, `stowhouse
// replication reseed`) or installs the cursor of the bundle it was
// imported from (`stowhouse replication seed`).
var ErrTargetNotEmpty = errors.New("replication: the first pull would start in a repository that already holds content")

// ErrLocked is returned by Reseed when another replica or command holds
// the repository's replication lock.
var ErrLocked = errors.New("replication: the repository's replication lock is held")

// TargetStore is what the target side needs of the metadata store.
type TargetStore interface {
	meta.Replication
	meta.Locker
	// Exporter lists what the target repository holds: for the check of
	// a first pull and for a re-seed.
	meta.Exporter
	PinBlobs(ctx context.Context, ds []blob.Digest, ttl time.Duration) (pins []blob.PinID, force []bool, err error)
	ReleasePins(ctx context.Context, owner string) (int64, error)
}

// Bounds of a page and of the retry list; variables for the tests.
var (
	// maxPageBody bounds a page's body, on both sides: the source's
	// budget, plus the one change it may take past it with what that
	// depends on. Render never writes more; decodePage never reads more.
	maxPageBody int64 = maxPageBytes + record.MaxLine + 16<<20
	// maxPageLines bounds a page's lines, on both sides.
	maxPageLines = 50 * meta.MaxFeedPage
	// maxRetry bounds the refused records a puller keeps retrying.
	maxRetry = meta.MaxReplicationRefusals
)

// Defaults and bounds of the target side.
const (
	DefaultPinTTL = 24 * time.Hour
	// DefaultIdleTimeout is how long a response body may make no
	// progress before its request is abandoned, so a stalled source
	// cannot hold the repository's cluster lock.
	DefaultIdleTimeout = 2 * time.Minute
	// maxTokenBytes bounds a token file.
	maxTokenBytes = 64 << 10
	// maxErrorBody bounds the part of an error response kept in a
	// message.
	maxErrorBody = 512
	// minParkDelay and maxParkDelay bound how long a parked record waits
	// before its blob is asked for again (ADR 0045 section 8): the
	// delay starts at the replication interval, or minParkDelay when
	// that is shorter, and doubles up to maxParkDelay.
	minParkDelay = time.Minute
	maxParkDelay = time.Hour
)

// PullerOptions configures a Puller.
type PullerOptions struct {
	// Repo is the target repository, with its Replication block.
	Repo    config.Repository
	Store   TargetStore
	Blobs   blob.Store
	Applier Applier
	// Client sends the requests to the source; nil is
	// http.DefaultClient.
	Client  *http.Client
	Metrics *Metrics
	Logger  *slog.Logger
	// PinTTL is the lifetime of the pins on existing blobs (gc.pin_ttl);
	// zero is DefaultPinTTL.
	PinTTL time.Duration
	// IdleTimeout replaces DefaultIdleTimeout when positive.
	IdleTimeout time.Duration
	// Now, Getenv and ReadFile replace time.Now, os.Getenv and
	// os.ReadFile in tests.
	Now      func() time.Time
	Getenv   func(string) string
	ReadFile func(string) ([]byte, error)
	// Jobs records failed rounds (ADR 0116). Nil records none.
	Jobs *jobs.Recorder
}

// Puller is the target side of one replicated repository.
type Puller struct {
	// round is held during a round, which alone may use what is below.
	round    sync.Mutex
	o        PullerOptions
	rp       config.Replication
	source   string
	caughtUp time.Time
	// verifier checks each page's signature when the repository trusts
	// feed keys (replication.trusted_keys, ADR 0058); nil checks nothing.
	verifier *Verifier
	// retry holds the puts the target refused, by record id, in the order
	// they were refused, to apply again each round until admitted or
	// superseded by a newer change of the same key. Stored with the
	// cursor (replication_refusals) and loaded at the start of each round.
	retry []retryEntry
	// retryPins hold the blobs of the retry list, taken at retryPinned;
	// they are taken again once half their lifetime has passed.
	retryPins   map[blob.Digest]blob.PinID
	retryPinned time.Time
	// retryOwner owns the retry list's pins: this puller's own, so that
	// another replica emptying the list releases its pins only.
	retryOwner string

	// wake is signalled by Notify: Run then pulls without waiting for its
	// interval.
	wake chan struct{}
	// notified is what the source's notifications ask for (ADR 0143).
	notified struct {
		sync.Mutex
		// head is the highest feed position a notification named that
		// the target has not been seen to reach; 0 for none.
		head int64
		// received is when the first notification past what was reached
		// arrived, and changed the source's time of that change.
		received, changed time.Time
	}
	// cursor is the cursor the last round of this process stored.
	cursor atomic.Int64
}

// NewPuller returns the Puller of o.Repo, which must have a Replication
// block.
func NewPuller(o PullerOptions) (*Puller, error) {
	if o.Repo.Replication == nil {
		return nil, fmt.Errorf("replication: repository %q has no replication block", o.Repo.Name)
	}
	if o.Store == nil || o.Blobs == nil || o.Applier == nil {
		return nil, fmt.Errorf("replication: repository %q: a puller needs a store, a blob store and an applier", o.Repo.Name)
	}
	if o.Client == nil {
		o.Client = http.DefaultClient
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.PinTTL <= 0 {
		o.PinTTL = DefaultPinTTL
	}
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = DefaultIdleTimeout
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.ReadFile == nil {
		o.ReadFile = os.ReadFile
	}
	rp := *o.Repo.Replication
	verifier, err := LoadVerifier(rp.TrustedKeys, o.ReadFile)
	if err != nil {
		return nil, fmt.Errorf("repository %q: %w", o.Repo.Name, err)
	}
	return &Puller{o: o, rp: rp, source: rp.Source(o.Repo.Name), caughtUp: o.Now(), verifier: verifier,
		retryOwner: PinOwner(o.Repo.Name) + ":retry:" + rand.Text()[:8], wake: make(chan struct{}, 1)}, nil
}

// PinOwner is the owner of the pins a page of repo's replication takes
// (meta.WithPinOwner). The puller releases them once the page has
// committed; an operator may release those a stopped round left behind.
func PinOwner(repo string) string { return "replication:" + repo }

// Run pulls every interval until ctx ends; a round that leaves the
// target behind its source's head is followed at once by the next. A
// notification from the source (Notify) ends the wait early.
func (p *Puller) Run(ctx context.Context) {
	for {
		more, err := p.Round(ctx)
		if err != nil && ctx.Err() == nil {
			p.o.Logger.ErrorContext(ctx, "replication: round failed", "repo", p.o.Repo.Name, "source", p.rp.SourceURL, "err", err)
		}
		if more && err == nil {
			continue
		}
		if !p.wait(ctx) {
			return
		}
	}
}

// wait returns after the interval, or false once ctx ends. A notification
// that arrives meanwhile is pulled for at once (chase); the interval's own
// round still comes when it is due.
func (p *Puller) wait(ctx context.Context) bool {
	t := time.NewTimer(p.rp.Interval.Std())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		case <-p.wake:
			p.chase(ctx)
		}
	}
}

// Notify tells the puller that its source's feed has reached head, a
// change the source recorded at changed by its own clock (zero when it
// did not say): Run pulls now instead of at its next interval. It never
// blocks, and several notifications before the pull are one. The caller
// has authenticated the notification (Receiver); the head is only a
// reason to ask, and what is applied is what the feed then answers.
func (p *Puller) Notify(head int64, changed time.Time) {
	p.notified.Lock()
	if head > p.notified.head {
		if p.notified.head == 0 {
			p.notified.received, p.notified.changed = p.o.Now(), changed
		}
		p.notified.head = head
	}
	p.notified.Unlock()
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// Bounds of the pull a notification starts.
const (
	// chaseFirst and chaseMax bound the wait between two attempts while
	// another replica holds the repository's replication lock.
	chaseFirst = 50 * time.Millisecond
	chaseMax   = time.Second
	// chaseFailedMax bounds it once a round has failed: a source in
	// trouble is asked less often than a lock is looked at.
	chaseFailedMax = 30 * time.Second
)

// chase pulls until the target has what the notifications named. A round
// that ran to the feed's end has done so whatever the notification said.
// While another replica (or a job run by hand) holds the repository's
// lock the round does nothing: that round may have asked the source
// before the change, so chase looks at the stored cursor and tries again.
// A round that fails is tried again too, at a growing distance: the
// source said there is news and will not say so twice, so giving up
// would leave the change for the interval, which an installation that
// relies on notifications sets long. Both end after one interval, when
// Run's own round follows.
func (p *Puller) chase(ctx context.Context) {
	repo := p.o.Repo.Name
	deadline := time.Now().Add(p.rp.Interval.Std())
	delay, limit := chaseFirst, chaseMax
	for ctx.Err() == nil {
		p.notified.Lock()
		want := p.notified.head
		p.notified.Unlock()
		if want == 0 {
			return
		}
		more, ran, err := p.attempt(ctx)
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return
			}
			p.o.Logger.ErrorContext(ctx, "replication: round failed", "repo", repo, "source", p.rp.SourceURL, "err", err)
			limit = chaseFailedMax
		case more:
			continue
		case ran:
			p.reached(repo, max(want, p.cursor.Load()))
			return
		default:
			st, err := p.o.Store.GetReplicationState(ctx, repo)
			if err == nil && st.Cursor >= want {
				p.reached(repo, st.Cursor)
				return
			}
		}
		if !time.Now().Before(deadline) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(2*delay, limit)
	}
}

// reached records that the target holds the feed up to cursor: the
// notifications at or below it are done, and how long they took is
// observed.
func (p *Puller) reached(repo string, cursor int64) {
	p.notified.Lock()
	defer p.notified.Unlock()
	if p.notified.head == 0 || cursor < p.notified.head {
		return
	}
	now := p.o.Now()
	p.o.Metrics.notifyApplied(repo, now.Sub(p.notified.received), p.notified.changed, now)
	p.notified.head, p.notified.received, p.notified.changed = 0, time.Time{}, time.Time{}
}

// CatchUp pulls now, page after page until the target has what its source
// has. It does nothing while another round of the repository runs.
func (p *Puller) CatchUp(ctx context.Context) error {
	for {
		if more, err := p.Round(ctx); err != nil || !more {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}

// Repo is the repository the puller replicates into.
func (p *Puller) Repo() string { return p.o.Repo.Name }

// Config is the repository's replication block.
func (p *Puller) Config() config.Replication { return p.rp }

// Interval is the time between the puller's rounds.
func (p *Puller) Interval() time.Duration { return p.rp.Interval.Std() }

// Round takes the repository's replication lock and, when it gets it,
// applies one page. more reports whether the source has changes past it.
func (p *Puller) Round(ctx context.Context) (more bool, err error) {
	more, _, err = p.attempt(ctx)
	return more, err
}

// attempt is Round; ran reports whether it got the lock, and so asked the
// source.
func (p *Puller) attempt(ctx context.Context) (more, ran bool, err error) {
	// The lock taken below keeps out this process's other rounds as well,
	// but Go's memory model knows nothing of the database.
	if !p.round.TryLock() {
		return false, false, nil
	}
	defer p.round.Unlock()
	repo := p.o.Repo.Name
	lockCtx, unlock, ok, err := meta.TryLockContext(ctx, p.o.Store, meta.LockReplication(repo))
	if err != nil || !ok {
		return false, false, err
	}
	defer unlock()
	start := time.Now()
	defer func() {
		if err != nil {
			// The state records successes, but not every failure: not one
			// before the first contact with the source, for one.
			p.o.Jobs.Done(ctx, jobs.ID(jobs.Replication, repo), start, err)
		}
	}()
	st, err := p.o.Store.GetReplicationState(lockCtx, repo)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		st = meta.ReplicationState{Repo: repo, SourceURL: p.rp.SourceURL, SourceRepo: p.source}
	case err != nil:
		p.o.Metrics.failed(repo, ReasonState)
		return false, true, err
	case !st.Started():
		// Only the record of a refused first pull: no state.
		st = meta.ReplicationState{Repo: repo, SourceURL: p.rp.SourceURL, SourceRepo: p.source}
	case st.SourceURL != p.rp.SourceURL || st.SourceRepo != p.source:
		p.o.Metrics.failed(repo, ReasonSourceChanged)
		return false, true, fmt.Errorf("%w: the state of %s is for %s#%s, not %s#%s; re-seed it from the new source with `stowhouse replication reseed` (docs/operations.md, Replication)",
			ErrSourceChanged, repo, st.SourceURL, st.SourceRepo, p.rp.SourceURL, p.source)
	}
	if err := p.loadRetry(lockCtx, repo); err != nil {
		p.o.Metrics.failed(repo, ReasonState)
		return false, true, err
	}
	more, reason, err := p.page(lockCtx, &st)
	if err != nil {
		p.o.Metrics.failed(repo, reason)
		p.recordError(lockCtx, st, err)
		return false, true, err
	}
	p.reportAccess(lockCtx, repo)
	return more, true, nil
}

// recordError stores err as the state's last error, when the state
// names its source installation (a target that never reached its source
// has no state to keep) or the error is the refusal of a first pull into
// a repository that holds content: that one never clears by itself, so
// it is kept where an operator looks, in a state that names no
// installation and that the next round reads as none.
func (p *Puller) recordError(ctx context.Context, st meta.ReplicationState, err error) {
	if !st.Started() && !errors.Is(err, ErrTargetNotEmpty) {
		return
	}
	st.LastError, st.UpdatedAt = truncate(err.Error(), 4096), p.o.Now()
	if perr := p.o.Store.PutReplicationState(ctx, st); perr != nil {
		p.o.Logger.WarnContext(ctx, "replication: recording the error", "repo", st.Repo, "err", perr)
	}
}

// fetched is a fetched page.
type fetched struct {
	installID  string
	next, head int64
	// horizon is the source's re-seed horizon, 0 when it names none.
	horizon int64
	lines   []record.Line
}

// page fetches, decodes, pins and applies one page, then stores the new
// cursor. It returns the failure's metric reason with an error.
func (p *Puller) page(ctx context.Context, st *meta.ReplicationState) (more bool, reason string, err error) {
	f, reason, err := p.fetchPage(ctx, st)
	if err != nil {
		return false, reason, err
	}
	if f.next == st.Cursor && f.head > st.Cursor {
		// No progress although the source is ahead: following at once
		// would spin.
		return false, ReasonFetch, fmt.Errorf("replication: %s returned no changes after %d although its head is %d", p.rp.SourceURL, st.Cursor, f.head)
	}
	if st.SourceInstallID != "" && f.installID != st.SourceInstallID {
		return false, ReasonSourceChanged, fmt.Errorf("%w: %s answers as installation %s, the cursor of %s is %s's; re-seed it with `stowhouse replication reseed` (docs/operations.md, Replication)",
			ErrSourceChanged, p.rp.SourceURL, f.installID, st.Repo, st.SourceInstallID)
	}
	if st.SourceInstallID == "" {
		// The first page of a target with no state. The state is stored
		// before anything is applied, with the horizon the page was read
		// under: a target that crashes between applying and storing its
		// progress then resumes as one that may hold content, and is
		// refused if the source pruned a delete of it meanwhile (ADR
		// 0045 section 4).
		//
		// A target with no state is sent the source's current state and
		// no delete for anything else: it must hold nothing.
		held, err := p.holdsContent(ctx, st.Repo)
		if err != nil {
			return false, ReasonState, err
		}
		if held != "" {
			return false, ReasonNotEmpty, fmt.Errorf("%w: %s has no replication state and holds %s; it would keep whatever %s does not hold or has deleted. Run `stowhouse replication reseed %s` to make it its source's copy in place, or `stowhouse replication seed` after importing a bundle of the source (docs/operations.md, Replication)",
				ErrTargetNotEmpty, st.Repo, held, p.rp.SourceURL, st.Repo)
		}
		st.SourceInstallID, st.BootstrapHorizon, st.UpdatedAt = f.installID, f.horizon, p.o.Now()
		if err := p.o.Store.PutReplicationState(ctx, *st); err != nil {
			st.SourceInstallID = ""
			return false, ReasonState, err
		}
	}
	pins, err := p.holdBlobs(meta.WithPinOwner(ctx, PinOwner(st.Repo)), f.lines, nil)
	if err != nil {
		return false, ReasonBlob, err
	}
	puts, deletes := 0, 0
	for _, l := range f.lines {
		if l.Op == record.OpDelete {
			deletes++
		} else {
			puts++
		}
	}
	// The page supersedes the refused records of the keys it changes;
	// the others are retried before it, in the order they came.
	p.dropRetry(st.Repo, f.lines)
	if err := p.applyRetry(ctx, st.Repo); err != nil {
		return false, ReasonApply, err
	}
	if len(f.lines) > 0 {
		rep, err := p.apply(ctx, st.Repo, f.lines, pins, nil)
		if err != nil {
			return false, ReasonApply, fmt.Errorf("replication: applying %s after %d: %w", st.Repo, st.Cursor, err)
		}
		p.addRetry(ctx, st.Repo, f.lines, f.next, nil, pins, rep)
	}
	now := p.o.Now()
	// st keeps the old cursor until the new one is stored: a failure
	// here is recorded on the state as it was, never with a cursor moved
	// past refusals that were not kept.
	moved := *st
	moved.SourceInstallID, moved.Cursor, moved.LastSuccess, moved.LastError, moved.UpdatedAt = f.installID, f.next, now, "", now
	// What lag is counted from (ADR 0143): the source's head as this page
	// reported it, and the time the target last had all of it.
	moved.SourceHead = max(f.head, f.next)
	if f.next >= f.head {
		moved.CaughtUpAt = now
	}
	refusals, err := p.refusals()
	if err != nil {
		return false, ReasonState, err
	}
	// The refusals are stored with the cursor that moved past them (the
	// store leaves a list that did not change as it is).
	if err := p.o.Store.PutReplicationProgress(ctx, moved, refusals); err != nil {
		return false, ReasonState, err
	}
	*st = moved
	p.cursor.Store(moved.Cursor)
	p.releasePage(ctx, st.Repo, pins)
	if f.next >= f.head {
		p.caughtUp = now
	}
	p.o.Metrics.applied(st.Repo, puts, deletes, max(f.head-f.next, 0), p.caughtUp, now)
	return f.next < f.head, "", nil
}

// apply hands lines to the applier, and logs and counts the deletes it
// kept. prev holds the retry list's entries the lines come from, nil for
// a page.
func (p *Puller) apply(ctx context.Context, repo string, lines []record.Line, pins map[blob.Digest]blob.PinID,
	prev map[string]retryEntry,
) (ApplyReport, error) {
	b := Batch{Repo: repo, Lines: lines, Pins: pins,
		Actor: "replication:" + p.rp.SourceURL + "#" + p.source, SkipPublishPolicy: p.rp.SkipPublishPolicy}
	if prev != nil {
		b.Retried = func(kind string, key []string) (string, bool) {
			e, ok := prev[id(kind, key)]
			return e.reason, ok
		}
	}
	rep, err := p.o.Applier.Apply(ctx, b)
	for _, k := range rep.Kept {
		p.o.Logger.WarnContext(ctx, "replication: a source delete is kept on the target", "repo", repo, "kind", k.Kind,
			"key", strings.Join(k.Key, " "), "reason", k.Reason)
	}
	p.o.Metrics.deletesKept(repo, len(rep.Kept))
	return rep, err
}

// retryEntry is a refused put the puller retries.
type retryEntry struct {
	line   record.Line
	seq    int64
	reason string
	first  time.Time
	// parkedAt is when the source first answered 404 for a blob of the
	// record, and parkedUntil the time before which it is not asked for
	// again; both zero for a record that is not parked.
	parkedAt, parkedUntil time.Time
}

func (e retryEntry) id() string { return id(e.line.Kind, e.line.Rec.Key()) }

// loadRetry replaces the retry list with the refusals stored for repo:
// the store's list is the one to follow, whichever replica wrote it. A
// stored line that no longer decodes is dropped and logged.
func (p *Puller) loadRetry(ctx context.Context, repo string) error {
	stored, err := p.o.Store.GetReplicationRefusals(ctx, repo)
	if err != nil {
		return err
	}
	p.retry = p.retry[:0]
	for _, r := range stored {
		l, err := record.Decode(r.Line, record.OpPut)
		if err != nil {
			p.o.Logger.WarnContext(ctx, "replication: dropping a stored refusal that does not decode", "repo", repo,
				"kind", r.Kind, "key", strings.Join(r.Key, " "), "err", err)
			continue
		}
		p.retry = append(p.retry, retryEntry{line: l, seq: r.Seq, reason: r.Reason, first: r.FirstRefusedAt,
			parkedAt: r.ParkedAt, parkedUntil: r.ParkedUntil})
	}
	p.o.Metrics.retrying(repo, len(p.retry))
	return nil
}

// refusals returns the retry list as the store keeps it.
func (p *Puller) refusals() ([]meta.ReplicationRefusal, error) {
	out := make([]meta.ReplicationRefusal, 0, len(p.retry))
	for _, e := range p.retry {
		line, err := record.EncodeLine(e.line)
		if err != nil {
			return nil, err
		}
		out = append(out, meta.ReplicationRefusal{Kind: e.line.Kind, Key: e.line.Rec.Key(), Seq: e.seq,
			Line: bytes.TrimSuffix(line, []byte("\n")), Reason: truncate(e.reason, 1024), FirstRefusedAt: e.first,
			ParkedAt: e.parkedAt, ParkedUntil: e.parkedUntil})
	}
	return out, nil
}

// dropRetry drops from the retry list every record of a key lines
// change: a newer change supersedes the refused one.
func (p *Puller) dropRetry(repo string, lines []record.Line) {
	if len(p.retry) == 0 {
		return
	}
	drop := map[string]bool{}
	for _, l := range lines {
		drop[id(l.Kind, l.Rec.Key())] = true
	}
	p.retry = slices.DeleteFunc(p.retry, func(e retryEntry) bool { return drop[e.id()] })
	p.o.Metrics.retrying(repo, len(p.retry))
}

// addRetry logs the records rep refused and adds the puts among lines it
// refused to the retry list, with their pins, up to maxRetry; the rest
// are counted as dropped. seq is the page's sequence number; prev holds
// the entries lines came from when they are retries, whose first refusal
// time is kept.
func (p *Puller) addRetry(ctx context.Context, repo string, lines []record.Line, seq int64, prev map[string]retryEntry,
	pins map[blob.Digest]blob.PinID, rep ApplyReport,
) {
	if len(rep.Refused) == 0 {
		return
	}
	reasons := map[string]string{}
	for _, r := range rep.Refused {
		reasons[id(r.Kind, r.Key)] = r.Reason
		if _, again := prev[id(r.Kind, r.Key)]; !again {
			p.o.Logger.WarnContext(ctx, "replication: record refused by the target", "repo", repo, "kind", r.Kind,
				"key", strings.Join(r.Key, " "), "reason", r.Reason)
		}
	}
	if p.retryPins == nil {
		p.retryPins, p.retryPinned = map[blob.Digest]blob.PinID{}, p.o.Now()
	}
	for _, l := range lines {
		k := id(l.Kind, l.Rec.Key())
		reason, refused := reasons[k]
		if l.Op != record.OpPut || !refused {
			continue
		}
		if len(p.retry) >= maxRetry {
			p.o.Metrics.retryDropped(repo)
			continue
		}
		e := retryEntry{line: l, seq: seq, reason: reason, first: p.o.Now()}
		if old, ok := prev[k]; ok {
			e.seq, e.first = old.seq, old.first
			e.parkedAt, e.parkedUntil = old.parkedAt, old.parkedUntil
		}
		p.retry = append(p.retry, e)
		for _, d := range l.Rec.Digests() {
			if _, ok := p.retryPins[d]; !ok {
				p.retryPins[d] = pins[d]
			}
		}
	}
	p.o.Metrics.retrying(repo, len(p.retry))
}

// applyRetry applies the refused records again, so a time-based rule
// (min-age) admits them once it allows them; those refused again stay.
// Their blobs stay pinned: all of them are pinned again once half the
// pins' lifetime has passed, and until then only the records with a blob
// that has no pin here (a list another replica wrote, or one loaded after
// a restart). A long retry list therefore does not take pins every round.
//
// A record whose blob the source answers 404 for (deleted there since it
// was refused; its delete is on a later page) is parked: kept in the
// list, in its place, and not applied, rather than failing the round. It
// is parked until a time stored with it (replication_refusals), and until
// then no round, on any replica, asks the source for its blob or pins
// anything for it: the wait starts at the replication interval and
// doubles up to maxParkDelay. A page that changes its key supersedes it
// whenever it comes.
func (p *Puller) applyRetry(ctx context.Context, repo string) error {
	if len(p.retry) == 0 {
		if p.retryPins != nil {
			p.releaseRetry(ctx, repo)
		}
		p.retryPins = nil
		return nil
	}
	entries := p.retry
	now := p.o.Now()
	order := make(map[string]int, len(entries))
	prev := make(map[string]retryEntry, len(entries))
	refresh := p.retryPins == nil || now.Sub(p.retryPinned) >= p.o.PinTTL/2
	// due are the records to apply this round, waiting those parked for
	// longer; hold are the due records whose blobs are pinned now.
	var due, waiting, hold []retryEntry
	for i, e := range entries {
		order[e.id()], prev[e.id()] = i, e
		if now.Before(e.parkedUntil) {
			waiting = append(waiting, e)
			continue
		}
		due = append(due, e)
		if refresh || slices.ContainsFunc(e.line.Rec.Digests(), func(d blob.Digest) bool { _, ok := p.retryPins[d]; return !ok }) {
			hold = append(hold, e)
		}
	}
	ready, parked := due, []retryEntry(nil)
	if len(hold) > 0 {
		missing := map[blob.Digest]bool{}
		pins, err := p.holdBlobs(meta.WithPinOwner(ctx, p.retryOwner), retryLines(hold), missing)
		if err != nil {
			return fmt.Errorf("replication: retrying refused records of %s: %w", repo, err)
		}
		if refresh {
			// Every due record was held: these are all the pins.
			p.retryPins, p.retryPinned = pins, now
		} else {
			maps.Copy(p.retryPins, pins)
		}
		if len(missing) > 0 {
			ready, parked = p.park(ctx, repo, due, missing, now)
		}
	}
	lines := retryLines(ready)
	var rep ApplyReport
	if len(lines) > 0 {
		var err error
		if rep, err = p.apply(ctx, repo, lines, p.retryPins, prev); err != nil {
			return fmt.Errorf("replication: retrying refused records of %s: %w", repo, err)
		}
	}
	// What stays is parked or refused again. A parked record keeps no
	// pin: when it is due, its blobs are pinned, and fetched if the
	// target lost them, with the one that was missing.
	pins, pinned := p.retryPins, p.retryPinned
	p.retry, p.retryPins = slices.Concat(parked, waiting), nil
	for _, e := range ready {
		// A record applied again is no longer parked.
		e.parkedAt, e.parkedUntil = time.Time{}, time.Time{}
		prev[e.id()] = e
	}
	p.addRetry(ctx, repo, lines, 0, prev, pins, rep)
	if p.retryPins != nil {
		p.retryPinned = pinned
	}
	slices.SortStableFunc(p.retry, func(a, b retryEntry) int { return order[a.id()] - order[b.id()] })
	p.o.Metrics.retrying(repo, len(p.retry))
	if len(p.retry) == 0 {
		// Every record was admitted: their references have committed.
		p.releaseRetry(ctx, repo)
		p.retryPins = nil
	}
	return nil
}

// releasePage releases the pins the page took (PinOwner), now that its
// writes and its cursor have committed, so a blob the page superseded
// is collectable at once rather than after gc.pin_ttl. The records the
// page refused keep their blobs: their digests are pinned again under
// the retry list's owner first. A failure is logged, not returned: the
// page has committed, and the pins it leaves expire.
func (p *Puller) releasePage(ctx context.Context, repo string, pins map[blob.Digest]blob.PinID) {
	var ds []blob.Digest
	for d, pin := range p.retryPins {
		if pin != 0 && pins[d] == pin {
			ds = append(ds, d)
		}
	}
	slices.SortFunc(ds, func(a, b blob.Digest) int { return bytes.Compare(a[:], b[:]) })
	rctx := meta.WithPinOwner(ctx, p.retryOwner)
	for batch := range slices.Chunk(ds, meta.MaxPinBatch) {
		retry, _, err := p.o.Store.PinBlobs(rctx, batch, p.o.PinTTL)
		if err != nil {
			p.o.Logger.WarnContext(ctx, "replication: pinning the refused records' blobs; the page's pins are left to expire",
				"repo", repo, "err", err)
			return
		}
		for i, d := range batch {
			p.retryPins[d] = retry[i]
		}
	}
	if _, err := p.o.Store.ReleasePins(ctx, PinOwner(repo)); err != nil {
		p.o.Logger.WarnContext(ctx, "replication: releasing the page's pins; they are left to expire", "repo", repo, "err", err)
	}
}

// releaseRetry releases the retry list's pins, once it is empty.
func (p *Puller) releaseRetry(ctx context.Context, repo string) {
	if _, err := p.o.Store.ReleasePins(ctx, p.retryOwner); err != nil {
		p.o.Logger.WarnContext(ctx, "replication: releasing the retry list's pins; they are left to expire", "repo", repo, "err", err)
	}
}

// park splits entries into those to apply and those referencing a blob
// in missing, whose reason and next attempt it sets: after as long again
// as the record has been parked, at least the replication interval (or
// minParkDelay) and at most maxParkDelay.
func (p *Puller) park(ctx context.Context, repo string, entries []retryEntry, missing map[blob.Digest]bool, now time.Time) (ready, parked []retryEntry) {
	base := max(p.rp.Interval.Std(), minParkDelay)
	for _, e := range entries {
		gone := slices.IndexFunc(e.line.Rec.Digests(), func(d blob.Digest) bool { return missing[d] })
		if gone < 0 {
			ready = append(ready, e)
			continue
		}
		d := e.line.Rec.Digests()[gone]
		e.reason = fmt.Sprintf("blob %s is not on the source (404); kept until the source changes the key", d)
		if e.parkedAt.IsZero() {
			e.parkedAt = now
			p.o.Logger.WarnContext(ctx, "replication: a refused record's blob is gone from the source; kept to retry", "repo", repo,
				"kind", e.line.Kind, "key", strings.Join(e.line.Rec.Key(), " "), "blob", d)
		}
		e.parkedUntil = now.Add(min(max(now.Sub(e.parkedAt), base), maxParkDelay))
		parked = append(parked, e)
	}
	return ready, parked
}

// retryLines returns the lines of entries.
func retryLines(entries []retryEntry) []record.Line {
	out := make([]record.Line, len(entries))
	for i, e := range entries {
		out[i] = e.line
	}
	return out
}

// sourceClient sends a target's requests to its source.
type sourceClient struct {
	url, tokenFile, tokenEnv string
	client                   *http.Client
	getenv                   func(string) string
	readFile                 func(string) ([]byte, error)
	idleTimeout              time.Duration
}

func (p *Puller) client() sourceClient {
	return sourceClient{url: p.rp.SourceURL, tokenFile: p.rp.TokenFile, tokenEnv: p.rp.TokenEnv,
		client: p.o.Client, getenv: p.o.Getenv, readFile: p.o.ReadFile, idleTimeout: p.o.IdleTimeout}
}

func (p *Puller) token() (string, error) { return p.client().token() }

func (p *Puller) get(ctx context.Context, path string, q url.Values) (*http.Response, error) {
	return p.client().get(ctx, path, q)
}

// token returns the credential to send, or "" for none.
func (c sourceClient) token() (string, error) {
	switch {
	case c.tokenFile != "":
		b, err := c.readFile(c.tokenFile)
		if err != nil {
			return "", fmt.Errorf("replication: reading token_file: %w", err)
		}
		if len(b) > maxTokenBytes {
			return "", fmt.Errorf("replication: token_file %s is larger than %d bytes", c.tokenFile, maxTokenBytes)
		}
		return strings.TrimSpace(string(b)), nil
	case c.tokenEnv != "":
		v := c.getenv(c.tokenEnv)
		if v == "" {
			return "", fmt.Errorf("replication: environment variable %s, which should hold the source token, is unset or empty", c.tokenEnv)
		}
		return v, nil
	}
	return "", nil
}

// get sends a GET of path (below the source URL) with query q. The
// response body is abandoned, with its request, once it makes no
// progress for the idle timeout.
func (c sourceClient) get(ctx context.Context, path string, q url.Values) (*http.Response, error) {
	u := strings.TrimSuffix(c.url, "/") + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	rctx, cancel := context.WithCancelCause(ctx)
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, u, nil)
	if err != nil {
		cancel(nil)
		return nil, err
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		cancel(nil)
		return nil, err
	}
	// The idle timeout covers an error answer's body too: a source that
	// sends a status and stalls must not hold the repository's lock.
	resp.Body = newIdleBody(rctx, resp.Body, c.idleTimeout, cancel)
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		_ = resp.Body.Close()
		var body struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(b, &body)
		return nil, &statusError{code: resp.StatusCode, apiCode: body.Code,
			msg: fmt.Sprintf("replication: GET %s: %s: %s", path, resp.Status, strings.TrimSpace(string(b)))}
	}
	return resp, nil
}

// statusError is the error of a request the source answered with a
// status other than 200.
type statusError struct {
	code int
	// apiCode is the "code" of the answer's JSON body, or "".
	apiCode string
	msg     string
}

func (e *statusError) Error() string { return e.msg }

// isNotFound reports whether err is the source's 404: for a blob, one
// the repository no longer references (ADR 0045 section 5).
func isNotFound(err error) bool {
	var se *statusError
	return errors.As(err, &se) && se.code == http.StatusNotFound
}

// errIdle is the cause of a request abandoned for making no progress.
var errIdle = errors.New("replication: the source stopped sending")

// idleBody cancels its request once no Read has returned data for
// timeout.
type idleBody struct {
	ctx     context.Context
	rc      io.ReadCloser
	timeout time.Duration
	timer   *time.Timer
	cancel  context.CancelCauseFunc
}

func newIdleBody(ctx context.Context, rc io.ReadCloser, timeout time.Duration, cancel context.CancelCauseFunc) *idleBody {
	b := &idleBody{ctx: ctx, rc: rc, timeout: timeout, cancel: cancel}
	b.timer = time.AfterFunc(timeout, func() { cancel(errIdle) })
	return b
}

func (b *idleBody) Read(buf []byte) (int, error) {
	n, err := b.rc.Read(buf)
	if n > 0 {
		b.timer.Reset(b.timeout)
	}
	if err != nil && !errors.Is(err, io.EOF) && errors.Is(context.Cause(b.ctx), errIdle) {
		err = fmt.Errorf("%w: %w", errIdle, err)
	}
	return n, err
}

func (b *idleBody) Close() error {
	b.timer.Stop()
	err := b.rc.Close()
	b.cancel(nil)
	return err
}

// fetchPage fetches and decodes the page after cursor.
func (p *Puller) fetchPage(ctx context.Context, st *meta.ReplicationState) (*fetched, string, error) {
	path := "/api/v1/replication/" + url.PathEscape(p.source) + "/feed"
	cursor := st.Cursor
	// promotions=1 asks for the promotions log rows of each version and
	// manifest (ADR 0045 section 3 as amended); a source of an earlier
	// release ignores it and sends none. So with properties=1 and custom
	// properties (ADR 0098).
	q := url.Values{"after": {strconv.FormatInt(cursor, 10)}, "limit": {strconv.Itoa(p.rp.PageSize)}, "promotions": {"1"}, "properties": {"1"}}
	bootstrap, nonce := int64(noBootstrap), ""
	if st.SourceInstallID != "" {
		// A target with state names the horizon it started under; one
		// with none is starting from nothing.
		bootstrap = st.BootstrapHorizon
		q.Set("bootstrap", strconv.FormatInt(bootstrap, 10))
	}
	if p.verifier != nil {
		nonce = newNonce()
		q.Set(ParamNonce, nonce)
	}
	resp, err := p.get(ctx, path, q)
	var se *statusError
	if errors.As(err, &se) && se.code == http.StatusGone && se.apiCode == CodeReseedRequired {
		unsigned := ""
		if p.verifier != nil {
			unsigned = "; this answer is not signed (ADR 0058): confirm it on the source before re-seeding"
		}
		return nil, ReasonReseedRequired, fmt.Errorf("%w: %s refuses the cursor %d of %s; re-seed it with `stowhouse replication reseed %s` (docs/operations.md, Replication)%s: %w",
			ErrReseedRequired, p.rp.SourceURL, cursor, p.o.Repo.Name, p.o.Repo.Name, unsigned, err)
	}
	if err != nil {
		return nil, ReasonFetch, err
	}
	defer resp.Body.Close()
	sealed, err := p.openSigned(resp, cursor, bootstrap, nonce)
	if err != nil {
		return nil, ReasonSignature, err
	}
	f := &fetched{installID: resp.Header.Get(HeaderInstallID)}
	var nerr, herr error
	var reason string
	f.next, nerr = strconv.ParseInt(resp.Header.Get(HeaderNext), 10, 64)
	f.head, herr = strconv.ParseInt(resp.Header.Get(HeaderHead), 10, 64)
	if f.installID == "" || nerr != nil || herr != nil || f.next < cursor {
		return nil, ReasonFetch, fmt.Errorf("replication: GET %s: the answer has no install id or a bad cursor (next %q, head %q)",
			path, resp.Header.Get(HeaderNext), resp.Header.Get(HeaderHead))
	}
	if v := resp.Header.Get(HeaderHorizon); v != "" {
		if f.horizon, err = strconv.ParseInt(v, 10, 64); err != nil || f.horizon < 0 {
			return nil, ReasonFetch, fmt.Errorf("replication: GET %s: the answer has a bad horizon %q", path, v)
		}
	}
	if f.lines, reason, err = p.decodePage(resp.Body, cursor); err != nil {
		return nil, reason, err
	}
	if err := sealed.verifyBody(); err != nil {
		return nil, ReasonSignature, err
	}
	return f, "", nil
}

// decodePage reads the record lines of a page, decoding each strictly
// and rewriting it to the target repository.
func (p *Puller) decodePage(body io.Reader, cursor int64) ([]record.Line, string, error) {
	var out []record.Line
	lr := &io.LimitedReader{R: body, N: maxPageBody + 1}
	br := bufio.NewReaderSize(lr, 64<<10)
	for n := 1; ; n++ {
		line, err := readLine(br)
		if lr.N <= 0 {
			return nil, ReasonDecode, fmt.Errorf("replication: the page after %d is larger than %d bytes", cursor, maxPageBody)
		}
		if errors.Is(err, io.EOF) {
			if err := p.checkFacts(out); err != nil {
				return nil, ReasonDecode, fmt.Errorf("replication: page after %d: %w", cursor, err)
			}
			return out, "", nil
		}
		if n > maxPageLines {
			return nil, ReasonDecode, fmt.Errorf("replication: the page after %d has more than %d lines", cursor, maxPageLines)
		}
		if err != nil {
			return nil, ReasonFetch, fmt.Errorf("replication: reading the page after %d: %w", cursor, err)
		}
		l, err := record.Decode(line, record.OpPut, record.OpDelete)
		if err != nil {
			return nil, ReasonDecode, fmt.Errorf("replication: page after %d, line %d: %w", cursor, n, err)
		}
		if err := p.retarget(&l); err != nil {
			return nil, ReasonDecode, fmt.Errorf("replication: page after %d, line %d: %w", cursor, n, err)
		}
		out = append(out, l)
	}
}

// checkFacts refuses an attestation, SBOM or promotions log row that no
// version or manifest put in the same page holds: the source sends facts
// only with their version (ADR 0045 section 3), so any other is not this
// repository's to write. A log row belongs to the hosted version it
// names or, in an oci repository, to a manifest it lists. A hosted version's facts must be in the repository's ecosystem.
// PyPI coordinates are compared by their release key
// (provenance.ReleaseCoordinates): a hosted release and the attestations
// of its files are both stored under it ("1" for "1.0.0"), and a fact
// keyed by a file's PEP 440 version still belongs to that release. The
// fact is carried under the key it was stored under, never re-keyed.
func (p *Puller) checkFacts(lines []record.Line) error {
	key := func(ecosystem, name, version string) coord.Coordinates {
		return provenance.ReleaseCoordinates(coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: version})
	}
	held := map[coord.Coordinates]bool{}
	for _, l := range lines {
		switch r := l.Rec.(type) {
		case *record.HostedVersion:
			held[key(p.o.Repo.Ecosystem(), r.Name, r.Version)] = true
		case *record.OCIManifest:
			held[key(config.FormatOCI, r.Name, r.Digest.String())] = true
		}
	}
	for _, l := range lines {
		var c coord.Coordinates
		switch r := l.Rec.(type) {
		case *record.Attestation:
			c = coord.Coordinates{Ecosystem: r.Ecosystem, Name: r.Name, Version: r.Version}
		case *record.SBOM:
			c = coord.Coordinates{Ecosystem: r.Ecosystem, Name: r.Name, Version: r.Version}
		case *record.Promotion:
			c = coord.Coordinates{Ecosystem: p.o.Repo.Ecosystem(), Name: r.Name, Version: r.Version}
			if p.o.Repo.Format == config.FormatOCI {
				c.Ecosystem = config.FormatOCI
				// Any manifest of the page the row lists holds it.
				for _, d := range meta.PromotedManifests(r.Meta()) {
					if held[key(config.FormatOCI, r.Name, d)] {
						c.Version = d
						break
					}
				}
			}
		default:
			continue
		}
		if !held[key(c.Ecosystem, c.Name, c.Version)] {
			return fmt.Errorf("%w: a %s of %s:%s@%s, which no version or manifest of the page holds", record.ErrInvalid, l.Kind, c.Ecosystem, c.Name, c.Version)
		}
	}
	return nil
}

// readLine reads one line without its newline, at most record.MaxLine
// bytes; io.EOF at the end of the body. A last line without its newline
// is a truncated body.
func readLine(br *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		chunk, err := br.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > record.MaxLine+1 {
			return nil, fmt.Errorf("%w: a line is longer than %d bytes", record.ErrInvalid, record.MaxLine)
		}
		switch {
		case err == nil:
			return line[:len(line)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(line) == 0:
			return nil, io.EOF
		case errors.Is(err, io.EOF):
			return nil, io.ErrUnexpectedEOF
		default:
			return nil, err
		}
	}
}

// retarget checks that l is a kind a feed carries and names the source
// repository, and rewrites it to name the target repository.
func (p *Puller) retarget(l *record.Line) error {
	target := p.o.Repo.Name
	check := func(repo *string) error {
		if *repo != p.source {
			return fmt.Errorf("%w: a %s record of repository %q in the feed of %q", record.ErrInvalid, l.Kind, *repo, p.source)
		}
		*repo = target
		return nil
	}
	switch r := l.Rec.(type) {
	case *record.Deleted:
		return check(&r.Fields[0])
	case *record.HostedName:
		return check(&r.Repo)
	case *record.HostedVersion:
		return check(&r.Repo)
	case *record.HostedFile:
		return check(&r.Repo)
	case *record.HostedDistTag:
		return check(&r.Repo)
	case *record.OCIBlobLink:
		return check(&r.Repo)
	case *record.OCIManifest:
		return check(&r.Repo)
	case *record.OCITag:
		return check(&r.Repo)
	case *record.Attestation, *record.SBOM:
		return nil
	case *record.Promotion:
		// One side is the replicated repository. The other is a
		// repository of the source installation: it is named as such,
		// so the row never reads as one of a repository of the target
		// that happens to have its name (repository names hold no "#").
		switch {
		case r.From == p.source:
			r.From, r.To = target, p.remoteRepo(r.To)
		case r.To == p.source:
			r.From, r.To = p.remoteRepo(r.From), target
		default:
			return fmt.Errorf("%w: a promotion from %q to %q in the feed of %q", record.ErrInvalid, r.From, r.To, p.source)
		}
		return nil
	}
	return fmt.Errorf("%w: a feed does not carry %s records", record.ErrInvalid, l.Kind)
}

// remoteRepo names a repository of the source installation in a
// replicated promotions log row: "<source url>#<repository>", as the
// puller's actor names its source.
func (p *Puller) remoteRepo(name string) string { return p.rp.SourceURL + "#" + name }

// holdBlobs pins every digest the puts reference and makes sure the
// target holds it (ADR 0039 section 6): a pin, then a Stat; a digest the
// target lacks, or whose pin says it must be written again, is fetched
// from the source and Put with its expected digest, which pins it too.
// When missing is not nil, a digest the source answers 404 for is added
// to it and left out of the pins rather than failing the call.
func (p *Puller) holdBlobs(ctx context.Context, lines []record.Line, missing map[blob.Digest]bool) (map[blob.Digest]blob.PinID, error) {
	var ds []blob.Digest
	seen := map[blob.Digest]bool{}
	for _, l := range lines {
		for _, d := range l.Rec.Digests() {
			if !seen[d] {
				seen[d] = true
				ds = append(ds, d)
			}
		}
	}
	slices.SortFunc(ds, func(a, b blob.Digest) int { return bytes.Compare(a[:], b[:]) })
	sizes := declaredSizes(lines)
	out := make(map[blob.Digest]blob.PinID, len(ds))
	for batch := range slices.Chunk(ds, meta.MaxPinBatch) {
		pins, force, err := p.o.Store.PinBlobs(ctx, batch, p.o.PinTTL)
		if err != nil {
			return nil, fmt.Errorf("replication: pinning blobs: %w", err)
		}
		have := blob.Lookup(len(batch), func(i int) (bool, error) {
			if force[i] {
				return false, nil
			}
			return p.o.Blobs.Exists(ctx, batch[i])
		})
		for i, d := range batch {
			out[d] = pins[i]
			if err := have[i].Err; err != nil {
				return nil, fmt.Errorf("replication: blob %s: %w", d, err)
			}
			if have[i].Val {
				continue
			}
			pin, err := p.fetchBlob(ctx, d, sizes[d])
			if missing != nil && isNotFound(err) {
				missing[d] = true
				delete(out, d)
				continue
			}
			if err != nil {
				return nil, err
			}
			if pin != 0 {
				out[d] = pin
			}
		}
	}
	return out, nil
}

// declaredSizes returns the size each record declares for its blobs. A
// blob link declares none.
func declaredSizes(lines []record.Line) map[blob.Digest]int64 {
	out := map[blob.Digest]int64{}
	set := func(d blob.Digest, n int64) {
		if !d.IsZero() && n >= 0 {
			out[d] = n
		}
	}
	for _, l := range lines {
		switch r := l.Rec.(type) {
		case *record.HostedVersion:
			for _, f := range r.Files {
				set(f.Digest, f.Size)
			}
		case *record.HostedFile:
			set(r.Digest, r.Size)
		case *record.OCIManifest:
			set(r.Digest, r.Size)
		case *record.Attestation:
			set(r.BundleDigest, r.BundleSize)
		case *record.SBOM:
			set(r.DocumentDigest, r.DocumentSize)
		}
	}
	return out
}

// maxBlobBytes is the size a blob no record declares may reach: the
// repository's upload bound.
func (p *Puller) maxBlobBytes() int64 {
	if h := p.o.Repo.Hosted; h != nil && h.MaxUploadBytes > 0 {
		return h.MaxUploadBytes
	}
	if p.o.Repo.Format == config.FormatOCI {
		return config.DefaultOCIMaxUploadBytes
	}
	return config.DefaultMaxUploadBytes
}

// fetchBlob copies blob d from the source into the blob store, reading at
// most size bytes (the declared size, or the repository's upload bound
// when no record declares one): a longer answer fails the digest check.
func (p *Puller) fetchBlob(ctx context.Context, d blob.Digest, size int64) (blob.PinID, error) {
	declared := size > 0
	if !declared {
		size = p.maxBlobBytes()
	}
	resp, err := p.get(ctx, "/api/v1/blobs/"+d.String(), url.Values{"repo": {p.source}})
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.ContentLength > size || (declared && resp.ContentLength >= 0 && resp.ContentLength != size) {
		return 0, fmt.Errorf("replication: blob %s: the source sends %d bytes, %d expected", d, resp.ContentLength, size)
	}
	info, err := p.o.Blobs.Put(ctx, io.LimitReader(resp.Body, size), d)
	if err != nil {
		return 0, fmt.Errorf("replication: storing blob %s: %w", d, err)
	}
	p.o.Metrics.fetched(p.o.Repo.Name, info.Size)
	return info.Pin, nil
}

// truncate shortens s to at most n bytes of valid UTF-8 without NUL, so
// a message quoting a remote answer can be stored.
func truncate(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", "")
}
