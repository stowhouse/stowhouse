package server

import (
	"context"
	"log/slog"
	"maps"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

const (
	// heldRecordInterval is the least time between two writes of one held
	// name by this replica: a busy typosquat costs one upsert a minute,
	// not one per evaluation that misses the cache.
	heldRecordInterval = time.Minute
	// heldQueueSize bounds the holds waiting to be written; when full, a
	// hold is dropped and the next one of that name writes it.
	heldQueueSize = 1024
	// heldWriteTimeout bounds one write.
	heldWriteTimeout = 5 * time.Second
	// maxHeldRecorded bounds the distinct held names remembered for
	// heldRecordInterval deduplication on one replica.
	maxHeldRecorded = 20000
)

// heldNames is this replica's side of the approval queue of held names
// (ADR 0032, as amended), the policy.ReviewSource of every engine.
//
// Decisions: every poll interval it reads the store's held name
// generation, one single-row query; only when that changed does it read
// the decided names and swap in a new set, so a decision taken on any
// replica applies here within one interval. A decision taken through this
// replica applies at once (ApplyHeldName). Evaluation never queries the store.
//
// Holds: Held hands the record to one background writer through a
// bounded queue, at most once per heldRecordInterval per name, and never
// blocks.
type heldNames struct {
	store    meta.HeldNames
	interval time.Duration
	log      *slog.Logger
	now      func() time.Time

	set atomic.Pointer[reviewSet]

	// mu serialises loads and applies; lastErr belongs to it.
	mu      sync.Mutex
	lastErr string

	// recordedMu guards recorded and pruned. recorded holds, per heldKey,
	// the time the last hold was queued, bounded by maxRecorded.
	recordedMu  sync.Mutex
	recorded    map[string]time.Time
	pruned      time.Time
	maxRecorded int
	queue       chan meta.HeldNameRecord
}

// reviewSet is an immutable set of decisions keyed by heldKey, as of a
// generation (-1 before the first load).
type reviewSet struct {
	gen       int64
	decisions map[string]policy.Review
}

func heldKey(rule, ecosystem, name string) string { return rule + "\x00" + ecosystem + "\x00" + name }

var _ policy.ReviewSource = (*heldNames)(nil)

func newHeldNames(store meta.HeldNames, interval time.Duration, log *slog.Logger) *heldNames {
	if interval <= 0 {
		interval = auth.DefaultRobotPollInterval
	}
	h := &heldNames{
		store:       store,
		interval:    interval,
		log:         log,
		now:         time.Now,
		recorded:    make(map[string]time.Time),
		maxRecorded: maxHeldRecorded,
		queue:       make(chan meta.HeldNameRecord, heldQueueSize),
	}
	h.set.Store(&reviewSet{gen: -1, decisions: map[string]policy.Review{}})
	return h
}

// Review implements policy.ReviewSource.
func (h *heldNames) Review(rule, ecosystem, name string) policy.Review {
	return h.set.Load().decisions[heldKey(rule, ecosystem, name)]
}

// Held implements policy.ReviewSource.
func (h *heldNames) Held(r meta.HeldNameRecord) {
	now := h.now()
	key := heldKey(r.Rule, r.Ecosystem, r.Name)
	h.recordedMu.Lock()
	prev, existed := h.recorded[key]
	if existed && now.Sub(prev) < heldRecordInterval {
		h.recordedMu.Unlock()
		return
	}
	if !existed && len(h.recorded) >= h.maxRecorded {
		if h.pruned.IsZero() || now.Sub(h.pruned) >= heldRecordInterval {
			h.pruned = now
			for k, t := range h.recorded {
				if now.Sub(t) >= heldRecordInterval {
					delete(h.recorded, k)
				}
			}
		}
		if len(h.recorded) >= h.maxRecorded {
			h.recordedMu.Unlock()
			return
		}
	}
	h.recorded[key] = now
	h.recordedMu.Unlock()

	select {
	case h.queue <- r:
	default:
		// Let the next hold of the name try again.
		h.recordedMu.Lock()
		if h.recorded[key].Equal(now) {
			if existed {
				h.recorded[key] = prev
			} else {
				delete(h.recorded, key)
			}
		}
		h.recordedMu.Unlock()
	}
}

// run polls the decisions and writes the queued holds until ctx ends.
func (h *heldNames) run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case r := <-h.queue:
				wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), heldWriteTimeout)
				if err := h.store.RecordHeldName(wctx, r); err != nil {
					h.log.LogAttrs(ctx, slog.LevelWarn, "held names: record a hold", slog.String("rule", r.Rule),
						slog.String("name", r.Name), slog.String("error", err.Error()))
				}
				cancel()
			}
		}
	})
	t := time.NewTicker(h.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case <-t.C:
			_ = h.load(ctx)
		}
	}
}

// load installs the store's decisions if the generation changed since the
// last load. A failure keeps the current set and is logged once per
// distinct error.
func (h *heldNames) load(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	err := h.loadLocked(ctx)
	if err != nil {
		if msg := err.Error(); msg != h.lastErr && ctx.Err() == nil {
			h.lastErr = msg
			h.log.LogAttrs(ctx, slog.LevelError, "held names: load failed; keeping the previous decisions", slog.String("error", msg))
		}
		return err
	}
	h.lastErr = ""
	return nil
}

func (h *heldNames) loadLocked(ctx context.Context) error {
	cur := h.set.Load()
	gen, err := h.store.HeldNameGeneration(ctx)
	if err != nil {
		return err
	}
	if gen == cur.gen {
		return nil
	}
	names, gen, err := h.store.ListHeldNameDecisions(ctx)
	if err != nil {
		return err
	}
	next := &reviewSet{gen: gen, decisions: make(map[string]policy.Review, len(names))}
	for _, n := range names {
		next.decisions[heldKey(n.Rule, n.Ecosystem, n.Name)] = policy.Review{Decision: n.Decision, By: n.DecidedBy}
	}
	h.set.Store(next)
	return nil
}

// ApplyHeldName implements admin.HeldNameAuthority: it installs a decision this replica just stored, without waiting for
// a load. A decision older than the set (its version at or below the
// set's generation) is already in it, or superseded.
func (h *heldNames) ApplyHeldName(n meta.HeldName) {
	h.mu.Lock()
	defer h.mu.Unlock()
	cur := h.set.Load()
	if n.Version <= cur.gen {
		return
	}
	next := &reviewSet{gen: cur.gen, decisions: maps.Clone(cur.decisions)}
	next.decisions[heldKey(n.Rule, n.Ecosystem, n.Name)] = policy.Review{Decision: n.Decision, By: n.DecidedBy}
	h.set.Store(next)
}
