// Package access records when each unit of content was last used (ADR
// 0040, section 3), the input of retention's unused_for rules, and how
// often it was downloaded (ADR 0081).
//
// A download is the hottest path in the binary, so it costs a map write
// under a mutex and nothing else. Each replica coalesces touches of one
// unit in memory, throttles a unit it persisted less than
// access.resolution ago, and writes the buffer in batches every
// access.flush_interval; the store skips a row another replica has just
// written. A download is not throttled: its count is written by the next
// flush, one row for however many there were. A failed flush keeps its
// touches for the next one, and a full buffer drops new touches while
// flushing fails: a download never waits for, or fails because of, access
// tracking. A lost touch can only make a unit look older than it is, by
// less than retention's floors allow for, and a lost count only lower.
package access

import (
	"container/list"
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

// Store is the metadata store the tracker writes to.
type Store interface {
	TouchAccess(ctx context.Context, touches []meta.AccessTouch, resolution time.Duration) (int64, error)
}

// Options configure a Tracker.
type Options struct {
	// Config is the access block (validated).
	Config config.Access
	// Store receives the flushes. Required when Config.Enabled.
	Store Store
	// Registry, when set, gets the tracker's metrics.
	Registry *metrics.Registry
	// Logger receives flush failures; nil discards.
	Logger *slog.Logger
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// key is one unit.
type key struct {
	repo, name, version string
}

// use is what is buffered of one unit.
type use struct {
	at time.Time
	// due is whether the last access is to be written; false for downloads
	// of a unit whose last access was written within the resolution.
	due bool
	// downloads were completed since the last flush, the last at downloaded.
	downloads  int64
	downloaded time.Time
}

// add merges v, buffered earlier or later than u, into u.
func (u use) add(v use) use {
	if v.at.After(u.at) {
		u.at = v.at
	}
	if v.downloaded.After(u.downloaded) {
		u.downloaded = v.downloaded
	}
	u.due = u.due || v.due
	u.downloads += v.downloads
	return u
}

// Tracker buffers downloads and flushes them. A nil *Tracker, or one whose
// configuration is disabled, records nothing. It is safe for concurrent
// use.
type Tracker struct {
	cfg   config.Access
	store Store
	log   *slog.Logger
	now   func() time.Time

	mu      sync.Mutex
	pending map[key]use
	// persisted remembers, for at most MaxPending keys, when each was last
	// written: the throttle.
	persisted map[key]*list.Element
	order     *list.List // of persistedEntry, most recent first
	failing   bool
	full      chan struct{}

	flushMu sync.Mutex // one flush at a time

	pendingGauge *metrics.GaugeVec
	flushedRows  *metrics.CounterVec
	flushErrors  *metrics.CounterVec
	dropped      *metrics.CounterVec
}

type persistedEntry struct {
	k  key
	at time.Time
}

// New returns a Tracker.
func New(o Options) *Tracker {
	t := &Tracker{cfg: o.Config, store: o.Store, log: o.Logger, now: o.Now,
		pending: map[key]use{}, persisted: map[key]*list.Element{}, order: list.New(), full: make(chan struct{}, 1)}
	if t.log == nil {
		t.log = slog.New(slog.DiscardHandler)
	}
	if t.now == nil {
		t.now = time.Now
	}
	if t.store == nil {
		t.cfg.Enabled = false
	}
	if r := o.Registry; r != nil {
		t.pendingGauge = r.NewGaugeVec("stowhouse_access_pending", "Downloads buffered for the next access flush.")
		t.flushedRows = r.NewCounterVec("stowhouse_access_flushed_rows_total", "Access rows written by flushes.")
		t.flushErrors = r.NewCounterVec("stowhouse_access_flush_errors_total", "Access flushes that failed; their downloads stay buffered.")
		t.dropped = r.NewCounterVec("stowhouse_access_dropped_total", "Downloads not recorded because the access buffer was full while flushing failed.")
	}
	return t
}

func (t *Tracker) enabled() bool { return t != nil && t.cfg.Enabled }

// Touch records a use of the unit c names in repo: a version, a
// generic file (no version) or an OCI manifest (its digest as version).
// The blobs of an OCI image (no version) are not units and are ignored.
func (t *Tracker) Touch(repo string, c coord.Coordinates) { t.record(repo, c, 0) }

// Download records a use of the unit c names in repo, as Touch, that is
// one download of it.
func (t *Tracker) Download(repo string, c coord.Coordinates) { t.record(repo, c, 1) }

func (t *Tracker) record(repo string, c coord.Coordinates, downloads int64) {
	if !t.enabled() || repo == "" || c.Name == "" || (c.Ecosystem == config.FormatOCI && c.Version == "") {
		return
	}
	k := key{repo, c.Name, c.Version}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	u := use{at: now, due: true, downloads: downloads}
	if e, ok := t.persisted[k]; ok && now.Sub(e.Value.(persistedEntry).at) < t.cfg.Resolution.Std() {
		if downloads == 0 {
			return
		}
		u.due = false
	}
	if downloads > 0 {
		u.downloaded = now
	}
	if p, ok := t.pending[k]; ok {
		t.pending[k] = p.add(u)
		return
	}
	n := len(t.pending)
	if n >= t.cfg.MaxPending {
		select {
		case t.full <- struct{}{}:
		default:
		}
		// Headroom while the flush that the full buffer asked for runs;
		// none while flushing fails.
		if t.failing || n >= 2*t.cfg.MaxPending {
			t.count(t.dropped, 1)
			return
		}
	}
	t.pending[k] = u
	t.setPending(n + 1)
}

func (t *Tracker) count(c *metrics.CounterVec, n float64) {
	if c != nil {
		c.With().Add(n)
	}
}

func (t *Tracker) setPending(n int) {
	if t.pendingGauge != nil {
		t.pendingGauge.With().Set(float64(n))
	}
}

// Pending returns the number of buffered units.
func (t *Tracker) Pending() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.pending)
}

// Flush writes the buffer, a chunk that the store writes whole or not at
// all at a time. On failure the touches not written stay buffered (merged
// with newer ones) and the error is returned; those written do not, or
// their downloads would be counted twice. That happens still to the one
// chunk whose commit's answer was lost.
func (t *Tracker) Flush(ctx context.Context) error {
	if !t.enabled() {
		return nil
	}
	t.flushMu.Lock()
	defer t.flushMu.Unlock()
	t.mu.Lock()
	batch := t.pending
	t.pending = make(map[key]use, len(batch))
	t.setPending(0)
	t.mu.Unlock()
	if len(batch) == 0 {
		return nil
	}
	touches := make([]meta.AccessTouch, 0, len(batch))
	for k, u := range batch {
		touches = append(touches, meta.AccessTouch{Repo: k.repo, Name: k.name, Version: k.version, At: u.at,
			Downloads: u.downloads, DownloadedAt: u.downloaded})
	}
	// In key order across the chunks, as the store sorts within one.
	touches = meta.SortTouches(touches)
	var n int64
	var err error
	for len(touches) > 0 {
		chunk := touches[:min(meta.AccessChunk, len(touches))]
		var wrote int64
		if wrote, err = t.store.TouchAccess(ctx, chunk, t.cfg.Resolution.Std()); err != nil {
			break
		}
		n += wrote
		touches = touches[len(chunk):]
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.count(t.flushedRows, float64(n))
	for _, left := range touches {
		k := key{left.Repo, left.Name, left.Version}
		t.pending[k] = t.pending[k].add(batch[k])
		delete(batch, k)
	}
	for k, u := range batch {
		if u.due {
			t.remember(k, u.at)
		}
	}
	if err != nil {
		t.failing = true
		t.setPending(len(t.pending))
		t.count(t.flushErrors, 1)
		t.log.LogAttrs(ctx, slog.LevelWarn, "access: flush failed; downloads stay buffered",
			slog.Int("pending", len(t.pending)), slog.String("error", err.Error()))
		return err
	}
	t.failing = false
	return nil
}

// remember records that k was persisted at at, evicting the least
// recently persisted key beyond MaxPending. The caller holds t.mu.
func (t *Tracker) remember(k key, at time.Time) {
	if e, ok := t.persisted[k]; ok {
		if old := e.Value.(persistedEntry).at; old.After(at) {
			at = old
		}
		e.Value = persistedEntry{k, at}
		t.order.MoveToFront(e)
		return
	}
	t.persisted[k] = t.order.PushFront(persistedEntry{k, at})
	for t.order.Len() > t.cfg.MaxPending {
		last := t.order.Back()
		t.order.Remove(last)
		delete(t.persisted, last.Value.(persistedEntry).k)
	}
}

// shutdownFlushTimeout bounds the flush at shutdown.
const shutdownFlushTimeout = 10 * time.Second

// Run flushes every flush_interval, and when the buffer fills, until ctx
// ends; then it flushes once more, so a drained replica loses nothing.
func (t *Tracker) Run(ctx context.Context) {
	if !t.enabled() {
		return
	}
	tick := time.NewTicker(t.cfg.FlushInterval.Std())
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownFlushTimeout)
			_ = t.Flush(fctx)
			cancel()
			return
		case <-tick.C:
		case <-t.full:
		}
		_ = t.Flush(ctx)
	}
}
