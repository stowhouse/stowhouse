package scan

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Store is the part of the metadata store the Rescanner uses.
type Store interface {
	meta.Scans
	meta.Locker
	// RescanState and FinishRescan are meta.ScanFindings': the full
	// rescan an admin asked for (ADR 0055).
	RescanState(ctx context.Context) (meta.Rescan, error)
	FinishRescan(ctx context.Context, requestedAt, at time.Time) error
	// ListSBOMComponents is meta.SBOMs': what a ComponentScanner judges.
	ListSBOMComponents(ctx context.Context, id int64) ([]meta.SBOMComponent, error)
}

// Options configure a Rescanner.
type Options struct {
	// Config is the scan block, which must have passed config.Validate.
	Config config.Scan
	// Store holds the SBOMs and results and provides the lock. Required.
	Store Store
	// Blobs holds the SBOM documents. Required.
	Blobs blob.Store
	// Drivers run the scanners. Nil means NewDrivers(Config, Logger),
	// with an osv driver over OSV for each scanner of
	// config.ScanDriverOSV.
	Drivers []Driver
	// OSV holds the OSV vulnerability records and OSVEcosystems names the
	// ecosystems synced, for the scanners of config.ScanDriverOSV (ADR
	// 0140). Required when Config has one and Drivers is nil.
	OSV           OSVStore
	OSVEcosystems []string
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// Logger receives one line per round that scanned something and one
	// per failure. Nil discards.
	Logger *slog.Logger
	// Metrics records scans and rounds. Nil records nothing.
	Metrics *Metrics
	// Jobs records each run (ADR 0116). Nil records none.
	Jobs *jobs.Recorder
}

// Rescanner scans stored SBOMs with the configured scanners (ADR 0042). It
// is safe for concurrent use; Run is meant to run on every replica.
type Rescanner struct {
	o       Options
	drivers []Driver
	now     func() time.Time
	log     *slog.Logger

	mu sync.Mutex
	// lastDB is each scanner's last database version read on this replica,
	// used when a read fails so that a transient failure does not rescan
	// everything twice.
	lastDB map[string]string
}

// New checks o and returns a Rescanner.
func New(o Options) (*Rescanner, error) {
	if o.Store == nil || o.Blobs == nil {
		return nil, errors.New("scan: Options.Store and Options.Blobs are required")
	}
	if o.Config.Interval <= 0 || o.Config.PollInterval <= 0 || o.Config.Concurrency <= 0 {
		return nil, errors.New("scan: interval, poll interval and concurrency must be positive")
	}
	r := &Rescanner{o: o, drivers: o.Drivers, now: o.Now, log: o.Logger, lastDB: map[string]string{}}
	if r.now == nil {
		r.now = time.Now
	}
	if r.log == nil {
		r.log = slog.New(slog.DiscardHandler)
	}
	if r.drivers == nil {
		var err error
		if r.drivers, err = newDrivers(o, r.log); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// Run runs a round now and then every PollInterval until ctx ends.
func (r *Rescanner) Run(ctx context.Context) {
	t := time.NewTicker(r.o.Config.PollInterval.Std())
	defer t.Stop()
	for {
		if _, err := r.Round(ctx); err != nil && ctx.Err() == nil {
			r.log.LogAttrs(ctx, slog.LevelWarn, "scan: rescan round failed", slog.String("error", err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RoundStats counts what a round did.
type RoundStats struct {
	// Ran is false when another replica held the lock.
	Ran bool
	// Scanned and Failed count the scans that succeeded and failed.
	Scanned, Failed int
	// Full is true when the round worked through a full rescan an admin
	// asked for (ADR 0055), and FullDone when it got through all of it.
	Full, FullDone bool
}

// Round takes the rescan lock and, if it gets it, scans for each scanner
// the SBOMs it has never attempted, then those attempted against another
// database version or before the interval, until none is left or the lock
// is lost. A scan that fails is recorded as an attempt; the error returned
// is a store or lock failure that stopped the round.
//
// While a full rescan an admin asked for is pending (ADR 0055), every
// result last attempted before the request is due as well, whatever its
// database version and age, and a round that gets through every scanner
// without a store or lock failure marks the request finished. The lock
// makes that one run at a time across replicas.
func (r *Rescanner) Round(ctx context.Context) (stats RoundStats, err error) {
	lockCtx, unlock, ok, err := meta.TryLockContext(ctx, r.o.Store, meta.LockScanRescan)
	if err != nil {
		return RoundStats{}, fmt.Errorf("scan: rescan lock: %w", err)
	}
	if !ok {
		return RoundStats{}, nil
	}
	defer unlock()
	start := time.Now()
	defer func() { r.o.Jobs.Done(ctx, jobs.Rescan, start, err) }()
	rescan, err := r.o.Store.RescanState(lockCtx)
	if err != nil {
		return RoundStats{Ran: true}, fmt.Errorf("scan: rescan request: %w", err)
	}
	stats = RoundStats{Ran: true, Full: rescan.Pending()}
	var errs []error
	for _, d := range r.drivers {
		err := r.roundFor(lockCtx, d, rescan, &stats)
		r.o.Metrics.round(d.Name(), err == nil, r.now())
		if err != nil {
			errs = append(errs, err)
		}
		if lockCtx.Err() != nil {
			break
		}
	}
	if stats.Scanned+stats.Failed > 0 {
		r.log.LogAttrs(ctx, slog.LevelInfo, "scan: rescan round", slog.Int("scanned", stats.Scanned), slog.Int("failed", stats.Failed))
	}
	if err := context.Cause(lockCtx); err != nil && ctx.Err() == nil {
		errs = append(errs, fmt.Errorf("scan: round stopped: %w", err))
	}
	if stats.Full && len(errs) == 0 && lockCtx.Err() == nil {
		if err := r.o.Store.FinishRescan(lockCtx, rescan.RequestedAt, r.now()); err != nil {
			errs = append(errs, fmt.Errorf("scan: finish the full rescan: %w", err))
		} else {
			stats.FullDone = true
			r.log.LogAttrs(ctx, slog.LevelInfo, "scan: full rescan finished", slog.String("requested_by", rescan.RequestedBy),
				slog.Time("requested_at", rescan.RequestedAt), slog.Int("scanned", stats.Scanned), slog.Int("failed", stats.Failed))
		}
	}
	return stats, errors.Join(errs...)
}

// roundFor is one scanner's part of a round. A pending full rescan moves
// the age at which an attempt is stale up to the request.
func (r *Rescanner) roundFor(ctx context.Context, d Driver, rescan meta.Rescan, stats *RoundStats) error {
	db := r.dbVersion(ctx, d)
	now := r.now()
	stale := now.Add(-r.o.Config.Interval.Std())
	if rescan.Pending() && rescan.RequestedAt.After(stale) {
		stale = rescan.RequestedAt
	}
	var newCursor, staleCursor int64
	for ctx.Err() == nil {
		page, err := r.o.Store.ScanQueue(ctx, meta.ScanQueueQuery{Scanner: d.Name(), Unscanned: true, AfterID: newCursor})
		if err != nil {
			return fmt.Errorf("scan: %s: %w", d.Name(), err)
		}
		if len(page) > 0 {
			newCursor = page[len(page)-1].ID
		} else {
			page, err = r.o.Store.ScanQueue(ctx, meta.ScanQueueQuery{
				Scanner: d.Name(), DBVersion: db, StaleBefore: stale, AfterID: staleCursor,
				Now: now, RetryBase: r.o.Config.PollInterval.Std(),
			})
			if err != nil {
				return fmt.Errorf("scan: %s: %w", d.Name(), err)
			}
			if len(page) == 0 {
				return nil
			}
			staleCursor = page[len(page)-1].ID
		}
		if err := r.scanPage(ctx, d, db, page, stats); err != nil {
			return err
		}
	}
	return nil
}

// dbVersion reads d's database version, falling back to the last one read
// on this replica, or "" (unknown) when none has been. An unknown version
// is no change: the queue then rescans by age alone, and the attempt keeps
// the version it was last made against.
func (r *Rescanner) dbVersion(ctx context.Context, d Driver) string {
	v, err := d.DBVersion(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		v = r.lastDB[d.Name()]
		r.log.LogAttrs(ctx, slog.LevelWarn, "scan: cannot read the scanner's database version",
			slog.String("scanner", d.Name()), slog.String("using", v), slog.String("error", err.Error()))
		return v
	}
	r.lastDB[d.Name()] = v
	return v
}

// scanPage scans page, Concurrency at a time. It returns the first store
// failure, after the scans already started have finished.
func (r *Rescanner) scanPage(ctx context.Context, d Driver, db string, page []meta.SBOM, stats *RoundStats) error {
	sem := make(chan struct{}, r.o.Config.Concurrency)
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	for _, sb := range page {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			ok, err := r.scanOne(ctx, d, db, sb)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err != nil:
				errs = append(errs, err)
			case ok:
				stats.Scanned++
			default:
				stats.Failed++
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

// scanOne scans one SBOM and stores the result or the failed attempt. ok
// reports a successful scan; err a store failure.
func (r *Rescanner) scanOne(ctx context.Context, d Driver, db string, sb meta.SBOM) (ok bool, err error) {
	start := time.Now()
	at := r.now()
	rep, serr := r.scan(ctx, d, sb)
	r.o.Metrics.scan(d.Name(), serr == nil, time.Since(start))
	if serr != nil {
		if ctx.Err() != nil {
			// Stopped by shutdown or a lost lock: not the SBOM's fault,
			// and not recorded; the round reports the stop.
			return false, nil //nolint:nilerr // The scan error is the context's, which Round reports.
		}
		r.log.LogAttrs(ctx, slog.LevelWarn, "scan: scan failed", slog.String("scanner", d.Name()),
			slog.Int64("sbom", sb.ID), slog.String("coordinates", sb.Coordinates.String()), slog.String("error", serr.Error()))
		err := r.o.Store.RecordScanFailure(ctx, meta.ScanFailure{SBOMID: sb.ID, Scanner: d.Name(), Driver: d.Kind(), DBVersion: db,
			At: at, Error: errorText(serr)})
		if err != nil && !errors.Is(err, meta.ErrNotFound) {
			return false, fmt.Errorf("scan: record failed scan of sbom %d: %w", sb.ID, err)
		}
		return false, nil
	}
	_, err = r.o.Store.PutScanResult(ctx, meta.ScanResult{SBOMID: sb.ID, Scanner: d.Name(), Driver: d.Kind(),
		ScannerVersion: rep.ScannerVersion, DBVersion: db, Findings: rep.Findings, ScannedAt: at})
	switch {
	case errors.Is(err, meta.ErrNotFound):
		// The SBOM was removed while it was scanned.
		return false, nil
	case err != nil:
		return false, fmt.Errorf("scan: store scan of sbom %d: %w", sb.ID, err)
	}
	return true, nil
}

// scan scans sb with d: a ComponentScanner by the components indexed from
// it, any other driver by its document, read and verified against its
// digest and size. A report with no targets for an SBOM that lists
// components is a failure: the scanner recognised none of its packages.
func (r *Rescanner) scan(ctx context.Context, d Driver, sb meta.SBOM) (Report, error) {
	if cs, ok := d.(ComponentScanner); ok {
		components, err := r.o.Store.ListSBOMComponents(ctx, sb.ID)
		if err != nil {
			return Report{}, fmt.Errorf("scan: components of sbom %d: %w", sb.ID, err)
		}
		return cs.ScanComponents(ctx, components)
	}
	rc, _, err := r.o.Blobs.Get(ctx, sb.DocumentDigest)
	if err != nil {
		return Report{}, fmt.Errorf("scan: document of sbom %d: %w", sb.ID, err)
	}
	doc, err := io.ReadAll(io.LimitReader(rc, meta.MaxSBOMDocumentBytes+1))
	_ = rc.Close()
	switch {
	case err != nil:
		return Report{}, fmt.Errorf("scan: document of sbom %d: %w", sb.ID, err)
	case int64(len(doc)) != sb.DocumentSize || blob.Digest(sha256.Sum256(doc)) != sb.DocumentDigest:
		return Report{}, fmt.Errorf("scan: document of sbom %d is not the %d bytes recorded as %s", sb.ID, sb.DocumentSize, sb.DocumentDigest)
	}
	rep, err := d.Scan(ctx, doc)
	if err == nil && rep.NoTargets && sb.Components > 0 {
		return Report{}, fmt.Errorf("scan: %s recognised none of the %d components of sbom %d", d.Name(), sb.Components, sb.ID)
	}
	return rep, err
}

// errorText makes err storable as a failed attempt's error: valid UTF-8,
// no NUL, at most meta.MaxScanErrorBytes.
func errorText(err error) string {
	s := strings.ToValidUTF8(strings.ReplaceAll(err.Error(), "\x00", ""), "")
	if len(s) > meta.MaxScanErrorBytes {
		s = strings.ToValidUTF8(s[:meta.MaxScanErrorBytes-3], "") + "..."
	}
	return s
}
