// Package osv keeps a local copy of the OSV malicious-package advisories
// (IDs starting "MAL-") the osv-malicious policy rule checks, and decides
// whether a package version is affected by one.
//
// The rule runs in the request path (ADR 0003), so it cannot query osv.dev
// per request: that would add a network round trip to every install and
// make every install fail when osv.dev does. Instead a background Syncer
// downloads each ecosystem's bulk export
// (<url>/<ecosystem>/all.zip) on an interval, keeps only the MAL- records and
// replaces the ecosystem's records in the metadata store in one transaction.
//
// Downloads are conditional (ETag / Last-Modified from the last success), so
// an unchanged feed costs one 304. A failed download, a corrupt archive or a
// store error leaves the previous data in place and records the error in the
// feed state: a feed outage serves the last good data, and its staleness is
// visible through FeedState.LastSuccess.
//
// Several replicas share one metadata store (ADR 0004). Each sync of an
// ecosystem runs under a cluster-wide meta.Locker lock, and a replica that
// finds the lock held, or the feed attempted recently by another replica,
// skips that tick, so the cluster downloads each feed about once per
// interval. The work is safe to overlap if the lock is ever lost, because
// ReplaceMalicious is atomic.
//
// With osv.vulnerabilities the same download also yields the ecosystem's
// other records, its vulnerabilities, for the osv-vulnerability rule
// (ADR 0072). They are stored apart, with a feed state of their own, and
// Advisories decides which of them cover a version.
package osv

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/urlguard"
)

// DefaultMaxDownloadBytes bounds one bulk export download when
// Options.MaxDownloadBytes is zero. The npm export is about 220 MB in
// November 2026; the bound leaves ample room for growth while stopping a
// misbehaving server from filling the disk.
const DefaultMaxDownloadBytes = 4 << 30

// maxErrorText bounds FeedState.LastError.
const maxErrorText = 1024

// ErrTooLarge is wrapped by the error for a download larger than the limit.
var ErrTooLarge = errors.New("osv: download too large")

// ErrNoVulnerabilities is wrapped by the error for an export without one
// vulnerability record, when osv.vulnerabilities asks for them. No real
// export is like that, but a mirror that carries only the malicious-package
// records is, and storing nothing would pass every version.
var ErrNoVulnerabilities = errors.New("osv: export has no vulnerability records")

// Store is the part of the metadata store the Syncer uses. meta.Store
// satisfies it.
type Store interface {
	meta.Malicious
	meta.Locker
}

// LockName returns the meta.Locker lock name serialising syncs of one
// ecosystem across replicas.
func LockName(ecosystem string) string { return meta.LockOSVSync + ":" + ecosystem }

// Outcome says how one sync of one ecosystem ended.
type Outcome string

// Outcomes.
const (
	// OutcomeSkipped means this replica did nothing: another replica holds
	// the ecosystem's lock, or attempted a sync less than half an interval
	// ago.
	OutcomeSkipped Outcome = "skipped"
	// OutcomeNotModified means upstream answered 304; the data is current.
	OutcomeNotModified Outcome = "not_modified"
	// OutcomeUpdated means a new export was downloaded and stored.
	OutcomeUpdated Outcome = "updated"
	// OutcomeFailed means the sync failed; the previous data is kept.
	OutcomeFailed Outcome = "failed"
)

// Result describes one sync of one ecosystem.
type Result struct {
	Ecosystem string
	Outcome   Outcome
	// Records is the number of malicious-package records held after the
	// sync (unchanged unless Outcome is OutcomeUpdated; 0 when skipped).
	Records int
	// Vulnerabilities is the number of vulnerability records held after the
	// sync, likewise; 0 when Options.Vulnerabilities is nil.
	Vulnerabilities int
	// Archive describes the export read, for OutcomeUpdated.
	Archive ArchiveStats
	// Duration is the wall time of the sync.
	Duration time.Duration
	// Err is the failure, for OutcomeFailed.
	Err error
}

// Observer receives every sync result, so that metrics attach without this
// package depending on them. It is called synchronously from the Syncer's
// goroutine and must be safe for concurrent use.
type Observer interface {
	ObserveSync(r Result)
}

// NopObserver ignores every event.
type NopObserver struct{}

// ObserveSync implements Observer.
func (NopObserver) ObserveSync(Result) {}

// MultiObserver returns an Observer that passes every result to each of obs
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

func (m multiObserver) ObserveSync(r Result) {
	for _, o := range m {
		o.ObserveSync(r)
	}
}

// Options configure a Syncer.
type Options struct {
	// Config is the osv block, which must have passed config.Validate.
	Config config.OSV
	// Store holds the records and feed state and provides the lock.
	// Required.
	Store Store
	// Vulnerabilities holds the vulnerability records and their feed
	// state. Required with Config.Vulnerabilities, and ignored without.
	Vulnerabilities meta.Vulnerabilities
	// HTTPClient downloads exports. Its Timeout should be zero: each
	// download is bounded by Config.Timeout. Nil means a client with a
	// private clone of http.DefaultTransport. NewSyncer uses a copy whose
	// CheckRedirect follows at most MaxRedirects redirects, only within the
	// configured URL's origin and never from https to http, before calling
	// the original CheckRedirect, if any. The public bucket
	// (osv-vulnerabilities.storage.googleapis.com) answers directly and
	// does not redirect, so a cross-origin redirect means a misconfigured
	// or hostile mirror and fails the sync.
	HTTPClient *http.Client
	// Now is the clock for feed state times. Nil means time.Now.
	Now func() time.Time
	// TempDir is where downloads are spooled. Empty means os.TempDir().
	TempDir string
	// MaxDownloadBytes bounds one export download. Zero means
	// Config.MaxDownloadBytes, or DefaultMaxDownloadBytes when that is zero
	// too.
	MaxDownloadBytes int64
	// MaxEntryBytes bounds one decompressed advisory. Zero means
	// DefaultMaxEntryBytes.
	MaxEntryBytes int64
	// Version is the stowhouse version sent in the User-Agent header
	// "stowhouse/<Version>". Empty means "dev".
	Version string
	// Logger receives one line per sync that did something. Nil discards.
	Logger *slog.Logger
	// Observer receives every sync result. Nil means NopObserver.
	Observer Observer
}

// Syncer downloads OSV exports into the metadata store. It is safe for
// concurrent use.
type Syncer struct {
	o         Options
	http      *http.Client
	now       func() time.Time
	log       *slog.Logger
	obs       Observer
	userAgent string
}

// NewSyncer checks o and returns a Syncer.
func NewSyncer(o Options) (*Syncer, error) {
	if o.Store == nil {
		return nil, errors.New("osv: Options.Store is required")
	}
	if !o.Config.Vulnerabilities {
		o.Vulnerabilities = nil
	} else if o.Vulnerabilities == nil {
		return nil, errors.New("osv: Options.Vulnerabilities is required with osv.vulnerabilities")
	}
	if o.Config.SyncInterval <= 0 || o.Config.Timeout <= 0 {
		return nil, errors.New("osv: sync interval and timeout must be positive")
	}
	if u, err := url.Parse(o.Config.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("osv: URL %q is not an absolute http(s) URL", o.Config.URL)
	}
	s := &Syncer{o: o, http: o.HTTPClient, now: o.Now, log: o.Logger, obs: o.Observer}
	if s.http == nil {
		s.http = &http.Client{Transport: http.DefaultTransport.(*http.Transport).Clone()}
	}
	hc := *s.http
	hc.CheckRedirect = checkRedirect(o.Config.URL, hc.CheckRedirect)
	s.http = &hc
	if s.now == nil {
		s.now = time.Now
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.obs == nil {
		s.obs = NopObserver{}
	}
	if s.o.MaxDownloadBytes <= 0 {
		s.o.MaxDownloadBytes = o.Config.MaxDownloadBytes
	}
	if s.o.MaxDownloadBytes <= 0 {
		s.o.MaxDownloadBytes = DefaultMaxDownloadBytes
	}
	v := o.Version
	if v == "" {
		v = "dev"
	}
	s.userAgent = "stowhouse/" + v
	return s, nil
}

// MaxRedirects is how many redirects one export download may follow.
const MaxRedirects = 5

// ErrRedirectRefused is wrapped by download errors for a redirect outside
// the configured OSV URL's origin, from https to http, or past MaxRedirects.
var ErrRedirectRefused = errors.New("osv: redirect refused")

// checkRedirect returns the CheckRedirect of a Syncer's http.Client.
func checkRedirect(base string, next func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		prev := via[len(via)-1].URL
		switch {
		case len(via) > MaxRedirects:
			return fmt.Errorf("%w: more than %d redirects", ErrRedirectRefused, MaxRedirects)
		case urlguard.Downgrade(prev, req.URL):
			return fmt.Errorf("%w: %s downgrades to %s", ErrRedirectRefused, prev.Redacted(), req.URL.Redacted())
		case !urlguard.SameOrigin(req.URL.String(), base):
			return fmt.Errorf("%w: %s redirects off the osv.url origin to %s", ErrRedirectRefused, prev.Redacted(), req.URL.Redacted())
		case next != nil:
			return next(req, via)
		}
		return nil
	}
}

// Run syncs every configured ecosystem now and then every SyncInterval,
// until ctx is done. Failures are logged and reported to the Observer, never
// returned: a failing feed keeps its last good data and is retried on the
// next tick.
func (s *Syncer) Run(ctx context.Context) {
	t := time.NewTicker(s.o.Config.SyncInterval.Std())
	defer t.Stop()
	for {
		for _, eco := range s.o.Config.Ecosystems {
			if ctx.Err() != nil {
				return
			}
			_, _ = s.sync(ctx, eco, false)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// SyncOnce syncs one ecosystem now, unless another replica holds its lock
// (OutcomeSkipped). Unlike Run it does not skip a feed attempted recently.
// The returned error is Result.Err.
func (s *Syncer) SyncOnce(ctx context.Context, ecosystem string) (Result, error) {
	return s.sync(ctx, ecosystem, true)
}

func (s *Syncer) sync(ctx context.Context, eco string, force bool) (Result, error) {
	start := time.Now()
	r := s.syncLocked(ctx, eco, force)
	r.Ecosystem = eco
	r.Duration = time.Since(start)
	s.obs.ObserveSync(r)
	switch r.Outcome {
	case OutcomeFailed:
		s.log.LogAttrs(ctx, slog.LevelWarn, "osv sync failed; keeping previous data",
			slog.String("ecosystem", eco), slog.Int("records", r.Records), slog.String("error", r.Err.Error()))
	case OutcomeUpdated:
		s.log.LogAttrs(ctx, slog.LevelInfo, "osv sync updated",
			slog.String("ecosystem", eco), slog.Int("records", r.Records),
			slog.Int("entries", r.Archive.Entries), slog.Int("skipped_entries", r.Archive.Skipped),
			slog.Int("dropped_affected", r.Archive.DroppedAffected),
			slog.Duration("duration", r.Duration))
		if s.o.Vulnerabilities != nil {
			s.logVulnerabilities(ctx, eco, r)
		}
		if r.Archive.DroppedAffected > 0 {
			s.log.LogAttrs(ctx, slog.LevelWarn, "osv sync dropped affected packages with unstorable names, versions or ranges; they will not be blocked",
				slog.String("ecosystem", eco), slog.Int("dropped_affected", r.Archive.DroppedAffected))
		}
	case OutcomeNotModified:
		s.log.LogAttrs(ctx, slog.LevelDebug, "osv sync not modified", slog.String("ecosystem", eco))
	}
	return r, r.Err
}

func (s *Syncer) logVulnerabilities(ctx context.Context, eco string, r Result) {
	s.log.LogAttrs(ctx, slog.LevelInfo, "osv vulnerability records updated",
		slog.String("ecosystem", eco), slog.Int("records", r.Vulnerabilities),
		slog.Int("unrated", r.Archive.Unrated), slog.Int("dropped_affected", r.Archive.DroppedVulnerable))
}

// feedStates are the states of the feeds one export fills.
type feedStates struct {
	malicious meta.FeedState
	// vulnerable is the state of the vulnerability records; unused when
	// they are not kept.
	vulnerable meta.FeedState
	// maliciousStored is set once the attempt under way has stored new
	// malicious-package records, whose state a later failure must leave.
	maliciousStored bool
}

func (s *Syncer) readStates(ctx context.Context, eco string) (*feedStates, error) {
	read := func(get func(context.Context, string) (meta.FeedState, error)) (meta.FeedState, error) {
		st, err := get(ctx, eco)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			return meta.FeedState{Ecosystem: eco}, nil
		case err != nil:
			return st, fmt.Errorf("osv: %s: read feed state: %w", eco, err)
		}
		return st, nil
	}
	var f feedStates
	var err error
	if f.malicious, err = read(s.o.Store.GetFeedState); err != nil {
		return nil, err
	}
	if s.o.Vulnerabilities != nil {
		if f.vulnerable, err = read(s.o.Vulnerabilities.GetVulnerabilityFeed); err != nil {
			return nil, err
		}
	}
	return &f, nil
}

// putStates records an attempt that replaced nothing in a state: change is
// applied to each, except to the malicious one after its records were
// stored.
func (s *Syncer) putStates(ctx context.Context, f *feedStates, change func(*meta.FeedState)) error {
	var errs []error
	if !f.maliciousStored {
		change(&f.malicious)
		errs = append(errs, s.o.Store.PutFeedState(ctx, f.malicious))
	}
	if s.o.Vulnerabilities != nil {
		change(&f.vulnerable)
		errs = append(errs, s.o.Vulnerabilities.PutVulnerabilityFeed(ctx, f.vulnerable))
	}
	return errors.Join(errs...)
}

// attemptedWithin reports whether every feed the export fills was attempted
// less than d before now.
func (s *Syncer) attemptedWithin(f *feedStates, now time.Time, d time.Duration) bool {
	recent := func(st meta.FeedState) bool { return !st.LastAttempt.IsZero() && now.Sub(st.LastAttempt) < d }
	return recent(f.malicious) && (s.o.Vulnerabilities == nil || recent(f.vulnerable))
}

// validators returns the state whose validators make the download
// conditional, or a zero one for an unconditional download: a 304 must mean
// that every feed holds the export upstream still has. That is not so when
// osv.vulnerabilities was just turned on, or storing the second of the two
// failed.
func (s *Syncer) validators(f *feedStates) meta.FeedState {
	m, v := f.malicious, f.vulnerable
	if m.LastSuccess.IsZero() || s.o.Vulnerabilities != nil &&
		(v.LastSuccess.IsZero() || v.ETag != m.ETag || v.LastModified != m.LastModified) {
		return meta.FeedState{}
	}
	return m
}

func (s *Syncer) syncLocked(ctx context.Context, eco string, force bool) Result {
	failed := func(err error) Result { return Result{Outcome: OutcomeFailed, Err: err} }
	// The work runs on lockCtx, which ends if the lock's session dies, so
	// a replica that lost the lock stops instead of syncing alongside the
	// one that took it over.
	lockCtx, unlock, ok, err := meta.TryLockContext(ctx, s.o.Store, LockName(eco))
	if err != nil {
		return failed(fmt.Errorf("osv: %s: lock: %w", eco, err))
	}
	if !ok {
		return Result{Outcome: OutcomeSkipped}
	}
	defer unlock()
	ctx = lockCtx

	states, err := s.readStates(ctx, eco)
	if err != nil {
		return failed(err)
	}
	attempt := s.now()
	if !force && s.attemptedWithin(states, attempt, s.o.Config.SyncInterval.Std()/2) {
		return Result{Outcome: OutcomeSkipped}
	}

	r, err := s.download(ctx, eco, states, attempt)
	if err == nil {
		return r
	}
	if errors.Is(context.Cause(ctx), meta.ErrLockLost) {
		// The feed state is another replica's to record now.
		return failed(fmt.Errorf("osv: %s: sync stopped: %w", eco, meta.ErrLockLost))
	}
	text := Sanitize(err.Error(), maxErrorText)
	perr := s.putStates(ctx, states, func(st *meta.FeedState) {
		st.LastAttempt = attempt
		st.LastError = text
	})
	if perr != nil {
		err = errors.Join(err, fmt.Errorf("osv: %s: record failure: %w", eco, perr))
	}
	return Result{Outcome: OutcomeFailed, Records: states.malicious.Records, Vulnerabilities: states.vulnerable.Records, Err: err}
}

// download fetches the export conditionally and stores it. It returns the
// result after the store was updated, or an error with states saying what
// the store holds: either nothing changed, or only the malicious-package
// records did.
func (s *Syncer) download(ctx context.Context, eco string, states *feedStates, attempt time.Time) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, s.o.Config.Timeout.Std())
	defer cancel()

	u := strings.TrimSuffix(s.o.Config.URL, "/") + "/" + url.PathEscape(eco) + "/all.zip"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return Result{}, fmt.Errorf("osv: %s: build request: %w", eco, err)
	}
	req.Header.Set("User-Agent", s.userAgent)
	have := s.validators(states)
	if have.ETag != "" {
		req.Header.Set("If-None-Match", have.ETag)
	}
	if have.LastModified != "" {
		req.Header.Set("If-Modified-Since", have.LastModified)
	}
	resp, err := s.http.Do(req) //nolint:gosec // The URL is built from the operator's configured OSV base URL.
	if err != nil {
		return Result{}, fmt.Errorf("osv: %s: %w", eco, err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNotModified:
		if have.LastSuccess.IsZero() {
			return Result{}, fmt.Errorf("osv: %s: GET %s: 304 to an unconditional request", eco, u)
		}
		success := s.now()
		err := s.putStates(ctx, states, func(st *meta.FeedState) {
			st.LastAttempt = attempt
			st.LastSuccess = success
			st.LastError = ""
		})
		if err != nil {
			return Result{}, fmt.Errorf("osv: %s: record not-modified: %w", eco, err)
		}
		return Result{Outcome: OutcomeNotModified, Records: states.malicious.Records, Vulnerabilities: states.vulnerable.Records}, nil
	case http.StatusOK:
	default:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return Result{}, fmt.Errorf("osv: %s: GET %s: unexpected status %d %s", eco, u, resp.StatusCode, http.StatusText(resp.StatusCode))
	}

	records, vulns, stats, err := s.spoolAndRead(resp, eco)
	if err != nil {
		return Result{}, err
	}
	st := meta.FeedState{
		Ecosystem:    eco,
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
		LastAttempt:  attempt,
		LastSuccess:  s.now(),
	}
	if err := s.o.Store.ReplaceMalicious(ctx, eco, records, st); err != nil {
		return Result{}, fmt.Errorf("osv: %s: store %d records: %w", eco, len(records), err)
	}
	st.Records = len(records)
	states.malicious, states.maliciousStored = st, true
	if s.o.Vulnerabilities != nil {
		if len(vulns) == 0 {
			return Result{}, fmt.Errorf("%w: %s", ErrNoVulnerabilities, eco)
		}
		if err := s.o.Vulnerabilities.ReplaceVulnerabilities(ctx, eco, vulns, st); err != nil {
			return Result{}, fmt.Errorf("osv: %s: store %d vulnerability records: %w", eco, len(vulns), err)
		}
	}
	return Result{Outcome: OutcomeUpdated, Records: len(records), Vulnerabilities: len(vulns), Archive: stats}, nil
}

// spoolAndRead streams the body to a temporary file (zip needs random
// access, and the export is too large to hold in memory) and reads the
// records from it.
func (s *Syncer) spoolAndRead(resp *http.Response, eco string) ([]meta.MaliciousRecord, []meta.VulnerabilityRecord, ArchiveStats, error) {
	limit := s.o.MaxDownloadBytes
	if resp.ContentLength > limit {
		return nil, nil, ArchiveStats{}, fmt.Errorf("%w: %s export declares %d bytes, limit %d", ErrTooLarge, eco, resp.ContentLength, limit)
	}
	f, err := os.CreateTemp(s.o.TempDir, "stowhouse-osv-*.zip")
	if err != nil {
		return nil, nil, ArchiveStats{}, fmt.Errorf("osv: %s: spool: %w", eco, err)
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}()
	n, err := io.Copy(f, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, nil, ArchiveStats{}, fmt.Errorf("osv: %s: download: %w", eco, err)
	}
	if n > limit {
		return nil, nil, ArchiveStats{}, fmt.Errorf("%w: %s export exceeds %d bytes", ErrTooLarge, eco, limit)
	}
	if resp.ContentLength >= 0 && n != resp.ContentLength {
		return nil, nil, ArchiveStats{}, fmt.Errorf("osv: %s: download cut short: %d of %d bytes", eco, n, resp.ContentLength)
	}
	records, vulns, stats, err := readArchive(f, n, eco, s.o.MaxEntryBytes, s.o.Vulnerabilities != nil)
	if err != nil {
		return nil, nil, stats, fmt.Errorf("osv: %s: %w", eco, err)
	}
	return records, vulns, stats, nil
}
