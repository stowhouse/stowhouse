package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// readyTimeout bounds one readiness check, all probes together.
const readyTimeout = 3 * time.Second

// readyInterval is how often a serving node runs the readiness check on
// its own, besides the checks /readyz runs, so stowhouse_ready and
// stowhouse_readiness_check_failures_total stay current whether or not
// anything probes the node (and a store fault is counted at this pace
// even with no kubelet probe).
const readyInterval = 10 * time.Second

// readyLogInterval is the least time between two log lines about the same
// failing check: anyone may ask /readyz, as often as they like.
const readyLogInterval = time.Minute

// probeContent is the blob readiness reads. New stores it at startup (Put
// is idempotent and content-addressed, so every replica shares one copy),
// which proves write access before the node serves; /readyz then Stats it.
// Asking for an existing key needs only read access: probing a missing key
// would need s3:ListBucket (storage.objects.list on Google Cloud), without
// which the service answers 403 instead of 404.
// Blob garbage collection, when it arrives, must never delete it.
var probeContent = []byte("stowhouse readiness probe\n")

// probeDigest is the digest of probeContent.
var probeDigest = blob.Sum(probeContent)

// ProbeDigest is the readiness probe blob's digest: a static root of blob
// garbage collection (ADR 0038), which nothing references.
func ProbeDigest() blob.Digest { return probeDigest }

// readinessStore is the part of the metadata store readiness uses.
type readinessStore interface {
	meta.Malicious
	meta.Vulnerabilities
	meta.Exploits
	Ping(ctx context.Context) error
}

// Readiness check names, the values of the check label of
// stowhouse_readiness_check_failures_total.
// They are metrics.ReadinessChecks, whose series exist from start at 0.
const (
	checkMetadataStore = "metadata_store"
	checkBlobStore     = "blob_store"
	checkOSV           = "osv"
	checkExploitFeeds  = "exploit_feeds"
)

// readinessObserver receives each readiness check's result (the server's
// metrics).
type readinessObserver interface {
	ObserveReadiness(ready bool, failed []string)
}

// readiness answers /readyz. A node is ready when it can serve a request
// end to end from its own state:
//
//   - the metadata store answers a ping;
//   - the blob store returns the readiness probe blob New stored;
//   - every OSV feed that a fail-closed, non-dry-run osv-malicious or
//     osv-vulnerability rule of a repository that is not itself in dry-run
//     depends on has synced at least once in the cluster (the feed state is
//     shared, so one replica's first sync readies them all), unless
//     osv.readiness_grace has passed since start. Before that first sync
//     such a rule refuses every version, so the node is not worth sending
//     traffic to;
//   - likewise every exploit feed that such a vulnerability or
//     osv-vulnerability rule has a condition on (ADR 0099), unless
//     exploit_feeds.readiness_grace has passed. Before its first sync the
//     rule refuses every version with a finding the feed could decide.
//
// Upstream registries and later feed failures are deliberately not
// checked: stowhouse serves cached metadata and the last good feed through
// them, and a shared upstream outage must not take every replica out of
// the load balancer at once. A feed seen synced stays synced in
// memory, so readiness does not flap with the feed.
type readiness struct {
	store    readinessStore
	blobs    blob.Store
	observer readinessObserver
	log      *slog.Logger
	// grace is how long after start a feed of each kind may gate; 0 is
	// for ever.
	grace map[feedKind]time.Duration
	start time.Time
	now   func() time.Time
	// interval is the pace of run's own checks (readyInterval).
	interval time.Duration

	// draining is set when Serve begins shutting down: /readyz then
	// answers 503 at once, without probing, so the node leaves load
	// balancer rotation during the drain delay.
	draining atomic.Bool

	mu sync.Mutex
	// feeds are the feeds the served routes depend on (see
	// gatingFeeds), replaced whole whenever the routes are
	// (Server.installRoutes).
	feeds  []gatingFeed
	synced map[gatingFeed]bool
	// lastReady and lastAt are the result and time of the latest check,
	// for a reader that must not probe the stores itself (the UI's status
	// footer). lastAt is zero until a check has finished.
	lastReady bool
	lastAt    time.Time
	// logged is when each failing check's error was last logged.
	logged map[string]time.Time
}

func newReadiness(cfg *config.Config, store readinessStore, blobs blob.Store, observer readinessObserver, log *slog.Logger, now func() time.Time) *readiness {
	return &readiness{
		store:    store,
		blobs:    blobs,
		observer: observer,
		log:      log,
		feeds:    gatingFeeds(cfg, cfg.Repositories),
		grace: map[feedKind]time.Duration{feedMalicious: cfg.OSV.ReadinessGrace.Std(), feedVulnerabilities: cfg.OSV.ReadinessGrace.Std(),
			feedExploits: cfg.ExploitFeeds.ReadinessGrace.Std()},
		start:    now(),
		now:      now,
		interval: readyInterval,
		synced:   map[gatingFeed]bool{},
		logged:   map[string]time.Time{},
	}
}

// feedKind says which feed state a gatingFeed has.
type feedKind int

const (
	// feedMalicious and feedVulnerabilities are the two feeds a sync of an
	// OSV ecosystem fills (ADR 0072).
	feedMalicious feedKind = iota
	feedVulnerabilities
	// feedExploits is an exploit feed (ADR 0099).
	feedExploits
)

// gatingFeed is a feed readiness waits for.
type gatingFeed struct {
	kind feedKind
	// name is the OSV ecosystem or the exploit feed.
	name string
}

// String is how /readyz names the feed.
func (f gatingFeed) String() string {
	switch f.kind {
	case feedVulnerabilities:
		return "osv " + f.name + " vulnerabilities"
	case feedExploits:
		return "exploit feed " + f.name
	default:
		return "osv " + f.name
	}
}

// check is the readiness check f belongs to.
func (f gatingFeed) check() string {
	if f.kind == feedExploits {
		return checkExploitFeeds
	}
	return checkOSV
}

// gatingFeeds returns, sorted, the feeds readiness waits for: those of the
// repositories among repos with an enforcing (not dry-run) fail-closed
// osv-malicious, osv-vulnerability or vulnerability rule that reads one,
// which cfg must resolve (for a runtime repository, the effective
// configuration that holds its runtime rules). A repository in dry-run
// cannot refuse, so it never gates readiness.
func gatingFeeds(cfg *config.Config, repos []config.Repository) []gatingFeed {
	var out []gatingFeed
	add := func(kind feedKind, name string) {
		if f := (gatingFeed{kind, name}); !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	for _, repo := range repos {
		if cfg.DryRunFor(repo) {
			continue
		}
		eco := repo.OSVEcosystem()
		for _, r := range cfg.RulesFor(repo) {
			// A rule that judges no download refuses none before its first
			// sync; the publishes and promotions it judges, it refuses.
			if r.OnError != config.FailClosed || r.DryRun || !r.JudgesAt(config.RuleStageDownload) {
				continue
			}
			if cfg.OSV.Enabled && eco != "" {
				switch r.Type {
				case config.RuleOSVMalicious:
					add(feedMalicious, eco)
				case config.RuleOSVVulnerability:
					add(feedVulnerabilities, eco)
				}
			}
			c, _ := config.VulnerabilityConditionsOf(r)
			if c.KEV && cfg.ExploitFeeds.KEV.Enabled {
				add(feedExploits, meta.FeedKEV)
			}
			if c.EPSSAbove != nil && cfg.ExploitFeeds.EPSS.Enabled {
				add(feedExploits, meta.FeedEPSS)
			}
		}
	}
	slices.SortFunc(out, func(a, b gatingFeed) int { return strings.Compare(a.String(), b.String()) })
	return out
}

// check returns one line per problem; none means ready. It reports the
// result, and the checks that failed, to the observer. /readyz shows the
// lines to anyone, so they name the failing check only: a store's or a
// feed's error, which can hold addresses, user and bucket names, goes to
// the log.
func (r *readiness) check(ctx context.Context) []string {
	if r.draining.Load() {
		r.observer.ObserveReadiness(false, nil)
		r.record(false)
		return []string{"shutting down"}
	}
	var problems, failed []string
	fail := func(check, problem string) {
		problems = append(problems, problem)
		if !slices.Contains(failed, check) {
			failed = append(failed, check)
		}
	}
	const seeLog = "the check failed; this node's log has the error"
	if err := r.store.Ping(ctx); err != nil {
		fail(checkMetadataStore, "metadata store: "+seeLog)
		r.logFailure(ctx, checkMetadataStore, err)
	}
	if _, err := r.blobs.Stat(ctx, probeDigest); err != nil {
		fail(checkBlobStore, "blob store: "+seeLog)
		r.logFailure(ctx, checkBlobStore, err)
	}
	up := r.now().Sub(r.start)
	for _, f := range r.gating() {
		if grace := r.grace[f.kind]; grace > 0 && up >= grace || r.isSynced(f) {
			continue
		}
		read := r.store.GetFeedState
		switch f.kind {
		case feedVulnerabilities:
			read = r.store.GetVulnerabilityFeed
		case feedExploits:
			read = r.store.GetExploitFeed
		case feedMalicious:
		}
		st, err := read(ctx, f.name)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			fail(f.check(), fmt.Sprintf("%s: never synced", f))
		case err != nil:
			// The feed state could not be read: a metadata store fault.
			fail(checkMetadataStore, fmt.Sprintf("%s: reading the feed state from the metadata store: %s", f, seeLog))
			r.logFailure(ctx, checkMetadataStore, fmt.Errorf("%s: feed state: %w", f, err))
		case st.LastSuccess.IsZero():
			msg := fmt.Sprintf("%s: never synced", f)
			if st.LastError != "" {
				msg += "; the last attempt failed: the log of the node that tried has the error"
			}
			fail(f.check(), msg)
		default:
			r.markSynced(f)
		}
	}
	r.observer.ObserveReadiness(len(problems) == 0, failed)
	// A check its caller abandoned (a probe that hung up) may have been
	// cut short, so whatever it found does not replace the last result.
	if !errors.Is(ctx.Err(), context.Canceled) {
		r.record(len(problems) == 0)
	}
	return problems
}

// logFailure logs err, which made check fail, at most once every
// readyLogInterval for each check. A check its caller abandoned says
// nothing about the store and is not logged.
func (r *readiness) logFailure(ctx context.Context, check string, err error) {
	if errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	r.mu.Lock()
	now := r.now()
	at, ok := r.logged[check]
	due := !ok || now.Sub(at) >= readyLogInterval
	if due {
		r.logged[check] = now
	}
	r.mu.Unlock()
	if due {
		r.log.Warn("readiness: a check failed", "check", check, "error", err)
	}
}

// record keeps a check's result as the latest.
func (r *readiness) record(ready bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastReady, r.lastAt = ready, r.now()
}

// last returns the latest check's result and when it finished; the time
// is zero before the first check.
func (r *readiness) last() (bool, time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastReady, r.lastAt
}

// gating returns the feeds readiness now waits for.
func (r *readiness) gating() []gatingFeed {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.feeds
}

// setGating replaces the feeds readiness waits for, which the caller must
// not modify afterwards.
func (r *readiness) setGating(feeds []gatingFeed) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.feeds = feeds
}

func (r *readiness) isSynced(f gatingFeed) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.synced[f]
}

func (r *readiness) markSynced(f gatingFeed) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.synced[f] = true
}

// runReadiness runs the readiness check at once and then every
// s.ready.interval until ctx ends, for its metrics. Each check runs on a
// context ctx's end does not cancel (it is bounded by readyTimeout), so
// stopping the loop never counts a canceled check as a store failure.
func (s *Server) runReadiness(ctx context.Context) {
	t := time.NewTicker(s.ready.interval)
	defer t.Stop()
	for {
		_, _ = s.Ready(context.WithoutCancel(ctx))
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Ready reports whether the node is ready to take traffic, and why not:
// the checks /readyz runs (see the package documentation).
func (s *Server) Ready(ctx context.Context) (bool, []string) {
	ctx, cancel := context.WithTimeout(ctx, readyTimeout)
	defer cancel()
	problems := s.ready.check(ctx)
	return len(problems) == 0, problems
}

// LastReady returns the result of the latest readiness check and when it
// finished, without running one: a serving node checks every
// readyInterval, and every /readyz probe is a check too. The time is zero
// before the first check. While draining it reports not ready at once.
func (s *Server) LastReady() (bool, time.Time) {
	ready, at := s.ready.last()
	if s.ready.draining.Load() {
		ready = false
	}
	return ready, at
}

func (s *Server) serveReady(w http.ResponseWriter, r *http.Request) {
	ok, problems := s.Ready(r.Context())
	if ok {
		writeText(w, http.StatusOK, "ok\n")
		return
	}
	writeText(w, http.StatusServiceUnavailable, "not ready\n"+strings.Join(problems, "\n")+"\n")
}
