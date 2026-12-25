package replication

import (
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/metrics"
)

// Reasons of stowhouse_replication_errors_total.
const (
	ReasonFetch         = "fetch"
	ReasonDecode        = "decode"
	ReasonBlob          = "blob"
	ReasonApply         = "apply"
	ReasonSourceChanged = "source_changed"
	ReasonState         = "state"
	// ReasonReseedRequired is a cursor below the source's re-seed
	// horizon: the target must be re-seeded.
	ReasonReseedRequired = "reseed_required"
	// ReasonNotEmpty is a first pull into a repository that already
	// holds content: the target must be re-seeded or given a bundle's
	// cursor.
	ReasonNotEmpty = "not_empty"
)

// Metrics are the target side's metrics (ADR 0045 section 8), labelled
// by target repository. A nil *Metrics records nothing.
type Metrics struct {
	lagSeconds  *metrics.GaugeVec
	lagChanges  *metrics.GaugeVec
	records     *metrics.CounterVec
	blobBytes   *metrics.CounterVec
	errors      *metrics.CounterVec
	lastSuccess *metrics.GaugeVec
	retry       *metrics.GaugeVec
	dropped     *metrics.CounterVec
	kept        *metrics.CounterVec
	access      *metrics.CounterVec
	accessErrs  *metrics.CounterVec
	notified    *metrics.CounterVec
	rejected    *metrics.CounterVec
	notifyPull  *metrics.HistogramVec
	propagation *metrics.HistogramVec
}

// notifyBuckets are the bounds, in seconds, of the histograms of how long
// a notified change takes.
var notifyBuckets = []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300, 900, 3600}

// NewMetrics registers the replication metrics in r.
func NewMetrics(r *metrics.Registry) *Metrics {
	return &Metrics{
		lagSeconds: r.NewGaugeVec("stowhouse_replication_lag_seconds",
			"Seconds since the target last reached its source's head, by repository.", "repo"),
		lagChanges: r.NewGaugeVec("stowhouse_replication_lag_changes",
			"Source changes the target has not applied yet, as of its last page, by repository.", "repo"),
		records: r.NewCounterVec("stowhouse_replication_records_total",
			"Replicated record lines applied, by repository and operation (put or delete).", "repo", "op"),
		blobBytes: r.NewCounterVec("stowhouse_replication_blob_bytes_total",
			"Blob bytes fetched from the source, by repository.", "repo"),
		errors: r.NewCounterVec("stowhouse_replication_errors_total",
			"Failed replication rounds, by repository and reason.", "repo", "reason"),
		lastSuccess: r.NewGaugeVec("stowhouse_replication_last_success_timestamp_seconds",
			"Unix time of the last replication round that completed, by repository.", "repo"),
		retry: r.NewGaugeVec("stowhouse_replication_retry_records",
			"Records the target refused that replication retries each round, by repository.", "repo"),
		dropped: r.NewCounterVec("stowhouse_replication_retry_dropped_total",
			"Refused records not kept for retry because the retry list was full, by repository.", "repo"),
		kept: r.NewCounterVec("stowhouse_replication_deletes_kept_total",
			"Source deletes the target could not apply because something of its own still refers to the key, by repository.", "repo"),
		access: r.NewCounterVec("stowhouse_replication_access_sent_total",
			"Last-download times of the target's content reported to its source, by repository.", "repo"),
		accessErrs: r.NewCounterVec("stowhouse_replication_access_errors_total",
			"Reports of the target's downloads to its source that failed, by repository.", "repo"),
		notified: r.NewCounterVec("stowhouse_replication_notifications_received_total",
			"Change notifications accepted from the source, by repository and what they did: pulling (the target was behind and pulled at once), current (it already had the change) or ignored (its cursor belongs to another installation).",
			"repo", "result"),
		rejected: r.NewCounterVec("stowhouse_replication_notifications_rejected_total",
			"Change notifications refused, by reason: malformed, too_large, unknown_repository, unsigned, signature, stale or secret (this installation's secret could not be read).",
			"reason"),
		notifyPull: r.NewHistogramVec("stowhouse_replication_notified_pull_seconds",
			"Seconds from a change notification's arrival to the target holding the feed up to the position it named, by repository.",
			notifyBuckets, "repo"),
		propagation: r.NewHistogramVec("stowhouse_replication_propagation_seconds",
			"Seconds from the source recording a change (by the source's clock) to the target holding it (by the target's), for notified changes, by repository. It includes the difference of the two clocks.",
			notifyBuckets, "repo"),
	}
}

// SourceMetrics are the source side's metrics. A nil *SourceMetrics
// records nothing.
type SourceMetrics struct {
	keys     *metrics.GaugeVec
	oversize *metrics.CounterVec
	below    *metrics.CounterVec
	old      *metrics.CounterVec
	pruned   *metrics.CounterVec
	access   *metrics.CounterVec
	blocked  *metrics.GaugeVec
	notify   *metrics.CounterVec
}

// NewSourceMetrics registers the source side's metrics in r.
func NewSourceMetrics(r *metrics.Registry) *SourceMetrics {
	return &SourceMetrics{
		keys: r.NewGaugeVec("stowhouse_replication_feed_keys",
			"Keys in the replication change feed (repository_changes), every repository's, as of the last feed request; an estimate on Postgres."),
		oversize: r.NewCounterVec("stowhouse_replication_feed_too_large_total",
			"Feed requests refused because a change, with what it depends on, does not fit in a page, by repository.", "repo"),
		below: r.NewCounterVec("stowhouse_replication_feed_reseed_required_total",
			"Feed requests refused because their cursor is below the repository's re-seed horizon, by repository.", "repo"),
		old: r.NewCounterVec("stowhouse_replication_feed_old_target_total",
			"Feed requests refused below the re-seed horizon that name no bootstrap horizon: a target of a release from before tombstone pruning, which must be upgraded and re-seeded, by repository.", "repo"),
		pruned: r.NewCounterVec("stowhouse_replication_tombstones_pruned_total",
			"Tombstones pruned from the replication change feed."),
		access: r.NewCounterVec("stowhouse_replication_access_reported_total",
			"Last-download times targets reported to this source, by repository and whether one was recorded or skipped (not held by the repository, or no newer than what is stored).",
			"repo", "result"),
		blocked: r.NewGaugeVec("stowhouse_replication_prune_blocked",
			"1 while the tombstone pruner waits for database sessions of a release that serves the feed without the re-seed horizon check to disconnect, as of its last run; 0 otherwise."),
		notify: r.NewCounterVec("stowhouse_replication_notifications_sent_total",
			"Change notifications this replica sent to the targets of replication.notify, by target and result: delivered, failed or blocked (the target's address is internal and allow_private_addresses is not set).",
			"target", "result"),
	}
}

func (m *SourceMetrics) notified(target, result string) {
	if m != nil {
		m.notify.With(target, result).Inc()
	}
}

func (m *Metrics) notifyReceived(repo, result string) {
	if m != nil {
		m.notified.With(repo, result).Inc()
	}
}

func (m *Metrics) notifyRejected(reason string) {
	if m != nil {
		m.rejected.With(reason).Inc()
	}
}

// notifyApplied records a notified change the target now holds: the time
// since the notification arrived and, when the source said when it
// recorded the change, the time since then.
func (m *Metrics) notifyApplied(repo string, took time.Duration, changed, now time.Time) {
	if m == nil {
		return
	}
	m.notifyPull.With(repo).Observe(max(took, 0).Seconds())
	if !changed.IsZero() {
		m.propagation.With(repo).Observe(max(now.Sub(changed), 0).Seconds())
	}
}

func (m *SourceMetrics) oldTarget(repo string) {
	if m != nil {
		m.old.With(repo).Inc()
	}
}

func (m *SourceMetrics) pruneBlocked(blocked bool) {
	if m == nil {
		return
	}
	v := 0.0
	if blocked {
		v = 1
	}
	m.blocked.With().Set(v)
}

func (m *SourceMetrics) belowHorizon(repo string) {
	if m != nil {
		m.below.With(repo).Inc()
	}
}

func (m *SourceMetrics) tombstonesPruned(n int) {
	if m != nil && n > 0 {
		m.pruned.With().Add(float64(n))
	}
}

func (m *SourceMetrics) served(head int64) {
	if m != nil {
		m.keys.With().Set(float64(head))
	}
}

func (m *SourceMetrics) tooLarge(repo string) {
	if m != nil {
		m.oversize.With(repo).Inc()
	}
}

func (m *Metrics) failed(repo, reason string) {
	if m != nil {
		m.errors.With(repo, reason).Inc()
	}
}

func (m *Metrics) fetched(repo string, n int64) {
	if m != nil {
		m.blobBytes.With(repo).Add(float64(n))
	}
}

// applied records a page applied at now: its lines, the changes still
// behind and the time the target last caught up.
func (m *Metrics) applied(repo string, puts, deletes int, behind int64, caughtUp, now time.Time) {
	if m == nil {
		return
	}
	m.records.With(repo, "put").Add(float64(puts))
	m.records.With(repo, "delete").Add(float64(deletes))
	m.lagChanges.With(repo).Set(float64(behind))
	m.lagSeconds.With(repo).Set(now.Sub(caughtUp).Seconds())
	m.lastSuccess.With(repo).Set(float64(now.UnixNano()) / 1e9)
}

func (m *Metrics) retrying(repo string, n int) {
	if m != nil {
		m.retry.With(repo).Set(float64(n))
	}
}

func (m *Metrics) retryDropped(repo string) {
	if m != nil {
		m.dropped.With(repo).Inc()
	}
}

func (m *Metrics) deletesKept(repo string, n int) {
	if m != nil && n > 0 {
		m.kept.With(repo).Add(float64(n))
	}
}

func (m *SourceMetrics) accessReported(repo string, reported int, recorded int64) {
	if m != nil {
		m.access.With(repo, "recorded").Add(float64(recorded))
		m.access.With(repo, "skipped").Add(float64(int64(reported) - recorded))
	}
}

func (m *Metrics) accessSent(repo string, n int) {
	if m != nil && n > 0 {
		m.access.With(repo).Add(float64(n))
	}
}

func (m *Metrics) accessFailed(repo string) {
	if m != nil {
		m.accessErrs.With(repo).Inc()
	}
}

// ErrorReason classifies a round's stored error
// (meta.ReplicationState.LastError) for display: the reason of the
// failures that never clear by themselves (ReasonReseedRequired,
// ReasonNotEmpty, ReasonSourceChanged), or "error" for any other.
func ErrorReason(lastError string) string {
	for reason, err := range map[string]error{ReasonReseedRequired: ErrReseedRequired, ReasonNotEmpty: ErrTargetNotEmpty, ReasonSourceChanged: ErrSourceChanged} {
		if strings.HasPrefix(lastError, err.Error()) {
			return reason
		}
	}
	return "error"
}
