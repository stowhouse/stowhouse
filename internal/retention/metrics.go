package retention

import (
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

// runBuckets are histogram bounds in seconds for a whole run.
var runBuckets = []float64{1, 10, 60, 300, 900, 1800, 3600, 3 * 3600, 6 * 3600}

// Metrics are retention's metrics (ADR 0040, section 6). A nil *Metrics
// records nothing.
type Metrics struct {
	runs        *metrics.CounterVec
	lastSuccess *metrics.GaugeVec
	duration    *metrics.HistogramVec
	deletedN    *metrics.CounterVec
	released    *metrics.CounterVec
	keptN       *metrics.CounterVec
	brakes      *metrics.CounterVec
	unarmedN    *metrics.CounterVec
	evictions   *metrics.CounterVec
}

// NewMetrics registers retention's metrics on r. Call it once per
// registry.
func NewMetrics(r *metrics.Registry) *Metrics {
	return &Metrics{
		runs: r.NewCounterVec("stowhouse_retention_runs_total",
			"Retention runs, by mode and result (success or error).", "mode", "result"),
		lastSuccess: r.NewGaugeVec("stowhouse_retention_last_success_timestamp_seconds",
			"Unix time the last successful retention run finished, by mode.", "mode"),
		duration: r.NewHistogramVec("stowhouse_retention_run_duration_seconds",
			"Duration of retention runs.", runBuckets, "mode"),
		deletedN: r.NewCounterVec("stowhouse_retention_deleted_units_total",
			"Units retention deleted, by repository and kind.", "repo", "kind"),
		released: r.NewCounterVec("stowhouse_retention_released_bytes_total",
			"Bytes of the files and manifests of the units retention deleted: released references, not freed space.", "repo"),
		keptN: r.NewCounterVec("stowhouse_retention_kept_on_recheck_total",
			"Units a run nominated and its conditional delete kept, by repository and reason.", "repo", "reason"),
		brakes: r.NewCounterVec("stowhouse_retention_brake_total",
			"Repositories the brake kept a delete run from deleting in.", "repo"),
		unarmedN: r.NewCounterVec("stowhouse_retention_unarmed_total",
			"Repositories a delete run only reported on because their block was not yet armed.", "repo"),
		evictions: r.NewCounterVec("stowhouse_cache_eviction_runs_total",
			"Eviction runs of proxies with cache.evict_interval, by trigger (evict or fill) and result (success or error). They are not counted as retention runs.",
			"trigger", "result"),
	}
}

func (m *Metrics) run(rep meta.RetentionRun, ok bool, took time.Duration, now time.Time) {
	if m == nil {
		return
	}
	result := "success"
	if !ok {
		result = "error"
	}
	m.runs.With(rep.Mode, result).Inc()
	m.duration.With(rep.Mode).Observe(took.Seconds())
	if ok {
		m.lastSuccess.With(rep.Mode).Set(float64(now.UnixNano()) / 1e9)
	}
}

// evictionRun counts an eviction run (evictor.go). It leaves the
// retention run metrics alone: an eviction run applies no retention
// criteria and no sweeps, and only runs when a proxy is over its budget.
func (m *Metrics) evictionRun(trigger string, ok bool) {
	if m == nil {
		return
	}
	result := "success"
	if !ok {
		result = "error"
	}
	m.evictions.With(trigger, result).Inc()
}

func (m *Metrics) deleted(repo, kind string, bytes int64) {
	if m != nil {
		m.deletedN.With(repo, kind).Inc()
		m.released.With(repo).Add(float64(bytes))
	}
}

func (m *Metrics) kept(repo, reason string) {
	if m != nil {
		m.keptN.With(repo, reason).Inc()
	}
}

func (m *Metrics) braked(repo string) {
	if m != nil {
		m.brakes.With(repo).Inc()
	}
}

func (m *Metrics) unarmed(repo string) {
	if m != nil {
		m.unarmedN.With(repo).Inc()
	}
}
