package inspector

import (
	"time"

	"github.com/stowhouse/stowhouse/internal/metrics"
)

// Metrics are content inspection's Prometheus series (ADR 0140). A nil
// *Metrics records nothing.
type Metrics struct {
	inspections *metrics.CounterVec
	duration    *metrics.HistogramVec
	secrets     *metrics.CounterVec
	rounds      *metrics.CounterVec
	lastRound   *metrics.GaugeVec
}

// buckets span a wheel to a multi-gigabyte image.
var buckets = []float64{0.05, 0.25, 1, 5, 15, 60, 180, 600, 1800}

// NewMetrics registers the series on r.
func NewMetrics(r *metrics.Registry) *Metrics {
	return &Metrics{
		inspections: r.NewCounterVec("stowhouse_inspect_artifacts_total",
			"Artifacts content inspection attempted, by outcome (done, skipped or failed).", "state"),
		duration: r.NewHistogramVec("stowhouse_inspect_duration_seconds",
			"Duration of the inspection of one artifact, by outcome.", buckets, "state"),
		secrets: r.NewCounterVec("stowhouse_inspect_secrets_total",
			"Secrets content inspection found, by rule. An artifact inspected again counts again.", "rule"),
		rounds: r.NewCounterVec("stowhouse_inspect_rounds_total",
			"Inspection rounds this replica ran, by result (success or error).", "result"),
		lastRound: r.NewGaugeVec("stowhouse_inspect_last_round_timestamp_seconds",
			"Unix time this replica last finished an inspection round without error."),
	}
}

func (m *Metrics) inspected(state string, took time.Duration, rules []string) {
	if m == nil {
		return
	}
	m.inspections.With(state).Inc()
	m.duration.With(state).Observe(took.Seconds())
	for _, r := range rules {
		m.secrets.With(r).Inc()
	}
}

func (m *Metrics) round(ok bool, now time.Time) {
	if m == nil {
		return
	}
	if !ok {
		m.rounds.With("error").Inc()
		return
	}
	m.rounds.With("success").Inc()
	m.lastRound.With().Set(float64(now.UnixNano()) / 1e9)
}
