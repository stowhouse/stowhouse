package scan

import (
	"time"

	"github.com/stowhouse/stowhouse/internal/metrics"
)

// Metrics are the rescan loop's Prometheus series (ADR 0042). A nil
// *Metrics records nothing.
type Metrics struct {
	scans     *metrics.CounterVec
	duration  *metrics.HistogramVec
	rounds    *metrics.CounterVec
	lastRound *metrics.GaugeVec
}

// scanBuckets spans a quick Grype run to a large image under a slow Trivy.
var scanBuckets = []float64{0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600}

// NewMetrics registers the series on r.
func NewMetrics(r *metrics.Registry) *Metrics {
	return &Metrics{
		scans: r.NewCounterVec("stowhouse_scan_scans_total",
			"SBOM scans, by scanner and result (success or error).", "scanner", "result"),
		duration: r.NewHistogramVec("stowhouse_scan_duration_seconds",
			"Duration of SBOM scans, successful or not, by scanner.", scanBuckets, "scanner"),
		rounds: r.NewCounterVec("stowhouse_scan_rounds_total",
			"Rescan rounds this replica ran, by scanner and result (success or error).", "scanner", "result"),
		lastRound: r.NewGaugeVec("stowhouse_scan_last_round_timestamp_seconds",
			"Unix time this replica last finished a rescan round without error, by scanner.", "scanner"),
	}
}

func result(ok bool) string {
	if ok {
		return "success"
	}
	return "error"
}

func (m *Metrics) scan(scanner string, ok bool, took time.Duration) {
	if m == nil {
		return
	}
	m.scans.With(scanner, result(ok)).Inc()
	m.duration.With(scanner).Observe(took.Seconds())
}

func (m *Metrics) round(scanner string, ok bool, now time.Time) {
	if m == nil {
		return
	}
	m.rounds.With(scanner, result(ok)).Inc()
	if ok {
		m.lastRound.With(scanner).Set(float64(now.UnixNano()) / 1e9)
	}
}
