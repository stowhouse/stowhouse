package auditlog

import (
	"time"

	"github.com/stowhouse/stowhouse/internal/metrics"
)

// Why an event was not forwarded to a sink.
const (
	lostPruned   = "pruned"
	lostTooLarge = "too_large"
)

// Metrics are the metrics of the audit log's retention and forwarding (ADR
// 0077). A nil *Metrics records nothing. The "sink" label is a name from
// the configuration file.
type Metrics struct {
	pruned    *metrics.CounterVec
	pruneRuns *metrics.CounterVec
	pruneLast *metrics.GaugeVec
	forwarded *metrics.CounterVec
	errors    *metrics.CounterVec
	lost      *metrics.CounterVec
	lag       *metrics.GaugeVec

	sealed      *metrics.CounterVec
	checkpoints *metrics.CounterVec
	chainErrors *metrics.CounterVec
	head        *metrics.GaugeVec
}

// NewMetrics registers the metrics on r. Call it once per registry.
func NewMetrics(r *metrics.Registry) *Metrics {
	return &Metrics{
		pruned: r.NewCounterVec("stowhouse_audit_pruned_total",
			"Rows deleted from the audit log because they were older than audit.retention."),
		pruneRuns: r.NewCounterVec("stowhouse_audit_prune_runs_total",
			"Runs of the audit log's retention on this replica, by result (success or error).", "result"),
		pruneLast: r.NewGaugeVec("stowhouse_audit_prune_last_success_timestamp_seconds",
			"When a run of the audit log's retention last succeeded on this replica. Use max: one replica runs at a time."),
		forwarded: r.NewCounterVec("stowhouse_audit_forwarded_total",
			"Audit events a sink accepted, by sink.", "sink"),
		errors: r.NewCounterVec("stowhouse_audit_forward_errors_total",
			"Failed attempts to forward audit events, by sink. The events are sent again.", "sink"),
		lost: r.NewCounterVec("stowhouse_audit_forward_lost_total",
			"Audit events a sink will never get, by sink and reason (pruned: retention deleted them first; too_large: the sink refused the event's size); alert on any increase.", "sink", "reason"),
		lag: r.NewGaugeVec("stowhouse_audit_forward_lag_seconds",
			"Age of the oldest audit event not yet forwarded, by sink; 0 for none, and up to half a minute is normal. Every replica reports the same: use max, not sum.", "sink"),
		sealed: r.NewCounterVec("stowhouse_audit_chain_sealed_total",
			"Audit rows this replica gave a link of the hash chain (audit.chain)."),
		checkpoints: r.NewCounterVec("stowhouse_audit_chain_checkpoints_total",
			"Checkpoints of the audit log's hash chain this replica signed."),
		chainErrors: r.NewCounterVec("stowhouse_audit_chain_errors_total",
			"Failed attempts of this replica to extend the audit log's hash chain; they are repeated."),
		head: r.NewGaugeVec("stowhouse_audit_chain_head_seq",
			"The last link of the audit log's hash chain, as the replica that extends it saw it. Use max."),
	}
}

func (m *Metrics) seal(n int) {
	if m != nil {
		m.sealed.With().Add(float64(n))
	}
}

func (m *Metrics) checkpoint() {
	if m != nil {
		m.checkpoints.With().Inc()
	}
}

func (m *Metrics) chainError() {
	if m != nil {
		m.chainErrors.With().Inc()
	}
}

func (m *Metrics) chainHead(seq int64) {
	if m != nil {
		m.head.With().Set(float64(seq))
	}
}

func (m *Metrics) prune(n int64) {
	if m != nil {
		m.pruned.With().Add(float64(n))
	}
}

func (m *Metrics) pruneRun(err error, now time.Time) {
	switch {
	case m == nil:
	case err != nil:
		m.pruneRuns.With("error").Inc()
	default:
		m.pruneRuns.With("success").Inc()
		m.pruneLast.With().Set(float64(now.Unix()))
	}
}

// sink makes a sink's series exist, so that its first loss is an increase.
func (m *Metrics) sink(name string) {
	if m != nil {
		m.forwarded.With(name).Add(0)
		m.errors.With(name).Add(0)
		m.lost.With(name, lostPruned).Add(0)
		m.lost.With(name, lostTooLarge).Add(0)
	}
}

func (m *Metrics) forward(sink string, n int) {
	if m != nil {
		m.forwarded.With(sink).Add(float64(n))
	}
}

func (m *Metrics) forwardError(sink string) {
	if m != nil {
		m.errors.With(sink).Inc()
	}
}

func (m *Metrics) lose(sink, reason string, n int) {
	if m != nil && n > 0 {
		m.lost.With(sink, reason).Add(float64(n))
	}
}

func (m *Metrics) setLag(sink string, waiting, now time.Time) {
	if m == nil {
		return
	}
	lag := 0.0
	if !waiting.IsZero() {
		lag = max(now.Sub(waiting).Seconds(), 0)
	}
	m.lag.With(sink).Set(lag)
}
