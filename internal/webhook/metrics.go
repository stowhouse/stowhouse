package webhook

import (
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

// Metrics are the metrics of webhooks (ADR 0068). A nil *Metrics records
// nothing. The "webhook" label is a name from the configuration file.
type Metrics struct {
	events    *metrics.CounterVec
	dropped   *metrics.CounterVec
	coalesced *metrics.CounterVec
	attempts  *metrics.CounterVec
	duration  *metrics.HistogramVec
	pending   *metrics.GaugeVec
	dead      *metrics.GaugeVec
	oldest    *metrics.GaugeVec
}

// NewMetrics registers the metrics on r. Call it once per registry.
func NewMetrics(r *metrics.Registry) *Metrics {
	return &Metrics{
		events: r.NewCounterVec("stowhouse_webhook_events_total",
			"Deliveries written to the outbox, by webhook and event type.", "webhook", "event"),
		dropped: r.NewCounterVec("stowhouse_webhook_dropped_total",
			"Events not written to the outbox, by webhook and reason (outbox_full, buffer_full or too_large); alert on any increase.", "webhook", "reason"),
		coalesced: r.NewCounterVec("stowhouse_webhook_refusals_coalesced_total",
			"Refusals that sent no event of their own, because one for the same package, rule and repository was sent in the window."),
		attempts: r.NewCounterVec("stowhouse_webhook_deliveries_total",
			"Delivery attempts, by webhook and result (delivered, retry or dead).", "webhook", "result"),
		duration: r.NewHistogramVec("stowhouse_webhook_delivery_duration_seconds",
			"Duration of delivery attempts.", []float64{.05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60}, "webhook"),
		pending: r.NewGaugeVec("stowhouse_webhook_pending",
			"Deliveries waiting in the outbox, by webhook. Every replica reports the same outbox: use max, not sum.", "webhook"),
		dead: r.NewGaugeVec("stowhouse_webhook_dead",
			"Deliveries in the outbox whose attempts all failed, by webhook. Use max, not sum.", "webhook"),
		oldest: r.NewGaugeVec("stowhouse_webhook_oldest_pending_age_seconds",
			"Age of the oldest delivery waiting in the outbox, by webhook; 0 for none. Use max, not sum.", "webhook"),
	}
}

func (m *Metrics) event(webhook, event string) {
	if m != nil {
		m.events.With(webhook, event).Inc()
	}
}

func (m *Metrics) drop(webhook, reason string) {
	if m != nil {
		m.dropped.With(webhook, reason).Inc()
	}
}

func (m *Metrics) coalesce() {
	if m != nil {
		m.coalesced.With().Inc()
	}
}

func (m *Metrics) attempt(webhook, result string, took time.Duration) {
	if m != nil {
		m.attempts.With(webhook, result).Inc()
		m.duration.With(webhook).Observe(took.Seconds())
	}
}

func (m *Metrics) stats(webhook string, st meta.WebhookStats, now time.Time) {
	if m == nil {
		return
	}
	m.pending.With(webhook).Set(float64(st.Pending))
	m.dead.With(webhook).Set(float64(st.Dead))
	age := 0.0
	if !st.OldestPending.IsZero() {
		age = max(now.Sub(st.OldestPending).Seconds(), 0)
	}
	m.oldest.With(webhook).Set(age)
}
