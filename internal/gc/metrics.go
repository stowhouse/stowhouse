package gc

import (
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

// runBuckets are histogram bounds in seconds for a whole GC run.
var runBuckets = []float64{1, 10, 60, 300, 900, 1800, 3600, 3 * 3600, 6 * 3600}

// Metrics are GC's metrics (ADR 0038, section 5). A nil *Metrics records
// nothing.
type Metrics struct {
	runs         *metrics.CounterVec
	lastSuccess  *metrics.GaugeVec
	duration     *metrics.HistogramVec
	listedBlobs  *metrics.GaugeVec
	listedBytes  *metrics.GaugeVec
	candidateN   *metrics.GaugeVec
	deletedBlobs *metrics.CounterVec
	deletedBytes *metrics.CounterVec
	skippedN     *metrics.CounterVec
	brakes       *metrics.CounterVec
	danglingN    *metrics.GaugeVec
	pinsN        *metrics.GaugeVec
	putWaits     *metrics.CounterVec

	scrubBlobs     *metrics.CounterVec
	scrubBytes     *metrics.CounterVec
	scrubProblems  *metrics.CounterVec
	scrubErrors    *metrics.CounterVec
	scrubFindings  *metrics.GaugeVec
	scrubCompleted *metrics.GaugeVec
	scrubProgress  *metrics.GaugeVec
}

// NewMetrics registers GC's metrics on r. Call it once per registry.
func NewMetrics(r *metrics.Registry) *Metrics {
	m := &Metrics{
		runs: r.NewCounterVec("stowhouse_blob_gc_runs_total",
			"Blob garbage collection runs, by mode and result (success or error).", "mode", "result"),
		lastSuccess: r.NewGaugeVec("stowhouse_blob_gc_last_success_timestamp_seconds",
			"Unix time the last successful blob garbage collection run finished, by mode.", "mode"),
		duration: r.NewHistogramVec("stowhouse_blob_gc_run_duration_seconds",
			"Duration of blob garbage collection runs.", runBuckets, "mode"),
		listedBlobs: r.NewGaugeVec("stowhouse_blob_gc_listed_blobs",
			"Blobs the last garbage collection listing saw."),
		listedBytes: r.NewGaugeVec("stowhouse_blob_gc_listed_bytes",
			"Bytes of the blobs the last garbage collection listing saw."),
		candidateN: r.NewGaugeVec("stowhouse_blob_gc_candidates",
			"Candidates eligible for deletion at the last run's sweep."),
		deletedBlobs: r.NewCounterVec("stowhouse_blob_gc_deleted_blobs_total",
			"Blobs deleted by garbage collection."),
		deletedBytes: r.NewCounterVec("stowhouse_blob_gc_deleted_bytes_total",
			"Bytes deleted by garbage collection."),
		skippedN: r.NewCounterVec("stowhouse_blob_gc_skipped_total",
			"Blobs and candidates garbage collection left alone, by reason.", "reason"),
		brakes: r.NewCounterVec("stowhouse_blob_gc_brake_total",
			"Delete runs the safety brake refused."),
		danglingN: r.NewGaugeVec("stowhouse_blob_gc_dangling",
			"Referenced blobs the last check found missing; alert on any non-zero value."),
		pinsN: r.NewGaugeVec("stowhouse_blob_gc_pins",
			"Live blob pins at the last pin purge."),
		putWaits: r.NewCounterVec("stowhouse_blob_gc_put_waits_total",
			"Blob writes that waited for garbage collection to finish deleting the same digest."),
		scrubBlobs: r.NewCounterVec("stowhouse_blob_scrub_blobs_total",
			"Blobs the integrity scrub read to the end on this replica."),
		scrubBytes: r.NewCounterVec("stowhouse_blob_scrub_bytes_total",
			"Bytes the integrity scrub read on this replica."),
		scrubProblems: r.NewCounterVec("stowhouse_blob_scrub_problems_total",
			"Blobs a scrub cycle on this replica found damaged, by problem (mismatch, missing or unreadable).", "problem"),
		scrubErrors: r.NewCounterVec("stowhouse_blob_scrub_errors_total",
			"Times the scrub stopped on this replica because the blob store or the database failed."),
		scrubFindings: r.NewGaugeVec("stowhouse_blob_scrub_findings",
			"Damaged blobs not yet repaired, by problem, the same on every replica; alert on any non-zero value.", "problem"),
		scrubCompleted: r.NewGaugeVec("stowhouse_blob_scrub_last_completed_timestamp_seconds",
			"Unix time the last whole scrub cycle finished, on any replica."),
		scrubProgress: r.NewGaugeVec("stowhouse_blob_scrub_cycle_progress_ratio",
			"Share of the blobs the running scrub cycle is done with, about; 0 when none runs."),
	}
	return m
}

// PutWait counts a write that waited out a deletion of its digest; the
// server hands it to the metadata store (meta.PinWaitObserver).
func (m *Metrics) PutWait() {
	if m != nil {
		m.putWaits.With().Inc()
	}
}

func (m *Metrics) run(rep meta.GCRun, ok bool, took time.Duration, now time.Time) {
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

func (m *Metrics) listed(n, bytes int64) {
	if m != nil {
		m.listedBlobs.With().Set(float64(n))
		m.listedBytes.With().Set(float64(bytes))
	}
}

func (m *Metrics) candidates(n int64) {
	if m != nil {
		m.candidateN.With().Set(float64(n))
	}
}

func (m *Metrics) deleted(size int64) {
	if m != nil {
		m.deletedBlobs.With().Inc()
		m.deletedBytes.With().Add(float64(size))
	}
}

func (m *Metrics) skipped(reason string) {
	if m != nil {
		m.skippedN.With(reason).Inc()
	}
}

func (m *Metrics) braked() {
	if m != nil {
		m.brakes.With().Inc()
	}
}

func (m *Metrics) dangling(n int) {
	if m != nil {
		m.danglingN.With().Set(float64(n))
	}
}

func (m *Metrics) pins(n int64) {
	if m != nil {
		m.pinsN.With().Set(float64(n))
	}
}

func (m *Metrics) scrubRead(n int) {
	if m != nil {
		m.scrubBytes.With().Add(float64(n))
	}
}

func (m *Metrics) scrubbed() {
	if m != nil {
		m.scrubBlobs.With().Inc()
	}
}

func (m *Metrics) scrubProblem(problem string) {
	if m != nil {
		m.scrubProblems.With(problem).Inc()
	}
}

func (m *Metrics) scrubFailed() {
	if m != nil {
		m.scrubErrors.With().Inc()
	}
}

// scrubState sets the gauges every replica reports from the shared state.
func (m *Metrics) scrubState(st meta.BlobScrubState, open []meta.BlobScrubFinding) {
	if m == nil {
		return
	}
	n := map[string]int{}
	for _, f := range open {
		n[f.Problem]++
	}
	for _, p := range meta.BlobProblems {
		m.scrubFindings.With(p).Set(float64(n[p]))
	}
	if !st.LastCompletedAt.IsZero() {
		m.scrubCompleted.With().Set(float64(st.LastCompletedAt.UnixNano()) / 1e9)
	}
	m.scrubProgress.With().Set(scrubProgress(st))
}
