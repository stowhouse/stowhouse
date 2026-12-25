// Package jobs answers what the background jobs of the cluster are doing,
// and starts one ahead of its schedule (ADR 0116). The jobs themselves are
// in the packages whose data they look after, which report each run to a
// Recorder; the server registers them with a Service.
package jobs

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// The jobs' IDs. A job that runs once per ecosystem, sink or repository has
// that after a colon ("osv-sync:npm"), see ID.
const (
	BlobGC            = "blob-gc"
	PinPurge          = "blob-pin-purge"
	BlobScrub         = "blob-scrub"
	Retention         = "retention"
	CacheEviction     = "cache-eviction"
	UsageReconcile    = "usage-reconcile"
	OSVSync           = "osv-sync"
	ExploitSync       = "exploit-sync"
	Rescan            = "vulnerability-rescan"
	ContentInspect    = "content-inspect"
	Replication       = "replication"
	ConfigReplication = "replication-config"
	TombstonePrune    = "replication-tombstone-prune"
	AuditRetention    = "audit-retention"
	AuditForward      = "audit-forward"
	WebhookDelivery   = "webhook-delivery"
	WebhookPrune      = "webhook-delivery-prune"
	DecisionGC        = "decision-cache-gc"
	NegativeGC        = "negative-cache-gc"
	SessionGC         = "session-gc"
	AgentRunGC        = "agent-run-gc"
	UploadSweep       = "oci-upload-sweep"
	SearchBackfill    = "search-backfill"
	TrashPurge        = "trash-purge"
)

// ID is the ID of kind's job for target.
func ID(kind, target string) string { return kind + ":" + target }

// What starts a run.
const (
	TriggerSchedule = "schedule"
	TriggerAPI      = "api"
)

type triggerKey struct{}

// WithTrigger returns ctx for a run that trigger started. Without it a run
// is the schedule's.
func WithTrigger(ctx context.Context, trigger string) context.Context {
	return context.WithValue(ctx, triggerKey{}, trigger)
}

// recordTimeout bounds writing down a run.
const recordTimeout = 5 * time.Second

// Recorder writes down the last run of the jobs that keep no record of
// their own. A nil Recorder records nothing.
type Recorder struct {
	store meta.JobRuns
	log   *slog.Logger
}

// NewRecorder returns a Recorder; log may be nil.
func NewRecorder(store meta.JobRuns, log *slog.Logger) *Recorder {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Recorder{store: store, log: log}
}

// Done records that a run of job that started at start has ended with err.
// Call it before the job's lock is released, so that runs are recorded in
// their order. ctx is the run's own, not the one of its lock: a run cut
// short because ctx ended (the server stops, a client went away) says
// nothing about the job and is not recorded.
func (r *Recorder) Done(ctx context.Context, job string, start time.Time, err error) {
	if r == nil || (err != nil && ctx.Err() != nil) {
		return
	}
	trigger, _ := ctx.Value(triggerKey{}).(string)
	if trigger == "" {
		trigger = TriggerSchedule
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	if werr := r.store.PutJobRun(wctx, job, trigger, time.Since(start), Reason(err)); werr != nil {
		r.log.LogAttrs(ctx, slog.LevelWarn, "jobs: recording a run", slog.String("job", job), slog.String("error", werr.Error()))
	}
}

// ReasonOther is the Reason of an error that is none of the known kinds,
// and all that is said of a run whose record holds an error's text.
const ReasonOther = "the run failed; the server log has the details"

// Reason is what may be shown of err: which kind of failure it was. An
// error's own text can name internal hosts, database sessions and paths, so
// it goes to the log only. It is empty for no error.
func Reason(err error) string {
	var nerr net.Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, meta.ErrLockLost):
		return "the run stopped because it lost its lock; the server log has the details"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &nerr) && nerr.Timeout():
		return "the run timed out; the server log has the details"
	}
	return ReasonOther
}
