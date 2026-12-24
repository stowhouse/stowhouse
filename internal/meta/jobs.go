package meta

import (
	"context"
	"time"
)

const (
	// ActionJobRun records an administrator starting a background job (ADR
	// 0116). Its Coordinates are {Ecosystem: AuditEcosystemJobs, Name: the
	// job's ID} and Principal is who asked.
	ActionJobRun = "job_run"
	// AuditEcosystemJobs is the Coordinates.Ecosystem of events about
	// background jobs, which concern no package.
	AuditEcosystemJobs = "jobs"
)

// JobRun is the last run of a background job (ADR 0116).
type JobRun struct {
	// Job is the job's name; empty for a run read from a history of its own.
	Job string
	// Trigger is what started the run, such as "schedule" or "api".
	Trigger string
	// StartedAt is zero when no run is on record, and FinishedAt when the
	// run has not finished.
	StartedAt, FinishedAt time.Time
	// LastSuccessAt is when the last run that succeeded ended, zero for none.
	LastSuccessAt time.Time
	// Failed says that the run ended with an error.
	Failed bool
	// Error is why, when the reason is known to be fit to show: never an
	// error's text.
	Error string
}

// JobRuns is what the store knows of the background jobs of all replicas.
type JobRuns interface {
	// PutJobRun records that a run of job, started took ago, has ended by the
	// database's clock. reason is empty for a run that succeeded.
	PutJobRun(ctx context.Context, job, trigger string, took time.Duration, reason string) error
	// ListJobRuns returns the last recorded run of each job, by name.
	ListJobRuns(ctx context.Context) (map[string]JobRun, error)
	// LastGCRun returns the newest garbage collection run, and
	// LastRetentionRun the newest retention run whose trigger is one of
	// triggers or, with among false, none of them. Without one the JobRun is
	// zero. Neither returns the run's error text.
	LastGCRun(ctx context.Context) (JobRun, error)
	LastRetentionRun(ctx context.Context, triggers []string, among bool) (JobRun, error)
	// HeldLocks reports which of the named locks (Locker) a session of any
	// replica holds now. It takes none of them, so it makes no replica skip
	// its work.
	HeldLocks(ctx context.Context, names []string) (map[string]bool, error)
}
