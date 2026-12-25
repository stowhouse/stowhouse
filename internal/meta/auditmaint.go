package meta

import (
	"context"
	"time"
)

const (
	// ActionAuditPrune records the audit log's retention deleting rows (ADR
	// 0077), once before the first is deleted and once when the run ends.
	// Its Coordinates are {audit, retention}, Principal is
	// AuditPrincipalSystem and Reason has the cutoff and the counts.
	ActionAuditPrune = "audit_prune"
	// AuditEcosystemAudit is the Coordinates.Ecosystem of events about the
	// audit log itself.
	AuditEcosystemAudit = "audit"
)

// RecentDecisions is how many of a package's newest decision events in a
// repository are read to tell the latest decision on each of its versions.
// Retention keeps what those reads need (ADR 0077), so both use this number.
const RecentDecisions = 200

// Lock names of the audit log's background jobs. The forwarder's is followed
// by the sink's name.
const (
	LockAuditRetention     = "audit-retention"
	LockAuditForwardPrefix = "audit-forward:"
)

// AuditPruneRow is what retention needs to know about an audit row.
type AuditPruneRow struct {
	ID         int64
	Repo, Name string
	// Expired is whether the event is older than the cutoff.
	Expired bool
	// Decision is whether it is an ActionDecision event.
	Decision bool
	// Personal is whether it names a principal, an owner, an agent run or a
	// client address.
	Personal bool
}

// AuditMaintenance is what the audit log's retention and forwarding need of
// a store (ADR 0077). Postgres implements it.
type AuditMaintenance interface {
	AuditLog
	Locker
	// AuditExpired returns the database's time minus keep, so that a replica
	// with a wrong clock deletes nothing early, and the largest ID that
	// matters to retention: rows after it are not older than that, but for
	// a few that a clock out of step put there. It is 0 when no row is.
	AuditExpired(ctx context.Context, keep time.Duration) (cutoff time.Time, lastID int64, err error)
	// AuditPruneRows returns the first limit rows after afterID in ascending
	// ID order. Expired is relative to cutoff; while the audit log is
	// chained (ADR 0146), a row that has a link or waits for one is not
	// expired.
	AuditPruneRows(ctx context.Context, cutoff time.Time, afterID int64, limit int) ([]AuditPruneRow, error)
	// PruneAudit deletes the rows remove and takes the principal, the owner,
	// the agent run and the client address out of the rows strip, all or nothing. It never
	// touches a row that is not older than cutoff, nor, while the audit log
	// is chained, one that has a link or waits for one. It returns how many
	// it deleted.
	PruneAudit(ctx context.Context, cutoff time.Time, remove, strip []int64) (int64, error)

	// AuditSink returns the ID of the last event forwarded to the sink. One
	// seen for the first time starts at the newest event.
	AuditSink(ctx context.Context, sink string) (lastID int64, err error)
	// AdvanceAuditSink moves the sink from the event from to the event to,
	// and reports false when it was not at from.
	AdvanceAuditSink(ctx context.Context, sink string, from, to int64) (bool, error)
	// AuditSinks returns the position of each of the sinks that has one.
	AuditSinks(ctx context.Context, sinks []string) (map[string]AuditSinkState, error)
	// LastAuditID returns the ID of the newest event, or 0.
	LastAuditID(ctx context.Context) (int64, error)
}

// AuditSinkState is how far a sink has got.
type AuditSinkState struct {
	LastID int64
	// Waiting is the time of the first event not forwarded yet, zero for
	// none.
	Waiting time.Time
}
