package meta

import (
	"context"
	"fmt"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta/blobguard"
)

// Blob garbage collection (ADR 0038). The store holds the protocol's state
// and runs each of its transactions; internal/gc drives them. The names
// below follow the ADR: TP is the pin transaction (PinBlob), R the guard
// every reference-adding write runs (ErrBlobUnpinned when it fails), M
// the mark (MarkBlobs), A the decision to delete (DecideBlobDelete) and B
// the record of a finished delete (FinishBlobDelete).

// ErrBlobUnpinned is wrapped by the errors of writes that would add a
// reference to a blob they cannot prove present: the writer's own pin is
// missing or expired, no committed row references the blob, or the blob
// is being deleted. It is retryable: the client sends the request again,
// which stores and pins the blob anew.
var ErrBlobUnpinned = blobguard.ErrUnpinned

// GC candidate states.
const (
	// GCMarked is a candidate found unreferenced, waiting out sweep_delay.
	GCMarked = "marked"
	// GCDeleting is a candidate a sweeper decided to delete; its deadline
	// bounds the delete.
	GCDeleting = "deleting"
)

// GC run modes, as gc_runs records them.
const (
	GCModeDryRun = "dry-run"
	GCModeDelete = "delete"
)

// GCMark is a listed blob offered to MarkBlobs.
type GCMark struct {
	Digest blob.Digest
	Size   int64
	// MTime is the blob store's modification time of the blob.
	MTime time.Time
}

// GCCandidate is a row of gc_candidates. MarkedAt (for GCMarked) and
// Deadline (for GCDeleting) are the values a conditional write compares:
// a caller passes back the candidate it read.
type GCCandidate struct {
	Digest   blob.Digest
	Size     int64
	MTime    time.Time
	MarkedAt time.Time
	State    string
	// RunID and Deadline are set only for GCDeleting.
	RunID    int64
	Deadline time.Time
}

// GCDecision is the outcome of DecideBlobDelete.
type GCDecision struct {
	// Proceed reports that the candidate is now GCDeleting with Deadline:
	// the caller may send the delete until Deadline less its margin.
	Proceed  bool
	Deadline time.Time
	// Reason says why not, when Proceed is false: one of the GCSkip
	// constants.
	Reason string
}

// Reasons DecideBlobDelete gives for not proceeding. Each is also a label
// of stowhouse_blob_gc_skipped_total.
const (
	GCSkipBusy       = "busy"
	GCSkipReferenced = "referenced"
	GCSkipPinned     = "pinned"
	GCSkipNotYet     = "young"
	GCSkipChanged    = "changed"
	GCSkipDeadline   = "deadline"
)

// GCState is the installation's GC bookkeeping (gc_state) and the
// identity of the database it lives in, which the ownership marker
// records.
type GCState struct {
	// InstallID is the random installation id the migration created.
	InstallID string
	// Epoch is bumped by every delete run, before its marker is written.
	Epoch int64
	// MarkerWritten records that a marker has been written, so a vanished
	// marker is told from a first run.
	MarkerWritten bool
	// Enforce switches on the blob reference trigger (E-1).
	Enforce bool
	// Dangling, when not empty, blocks delete runs: the post-delete check
	// found references to missing blobs.
	Dangling string
	// DanglingSeq counts the times Dangling was set. A scan reads it before
	// it begins and passes it to ClearGCDangling.
	DanglingSeq int64
	// SystemIdentifier is pg_control_system().system_identifier, empty
	// when the role may not read it; DatabaseOID and Schema identify the
	// database and schema. The memstore reports fixed values.
	SystemIdentifier string
	DatabaseOID      string
	Schema           string
}

// GCRun is a row of gc_runs: one run's report.
type GCRun struct {
	ID         int64
	StartedAt  time.Time
	FinishedAt time.Time
	Mode       string
	Trigger    string
	Principal  string
	// Listed and ListedBytes count the blobs the run's listing saw.
	Listed      int64
	ListedBytes int64
	// Eligible and EligibleBytes count the candidates eligible for
	// deletion when the sweep started: the count --force must equal.
	Eligible      int64
	EligibleBytes int64
	Marked        int64
	Deleted       int64
	DeletedBytes  int64
	// Skipped counts candidates not deleted, by GCSkip reason.
	Skipped map[string]int64
	Forced  bool
	// Error is why the run failed or refused, empty on success.
	Error string
}

// GCExplanation is everything that holds or concerns one digest.
type GCExplanation struct {
	Digest blob.Digest
	// References names each registered column ("table.column") with a
	// row naming the digest.
	References []string
	// LivePins and Pins count the digest's live and expired pins.
	LivePins, Pins int64
	// Candidate is the digest's gc_candidates row, nil without one.
	Candidate *GCCandidate
	// Deleted counts gc_deleted rows and Takeovers gc_takeovers rows.
	Deleted, Takeovers int64
}

// MaxPinBatch is the most digests one PinBlobs call takes.
const MaxPinBatch = 1000

// MaxPinOwner is the longest pin owner, in bytes.
const MaxPinOwner = 256

type pinOwnerKey struct{}

// WithPinOwner returns ctx naming owner as the owner of every pin taken
// under it: by PinBlob and PinBlobs, and by the Puts of a blob store
// that pins through the metadata store. A job that pins (replication,
// bundle import and export) names itself, so that ReleasePins can drop
// its pins once the references they guard have committed.
func WithPinOwner(ctx context.Context, owner string) context.Context {
	return context.WithValue(ctx, pinOwnerKey{}, owner)
}

// PinOwner is the pin owner ctx names; empty when none.
func PinOwner(ctx context.Context) string {
	owner, _ := ctx.Value(pinOwnerKey{}).(string)
	return owner
}

// checkPinOwner refuses an owner longer than MaxPinOwner.
func checkPinOwner(owner string) error {
	if len(owner) > MaxPinOwner {
		return invalid("gc: pin owner %.32q...: over %d bytes", owner, MaxPinOwner)
	}
	return nil
}

// BlobGC is the metadata store's half of blob garbage collection.
// Implementations are safe for concurrent use and keep the predicates of
// ADR 0038; meta's GC conformance suite checks them.
type BlobGC interface {
	// PinBlob runs TP for d: it waits (bounded by ctx) while a sweeper
	// is deleting d, then records a pin of d living for ttl and returns
	// its id. force reports that the caller must not trust an existence
	// check of d: d was deleted by GC or a deletion of it was taken over,
	// so the bytes must be uploaded again.
	PinBlob(ctx context.Context, d blob.Digest, ttl time.Duration) (pin blob.PinID, force bool, err error)
	// PinBlobs runs TP for each of ds in one transaction where the store
	// has them, so a caller pinning many digests (a bundle export) holds
	// fewer round trips: pins[i] and force[i] are PinBlob's results for
	// ds[i]. ds must be distinct and at most MaxPinBatch. While any of ds
	// is being deleted the whole batch waits, as PinBlob does.
	PinBlobs(ctx context.Context, ds []blob.Digest, ttl time.Duration) (pins []blob.PinID, force []bool, err error)
	// GCClock returns the database clock (clock_timestamp()), which every
	// protocol comparison uses.
	GCClock(ctx context.Context) (time.Time, error)
	// MarkBlobs runs M: each blob no registered column references and no
	// live pin names becomes a GCMarked candidate, unless it is a
	// candidate already or another transaction holds its lock. It
	// returns how many it marked.
	MarkBlobs(ctx context.Context, marks []GCMark) (int, error)
	// EligibleBlobCandidates returns the candidates that were eligible for
	// DecideBlobDelete as of asOf (a database time the caller read once,
	// at the start of its sweep), ascending by digest after after, at most
	// limit: GCMarked at or before asOf - sweepDelay, or GCDeleting with a
	// deadline before asOf. Fixing asOf bounds a sweep to what it counted:
	// a mark that matures mid-sweep waits for the next run.
	EligibleBlobCandidates(ctx context.Context, asOf time.Time, sweepDelay time.Duration, after blob.Digest, limit int) ([]GCCandidate, error)
	// CountEligibleBlobCandidates counts what EligibleBlobCandidates would
	// return for asOf without a limit, and their bytes.
	CountEligibleBlobCandidates(ctx context.Context, asOf time.Time, sweepDelay time.Duration) (n, bytes int64, err error)
	// ClearMarkedCandidates deletes every GCMarked candidate (never a
	// GCDeleting one) and returns how many: before enforcement first
	// switches on, marks taken while writers without the guard may have run
	// restart their sweep_delay.
	ClearMarkedCandidates(ctx context.Context) (int64, error)
	// OlderTransactions counts the open transactions in this database,
	// other than the caller's own session, that began before before: the
	// writers that may predate enforcement.
	OlderTransactions(ctx context.Context, before time.Time) (int, error)
	// DecideBlobDelete runs A for c, a candidate as EligibleBlobCandidates
	// returned it: with d's lock held exclusively it rechecks that c is
	// unchanged, still eligible, unreferenced and unpinned; then it
	// records the attempt in gc_deleted under runID and moves c to
	// GCDeleting with deadline clock_timestamp() + fence. A referenced or
	// pinned candidate is dropped (conditionally).
	DecideBlobDelete(ctx context.Context, c GCCandidate, runID int64, sweepDelay, fence time.Duration) (GCDecision, error)
	// FinishBlobDelete runs B after the delete of d succeeded: the
	// attempt is marked done and the candidate removed, if it is still
	// GCDeleting under runID with deadline.
	FinishBlobDelete(ctx context.Context, runID int64, d blob.Digest, deadline time.Time) error
	// DropMarkedCandidate removes c if it is still GCMarked with c's
	// MarkedAt: for a candidate whose blob is missing.
	DropMarkedCandidate(ctx context.Context, c GCCandidate) error
	// PurgeExpiredPins removes expired pins and returns how many.
	PurgeExpiredPins(ctx context.Context) (int64, error)
	// LivePinCount counts live pins.
	LivePinCount(ctx context.Context) (int64, error)
	// ReleasePins removes every pin of owner (WithPinOwner), live or
	// expired, and returns how many. owner must not be empty: a pin
	// without an owner is a client write's, held until it expires. A
	// caller releases only pins whose references have committed (or that
	// guarded only reads): a write that still needs one fails with
	// ErrBlobUnpinned, and its blob may be collected.
	ReleasePins(ctx context.Context, owner string) (int64, error)

	// GCState returns the installation's GC state.
	GCState(ctx context.Context) (GCState, error)
	// BumpGCEpoch increments the epoch and returns the new value.
	BumpGCEpoch(ctx context.Context) (int64, error)
	// SetGCMarkerWritten and SetGCEnforce set those fields.
	SetGCMarkerWritten(ctx context.Context, written bool) error
	SetGCEnforce(ctx context.Context, on bool) error
	// SetGCDangling sets the dangling block to reason, which is not empty,
	// and counts it in DanglingSeq.
	SetGCDangling(ctx context.Context, reason string) error
	// ClearGCDangling clears the dangling block if DanglingSeq is still
	// seq, and reports whether it cleared one. seq is what a scan read
	// before it began: a block set since is a finding the scan may have
	// passed too early to see, and stays.
	ClearGCDangling(ctx context.Context, seq int64) (bool, error)
	// GCSchemaVersion returns the schema's migration version and the
	// latest migration this binary carries.
	GCSchemaVersion(ctx context.Context) (current, latest int, err error)
	// UntaggedSessions returns the application names of sessions of
	// stowhouse binaries that do not carry the GC guard tag (P-9). The
	// memstore has none.
	UntaggedSessions(ctx context.Context) ([]string, error)

	// StartGCRun records a run and returns its id; FinishGCRun records
	// its outcome.
	StartGCRun(ctx context.Context, r GCRun) (int64, error)
	FinishGCRun(ctx context.Context, r GCRun) error
	// ListGCRuns returns the newest runs first, at most limit; GetGCRun
	// one run, or an error wrapping ErrNotFound.
	ListGCRuns(ctx context.Context, limit int) ([]GCRun, error)
	GetGCRun(ctx context.Context, id int64) (GCRun, error)
	// GCDeletedSince counts the deletes attempted at or after since, and
	// their bytes: the cumulative brake's window.
	GCDeletedSince(ctx context.Context, since time.Time) (n, bytes int64, err error)
	// GCRecheckDigests returns the digests of deletes attempted, and of
	// takeovers, at or after since that a registered column references
	// now: the post-delete check Stats each one.
	GCRecheckDigests(ctx context.Context, since time.Time) ([]blob.Digest, error)
	// PurgeGCHistory removes runs, deletes and takeovers older than
	// before.
	PurgeGCHistory(ctx context.Context, before time.Time) error
	// ExplainBlob reports what holds or concerns d.
	ExplainBlob(ctx context.Context, d blob.Digest) (GCExplanation, error)
	// ListReferencedDigests returns the distinct digests registered
	// columns reference, ascending after after, at most limit: the full
	// dangling-reference scan pages through it.
	ListReferencedDigests(ctx context.Context, after blob.Digest, limit int) ([]blob.Digest, error)
}

// PinWaitObserver is implemented by stores whose PinBlob can wait out a
// deletion in progress: SetPinWaitHook sets a function called once per
// PinBlob that had to wait (stowhouse_blob_gc_put_waits_total). Call it
// once, before the store is used.
type PinWaitObserver interface {
	SetPinWaitHook(f func())
}

// Lock names of blob garbage collection.
const (
	// LockBlobGC serialises GC runs across replicas.
	LockBlobGC = "blob-gc"
	// LockBlobPinGC serialises the purge of expired pins.
	LockBlobPinGC = "blob-pin-gc"
)

// maxGCMarkLocks bounds the digests one mark transaction locks
// (markLockBatch in ADR 0038), well inside Postgres's shared lock table.
const maxGCMarkLocks = 200

// validateGCLimit checks a page size of the GC listing methods.
func validateGCLimit(limit int) error {
	if limit < 1 || limit > 10000 {
		return invalid("gc: limit %d is not between 1 and 10000", limit)
	}
	return nil
}

// errGCDigest is the error for a zero digest given to a GC method.
func errGCDigest(what string) error { return invalid("gc: %s: zero digest", what) }

// BlobRef is a digest a write references, with the writer's own pin of
// it: the pin Put returned (blob.Info.Pin) or PinBlob's. A zero Pin
// claims an existing reference instead: some committed row already
// references the digest.
type BlobRef = blobguard.Ref

func durationMicros(d time.Duration) int64 { return d.Microseconds() }

func gcWhat(format string, args ...any) string { return "gc: " + fmt.Sprintf(format, args...) }
