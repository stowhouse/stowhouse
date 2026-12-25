package meta

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// Replication between installations (ADR 0045). The source side is a
// change feed: one row per record key of a hosted or OCI repository that
// ever changed, with the sequence number of its latest change, written by
// triggers in every transaction that changes the replicated tables, in
// commit order. Whether a change is a put or a delete is decided when it
// is read, from whether its key's row exists in the reader's snapshot.
// The target side keeps a ReplicationState per replicated repository.

// Kinds of the change feed: the record kinds (ADR 0039 section 2) a
// repository's changes name.
const (
	ChangeHostedName    = "hosted_name"
	ChangeHostedVersion = "hosted_version"
	ChangeHostedFile    = "hosted_file"
	ChangeHostedDistTag = "hosted_dist_tag"
	ChangeOCIBlobLink   = "oci_blob_link"
	ChangeOCIManifest   = "oci_manifest"
	ChangeOCITag        = "oci_tag"
)

// MaxFeedPage bounds the changes one ReplicationFeed call reads.
const MaxFeedPage = 5000

// Change is one row of the change feed: the latest change of a key.
type Change struct {
	Seq  int64
	Kind string
	// Key is the record key, digests in their text form.
	Key []string
}

// FeedHead describes a repository's change feed as a snapshot sees it.
type FeedHead struct {
	// InstallID is the installation's id (gc_state.install_id).
	InstallID string
	// Head is the highest sequence number among the repository's
	// changes, or 0.
	Head int64
	// Horizon is the repository's re-seed horizon: the highest sequence
	// number among the tombstones PruneTombstones removed from its feed,
	// or 0 when none was. A cursor above 0 and below it may have missed
	// a delete the feed no longer holds.
	Horizon int64
	// Keys is the number of keys in the whole feed, every repository's:
	// an estimate on Postgres (the planner's), for the feed size metric.
	Keys int64
}

// FeedSBOM is an SBOM with its components, as the feed carries it.
type FeedSBOM struct {
	SBOM       SBOM
	Components []SBOMComponent
}

// FeedSnapshot reads the rows changes name, as of the snapshot their page
// was read in. Each lookup returns found false, and no error, for a key
// with no row: the change is a delete.
type FeedSnapshot interface {
	HostedClaim(ctx context.Context, repo, name string) (HostedClaim, bool, error)
	// HostedVersion returns the version with its files by path.
	HostedVersion(ctx context.Context, repo, name, version string) (HostedVersion, []HostedFile, bool, error)
	// HostedFile returns a file that belongs to no version.
	HostedFile(ctx context.Context, repo, path string) (HostedFile, bool, error)
	HostedDistTag(ctx context.Context, repo, name, tag string) (HostedDistTag, bool, error)
	OCIBlobLink(ctx context.Context, repo, name string, d blob.Digest) (OCIBlobLink, bool, error)
	// OCIManifest returns the manifest with its references by kind and
	// digest.
	OCIManifest(ctx context.Context, repo, name string, d blob.Digest) (OCIManifest, []OCIRef, bool, error)
	OCITag(ctx context.Context, repo, name, tag string) (OCITag, bool, error)
	// Facts returns the attestations (ID zero) and SBOMs (ID zero) of a
	// hosted version (oci false: any ecosystem but oci, by name and
	// version) or an OCI manifest (oci true: ecosystem oci, version the
	// digest's text form), ordered by their record keys.
	Facts(ctx context.Context, oci bool, name, version string) ([]Attestation, []FeedSBOM, error)
	// Promotions returns the promotions log rows from or to repo that
	// name a hosted version (oci false: by name and version) or list an
	// OCI manifest (oci true: by image name, version the digest's text
	// form, a file of the row with the path OCIPromotedManifestPrefix
	// plus that digest): the newest MaxFeedPromotions of them, oldest
	// first. Each has its ID, and its Origin when an import wrote it.
	Promotions(ctx context.Context, repo string, oci bool, name, version string) ([]Promotion, error)
}

// MaxFeedPromotions bounds the promotions log rows the feed carries with
// one version or manifest: the newest ones.
const MaxFeedPromotions = 100

// FeedPrefetcher is implemented by a FeedSnapshot that can load the rows
// of a page's changes in one query per kind before they are looked up.
type FeedPrefetcher interface {
	Prefetch(ctx context.Context, changes []Change) error
}

// ReplicationState is a target's state of one replicated repository.
//
// Invariants: Repo, SourceURL and SourceRepo are non-empty and storable;
// SourceInstallID is storable, and empty only in the state of a target
// that has applied nothing (Cursor and BootstrapHorizon 0, no
// LastSuccess): the record of a first pull that was refused, which a
// puller reads as no state at all; LastError is storable; Cursor is not
// negative; UpdatedAt is non-zero.
type ReplicationState struct {
	Repo       string
	SourceURL  string
	SourceRepo string
	// SourceInstallID is the source installation the cursor belongs to;
	// empty while the target has not started (Started).
	SourceInstallID string
	// Cursor is the source sequence number applied up to.
	Cursor int64
	// BootstrapHorizon is the source's re-seed horizon as the target's
	// first page (cursor 0) reported it, stored before that page is
	// applied. The target sends it with every request; while it is
	// still the source's horizon the feed serves a cursor below it.
	BootstrapHorizon int64
	// SourceHead is the source feed's highest sequence number as the last
	// page that was applied reported it (ADR 0143); 0 in a state written
	// before it was kept. Cursor at or above it is a target that held
	// everything its source had when it last asked.
	SourceHead int64
	// CaughtUpAt is when a round last left the target with everything its
	// source's feed had (Cursor at SourceHead); zero for never, and in a
	// state written before it was kept. Replication lag is counted from
	// it.
	CaughtUpAt time.Time
	// LastSuccess is when a round last completed; zero for never.
	LastSuccess time.Time
	// LastError is the last round's error, or "" after a success.
	LastError string
	UpdatedAt time.Time
}

func (s ReplicationState) validate() error {
	switch {
	case s.Repo == "" || s.SourceURL == "" || s.SourceRepo == "":
		return invalid("replication state needs a repository, a source URL and a source repository")
	case s.SourceInstallID == "" && (s.Cursor != 0 || s.BootstrapHorizon != 0 || !s.LastSuccess.IsZero() || s.SourceHead != 0 || !s.CaughtUpAt.IsZero()):
		return invalid("replication state of %s has a cursor, a bootstrap horizon or a success but no source install id", s.Repo)
	case s.Cursor < 0 || s.BootstrapHorizon < 0 || s.SourceHead < 0:
		return invalid("replication state of %s has a negative cursor, bootstrap horizon or source head", s.Repo)
	case s.UpdatedAt.IsZero():
		return invalid("replication state of %s has no update time", s.Repo)
	}
	return checkStorable("replication state", "repo", s.Repo, "source URL", s.SourceURL, "source repo", s.SourceRepo,
		"source install id", s.SourceInstallID, "last error", s.LastError)
}

// Started reports whether the target has begun to follow a source's feed:
// its state names the source installation. A state that does not is only
// the record of a refused first pull (LastError); the target is to be
// treated as one with no state.
func (s ReplicationState) Started() bool { return s.SourceInstallID != "" }

// Lag is how long ago, at now, the target last held everything its
// source's feed had, and how many changes it was behind when it last
// asked (ADR 0143). known is false for a state that has never caught up
// (or was written before CaughtUpAt was kept): there is nothing to count
// from.
func (s ReplicationState) Lag(now time.Time) (since time.Duration, behind int64, known bool) {
	behind = max(s.SourceHead-s.Cursor, 0)
	if s.CaughtUpAt.IsZero() {
		return 0, behind, false
	}
	return max(now.Sub(s.CaughtUpAt), 0), behind, true
}

// RepoHead is where a source repository's change feed has got to.
type RepoHead struct {
	// Head is the highest sequence number among the repository's changes
	// (never below its re-seed horizon), or 0 for a feed with none.
	Head int64
	// ChangedAt is when the change with that number was recorded; zero
	// for a feed with no change.
	ChangedAt time.Time
}

// MaxReplicationHeads bounds the repositories of one ReplicationHeads call.
const MaxReplicationHeads = 1000

// RepoHorizon is a source repository's re-seed horizon.
type RepoHorizon struct {
	// Horizon is the highest sequence number among the tombstones pruned
	// from the repository's feed; 0 when none was.
	Horizon int64
	// PrunedAt is when a tombstone of the repository was last pruned;
	// zero when none was.
	PrunedAt time.Time
}

// MaxReplicationRefusals bounds the refusals a target keeps per
// repository.
const MaxReplicationRefusals = 1000

// ReplicationRefusal is a put a target's policy or quota refused, kept
// for the puller to retry (ADR 0045 section 7).
//
// Invariants: Kind is a record kind and Key its non-empty key; Line is
// the encoded record line, non-empty; Seq is not negative; Reason is
// storable; FirstRefusedAt is non-zero.
type ReplicationRefusal struct {
	Kind string
	Key  []string
	// Seq is the source sequence number of the page it came in.
	Seq            int64
	Line           []byte
	Reason         string
	FirstRefusedAt time.Time
	// ParkedAt is when the source first answered 404 for a blob of the
	// record (ADR 0045 section 8), and ParkedUntil the time before which
	// the puller does not ask for it again. Both zero for a record that
	// is not parked; otherwise ParkedUntil is not before ParkedAt.
	ParkedAt, ParkedUntil time.Time
}

func (r ReplicationRefusal) validate() error {
	switch {
	case r.Kind == "" || len(r.Key) == 0 || len(r.Line) == 0:
		return invalid("replication refusal needs a kind, a key and a line")
	case r.Seq < 0:
		return invalid("replication refusal of %s %q has a negative sequence number", r.Kind, r.Key)
	case r.FirstRefusedAt.IsZero():
		return invalid("replication refusal of %s %q has no time", r.Kind, r.Key)
	case r.ParkedAt.IsZero() != r.ParkedUntil.IsZero() || r.ParkedUntil.Before(r.ParkedAt):
		return invalid("replication refusal of %s %q is parked from %s until %s", r.Kind, r.Key, r.ParkedAt, r.ParkedUntil)
	}
	args := []string{"kind", r.Kind, "reason", r.Reason, "line", string(r.Line)}
	for _, k := range r.Key {
		args = append(args, "key", k)
	}
	return checkStorable("replication refusal", args...)
}

// checkRefusals validates a repository's refusals: each valid, at most
// MaxReplicationRefusals, no key twice.
func checkRefusals(st ReplicationState, refusals []ReplicationRefusal) error {
	if err := st.validate(); err != nil {
		return err
	}
	if len(refusals) > MaxReplicationRefusals {
		return invalid("%d replication refusals of %s, at most %d", len(refusals), st.Repo, MaxReplicationRefusals)
	}
	seen := map[string]bool{}
	for _, r := range refusals {
		if err := r.validate(); err != nil {
			return err
		}
		k := r.Kind + "\x00" + strings.Join(r.Key, "\x00")
		if seen[k] {
			return invalid("replication refusal of %s %q listed twice", r.Kind, r.Key)
		}
		seen[k] = true
	}
	return nil
}

// checkReplicationHeads validates ReplicationHeads's argument.
func checkReplicationHeads(repos []string) error {
	if len(repos) > MaxReplicationHeads {
		return invalid("replication heads of %d repositories, at most %d", len(repos), MaxReplicationHeads)
	}
	for _, r := range repos {
		if r == "" {
			return invalid("replication heads of a repository with no name")
		}
		if err := checkStorable("replication heads", "repo", r); err != nil {
			return err
		}
	}
	return nil
}

// CheckReplicationHeads validates ReplicationHeads's argument, for other
// implementations.
func CheckReplicationHeads(repos []string) error { return checkReplicationHeads(repos) }

// CheckReplicationProgress validates PutReplicationProgress's arguments,
// for other implementations.
func CheckReplicationProgress(st ReplicationState, refusals []ReplicationRefusal) error {
	return checkRefusals(st, refusals)
}

// Replication is the store's side of replication (ADR 0045).
type Replication interface {
	// ReplicationFeed reads, in one snapshot, the changes of repo with a
	// sequence number above after, in sequence order, at most limit of
	// them (1 to MaxFeedPage), and calls fn with the feed's head, the
	// changes and the snapshot to look their rows up in. The snapshot
	// lives until fn returns. Sequence numbers are taken in commit order,
	// so no change at or below the last one returned can commit later.
	ReplicationFeed(ctx context.Context, repo string, after int64, limit int,
		fn func(FeedHead, []Change, FeedSnapshot) error) error
	// RepoHoldsBlob reports whether repo references d now: a hosted file,
	// an OCI manifest or blob link of it, or the attestation bundle or
	// SBOM document of coordinates one of its versions or manifests holds.
	RepoHoldsBlob(ctx context.Context, repo string, d blob.Digest) (bool, error)
	// ReplicationHeads returns where the feed of each of repos (at most
	// MaxReplicationHeads) has got to, for a source that tells its
	// targets of changes (ADR 0143). It is a hint, read without the
	// feed's lock: a change with a lower number may still be committing,
	// which a feed page read afterwards waits for. A repository with no
	// change, and every repository of an installation whose feed is off,
	// has the zero RepoHead.
	ReplicationHeads(ctx context.Context, repos []string) (map[string]RepoHead, error)
	// GetReplicationState returns repo's state, or an error wrapping
	// ErrNotFound when it has none.
	GetReplicationState(ctx context.Context, repo string) (ReplicationState, error)
	// PutReplicationState writes s, replacing repo's state.
	PutReplicationState(ctx context.Context, s ReplicationState) error
	// PutReplicationProgress writes s and replaces its repository's
	// refusals with refusals (in order), in one transaction, so a cursor
	// never moves past a refusal that is not kept. Refusals that are
	// already stored as given are left as they are: a round that
	// refuses the same records again rewrites nothing but its state.
	PutReplicationProgress(ctx context.Context, s ReplicationState, refusals []ReplicationRefusal) error
	// GetReplicationRefusals returns repo's refusals in the order they
	// were put; none for a repository without state.
	GetReplicationRefusals(ctx context.Context, repo string) ([]ReplicationRefusal, error)
	// ReplicationAccessReported returns how far repo's downloads have
	// been reported to its source (SetReplicationAccessReported); the
	// zero time when nothing was, or the repository has no state.
	ReplicationAccessReported(ctx context.Context, repo string) (time.Time, error)
	// SetReplicationAccessReported records that every download of repo
	// before t has been reported to its source. It only moves forward,
	// and is an error wrapping ErrNotFound for a repository without
	// state. PutReplicationState and PutReplicationProgress keep it.
	SetReplicationAccessReported(ctx context.Context, repo string, t time.Time) error
	// ReplicationAccess returns the downloads of repo a target reports
	// to its source (ADR 0045 section 5): its access rows after the
	// cursor after (by time, then name, then version; Repo is ignored),
	// in that order, at most limit (1 to MaxAccessReport). A row whose
	// last access is the import that wrote it (MarkImported) is not a
	// download and is left out.
	ReplicationAccess(ctx context.Context, repo string, after AccessTouch, limit int) ([]AccessTouch, error)
	// TouchHeldAccess records the downloads a target reported, as
	// TouchAccess does, for the units repo holds now: a hosted version, a
	// hosted file of no version (version "", name its path) or an OCI
	// manifest (version the digest's text form). Touches of anything
	// else, or of another repository, are skipped. It returns the rows
	// written.
	TouchHeldAccess(ctx context.Context, repo string, touches []AccessTouch, resolution time.Duration) (int64, error)
	// EnableReplicationSource makes the installation a replication source:
	// the feed records changes from now on, and every existing key once.
	// It returns true once the backfill has finished; a call that ctx
	// ends early returns its error, and the next call carries on. Until
	// it has returned true, ReplicationFeed fails with
	// ErrReplicationDisabled. Installations never asked for a feed record
	// nothing.
	EnableReplicationSource(ctx context.Context) (bool, error)
	// PruneTombstones removes from the change feed the tombstones (the
	// changes whose key has no row: the feed serves them as deletes)
	// last changed before the given time, at most limit of them (1 to
	// MaxTombstonePrune), lowest sequence numbers first, and raises the
	// horizon of each repository it pruned to the highest sequence
	// number it removed there, in the same transaction. It returns how
	// many it removed. A key published again is a put, never pruned; a
	// key deleted again gets a new change. Run it under
	// LockReplicationPrune.
	PruneTombstones(ctx context.Context, before time.Time, limit int) (int, error)
	// PruneTombstonesAfter is PruneTombstones for a pruner that carries on
	// where it stopped: it examines the changes above sequence number
	// after only, in sequence order, at most TombstoneScanWindow of
	// them, and stops before the first one changed at or after before
	// (the work is linear in the feed, a live key is probed once). It
	// reports where it got to. PruneTombstones is this from the start of
	// the feed, for its first TombstoneScanWindow changes.
	PruneTombstonesAfter(ctx context.Context, before time.Time, after int64, limit int) (TombstonePrune, error)
	// PruneSchedule returns the pruner's shared schedule: the zero value
	// when no run has stored one. The pruner reads it under
	// LockReplicationPrune so that every replica works to one next-run
	// time and one position.
	PruneSchedule(ctx context.Context) (PruneSchedule, error)
	// SetPruneSchedule stores the schedule, whether or not the run it
	// ends removed anything.
	SetPruneSchedule(ctx context.Context, s PruneSchedule) error
	// ReplicationHorizon returns repo's re-seed horizon as a source; the
	// zero value for a repository none of whose tombstones was pruned.
	ReplicationHorizon(ctx context.Context, repo string) (RepoHorizon, error)
	// PreHorizonSessions returns the application names of the database
	// sessions of stowhouse binaries that serve the change feed without
	// the re-seed horizon check (ADR 0045 section 4): releases before
	// tombstone pruning. The pruner removes nothing while one is
	// connected. A store with no sessions returns none.
	PreHorizonSessions(ctx context.Context) ([]string, error)
}

// MaxAccessReport bounds the downloads one ReplicationAccess call
// returns, and one report to a source carries.
const MaxAccessReport = 5000

// CheckReplicationAccess validates ReplicationAccess's arguments, for
// other implementations.
func CheckReplicationAccess(repo string, limit int) error {
	switch {
	case repo == "" || !storable(repo):
		return invalid("replication access: repository %q is not a storable name", repo)
	case limit < 1 || limit > MaxAccessReport:
		return invalid("replication access: limit %d is not 1 to %d", limit, MaxAccessReport)
	}
	return nil
}

// TombstoneScanWindow is how many changes one PruneTombstonesAfter
// examines at most.
const TombstoneScanWindow = 10000

// TombstonePrune is the result of one PruneTombstonesAfter.
type TombstonePrune struct {
	// Pruned is how many tombstones it removed.
	Pruned int
	// Next is the position to carry on from: every change at or below it
	// has been examined (and removed if it was a tombstone old enough).
	Next int64
	// Done is true when it reached the end of what is old enough, not the
	// end of its window or its limit.
	Done bool
}

// PruneSchedule is what the pruners of a source's replicas share.
type PruneSchedule struct {
	// NextRun is the database time before which no run starts.
	NextRun time.Time
	// Scanned is the position the last run reached: a change at or below
	// it was examined, and a change recorded later has a higher number.
	Scanned int64
}

// MaxTombstonePrune bounds the tombstones one PruneTombstones call
// removes.
const MaxTombstonePrune = 10000

// LockReplicationPrune serialises tombstone pruning across replicas.
const LockReplicationPrune = "replication-prune"

// CheckTombstonePrune validates PruneTombstones's arguments, for other
// implementations.
func CheckTombstonePrune(before time.Time, limit int) error {
	switch {
	case before.IsZero():
		return invalid("prune tombstones: no time to prune before")
	case limit < 1 || limit > MaxTombstonePrune:
		return invalid("prune tombstones: limit %d is not 1 to %d", limit, MaxTombstonePrune)
	}
	return nil
}

// ErrFeedBusy is wrapped by the errors of ReplicationFeed and
// EnableReplicationSource when the feed's lock could not be taken
// promptly (a long commit is in flight); retry shortly.
var ErrFeedBusy = errors.New("meta: the replication feed is busy")

// ErrReplicationDisabled is wrapped by ReplicationFeed's error before
// EnableReplicationSource has finished.
var ErrReplicationDisabled = errors.New("meta: this installation is not a replication source yet")

// LockReplication returns the name of the lock a target holds while it
// replicates repo, so one replica at a time pulls it.
func LockReplication(repo string) string { return "replication:" + repo }

// Validate checks s's invariants, as PutReplicationState does.
func (s ReplicationState) Validate() error { return s.validate() }

// checkFeedPage validates ReplicationFeed's arguments.
func checkFeedPage(repo string, after int64, limit int) error {
	switch {
	case repo == "" || !storable(repo):
		return invalid("replication feed: repository %q is not a storable name", repo)
	case after < 0:
		return invalid("replication feed: cursor %d is negative", after)
	case limit < 1 || limit > MaxFeedPage:
		return invalid("replication feed: limit %d is not 1 to %d", limit, MaxFeedPage)
	}
	return nil
}
