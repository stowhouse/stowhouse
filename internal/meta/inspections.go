package meta

import (
	"context"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// SBOMSourceGenerated is the source of an SBOM stowhouse wrote itself, by
// inspecting the artifact (ADR 0140). It counts as evidence of what the
// artifact contains (SBOM.Trusted): stowhouse read the bytes it serves.
const SBOMSourceGenerated = "generated"

// FindingKindSecret is the ScanFinding.Kind of a secret found in an
// artifact (ADR 0140); the kind of a vulnerability is "".
const FindingKindSecret = "secret"

// ScanDriverSecrets is the ScanResult.Driver of content inspection's secret
// findings.
const ScanDriverSecrets = "secrets"

// LockInspect serialises content inspection across replicas (ADR 0140).
const LockInspect = "content-inspect"

// The states of an Inspection.
const (
	// InspectionDone: the artifact was read and its SBOM stored.
	InspectionDone = "done"
	// InspectionSkipped: the artifact is not inspected, and will not be
	// until the inspection changes: it is over a limit, malformed, or
	// nothing an inspection reads (an image index, a signature).
	InspectionSkipped = "skipped"
	// InspectionFailed: the attempt failed for a reason that may pass (a
	// layer a proxy has not cached yet, a store that did not answer), and
	// is made again later.
	InspectionFailed = "failed"
)

// InspectionStates lists the states.
var InspectionStates = []string{InspectionDone, InspectionSkipped, InspectionFailed}

// MaxInspectionDetailBytes bounds Inspection.Detail.
const MaxInspectionDetailBytes = 1024

// Inspection records that content inspection looked at one artifact of one
// package version (ADR 0140), so that no replica looks at it again. Like
// an SBOM it is keyed by coordinates and artifact digest, not by
// repository.
//
// Invariants: Coordinates pass Validate and have a Version; ArtifactDigest
// is non-zero; State is one of InspectionStates; Extractor is positive;
// Detail is storable and at most MaxInspectionDetailBytes; Components and
// Secrets are not negative; InspectedAt is non-zero.
type Inspection struct {
	Coordinates    coord.Coordinates
	ArtifactDigest blob.Digest
	State          string
	// Extractor is the version of the inspection that made the attempt.
	// An artifact whose record is of an older one is inspected again.
	Extractor int
	// Detail says why the artifact was skipped or the attempt failed; ""
	// when done.
	Detail string
	// Components and Secrets count what was found.
	Components int
	Secrets    int
	// Attempts counts the failed attempts in a row; the store keeps it:
	// PutInspection ignores it.
	Attempts    int
	InspectedAt time.Time
}

// InspectionTarget is an artifact content inspection may look at: a hosted
// repository's file of a version, or an oci repository's manifest (a
// hosted one's that is attached to no other, or one a proxy cached).
type InspectionTarget struct {
	// Repo is a repository that holds the artifact, and Content how it
	// does (an SBOMContent* value).
	Repo    string
	Content string
	// Coordinates are the version; an image's version is its manifest's
	// digest.
	Coordinates coord.Coordinates
	// Path is the file's path in the repository; "" for a manifest.
	Path   string
	Digest blob.Digest
}

// InspectionQueueQuery selects the artifacts due for inspection.
type InspectionQueueQuery struct {
	// Repos are the repositories whose content is inspected, as for the
	// SBOM index. A proxy that is no oci proxy (SBOMContentCached) holds
	// nothing that is inspected.
	Repos []SBOMRepo
	// Extractor is the running inspection's version.
	Extractor int
	// Now, RetryBase and MaxAttempts say when a failed attempt is made
	// again: once Now is RetryBase * 2^(Attempts-1) past it, and never
	// after MaxAttempts failures in a row.
	Now         time.Time
	RetryBase   time.Duration
	MaxAttempts int
	// Limit caps the number returned; zero or negative means
	// DefaultInspectionQueueLimit.
	Limit int
}

// DefaultInspectionQueueLimit is InspectionQueue's page size.
const DefaultInspectionQueueLimit = 50

// InspectionFilter selects inspection records.
type InspectionFilter struct {
	// State, when set, is one of InspectionStates; any other value selects
	// nothing.
	State string
	// Limit caps the number returned; zero or negative means
	// DefaultInspectionLimit.
	Limit int
}

// DefaultInspectionLimit is ListInspections' page size.
const DefaultInspectionLimit = 100

// Inspections stores what content inspection has looked at (ADR 0140).
type Inspections interface {
	// InspectionQueue returns artifacts q selects that are due: those
	// with no record, with a record of an older extractor, or with a
	// failed attempt that is due again. An artifact several of the
	// repositories hold comes once. The order is not part of the
	// contract; Postgres returns the newest stored first, so that what
	// was just published does not wait behind a backlog. Empty, not nil,
	// when none is due.
	InspectionQueue(ctx context.Context, q InspectionQueueQuery) ([]InspectionTarget, error)
	// PutInspection records an attempt, replacing the artifact's record.
	// Attempts becomes one more than the record's when both are failed,
	// 1 for another failed attempt and 0 otherwise.
	PutInspection(ctx context.Context, i Inspection) error
	// ListInspections returns the records f selects, the latest attempt
	// first; empty, not nil, when there are none.
	ListInspections(ctx context.Context, f InspectionFilter) ([]Inspection, error)
	// CountInspections returns how many records are in each state; a
	// state without one has no entry.
	CountInspections(ctx context.Context) (map[string]int64, error)
	// DeleteGeneratedSBOMs deletes the SBOMs of SBOMSourceGenerated that
	// version c has for the artifact, except the one whose document is
	// keep, with their components and scan results, and returns how many:
	// what an inspection that wrote another document replaces.
	DeleteGeneratedSBOMs(ctx context.Context, c coord.Coordinates, artifact, keep blob.Digest) (int64, error)
}

// Validate checks i's invariants and returns an error wrapping ErrInvalid.
// Stores call it; callers need not.
func (i Inspection) Validate() error {
	if err := validateVersioned(i.Coordinates); err != nil {
		return err
	}
	c := i.Coordinates
	switch {
	case i.ArtifactDigest.IsZero():
		return invalid("inspection of %s: artifact digest is required", c)
	case i.State != InspectionDone && i.State != InspectionSkipped && i.State != InspectionFailed:
		return invalid("inspection of %s: state %q is not one of %v", c, i.State, InspectionStates)
	case i.Extractor <= 0:
		return invalid("inspection of %s: extractor version %d is not positive", c, i.Extractor)
	case len(i.Detail) > MaxInspectionDetailBytes:
		return invalid("inspection of %s: detail longer than %d bytes", c, MaxInspectionDetailBytes)
	case i.Components < 0 || i.Secrets < 0:
		return invalid("inspection of %s: negative count", c)
	case i.InspectedAt.IsZero():
		return invalid("inspection of %s: time is required", c)
	}
	return checkStorable("inspection", "coordinates", c.String(), "detail", i.Detail)
}

// InspectedContent reports whether content, an SBOMContent* value, is one
// inspection reads: every one but a proxy's cached packages, which are
// judged by their coordinates.
func InspectedContent(content string) bool {
	return content == SBOMContentHosted || content == SBOMContentOCI || content == SBOMContentCachedOCI
}

// InspectionDue reports whether an artifact whose record is prev (nil for
// none) is due under q: the rule InspectionQueue applies.
func InspectionDue(prev *Inspection, q InspectionQueueQuery) bool {
	switch {
	case prev == nil || prev.Extractor < q.Extractor:
		return true
	case prev.State != InspectionFailed || prev.Attempts >= q.MaxAttempts:
		return false
	}
	backoff := q.RetryBase.Truncate(time.Microsecond) << min(max(prev.Attempts-1, 0), 20)
	return !prev.InspectedAt.Add(backoff).After(q.Now)
}
