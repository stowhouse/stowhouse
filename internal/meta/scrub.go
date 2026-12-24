package meta

import (
	"context"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// The metadata store's half of the blob integrity scrub (ADR 0080): where
// the background scrub stands, the problems it found, and the names of what
// a damaged blob belongs to. internal/gc reads the blobs.

// LockBlobScrub lets one replica at a time scrub.
const LockBlobScrub = "blob-scrub"

// What a scrub finds wrong with a referenced blob. Each is also a label of
// the stowhouse_blob_scrub metrics.
const (
	// BlobMismatch: the stored bytes do not hash to the digest.
	BlobMismatch = "mismatch"
	// BlobMissing: the store does not hold the blob.
	BlobMissing = "missing"
	// BlobUnreadable: the store could not return the bytes, so nothing is
	// known about them.
	BlobUnreadable = "unreadable"
)

// BlobProblems are the problems, in the order they are reported.
var BlobProblems = []string{BlobMismatch, BlobMissing, BlobUnreadable}

// BlobScrubCounts count what a scrub cycle did.
type BlobScrubCounts struct {
	// Blobs and Bytes count the blobs read to the end, sound or not, and
	// the bytes read.
	Blobs int64 `json:"blobs"`
	Bytes int64 `json:"bytes"`
	// Mismatched, Missing and Unreadable count the blobs with each problem.
	Mismatched int64 `json:"mismatched"`
	Missing    int64 `json:"missing"`
	Unreadable int64 `json:"unreadable"`
}

// Problems is the number of blobs with any problem.
func (c BlobScrubCounts) Problems() int64 { return c.Mismatched + c.Missing + c.Unreadable }

// Add counts one blob with problem.
func (c *BlobScrubCounts) Add(problem string) {
	switch problem {
	case BlobMismatch:
		c.Mismatched++
	case BlobMissing:
		c.Missing++
	case BlobUnreadable:
		c.Unreadable++
	}
}

// BlobScrubState is where the background scrub stands.
type BlobScrubState struct {
	// StartedAt is when the running cycle started, zero when none is.
	StartedAt time.Time
	// Position is the last digest the running cycle is done with; the zero
	// Digest at its start.
	Position blob.Digest
	// Counts are the running cycle's so far.
	Counts BlobScrubCounts
	// LastStartedAt, LastCompletedAt and Last describe the last cycle that
	// reached the end; the times are zero when none did.
	LastStartedAt   time.Time
	LastCompletedAt time.Time
	Last            BlobScrubCounts
}

// BlobScrubFinding is an open problem of one blob.
type BlobScrubFinding struct {
	Digest  blob.Digest
	Problem string
	// Detail is the store's error, cut to MaxBlobScrubDetail bytes.
	Detail string
	// FoundAt is when it was first found, CheckedAt when it was last seen.
	FoundAt   time.Time
	CheckedAt time.Time
}

// MaxBlobScrubDetail is the longest BlobScrubFinding.Detail stored, in bytes.
const MaxBlobScrubDetail = 1024

// BlobReferrer names something whose content a blob is.
type BlobReferrer struct {
	// Source is the registered column ("table.column") with the reference.
	Source string `json:"source"`
	// Repo is empty for content kept outside a repository (attestations,
	// SBOMs and bundle imports).
	Repo string `json:"repo,omitempty"`
	// Name is the path, package version, image or document key.
	Name string `json:"name"`
}

// BlobScrub is the metadata store's half of the blob integrity scrub.
// Implementations are safe for concurrent use.
type BlobScrub interface {
	// BlobScrubState returns where the background scrub stands.
	BlobScrubState(ctx context.Context) (BlobScrubState, error)
	// SaveBlobScrubState replaces the state. Only the holder of
	// LockBlobScrub calls it.
	SaveBlobScrubState(ctx context.Context, st BlobScrubState) error
	// RecordBlobProblem opens a finding for d, or updates the open one's
	// problem, detail and CheckedAt. It stores no new finding while limit
	// are open: stored is then false. fresh reports that d had no open
	// finding with this problem.
	RecordBlobProblem(ctx context.Context, d blob.Digest, problem, detail string, limit int) (stored, fresh bool, err error)
	// ResolveBlobProblem closes d's finding and reports whether one was open.
	ResolveBlobProblem(ctx context.Context, d blob.Digest) (bool, error)
	// BlobScrubFindings returns open findings, the longest unchecked first,
	// at most limit. A checkedBefore that is not zero leaves out those
	// checked at or after it.
	BlobScrubFindings(ctx context.Context, checkedBefore time.Time, limit int) ([]BlobScrubFinding, error)
	// BlobReferrers names what references d, ordered by source, repository
	// and name, at most limit; more reports that there are others.
	BlobReferrers(ctx context.Context, d blob.Digest, limit int) (refs []BlobReferrer, more bool, err error)
}

// checkBlobProblem validates RecordBlobProblem's arguments and returns the
// detail as it is stored: valid text of bounded length.
func checkBlobProblem(d blob.Digest, problem, detail string, limit int) (string, error) {
	switch {
	case d.IsZero():
		return "", errGCDigest("record a blob problem")
	case problem != BlobMismatch && problem != BlobMissing && problem != BlobUnreadable:
		return "", invalid("scrub: unknown problem %q", problem)
	}
	if err := validateGCLimit(limit); err != nil {
		return "", err
	}
	return BlobScrubDetail(detail), nil
}

// BlobScrubDetail is s as a finding's detail stores it: valid UTF-8 without
// NUL, at most MaxBlobScrubDetail bytes.
func BlobScrubDetail(s string) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "?"), "\x00", "?")
	if len(s) > MaxBlobScrubDetail {
		s = strings.ToValidUTF8(s[:MaxBlobScrubDetail], "")
	}
	return s
}
