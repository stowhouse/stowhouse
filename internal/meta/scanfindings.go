package meta

import (
	"context"
	"strings"
	"time"
)

const (
	// DefaultFindingLimit is how many findings ListRepositoryFindings
	// returns without a limit.
	DefaultFindingLimit = 50
	// MaxFindingOffset is the largest offset ListRepositoryFindings pages
	// to: a deeper page costs the rows skipped, so a caller narrows the
	// filter instead.
	MaxFindingOffset = 100000
)

// RepositoryFinding is one finding of the latest successful scan of an
// SBOM by one scanner, tied to a repository that holds the bytes the SBOM
// describes (ADR 0055).
type RepositoryFinding struct {
	// Repo holds the bytes; Path is the file the SBOM describes, as in
	// RepositorySBOM.
	Repo string
	Path string
	// SBOM is the scanned SBOM.
	SBOM SBOM
	// Scanner is the scanner's configured name; ScannerVersion and
	// DBVersion are those of the scan, and ScannedAt when it ran.
	Scanner        string
	ScannerVersion string
	DBVersion      string
	ScannedAt      time.Time
	// Ordinal is the finding's position in the result, from 1.
	Ordinal int
	Finding ScanFinding
	// DetectedAt is when a scan of this SBOM by this scanner first
	// reported the finding (the same ID, package, version and PURL) among
	// the successful scans since it was last absent. For a result stored
	// before findings were indexed it is the result's scan at that time.
	DetectedAt time.Time
}

// RepositoryFindingFilter selects findings across repositories.
type RepositoryFindingFilter struct {
	// Repos are the repositories to list; none selects nothing.
	Repos []SBOMRepo
	// Scanners are the configured scanners' names; results of any other
	// scanner (one removed from the configuration) are left out, as the
	// vulnerability rule leaves them out. None selects nothing.
	Scanners []string
	// Severity, when set, is one of Severities; any other value selects
	// nothing.
	Severity string
	// Package, when set, returns only findings in SBOMs of that package
	// name (SBOM.Coordinates.Name), byte for byte.
	Package string
	// Version, when set, returns only findings in SBOMs of that version
	// (SBOM.Coordinates.Version), byte for byte.
	Version string
	// Advisory, when set, returns only findings whose ID or one of whose
	// aliases equals it, ignoring case.
	Advisory string
	// Fixable returns only findings with a fixed version.
	Fixable bool
	// After, when set, returns only findings after it in the listing's
	// order: what an export reads on from, at no cost for what is before.
	After *RepositoryFindingCursor
	// Offset skips that many rows; negative means none.
	Offset int
	// Limit caps the number returned. Zero or negative means
	// DefaultFindingLimit.
	Limit int
}

// RepositoryFindingCursor is a place in the order of
// ListRepositoryFindings.
type RepositoryFindingCursor struct {
	Severity string
	SBOMID   int64
	Scanner  string
	Ordinal  int
	Repo     string
}

// Cursor returns f's place in the listing.
func (f RepositoryFinding) Cursor() *RepositoryFindingCursor {
	return &RepositoryFindingCursor{Severity: f.Finding.Severity, SBOMID: f.SBOM.ID, Scanner: f.Scanner, Ordinal: f.Ordinal, Repo: f.Repo}
}

// SeverityCount is how many findings have one severity.
type SeverityCount struct {
	Severity string
	// Findings counts them and Fixable those with a fixed version.
	Findings int64
	Fixable  int64
}

// FindingSummary adds up the latest successful scans of the SBOMs some
// repositories hold. An SBOM several of them hold counts once.
type FindingSummary struct {
	// Severities has one entry per severity, most severe first.
	Severities []SeverityCount
	// Repositories is how many of the repositories hold an SBOM with at
	// least one finding.
	Repositories int
	// SBOMs is how many SBOMs the repositories hold, and Scanned how many
	// of them every one of the scanners has scanned successfully.
	SBOMs   int64
	Scanned int64
}

// Findings returns the total over the severities.
func (s FindingSummary) Findings() int64 {
	var n int64
	for _, c := range s.Severities {
		n += c.Findings
	}
	return n
}

// Rescan is the state of the full rescan an admin can ask for (ADR 0055).
type Rescan struct {
	// RequestedAt and RequestedBy are the latest request; zero and ""
	// when none was ever made.
	RequestedAt time.Time
	RequestedBy string
	// FinishedAt is when the rescan loop got through the latest request;
	// zero while it is pending or when none was made.
	FinishedAt time.Time
}

// Pending reports whether a request is waiting for the rescan loop or
// being worked through.
func (r Rescan) Pending() bool {
	return !r.RequestedAt.IsZero() && r.FinishedAt.Before(r.RequestedAt)
}

// ActionScanRescan records an admin's request for a full rescan (ADR
// 0055). Its Coordinates are {Ecosystem: AuditEcosystemScan, Name:
// "rescan"} and Principal is the admin who asked.
const ActionScanRescan = "scan_rescan"

// AuditEcosystemScan is the Coordinates.Ecosystem of scan events, which
// concern no package.
const AuditEcosystemScan = "scan"

// ScanFindings reads scan results by finding, across repositories, and
// holds the full-rescan request (ADR 0055). Repositories are named as for
// SBOMIndex.
type ScanFindings interface {
	// ListRepositoryFindings returns the findings f selects of the latest
	// successful scans, most severe first, then by SBOM ID descending,
	// scanner, position in the result and repository name; a finding in an
	// SBOM whose bytes several of the repositories hold comes once for
	// each. Empty, not nil, when there are none.
	ListRepositoryFindings(ctx context.Context, f RepositoryFindingFilter) ([]RepositoryFinding, error)
	// SummarizeFindings adds up the latest successful scans by scanners of
	// the SBOMs repos hold.
	SummarizeFindings(ctx context.Context, repos []SBOMRepo, scanners []string) (FindingSummary, error)
	// CountPromoteRefusals returns how many ActionPromoteRefuse events at
	// or after since name one of repos and one of rules.
	CountPromoteRefusals(ctx context.Context, repos, rules []string, since time.Time) (int64, error)
	// RequestRescan records a request for a full rescan by actor at at and
	// returns the state after it. ok is false, and nothing changes, while
	// an earlier request is pending.
	RequestRescan(ctx context.Context, actor string, at time.Time) (r Rescan, ok bool, err error)
	// RescanState returns the latest request.
	RescanState(ctx context.Context) (Rescan, error)
	// FinishRescan marks the request made at requestedAt as worked
	// through at at. It does nothing when the latest request is another.
	FinishRescan(ctx context.Context, requestedAt, at time.Time) error
}

// SeveritiesDescending lists the severities most severe first.
func SeveritiesDescending() []string {
	out := make([]string, len(Severities))
	for i, s := range Severities {
		out[len(Severities)-1-i] = s
	}
	return out
}

// HasAdvisory reports whether f's ID or one of its aliases is id, ignoring
// case.
func (f ScanFinding) HasAdvisory(id string) bool {
	if strings.EqualFold(f.ID, id) {
		return true
	}
	for _, a := range f.Aliases {
		if strings.EqualFold(a, id) {
			return true
		}
	}
	return false
}
