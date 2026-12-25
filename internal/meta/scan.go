package meta

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// Vulnerability severities, normalized from what scanners report (ADR
// 0042), lowest first: both Trivy and Grype rank an unrated finding below
// every rated one.
const (
	SeverityUnknown    = "unknown"
	SeverityNegligible = "negligible"
	SeverityLow        = "low"
	SeverityMedium     = "medium"
	SeverityHigh       = "high"
	SeverityCritical   = "critical"
)

// Severities lists the severities lowest first.
var Severities = []string{SeverityUnknown, SeverityNegligible, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}

// SeverityRank returns s's position in Severities, or -1 for a value that
// is not a severity.
func SeverityRank(s string) int { return slices.Index(Severities, s) }

// Safety bounds on what one scan result can make the store hold (ADR
// 0042). Like the SBOM bounds they protect shared infrastructure from a
// broken or hostile report; a real scan of a large image has a few
// thousand findings.
const (
	// MaxScanFindings is the most findings one result may hold.
	MaxScanFindings = 100000
	// MaxScanFindingsBytes bounds a result's findings encoded as JSON.
	MaxScanFindingsBytes = 32 << 20
	// MaxScanFindingList bounds a finding's aliases and fixed versions.
	MaxScanFindingList = 32
	// MaxScanIDBytes bounds an advisory identifier or alias.
	MaxScanIDBytes = 1024
	// MaxScanStringBytes bounds every other string of a finding.
	MaxScanStringBytes = 4096
	// MaxScanErrorBytes bounds a failed attempt's error text.
	MaxScanErrorBytes = 4096
	// MaxScannerNameBytes bounds a scanner's configured name and the
	// driver, scanner version and database version strings.
	MaxScannerNameBytes = 256
)

// ScanFinding is one vulnerability a scanner reported for one component of
// an SBOM.
//
// Invariants: ID and Package are non-empty; Severity is one of
// Severities; at most MaxScanFindingList aliases and fixed versions, none
// empty; strings are storable and within the bounds above.
type ScanFinding struct {
	// ID is the advisory identifier the scanner reports (CVE-..., GHSA-...)
	// and Aliases its other identifiers.
	ID      string   `json:"id"`
	Aliases []string `json:"aliases,omitempty"`
	// Package, Version and PURL name the affected component.
	Package string `json:"package"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl,omitempty"`
	// Severity is the normalized severity.
	Severity string `json:"severity"`
	// FixedVersions are the versions that fix it; none means no fix is
	// known.
	FixedVersions []string `json:"fixed_versions,omitempty"`
	// CVSS is the CVSS score the scanner reports; nil when it reports none.
	CVSS *CVSS `json:"cvss,omitempty"`
	// Kind is "" for a vulnerability, or FindingKindSecret for a secret
	// content inspection found in the artifact (ADR 0140). A secret's ID
	// is "secret:" and the rule that matched, its Package the path of the
	// file, Layer the digest of the image layer the file is in, Line the
	// line the match starts on, and Excerpt what was matched without the
	// secret itself: its kind and the public prefix of its format. The
	// secret is never stored. A vulnerability has none of the three.
	Kind    string `json:"kind,omitempty"`
	Layer   string `json:"layer,omitempty"`
	Line    int    `json:"line,omitempty"`
	Excerpt string `json:"excerpt,omitempty"`
	// KnownSince is when stowhouse first knew of the advisory (ADR 0099),
	// or zero when whoever made the finding did not look it up. It is not
	// part of a stored result.
	KnownSince time.Time `json:"-"`
}

// Identifiers returns the ID and the aliases.
func (f ScanFinding) Identifiers() []string { return append([]string{f.ID}, f.Aliases...) }

// Fixable reports whether a fixed version is known.
func (f ScanFinding) Fixable() bool { return len(f.FixedVersions) > 0 }

// ScanResult is the latest scan of one SBOM by one configured scanner
// (ADR 0042): the findings of the last successful scan and the last
// attempt, successful or not.
type ScanResult struct {
	// SBOMID is the scanned SBOM (SBOM.ID).
	SBOMID int64
	// Scanner is the scanner's configured name and Driver its kind
	// ("trivy", "grype").
	Scanner string
	Driver  string
	// ScannerVersion and DBVersion identify the program and the advisory
	// database of the last successful scan; either may be "" when the
	// scanner did not say.
	ScannerVersion string
	DBVersion      string
	// Findings are those of the last successful scan, in the order given
	// (the rescan loop sorts them with SortFindings); empty, not nil, when
	// it found none. Empty alias and fixed-version lists read back nil.
	Findings []ScanFinding
	// ScannedAt is when the last successful scan ran; zero when no scan of
	// this SBOM by this scanner has succeeded yet.
	ScannedAt time.Time
	// Generation is set by the store: a value of the global scan
	// generation (Scans.ScanGeneration) drawn when the findings last
	// changed, or 0 when no scan has succeeded.
	Generation int64
	// AttemptedAt, AttemptDBVersion and Error describe the last attempt:
	// when, against which database, and why it failed ("" for success).
	// An attempt against an unknown database ("") keeps the previous
	// AttemptDBVersion, so that an unreadable version is no change.
	AttemptedAt      time.Time
	AttemptDBVersion string
	Error            string
	// Failures counts the failed attempts since the last success.
	Failures int
}

// Scanned reports whether a scan has succeeded.
func (r ScanResult) Scanned() bool { return !r.ScannedAt.IsZero() }

// ScanFailure is a failed attempt to scan an SBOM.
type ScanFailure struct {
	SBOMID    int64
	Scanner   string
	Driver    string
	DBVersion string
	At        time.Time
	// Error says why; it is clipped to MaxScanErrorBytes.
	Error string
}

// ScanQueueQuery selects SBOMs a scanner should scan.
type ScanQueueQuery struct {
	// Scanner is the configured scanner name.
	Scanner string
	// Unscanned selects the SBOMs this scanner has never attempted.
	// Otherwise the query selects those due again:
	//   - scanned successfully: last attempted against another database
	//     version than DBVersion ("" is unknown and matches every
	//     version), or before StaleBefore;
	//   - never scanned successfully: last attempted before Now less the
	//     backoff RetryBase * 2^(Failures-1), at most Now-StaleBefore; with
	//     a zero RetryBase, before StaleBefore.
	Unscanned   bool
	DBVersion   string
	StaleBefore time.Time
	Now         time.Time
	RetryBase   time.Duration
	// AfterID returns only SBOMs with a greater ID: the cursor of a round.
	AfterID int64
	// Limit caps the number returned; zero or negative means
	// DefaultScanQueueLimit.
	Limit int
}

// DefaultScanQueueLimit is ScanQueue's page size.
const DefaultScanQueueLimit = 100

// Scans stores scan results (ADR 0042).
type Scans interface {
	// PutScanResult records a successful scan, replacing the SBOM's
	// previous result by the same scanner, and returns it as stored. When
	// the findings differ from the stored ones or no scan had succeeded,
	// it moves the scan generation in the same transaction and the result
	// takes the new value; otherwise it keeps its generation. AttemptedAt
	// becomes ScannedAt, AttemptDBVersion DBVersion (kept when DBVersion
	// is ""), Error "" and Failures 0. An SBOM that does not exist is
	// ErrNotFound.
	PutScanResult(ctx context.Context, r ScanResult) (ScanResult, error)
	// RecordScanFailure records a failed attempt, keeping the findings of
	// the last successful scan and counting the failure. An SBOM that does
	// not exist is ErrNotFound.
	RecordScanFailure(ctx context.Context, f ScanFailure) error
	// ListScanResults returns the results of the SBOMs ids, attempts that
	// never succeeded included, ordered by SBOM ID then scanner; empty,
	// not nil, when there are none.
	ListScanResults(ctx context.Context, ids []int64) ([]ScanResult, error)
	// ScanQueue returns the SBOMs q selects, ordered by ID.
	ScanQueue(ctx context.Context, q ScanQueueQuery) ([]SBOM, error)
	// ScanGeneration returns the scan generation, or 0. It only grows,
	// and moves in the transaction that changes some result's findings or
	// deletes a result, so a reader that sees a generation sees the
	// results it stands for.
	ScanGeneration(ctx context.Context) (int64, error)
	// ScanAdvisoriesKnownSince returns when a scan, of any SBOM by any
	// scanner, first reported a finding with each of the advisory
	// identifiers ids, whether or not one still does. The keys are in lower
	// case; an identifier never reported has none.
	ScanAdvisoriesKnownSince(ctx context.Context, ids []string) (map[string]time.Time, error)
}

// LockScanRescan serialises the rescan loop across replicas (ADR 0042).
const LockScanRescan = "scan-rescan"

// SortFindings orders findings by ID, package, version and PURL, so that
// equal sets of findings are stored, compared and shown alike.
func SortFindings(fs []ScanFinding) {
	slices.SortFunc(fs, func(a, b ScanFinding) int {
		for _, p := range [][2]string{{a.ID, b.ID}, {a.Package, b.Package}, {a.Version, b.Version}, {a.PURL, b.PURL}} {
			if p[0] != p[1] {
				if p[0] < p[1] {
					return -1
				}
				return 1
			}
		}
		return 0
	})
}

// Validate checks r's invariants as PutScanResult takes it (Generation and
// the attempt fields are ignored) and returns its findings encoded as
// JSON, or an error wrapping ErrInvalid. Stores call it; callers need not.
func (r ScanResult) Validate() ([]byte, error) {
	if err := checkScanner(r.SBOMID, r.Scanner, r.Driver); err != nil {
		return nil, err
	}
	switch {
	case r.ScannedAt.IsZero():
		return nil, invalid("scan of sbom %d: scan time is required", r.SBOMID)
	case len(r.ScannerVersion) > MaxScannerNameBytes || len(r.DBVersion) > MaxScannerNameBytes:
		return nil, invalid("scan of sbom %d: scanner or database version longer than %d bytes", r.SBOMID, MaxScannerNameBytes)
	}
	if err := checkStorable("scan", "scanner version", r.ScannerVersion, "database version", r.DBVersion); err != nil {
		return nil, err
	}
	data, err := ValidateFindings(r.Findings)
	if err != nil {
		return nil, fmt.Errorf("scan of sbom %d: %w", r.SBOMID, err)
	}
	return data, nil
}

// ValidateFindings checks findings as a ScanResult may hold them and
// returns them encoded as JSON (nil as an empty list), or an error
// wrapping ErrInvalid. Report parsers call it, so that what they accept is
// what the store accepts.
func ValidateFindings(fs []ScanFinding) ([]byte, error) {
	if len(fs) > MaxScanFindings {
		return nil, invalid("%d findings, want at most %d", len(fs), MaxScanFindings)
	}
	for i, f := range fs {
		if err := f.validate(); err != nil {
			return nil, invalid("finding %d: %v", i, err)
		}
	}
	if fs == nil {
		fs = []ScanFinding{}
	}
	data, err := json.Marshal(fs)
	if err != nil {
		return nil, invalid("findings: %v", err)
	}
	if len(data) > MaxScanFindingsBytes {
		return nil, invalid("findings take %d bytes as JSON, want at most %d", len(data), MaxScanFindingsBytes)
	}
	return data, nil
}

// Validate checks f's invariants and returns an error wrapping ErrInvalid.
func (f ScanFailure) Validate() error {
	if err := checkScanner(f.SBOMID, f.Scanner, f.Driver); err != nil {
		return err
	}
	switch {
	case f.At.IsZero():
		return invalid("scan of sbom %d: attempt time is required", f.SBOMID)
	case len(f.DBVersion) > MaxScannerNameBytes:
		return invalid("scan of sbom %d: database version longer than %d bytes", f.SBOMID, MaxScannerNameBytes)
	case len(f.Error) > MaxScanErrorBytes:
		return invalid("scan of sbom %d: error longer than %d bytes", f.SBOMID, MaxScanErrorBytes)
	}
	return checkStorable("scan", "database version", f.DBVersion, "error", f.Error)
}

func checkScanner(id int64, scanner, driver string) error {
	switch {
	case id <= 0:
		return invalid("scan: sbom id %d is not positive", id)
	case scanner == "" || driver == "":
		return invalid("scan of sbom %d: scanner and driver are required", id)
	case len(scanner) > MaxScannerNameBytes || len(driver) > MaxScannerNameBytes:
		return invalid("scan of sbom %d: scanner or driver longer than %d bytes", id, MaxScannerNameBytes)
	}
	return checkStorable("scan", "scanner", scanner, "driver", driver)
}

func (f ScanFinding) validate() error {
	switch {
	case f.ID == "" || f.Package == "":
		return errString("id and package are required")
	case SeverityRank(f.Severity) < 0:
		return errString("severity " + quote(f.Severity) + " is not one of unknown, negligible, low, medium, high, critical")
	case len(f.Aliases) > MaxScanFindingList || len(f.FixedVersions) > MaxScanFindingList:
		return errString("more than 32 aliases or fixed versions")
	}
	switch {
	case f.Kind != "" && f.Kind != FindingKindSecret:
		return errString("kind " + quote(f.Kind) + " is not \"\" or \"secret\"")
	case f.Kind == "" && (f.Layer != "" || f.Line != 0 || f.Excerpt != ""):
		return errString("a layer, line or excerpt on a finding that is no secret")
	case f.Line < 0:
		return errString("negative line")
	}
	if err := f.CVSS.validate(); err != nil {
		return err
	}
	for _, s := range []string{f.Layer, f.Excerpt} {
		if len(s) > MaxScanIDBytes || !storable(s) {
			return errString("string " + quote(s) + " is too long, not valid UTF-8 or contains NUL")
		}
	}
	for _, s := range f.Identifiers() {
		if s == "" || len(s) > MaxScanIDBytes || !storable(s) {
			return errString("identifier " + quote(s) + " is empty, too long, not valid UTF-8 or contains NUL")
		}
	}
	for _, s := range f.FixedVersions {
		if s == "" {
			return errString("empty fixed version")
		}
	}
	for _, s := range append([]string{f.Package, f.Version, f.PURL}, f.FixedVersions...) {
		if len(s) > MaxScanStringBytes || !storable(s) {
			return errString("string " + quote(s) + " is too long, not valid UTF-8 or contains NUL")
		}
	}
	return nil
}

type errString string

func (e errString) Error() string { return string(e) }

// quote quotes s for an error message, clipped so a hostile value cannot
// make the message large.
func quote(s string) string {
	if len(s) > 64 {
		s = s[:64] + "..."
	}
	b, _ := json.Marshal(s)
	return string(b)
}
