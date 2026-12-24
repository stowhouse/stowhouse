package meta

import (
	"context"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
)

const (
	// DefaultCachedVersionLimit is how many versions
	// ListAdvisedCachedVersions returns without a limit.
	DefaultCachedVersionLimit = 50
	// MaxCachedVersionOffset is the largest offset
	// ListAdvisedCachedVersions pages to: a deeper page costs the rows
	// skipped, so a caller narrows the filter instead.
	MaxCachedVersionOffset = 100000
)

// VulnerabilityRecord is one OSV vulnerability advisory (any ID but one
// starting "MAL-") as it applies to one package (ADR 0072). An advisory
// naming several packages is stored as one record per package.
//
// Invariants: Ecosystem, Name and ID are non-empty; Name is the form the
// policy engine looks packages up by, as for MaliciousRecord; Severity is
// one of Severities; no alias is empty.
type VulnerabilityRecord struct {
	// Ecosystem is the OSV ecosystem name, for example "npm" or "PyPI".
	Ecosystem string
	Name      string
	// ID is the advisory's identifier (GHSA-..., PYSEC-..., GO-...) and
	// Aliases its other ones, a CVE usually among them.
	ID      string
	Aliases []string
	// Severity is the severity the advisory itself gives; SeverityUnknown
	// when it gives none.
	Severity string
	// CVSS is the CVSS score the advisory gives; nil when it gives none.
	CVSS    *CVSS
	Summary string
	// Modified is the advisory's OSV "modified" time, or zero if unknown.
	Modified time.Time
	// Versions lists explicitly affected versions.
	Versions []string
	// Ranges are the advisory's affected version ranges, as OSV states
	// them. The policy engine interprets them; this package only stores
	// them.
	Ranges []Range
	// KnownSince is when the store first held a record with this ID or one
	// of these aliases, in any ecosystem, whether or not it has held one
	// ever since. The store sets it: ReplaceVulnerabilities ignores it.
	KnownSince time.Time
}

// Vulnerabilities holds the OSV vulnerability records (ADR 0072), apart
// from the malicious-package records of Malicious and with a feed state of
// their own.
type Vulnerabilities interface {
	// ReplaceVulnerabilities atomically replaces every record of the
	// ecosystem with records and stores state, as ReplaceMalicious does
	// for malicious-package records.
	ReplaceVulnerabilities(ctx context.Context, ecosystem string, records []VulnerabilityRecord, state FeedState) error
	// VulnerabilitiesFor returns the records for a package, ordered by ID.
	// A package with none returns an empty slice and no error.
	VulnerabilitiesFor(ctx context.Context, ecosystem, name string) ([]VulnerabilityRecord, error)
	// VulnerableNames returns the names of the ecosystem's packages that
	// have a record, as Malicious.MaliciousNames does.
	VulnerableNames(ctx context.Context, ecosystem string) ([]string, error)
	// GetVulnerabilityFeed returns the state of the ecosystem's
	// vulnerability records, or an error wrapping ErrNotFound if it has
	// never been recorded. Records counts VulnerabilityRecords.
	GetVulnerabilityFeed(ctx context.Context, ecosystem string) (FeedState, error)
	// PutVulnerabilityFeed records a sync attempt that did not replace the
	// records, as PutFeedState does.
	PutVulnerabilityFeed(ctx context.Context, state FeedState) error
	// ListAdvisedCachedVersions returns the versions f selects that proxy
	// repositories have cached and whose package has at least one stored
	// record, by repository, package and version in byte order. A crate's
	// name is matched in lower case with '-' for '_', the form its records
	// are stored under; every other cached name is stored in that form
	// already. Whether a record covers
	// the version is the caller's to work out: the store knows no version
	// order. Empty, not nil, when there are none.
	ListAdvisedCachedVersions(ctx context.Context, f AdvisedVersionFilter) ([]CachedVersion, error)
}

// AdvisedVersionFilter selects cached versions of packages that OSV
// vulnerability records name.
type AdvisedVersionFilter struct {
	// Repos are the proxy repositories to list; none selects nothing.
	Repos []AdvisedRepo
	// Package, when set, returns only the package of this name, byte for
	// byte.
	Package string
	// Version, when set, returns only versions spelled so, byte for byte.
	Version string
	// Advisory, when set, returns only packages a record names whose ID or
	// one of whose aliases equals it, ignoring case.
	Advisory string
	// Severity, when set, is one of Severities and returns only packages
	// with a record of that severity; any other value selects nothing.
	Severity string
	// After, when set, returns only versions after it in the listing's
	// order (its CachedAt is not looked at).
	After *CachedVersion
	// Offset skips that many versions; negative means none.
	Offset int
	// Limit caps the number returned. Zero or negative means
	// DefaultCachedVersionLimit.
	Limit int
}

// AdvisedRepo is a proxy repository and the OSV ecosystem its packages'
// records are stored under.
type AdvisedRepo struct {
	Name string
	// OSVEcosystem is the OSV ecosystem name ("PyPI", not "pypi").
	OSVEcosystem string
}

// CachedVersion is one version a proxy repository has cached a file of.
type CachedVersion struct {
	Repo        string
	Coordinates coord.Coordinates
	// CachedAt is when the first of its files was cached.
	CachedAt time.Time
}

func (r VulnerabilityRecord) validate(ecosystem string) error {
	if SeverityRank(r.Severity) < 0 {
		return invalid("vulnerability record %s has severity %q", r.ID, r.Severity)
	}
	if err := r.CVSS.validate(); err != nil {
		return invalid("vulnerability record %s: %v", r.ID, err)
	}
	fields := make([]string, 0, 2*len(r.Aliases))
	for _, a := range r.Aliases {
		if a == "" {
			return invalid("vulnerability record %s has an empty alias", r.ID)
		}
		fields = append(fields, "alias", a)
	}
	if err := checkStorable("vulnerability record", fields...); err != nil {
		return err
	}
	return validateAffected("vulnerability record", ecosystem, r.affected())
}

// affected is the part of r a MaliciousRecord has too, for the checks and
// the encoding they share.
func (r VulnerabilityRecord) affected() MaliciousRecord {
	return MaliciousRecord{Ecosystem: r.Ecosystem, Name: r.Name, ID: r.ID, Summary: r.Summary, Modified: r.Modified, Versions: r.Versions, Ranges: r.Ranges}
}
