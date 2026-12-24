package meta

import (
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
)

// MaxRefusedScan is how many of the newest audit events ListRefused reads,
// refusals or not: what bounds its cost on a log of any size.
const MaxRefusedScan = 500_000

// RefusedFilter selects refused versions. Zero fields do not filter.
type RefusedFilter struct {
	// Since leaves out refusals before it.
	Since time.Time
	// Repo, Name and Rule select refusals of this repository, package and
	// deciding rule. With Rule, only its refusals are counted.
	Repo, Name, Rule string
	// ExceptRule, when set, leaves out refusals this rule decided.
	ExceptRule string
	// Listings also returns versions that were refused in listings only,
	// or in decisions that do not say (AuditEvent.Asked). Without it a
	// version is returned when a client asked for the version itself.
	Listings bool
	// Top is the event the log is read back from, 0 for the newest: the
	// following pages pass the first one's RefusedVersions.Top, so that new
	// events move no version from one page to another. Before is the Last.ID
	// of the last version of the previous page.
	Top, Before int64
	// Limit caps the number of versions returned. Zero or negative means
	// DefaultAuditLimit.
	Limit int
}

// RefusedVersion is one version a repository's policy refused.
type RefusedVersion struct {
	Repo        string
	Coordinates coord.Coordinates
	// Rules are the rules that decided the refusals, sorted.
	Rules []string
	// Asked is how many refusals answered a request for the version,
	// Listed how many left it out of a listing, and Unrecorded how many
	// decisions do not say.
	Asked, Listed, Unrecorded int64
	// First is the time of the oldest refusal counted, and Last the newest
	// one, without its principal and client.
	First time.Time
	Last  AuditEvent
}

// RefusedVersions is a page of refused versions, the last refused first.
type RefusedVersions struct {
	Versions []RefusedVersion
	// Top is what RefusedFilter.Top was, or the newest event there was.
	Top int64
	// ReadFrom is the time of the oldest event read when older ones since
	// RefusedFilter.Since were left out (MaxRefusedScan), or zero.
	ReadFrom time.Time
}

// listedColumn is AuditEvent.Asked as audit_log.listed holds it.
func listedColumn(asked string) any {
	if asked == "" {
		return nil
	}
	return asked == AskedListing
}
