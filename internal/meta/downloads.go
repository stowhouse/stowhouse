package meta

import (
	"context"
	"time"
)

// Downloads is how often one unit of a repository was downloaded (ADR
// 0081): a version, a generic file (Version "", Name its path) or an OCI
// manifest (Version "sha256:<hex>").
type Downloads struct {
	Name, Version string
	// Count is the downloads counted, a lower bound: counting is batched
	// and best effort, and began at DownloadCounts.DownloadsSince.
	Count int64
	// Last is the time of the last download counted.
	Last time.Time
}

// DownloadCounts reads the download counts Retention.TouchAccess adds to.
// Implementations are safe for concurrent use.
type DownloadCounts interface {
	// PackageDownloads returns the counts of the units of package name in
	// repo that were downloaded at least once, the most recently
	// downloaded first and then by version in byte order, at most limit of
	// them (all when limit is not positive). A package with none, or one
	// that is not storable, returns an empty slice and no error.
	PackageDownloads(ctx context.Context, repo, name string, limit int) ([]Downloads, error)
	// FileDownloads returns the counts of the files without a version at
	// paths in repo, by path. A file never downloaded is absent.
	FileDownloads(ctx context.Context, repo string, paths []string) (map[string]Downloads, error)
	// DownloadsSince is the time from which on counts are complete, but for
	// what best effort loses: when counting began, or when access tracking
	// was last turned back on if that is later. Counts may include
	// downloads from before it.
	DownloadsSince(ctx context.Context) (time.Time, error)
}
