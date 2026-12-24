package format

import "github.com/stowhouse/stowhouse/internal/config"

// CachedPackager is an optional interface of a Format whose proxies cache
// upstream documents per package: it says which package a cached document
// is about, for the invalidation of one package's metadata (ADR 0064). A
// format without it (apt, rpm) caches documents of the whole repository
// only.
type CachedPackager interface {
	// CachedPackage returns the names of the package that the document
	// cached under key (the handler's upstream.DocumentRequest.Key) of
	// proxy repository repo is about, as UpstreamFilter.Refusal takes
	// them; none for a document of the whole repository, or an unknown
	// key. fixed is set for a document the handler never revalidates,
	// because its content cannot change (DocumentRequest.Immutable).
	CachedPackage(repo config.Repository, key string) (names []string, fixed bool)
}
