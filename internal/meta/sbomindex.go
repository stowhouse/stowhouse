package meta

import "context"

// How a repository holds the bytes its SBOMs describe (SBOMRepo.Content).
const (
	// SBOMContentHosted is a hosted repository's stored files.
	SBOMContentHosted = "hosted"
	// SBOMContentCached is a proxy's cached artifacts.
	SBOMContentCached = "cached"
	// SBOMContentOCI is a hosted oci repository's manifests.
	SBOMContentOCI = "oci"
	// SBOMContentCachedOCI is an oci proxy's cached manifests: the
	// artifacts it records under OCICachedManifestFilename, one per
	// manifest digest. The blobs it caches beside them are not versions.
	SBOMContentCachedOCI = "oci-cached"
)

// OCICachedManifestFilename is the artifact filename under which an oci
// proxy records a manifest it cached; the artifact's version is the
// manifest's digest ("sha256:<hex>").
const OCICachedManifestFilename = "manifest"

// SBOMRepo names a repository for the SBOM index (ADR 0036, "The index"):
// SBOMs are recorded per version and artifact digest, not per repository,
// so the caller says which repositories to tie them to and how each holds
// its bytes. The store does not know a repository's configuration.
type SBOMRepo struct {
	Name string
	// Ecosystem is the ecosystem of the repository's packages.
	Ecosystem string
	// Content is an SBOMContent* value; a repository of any other content
	// (a group) holds nothing and selects nothing.
	Content string
}

// RepositorySBOM is an SBOM of bytes repository Repo holds, and the path
// of the file it describes: the first by path of the version's files with
// the artifact's digest, "" for an OCI manifest.
type RepositorySBOM struct {
	SBOM
	Repo string
	Path string
}

// RepositorySBOMFilter selects SBOMs across repositories.
type RepositorySBOMFilter struct {
	// Repos are the repositories to list; none selects nothing.
	Repos []SBOMRepo
	// Format and Source, when set, return only SBOMs of that format
	// (SBOMFormat*) and source (SBOMSource*).
	Format string
	Source string
	// Sort is one of SBOMSorts, reversed with Desc: the package's name or
	// version, the repository or when the SBOM was stored. "" is the newest
	// first, which also breaks ties, then the repository.
	Sort ListSort
	Desc bool
	// Offset skips that many rows; negative means none.
	Offset int
	// Limit caps the number returned. Zero or negative means
	// DefaultSBOMLimit.
	Limit int
}

// SBOMCoverage says how much of what a repository stores has an SBOM.
type SBOMCoverage struct {
	Repo string
	// Versions is how many versions the repository stores: the distinct
	// (name, version) of a hosted repository's versioned files or a proxy's
	// cached artifacts. In a hosted oci repository, the manifests that are
	// not themselves attached to another: those with no subject and no
	// cosign fallback tag (IsFallbackTag) naming another manifest. In an
	// oci proxy, every cached manifest: the proxy does not record what a
	// cached manifest is attached to.
	Versions int64
	// WithSBOM is how many of them have at least one SBOM describing bytes
	// the repository holds for the version.
	WithSBOM int64
}

// SBOMIndex reads SBOMs across repositories (ADR 0036, "The index"). The
// rule of what a repository holds is that of the per-package reads: an
// SBOM is a repository's when the repository holds a file of the SBOM's
// version with the SBOM's artifact digest, or, in an oci repository, the
// manifest the version names under that image name (a hosted repository's
// stored manifest, a proxy's cached one).
type SBOMIndex interface {
	// ListRepositorySBOMs returns the SBOMs f selects, newest first (by ID
	// descending, then repository name); an SBOM whose bytes several of
	// the repositories hold comes once for each. Empty, not nil, when
	// there are none.
	ListRepositorySBOMs(ctx context.Context, f RepositorySBOMFilter) ([]RepositorySBOM, error)
	// SBOMCoverage returns the coverage of each of repos that holds
	// content, in the order given; a repository that stores nothing has
	// zero Versions.
	SBOMCoverage(ctx context.Context, repos []SBOMRepo) ([]SBOMCoverage, error)
	// ListRepositoryComponents returns the components f selects of the
	// SBOMs of what f.Repos hold, newest SBOM first (by ID descending),
	// then by position in the document and repository name. A component
	// the SBOM lists several times with the same name, version and purl
	// comes once, as its first; one in an SBOM whose bytes several of the
	// repositories hold comes once for each. Empty, not nil, when there
	// are none. It fails with ErrInvalid for a filter that does not pass
	// Validate, and with ErrComponentSearchTimeout when it takes too long.
	ListRepositoryComponents(ctx context.Context, f RepositoryComponentFilter) ([]RepositoryComponent, error)
}

// sbomRepoColumns splits repos into the parallel arrays the index queries
// unnest, dropping repositories that hold no content or cannot be stored.
func sbomRepoColumns(repos []SBOMRepo) (kept []SBOMRepo, names, ecosystems, contents []string) {
	for _, r := range repos {
		switch r.Content {
		case SBOMContentHosted, SBOMContentCached, SBOMContentOCI, SBOMContentCachedOCI:
		default:
			continue
		}
		if r.Name == "" || !storable(r.Name) || !storable(r.Ecosystem) {
			continue
		}
		kept = append(kept, r)
		names, ecosystems, contents = append(names, r.Name), append(ecosystems, r.Ecosystem), append(contents, r.Content)
	}
	return kept, names, ecosystems, contents
}
