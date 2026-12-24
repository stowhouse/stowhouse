package format

import (
	"context"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Bounds on what package search indexes about one package (ADR 0026). They
// bound the index, not what a repository serves: an upstream package can
// carry a description of any size, and the full text stays in its
// metadata, but the search row keeps a summary's worth.
const (
	// MaxDescriptionBytes bounds an indexed description.
	MaxDescriptionBytes = 1024
	// MaxKeywords bounds the number of indexed keywords, and
	// MaxKeywordBytes each one.
	MaxKeywords     = 32
	MaxKeywordBytes = 64
	// MaxVersionBytes bounds the indexed version.
	MaxVersionBytes = 256
)

// Description is what package search indexes about one package: its name
// as the ecosystem spells it, its current version if known, its one-line
// summary and its keywords.
type Description struct {
	Name        string
	Version     string
	Description string
	Keywords    []string
}

// Describer is an optional interface of a Format: it describes the package
// an upstream metadata document is about, for package search (ADR 0026).
// The server asks a Format for it with a type assertion when a proxy
// repository stores a document fetched from upstream, so a format gains
// search of its proxies' packages by implementing it. Formats implement it
// cheaply: from the cache key alone where it names the package, reading
// only the fields they need otherwise.
type Describer interface {
	// Describe returns the description of the package the document cached
	// under key (the format handler's upstream.DocumentRequest.Key) is
	// about. ok is false for a document about no one package (a registry
	// configuration, one version's details). body opens the document;
	// Describe calls it only if it needs the content and closes what it
	// returns. An error is a document that could not be read or is not
	// what its key says; it is logged, never served.
	Describe(key string, body func() (io.ReadCloser, error)) (d Description, ok bool, err error)
}

// CacheDescriber is an optional interface of a Format, for one whose
// metadata documents do not describe single packages, or not cheaply: a
// Maven version list has no summary, an image has no metadata but its
// manifest, and an apt or rpm index describes a whole distribution. It
// describes a package from the files a proxy repository has cached of it,
// for package search (ADR 0075), so a package is found once a file of it
// has been cached. The server asks for it when a proxy caches an artifact,
// and for packages cached before it did.
type CacheDescriber interface {
	// DescribesCached reports whether the artifact k is a package's file,
	// and not repository metadata or a part shared by packages.
	DescribesCached(k meta.ArtifactKey) bool
	// DescribeCached describes the package that arts, one or more files of
	// it, the last cached first and each accepted by DescribesCached, are
	// of. open opens a file's bytes; DescribeCached reads what it needs of
	// few of them and closes what it opens. With an error, a file that
	// could not be read or is not what its name says, the description still
	// has the name, and the version if known.
	DescribeCached(arts []meta.Artifact, open func(meta.Artifact) (io.ReadCloser, error)) (Description, error)
}

// HostedDescriber is an optional interface of a Format whose hosted
// repositories are searched: it describes a package from what a repository
// holds of it, as publishing it there would have. A version that arrives
// without a publish (a promotion, replication, a bundle import) is indexed
// by it (searchindex.Hosted).
type HostedDescriber interface {
	// DescribeHosted describes p by the version a publish would have left
	// it described by: for most formats the one published last. ok is false
	// for what is not indexed. With an error, a file that could not be
	// read, the description still has the name and version if they are
	// known.
	DescribeHosted(ctx context.Context, p HostedPackage) (d Description, ok bool, err error)
}

// HostedPackage is a package of a hosted repository for a HostedDescriber.
type HostedPackage struct {
	Repo, Name string
	// Versions are the versions held, at least one, in the order they were
	// published.
	Versions []meta.HostedVersionSummary
	Store    meta.Hosted
	Blobs    blob.Store
}

// Newest is the version published last.
func (p HostedPackage) Newest() string { return p.Versions[len(p.Versions)-1].Version }

// Version returns version v of p with its metadata.
func (p HostedPackage) Version(ctx context.Context, v string) (meta.HostedVersion, error) {
	return p.Store.GetHostedVersion(ctx, p.Repo, p.Name, v)
}

// NewestVersion returns the version published last with its metadata.
func (p HostedPackage) NewestVersion(ctx context.Context) (meta.HostedVersion, error) {
	return p.Version(ctx, p.Newest())
}

// Entry returns the search entry of d in repository repo of the given
// format, updated at now, with the description and keywords cleaned for
// the index: invalid UTF-8 and NUL bytes dropped, surrounding space
// trimmed, empty and repeated keywords dropped, and each part cut to its
// bound above at a character boundary.
func (d Description) Entry(repo, ecosystem string, now time.Time) meta.SearchEntry {
	e := meta.SearchEntry{
		Repo: repo, Ecosystem: ecosystem, Name: d.Name, UpdatedAt: now,
		Version:     clean(d.Version, MaxVersionBytes),
		Description: clean(d.Description, MaxDescriptionBytes),
	}
	seen := map[string]bool{}
	for _, k := range d.Keywords {
		k = clean(k, MaxKeywordBytes)
		if k == "" || seen[k] {
			continue
		}
		if len(e.Keywords) == MaxKeywords {
			break
		}
		seen[k] = true
		e.Keywords = append(e.Keywords, k)
	}
	return e
}

// clean returns s valid UTF-8 without NUL, trimmed, and at most n bytes
// long, cut at a character boundary.
func clean(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", ""))
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return strings.TrimSpace(s[:n])
}
