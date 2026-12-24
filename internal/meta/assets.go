package meta

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// Bounds on an asset search (ADR 0075).
const (
	// MaxAssetQueryBytes is the longest name, group or version an asset
	// search takes. It is under assetKeyChars, so a stored name cut there
	// never equals what a search looks for.
	MaxAssetQueryBytes = 500
	// MinAssetPrefixBytes is the shortest start of a name or a group a
	// search takes: a shorter one matches a large share of all files.
	MinAssetPrefixBytes = 3
	// DefaultAssetLimit is SearchAssets' page size when AssetQuery.Limit
	// is not positive.
	DefaultAssetLimit = 50
)

// assetKeyChars is where an indexed name or group is cut: Postgres refuses
// an index entry over about 2,700 bytes (migration asset_search).
const assetKeyChars = 512

// ErrAssetSearchTimeout is an asset search given up because it ran longer
// than the store lets one run.
var ErrAssetSearchTimeout = errors.New("the asset search took too long")

// SHA1 is the SHA-1 of a file's bytes; the zero value is "not known". It
// is what a file is looked up by, never what it is checked against.
type SHA1 [20]byte

// ParseSHA1 parses the 40 hexadecimal digits of a SHA-1.
func ParseSHA1(s string) (SHA1, error) {
	var d SHA1
	if len(s) != hex.EncodedLen(len(d)) {
		return SHA1{}, invalid("a SHA-1 is %d hexadecimal digits, not %d bytes", hex.EncodedLen(len(d)), len(s))
	}
	if _, err := hex.Decode(d[:], []byte(s)); err != nil {
		return SHA1{}, invalid("a SHA-1 is hexadecimal: %v", err)
	}
	return d, nil
}

// IsZero reports whether d is not known.
func (d SHA1) IsZero() bool { return d == SHA1{} }

// Hex returns d in lowercase hexadecimal, or "" when it is not known.
func (d SHA1) Hex() string {
	if d.IsZero() {
		return ""
	}
	return hex.EncodeToString(d[:])
}

// sha1FromDB reads a sha1 column. Anything but 20 bytes is not known: the
// column has no CHECK (migration artifact_sha1).
func sha1FromDB(b []byte) (d SHA1) {
	if len(b) == len(d) {
		copy(d[:], b)
	}
	return d
}

// nullSHA1 is d as a sha1 column stores it.
func nullSHA1(d SHA1) []byte {
	if d.IsZero() {
		return nil
	}
	return d[:]
}

// Asset is one file a repository holds: a hosted file, an artifact a proxy
// cached, or an image's manifest or blob in an oci repository.
type Asset struct {
	// Repo is the repository, or the AssetGroup it was found through.
	Repo string
	// Member is set on an asset found through a group: the member that
	// holds it. It is not for callers who may read the group alone.
	Member string
	// Ecosystem is the repository's.
	Ecosystem string
	Name      string
	// Version is the version the file belongs to, or "" for one without:
	// a generic file. An image's is its digest, "sha256:<hex>".
	Version string
	// Path is the file's path in a hosted repository, or the file name a
	// proxy cached it under; in an oci repository
	// OCICachedManifestFilename or OCICachedBlobFilename.
	Path   string
	Digest blob.Digest
	// SHA1 is zero when it is not known: of an image, and of a file cached
	// before stowhouse recorded it.
	SHA1 SHA1
	// Size is 0 for a blob link never measured (OCIBlobLink.Size).
	Size int64
	// CreatedAt is when the repository stored the file first.
	CreatedAt time.Time
}

// AssetSort is an order of SearchAssets. Ties are broken by name, version,
// repository and path, so the order is total. Text is compared by bytes,
// versions too: "10" sorts before "9".
type AssetSort string

// The orders of an asset search.
const (
	AssetSortName       AssetSort = "name"
	AssetSortVersion    AssetSort = "version"
	AssetSortRepository AssetSort = "repository"
	AssetSortCreated    AssetSort = "created"
	AssetSortSize       AssetSort = "size"
)

// AssetSorts lists every AssetSort.
var AssetSorts = []AssetSort{AssetSortName, AssetSortVersion, AssetSortRepository, AssetSortCreated, AssetSortSize}

// AssetCursor is a position in the order of a search: that of an asset
// with these fields, whether or not there is one.
type AssetCursor struct {
	Name, Version, Repo, Path string
	Size                      int64
	CreatedAt                 time.Time
}

// Cursor returns a's position.
func (a Asset) Cursor() AssetCursor {
	return AssetCursor{Name: a.Name, Version: a.Version, Repo: a.Repo, Path: a.Path, Size: a.Size, CreatedAt: a.CreatedAt}
}

// AssetGroup is a group repository searched under its own name (ADR 0063).
type AssetGroup struct {
	Name string
	// Members are the repositories searched for it, in the group's order.
	Members []SBOMRepo
}

// AssetQuery selects assets. SHA256, SHA1, Name, Group or Properties is
// required; what is set must all match. Text comparisons ignore ASCII case,
// but for those of properties.
//
// A name is split at its last "/" or ":", as every ecosystem with
// namespaces writes them: an npm scope, a Maven group, an image's path, a
// Go module's host and owner, a generic file's directory.
type AssetQuery struct {
	// Repos are the repositories searched, and Groups the groups, each
	// under its own name. With neither, nothing is found, so a caller that
	// failed to compute what the principal may read fails closed.
	//
	// Through a group only what the group serves is found: of a file
	// several members hold, the first member's, and nothing a proxy member
	// cached under a name a hosted member has or claimed.
	Repos  []SBOMRepo
	Groups []AssetGroup

	SHA256 blob.Digest
	SHA1   SHA1
	// Name is a package's whole name, or the part after its group; with
	// NamePrefix, how either starts. Every character stands for itself. In
	// a PyPI repository a whole name without a separator is also matched
	// normalized (PEP 503).
	Name       string
	NamePrefix bool
	// Group is the whole part of the name before its last separator, or
	// with GroupPrefix how it starts.
	Group       string
	GroupPrefix bool
	// Version is the file's version, or with VersionPrefix how it starts.
	// A whole version also finds the image manifest a tag of that name
	// points at (tags are compared exactly).
	Version       string
	VersionPrefix bool
	// Properties are custom properties the file's version has, or the
	// file itself when it has no version: each key with exactly this
	// value. Only hosted repositories store any.
	Properties Properties

	// Sort is the order, "" meaning AssetSortName; Desc reverses it.
	Sort AssetSort
	Desc bool
	// After, when set, is where the page starts: just past it.
	After *AssetCursor
	// Limit caps the number returned; not positive means
	// DefaultAssetLimit.
	Limit int
}

// Assets is the search for files by checksum and coordinates (ADR 0075).
type Assets interface {
	// SearchAssets returns the assets q selects, in its order. The blobs of
	// oci repositories are found by checksum only: an image has one name
	// for all its layers. An invalid query fails with ErrInvalid
	// (AssetQuery.Validate), and one that runs too long with
	// ErrAssetSearchTimeout.
	SearchAssets(ctx context.Context, q AssetQuery) ([]Asset, error)
}

// Validate checks that q is a search the store runs, and returns an error
// wrapping ErrInvalid. Stores call it; callers need not.
func (q AssetQuery) Validate() error {
	if q.SHA256.IsZero() && q.SHA1.IsZero() && q.Name == "" && q.Group == "" && len(q.Properties) == 0 {
		return invalid("asset search: a checksum, a name, a group or a property is required")
	}
	if len(q.Properties) > MaxPropertyTerms {
		return invalid("asset search: %d properties, and at most %d are taken", len(q.Properties), MaxPropertyTerms)
	}
	if err := q.Properties.Validate(); err != nil {
		return err
	}
	for _, v := range []string{q.Name, q.Group, q.Version} {
		if len(v) > MaxAssetQueryBytes {
			return invalid("asset search: %d bytes, want at most %d", len(v), MaxAssetQueryBytes)
		}
	}
	if q.NamePrefix && len(q.Name) < MinAssetPrefixBytes || q.GroupPrefix && len(q.Group) < MinAssetPrefixBytes {
		return invalid("asset search: a prefix needs at least %d bytes", MinAssetPrefixBytes)
	}
	if q.Sort != "" && !slices.Contains(AssetSorts, q.Sort) {
		return invalid("asset search: unknown order %q", q.Sort)
	}
	fields := []string{"name", q.Name, "group", q.Group, "version", q.Version}
	if c := q.After; c != nil {
		fields = append(fields, "cursor", c.Name, "cursor", c.Version, "cursor", c.Repo, "cursor", c.Path)
	}
	return checkStorable("asset search", fields...)
}

// SplitAssetName splits a package name at its last "/" or ":"; group is ""
// when it has neither.
func SplitAssetName(name string) (group, base string) {
	i := strings.LastIndexAny(name, "/:")
	if i < 0 {
		return "", name
	}
	return name[:i], name[i+1:]
}

// pypiName is the PEP 503 form of a folded name.
func pypiName(folded string) string {
	return strings.Join(strings.FieldsFunc(folded, func(r rune) bool { return r == '-' || r == '_' || r == '.' }), "-")
}

// Matches reports whether q selects an asset, without regard to
// repositories, cursors, tags and properties. It is what assetWhere asks of Postgres;
// the conformance tests hold the two to the same answers.
func (q AssetQuery) Matches(a Asset) bool {
	name, version := SearchFold(a.Name), SearchFold(a.Version)
	group, base := SplitAssetName(name)
	if !q.SHA256.IsZero() && a.Digest != q.SHA256 || !q.SHA1.IsZero() && a.SHA1 != q.SHA1 {
		return false
	}
	if q.Name != "" {
		want := SearchFold(q.Name)
		have := base
		if strings.ContainsAny(want, "/:") {
			have = name
		}
		switch {
		case q.NamePrefix:
			if !strings.HasPrefix(have, want) {
				return false
			}
			// The prefix reaches into the last part of the name.
			if g, b := SplitAssetName(want); g != "" && g != group || !strings.HasPrefix(base, b) {
				return false
			}
		case have != want && (a.Ecosystem != "pypi" || have != pypiName(want)):
			return false
		}
	}
	if q.Group != "" {
		want := SearchFold(q.Group)
		if q.GroupPrefix && !strings.HasPrefix(group, want) || !q.GroupPrefix && group != want {
			return false
		}
	}
	return q.Version == "" || version == SearchFold(q.Version) || q.VersionPrefix && strings.HasPrefix(version, SearchFold(q.Version))
}
