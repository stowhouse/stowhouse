package composer

import (
	"context"
	"encoding/json"
	"io"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/version"
)

// What other packages need to know of a repository's files: promotion, bundle
// import, the evaluation API, the licence report and search.

// ErrArchive is wrapped by the errors of ReadStored that are about the zip,
// not about the blob store.
var ErrArchive = errArchive

// HostedFilePath reports whether path, below the repository root, is where a
// hosted repository keeps the zip of version vers of name.
func HostedFilePath(name, vers, path string) bool {
	f := parsePath(path)
	return f.storable() && f.path() == path && f.name == name && f.version == vers
}

// UploadPath returns where the zip of version vers of name is uploaded to.
func UploadPath(name, vers string) (path string, ok bool) {
	name = strings.ToLower(name)
	path = distPath(name, vers, "")
	return path, HostedFilePath(name, vers, path)
}

// ReadStored checks that the stored zip d can be kept as version vers of
// name, and returns the metadata a hosted repository stores with it.
func ReadStored(ctx context.Context, blobs blob.Store, d blob.Digest, name, vers string) ([]byte, error) {
	m, err := readStored(ctx, blobs, d)
	if err != nil {
		return nil, err
	}
	if err := checkManifest(m, name, vers); err != nil {
		return nil, err
	}
	return m.metadata()
}

// SameVersion reports whether Composer takes the versions a and b for one:
// "1.0" and "v1.0.0".
func SameVersion(a, b string) bool { return sameVersion(a, b) }

// StoredLicences returns the licence in a hosted version's metadata.
func StoredLicences(metadata []byte) []string {
	var m members
	if json.Unmarshal(metadata, &m) != nil {
		return nil
	}
	return licences(m["license"])
}

// CachedPath returns where a proxy serves what it cached as filename of a
// version, as its coordinates have it.
func CachedPath(name, vers, filename string) (path string, ok bool) {
	id, ok := strings.CutSuffix(filename, zipSuffix)
	vers, commit, branch := strings.Cut(vers, "#")
	if !ok || !idRule.MatchString(id) || branch && commit != referenceOf(id) {
		return "", false
	}
	path = distPath(name, vers, id)
	return path, parsePath(path).kind == kindDist
}

// VersionPath returns the path at which any repository serves the zip of a
// version, as its coordinates have it. ok is false for one no repository can
// have.
func VersionPath(name, vers string) (path string, ok bool) {
	vers, commit, branch := strings.Cut(vers, "#")
	if branch && !idRule.MatchString(commit) {
		return "", false
	}
	path = escapePath(distPath(name, vers, commit))
	f := parsePath(distPath(name, vers, commit))
	return path, f.kind == kindDist && f.version == vers && f.name == name
}

var (
	_ format.CachedPackager = Format{}
	_ format.Describer      = Format{}
)

// CachedPackage implements format.CachedPackager.
func (Format) CachedPackage(_ config.Repository, key string) (names []string, fixed bool) {
	f := parsePath(key)
	if f.kind != kindMetadata {
		return nil, false
	}
	return []string{f.name}, false
}

// Describe implements format.Describer: a package is described by its newest
// release.
func (Format) Describe(key string, body func() (io.ReadCloser, error)) (format.Description, bool, error) {
	f := parsePath(key)
	if f.kind != kindMetadata || f.dev {
		return format.Description{}, false, nil
	}
	rc, err := body()
	if err != nil {
		return format.Description{}, false, err
	}
	defer rc.Close()
	versions, _, err := parseDocument(rc, f.name)
	if err != nil {
		return format.Description{}, false, err
	}
	vs := make([]string, len(versions))
	for i, m := range versions {
		vs[i] = m.str("version")
	}
	best := newest(vs)
	for i, m := range versions {
		if vs[i] == best {
			return m.describe(f.name, best), true, nil
		}
	}
	return format.Description{Name: f.name}, true, nil
}

// PartName and PartVersion are what CheckNames finds a problem with.
const (
	PartName    = "name"
	PartVersion = "version"
)

// CheckNames returns what is wrong with a name and a version that a person
// typed, by part.
func CheckNames(name, vers string) map[string]string {
	out := map[string]string{}
	if name == "" {
		out[PartName] = "Required."
	} else if !validName(strings.ToLower(name)) {
		out[PartName] = "Not a name: use vendor/package, with letters, digits, '-', '_' and '.'."
	}
	if vers == "" {
		out[PartVersion] = "Required."
	} else if _, err := version.NormalizeComposer(vers); err != nil || !validVersion(vers) || strings.Contains(vers, "/") {
		out[PartVersion] = "Not a version: use one such as 1.4.0, 2.0.0-beta1 or dev-main."
	}
	return out
}
