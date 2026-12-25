package ansible

import (
	"context"
	"io"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
)

// What other packages need to know of a repository's files: promotion,
// bundle import, the evaluation API, the licence report and search.

// ErrArchive is wrapped by the errors of ReadStored that are about the
// tarball, not about the blob store.
var ErrArchive = errArchive

func coordsOf(name, vers string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: vers}
}

// HostedFilePath reports whether path, below the repository root, is where
// a hosted repository keeps the tarball of version vers of name.
func HostedFilePath(name, vers, path string) bool {
	p, ok := UploadPath(name, vers)
	return ok && p == path
}

// UploadPath returns where the tarball of version vers of the collection
// name ("namespace.name") is uploaded to, kept and served by every kind of
// repository.
func UploadPath(name, vers string) (path string, ok bool) {
	ns, n, ok := SplitName(name)
	if !ok || !validVersion(vers) {
		return "", false
	}
	return downloadPath(ns, n, vers), true
}

// TarballName reads the file name of a tarball: the collection's name and
// its version.
func TarballName(file string) (name, vers string, ok bool) {
	ns, n, vers, ok := parseTarName(file)
	if !ok {
		return "", "", false
	}
	return Name(ns, n), vers, true
}

// ReadStored checks that the stored tarball d can be kept as version vers
// of name, and returns the metadata a hosted repository stores with it.
func ReadStored(ctx context.Context, blobs blob.Store, d blob.Digest, name, vers string) ([]byte, error) {
	ns, n, ok := SplitName(name)
	if !ok || !validVersion(vers) {
		return nil, badArchive("%.100q %.100q is not a collection's name and version", name, vers)
	}
	m, err := readStored(ctx, blobs, d)
	if err != nil {
		return nil, err
	}
	if err := checkManifest(m, ns, n, vers); err != nil {
		return nil, err
	}
	return m.stored()
}

// StoredLicences returns the licences in a hosted version's metadata.
func StoredLicences(metadata []byte) []string {
	return readStoredMetadata(metadata).Metadata.licences()
}

// CheckNames returns what is wrong with a collection's name and a version
// that a person typed, by part.
func CheckNames(name, vers string) map[string]string {
	out := map[string]string{}
	if name == "" {
		out[PartName] = "Required."
	} else if _, _, ok := SplitName(name); !ok {
		out[PartName] = "Not a collection: use namespace.name, each of lowercase letters, digits and '_', starting with a letter."
	}
	if vers == "" {
		out[PartVersion] = "Required."
	} else if !validVersion(vers) {
		out[PartVersion] = "Not a version: use a semantic version such as 1.4.0 or 2.0.0-beta.1."
	}
	return out
}

// PartName and PartVersion are what CheckNames finds a problem with.
const (
	PartName    = "name"
	PartVersion = "version"
)

var (
	_ format.CachedPackager  = Format{}
	_ format.Describer       = Format{}
	_ format.HostedDescriber = Format{}
)

// CachedPackage implements format.CachedPackager.
func (Format) CachedPackage(_ config.Repository, key string) (names []string, fixed bool) {
	for _, prefix := range []string{keyCollection, keyVersions, keyVersion} {
		rest, ok := strings.CutPrefix(key, prefix)
		if !ok {
			continue
		}
		seg := strings.Split(rest, "/")
		if len(seg) >= 2 && validSegment(seg[0]) && validSegment(seg[1]) {
			return []string{Name(seg[0], seg[1])}, false
		}
	}
	return nil, false
}

// Describe implements format.Describer: a collection is found by its name
// once its versions were listed. The list has no description.
func (Format) Describe(key string, _ func() (io.ReadCloser, error)) (format.Description, bool, error) {
	rest, ok := strings.CutPrefix(key, keyVersions)
	seg := strings.Split(rest, "/")
	if !ok || len(seg) != 2 || !validSegment(seg[0]) || !validSegment(seg[1]) {
		return format.Description{}, false, nil
	}
	return format.Description{Name: Name(seg[0], seg[1])}, true, nil
}

// DescribeHosted implements format.HostedDescriber: a collection is
// described by its highest version.
func (Format) DescribeHosted(ctx context.Context, p format.HostedPackage) (format.Description, bool, error) {
	names := make([]string, len(p.Versions))
	for i, v := range p.Versions {
		names[i] = v.Version
	}
	v, err := p.Version(ctx, highest(names))
	if err != nil {
		return format.Description{}, false, err
	}
	return readStoredMetadata(v.Metadata).Metadata.describe(p.Name, v.Version), true, nil
}
