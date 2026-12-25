package pub

import (
	"context"
	"encoding/json"
	"io"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/version"
)

// What other packages need to know of a repository's files: promotion, bundle
// import, the evaluation API, the web UI and search.

// ErrArchive is wrapped by the errors of ReadStored that are about the
// archive, not about the blob store.
var ErrArchive = errArchive

// HostedFilePath reports whether path, below the repository root, is where a
// hosted repository keeps the archive of version vers of name.
func HostedFilePath(name, vers, path string) bool {
	return validName(name) && validVersion(vers) && path == archivePath(name, vers)
}

// UploadPath returns where the archive of version vers of name is uploaded
// to, and downloaded from.
func UploadPath(name, vers string) (path string, ok bool) {
	return archivePath(name, vers), validName(name) && validVersion(vers)
}

// CachedPath returns where a proxy serves what it cached as filename of a
// version.
func CachedPath(name, vers, filename string) (path string, ok bool) {
	return archivePath(name, vers), validName(name) && validVersion(vers) && filename == archiveName(name, vers)
}

// ListingPath returns where a repository serves the versions of name.
func ListingPath(name string) (path string, ok bool) { return listingPath(name), validName(name) }

// ReadStored checks that the stored archive d can be kept as version vers of
// name, and returns the metadata a hosted repository stores with it: its
// pubspec as JSON.
func ReadStored(ctx context.Context, blobs blob.Store, d blob.Digest, name, vers string) ([]byte, error) {
	spec, err := readStored(ctx, blobs, d)
	if err != nil {
		return nil, err
	}
	if spec.str("name") != name || spec.str("version") != vers {
		return nil, badArchive("its %s says it is %s %s, not %s %s", pubspecName, spec.str("name"), spec.str("version"), name, vers)
	}
	return json.Marshal(spec)
}

// ReadNames returns the name and the version in the pubspec of the stored
// archive d.
func ReadNames(ctx context.Context, blobs blob.Store, d blob.Digest) (name, vers string, err error) {
	spec, err := readStored(ctx, blobs, d)
	if err != nil {
		return "", "", err
	}
	return spec.str("name"), spec.str("version"), nil
}

// SameVersion reports whether the client takes the versions a and b for
// one: they differ at most in build metadata, what follows a '+'.
func SameVersion(a, b string) bool {
	c, err := version.CompareSemVer(a, b)
	return err == nil && c == 0
}

var (
	_ format.CachedPackager  = Format{}
	_ format.Describer       = Format{}
	_ format.HostedDescriber = Format{}
)

// CachedPackage implements format.CachedPackager.
func (Format) CachedPackage(_ config.Repository, key string) (names []string, fixed bool) {
	f := parsePath(key)
	if f.kind != kindListing && f.kind != kindAdvisories {
		return nil, false
	}
	return []string{f.name}, false
}

// Describe implements format.Describer: a package is described by the
// pubspec of the version its repository names as the latest.
func (Format) Describe(key string, body func() (io.ReadCloser, error)) (format.Description, bool, error) {
	f := parsePath(key)
	if f.kind != kindListing {
		return format.Description{}, false, nil
	}
	rc, err := body()
	if err != nil {
		return format.Description{}, false, err
	}
	defer rc.Close()
	var d struct {
		Name   string `json:"name"`
		Latest struct {
			Version string  `json:"version"`
			Pubspec pubspec `json:"pubspec"`
		} `json:"latest"`
	}
	if err := json.NewDecoder(io.LimitReader(rc, maxListingBytes)).Decode(&d); err != nil {
		return format.Description{}, false, err
	}
	if d.Name != f.name {
		return format.Description{}, false, malformed("the document of %s is that of %.100q", f.name, d.Name)
	}
	if !validVersion(d.Latest.Version) {
		return format.Description{Name: f.name}, true, nil
	}
	return d.Latest.Pubspec.describe(f.name, d.Latest.Version), true, nil
}

// DescribeHosted implements format.HostedDescriber: the version published
// last, with the description and topics of its pubspec.
func (Format) DescribeHosted(ctx context.Context, p format.HostedPackage) (format.Description, bool, error) {
	v, err := p.NewestVersion(ctx)
	if err != nil {
		return format.Description{}, false, err
	}
	var spec pubspec
	err = json.Unmarshal(v.Metadata, &spec)
	return spec.describe(p.Name, v.Version), true, err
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
	} else if !validName(name) {
		out[PartName] = "Not a package name: use letters, digits and '_', not starting with a digit."
	}
	if vers == "" {
		out[PartVersion] = "Required."
	} else if !validVersion(vers) {
		out[PartVersion] = "Not a version: use one such as 1.4.0 or 2.0.0-dev.1."
	}
	return out
}

// ArchiveFile reads the package and the version out of the name pub.dev
// gives an archive, "<name>-<version>.tar.gz".
func ArchiveFile(file string) (name, vers string, ok bool) {
	f := parsePath("api/archives/" + file)
	return f.name, f.version, f.kind == kindArchive
}
