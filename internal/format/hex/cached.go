package hex

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
)

// What other packages need to know of a repository's files: promotion,
// bundle import, the evaluation API, the licence report, uploads in the
// browser and search.

// ErrTarball is wrapped by the errors of ReadStored that are about the
// tarball, not about the blob store.
var ErrTarball = errTarball

// Coordinates are those of version vers of the package name.
func Coordinates(name, vers string) coord.Coordinates { return coords(name, vers) }

// HostedFilePath reports whether path, below the repository root, is where
// a hosted repository keeps the tarball of version vers of name.
func HostedFilePath(name, vers, path string) bool {
	want, ok := TarballPath(name, vers)
	return ok && path == want
}

// ReadStored reads the stored package tarball d: the package and version
// its metadata.config names and the metadata a hosted repository stores
// with it. A tarball a hosted repository would not take by upload is an
// error wrapping ErrTarball.
func ReadStored(ctx context.Context, blobs blob.Store, d blob.Digest) (name, vers string, metadata []byte, err error) {
	t, err := readStored(ctx, blobs, d, true)
	if err != nil {
		return "", "", nil, err
	}
	m := t.metadata
	if !validName(m.Name) || !validVersion(m.Version) {
		return "", "", nil, badTarball("its metadata.config names %.100q %.100q, which is no package and version of this repository", m.Name, m.Version)
	}
	metadata, err = json.Marshal(m)
	return m.Name, m.Version, metadata, err
}

// StoredLicences returns the licences in a hosted version's metadata.
func StoredLicences(metadata []byte) []string { return readMetadata(metadata).Licences }

var _ format.HostedDescriber = Format{}

// DescribeHosted implements format.HostedDescriber: a package is described
// by the metadata of its highest version.
func (Format) DescribeHosted(ctx context.Context, p format.HostedPackage) (format.Description, bool, error) {
	var versions []string
	for _, v := range p.Versions {
		if validVersion(v.Version) {
			versions = append(versions, v.Version)
		}
	}
	if len(versions) == 0 {
		return format.Description{}, false, nil
	}
	best := slices.MaxFunc(versions, compareVersions)
	v, err := p.Version(ctx, best)
	if err != nil {
		return format.Description{}, false, err
	}
	m := readMetadata(v.Metadata)
	m.Name, m.Version = p.Name, best
	return m.describe(), true, nil
}
