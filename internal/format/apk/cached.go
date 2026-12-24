package apk

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/klauspost/compress/gzip"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// ErrPackage is wrapped by the errors of ReadStored that are about the
// package, not about the blob store.
var ErrPackage = errPackage

// Stored is a package as a hosted repository stores it.
type Stored struct {
	// Name and Version are the hosted version's: Version is
	// "<version>.<arch>".
	Name, Version string
	// Path is the file's path in the hosted repository.
	Path string
	// Metadata is the version's stored metadata, as an upload's.
	Metadata    []byte
	Description string
}

// ReadStored checks the stored file d as an upload of it to p, a path
// "<arch>/<file>", and returns it as a hosted repository stores it.
// Promotion out of a proxy's cache (ADR 0035) stores packages so.
func ReadStored(ctx context.Context, blobs blob.Store, d blob.Digest, p string) (Stored, error) {
	ref, ok := parseHostedPath(p)
	if !ok {
		return Stored{}, badPackage("%.200q is not the path of a package: <arch>/<name>-<version>.apk", p)
	}
	info, err := readStored(ctx, blobs, d, ref)
	if err != nil {
		return Stored{}, err
	}
	md, err := json.Marshal(info)
	if err != nil {
		return Stored{}, fmt.Errorf("apk: the metadata of %s: %w", ref.coordinates(), err)
	}
	return Stored{Name: ref.name, Version: ref.coordinates().Version, Path: ref.path(), Metadata: md, Description: info.Description}, nil
}

// StoredLicences returns the licences a stored version's metadata declares.
func StoredLicences(metadata []byte) []string { return licences(storedLicence(metadata)) }

func storedLicence(metadata []byte) string {
	var x struct {
		License string `json:"license"`
	}
	if json.Unmarshal(metadata, &x) != nil {
		return ""
	}
	return x.License
}

var _ format.CacheDescriber = Format{}

// DescribesCached implements format.CacheDescriber: a proxy caches nothing
// but packages.
func (Format) DescribesCached(k meta.ArtifactKey) bool {
	_, ok := CachedPath(k.Filename)
	return ok
}

// DescribeCached implements format.CacheDescriber: the version and summary
// of the package cached last. It reads no further than the package's
// control segment.
func (Format) DescribeCached(arts []meta.Artifact, open func(meta.Artifact) (io.ReadCloser, error)) (format.Description, error) {
	a := arts[0]
	d := format.Description{Name: a.Coordinates.Name, Version: a.Coordinates.Version}
	rc, err := open(a)
	if err != nil {
		return d, err
	}
	defer rc.Close()
	info, err := describe(newSegmentReader(rc))
	if err != nil {
		return d, fmt.Errorf("apk: describe %s: %w", a.Coordinates, err)
	}
	d.Description = info.Description
	return d, nil
}

func describe(src *segmentReader) (*packageInfo, error) {
	zr, err := gzip.NewReader(src)
	if err != nil {
		return nil, badPackage("%w", err)
	}
	signature, pkginfo, err := readControl(zr)
	if err == nil && signature {
		if err = zr.Reset(src); err == nil {
			_, pkginfo, err = readControl(zr)
		}
	}
	if err != nil {
		return nil, err
	}
	return parsePkginfo(pkginfo)
}

// VersionPath is where a hosted repository, or a proxy of a single one of
// Alpine's repositories, has version vers, "<version>.<arch>", of name.
func VersionPath(name, vers string) (string, bool) {
	v, arch, ok := SplitVersion(vers)
	if !ok || !validName(name) {
		return "", false
	}
	return packageRef{arch: arch, name: name, version: v}.path(), true
}

// ValidArch reports whether s can be an architecture's directory in a
// repository.
func ValidArch(s string) bool { return validArch(s) }
