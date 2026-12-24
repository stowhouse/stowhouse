package conda

import (
	"context"
	"fmt"
	"io"
	"strings"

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
	// "<version>-<build>.<subdir>".
	Name, Version string
	// Path is the file's path in the hosted repository, and ContentType
	// what it is served as.
	Path, ContentType string
	// Metadata is the version's stored metadata, as an upload's.
	Metadata    []byte
	Description string
	Keywords    []string
}

// ReadStored checks the stored file d as an upload of it to p, a path
// "<subdir>/<file>", and returns it as a hosted repository stores it.
// Promotion out of a proxy's cache (ADR 0035) and migration (ADR 0074)
// store packages so.
func ReadStored(ctx context.Context, blobs blob.Store, d blob.Digest, size int64, p string) (Stored, error) {
	ref, ok := parsePackagePath(p)
	if !ok {
		return Stored{}, badPackage("%.200q is not the path of a package: <subdir>/<name>-<version>-<build>.conda or .tar.bz2", p)
	}
	info, err := readPackage(ctx, blobs, d, size, ref.ext, ref.stem())
	if err == nil {
		err = checkInfo(info, ref)
	}
	if err != nil {
		return Stored{}, err
	}
	return Stored{
		Name: ref.name, Version: ref.coordinates().Version, Path: ref.path(), ContentType: ref.contentType(),
		Metadata: info.metadata, Description: info.summary, Keywords: info.keywords,
	}, nil
}

var _ format.CacheDescriber = Format{}

// DescribesCached implements format.CacheDescriber: a proxy caches nothing
// but packages.
func (Format) DescribesCached(k meta.ArtifactKey) bool {
	_, _, ok := parseFile(k.Filename)
	return ok
}

// maxDescribed is the largest .conda file read for its summary: its index
// is at its end, so it is read into a temporary file.
const maxDescribed = 32 << 20

// DescribeCached implements format.CacheDescriber: the version and summary
// of the package cached last.
func (Format) DescribeCached(arts []meta.Artifact, open func(meta.Artifact) (io.ReadCloser, error)) (format.Description, error) {
	a := arts[0]
	d := format.Description{Name: a.Coordinates.Name, Version: a.Coordinates.Version}
	stem, isConda := strings.CutSuffix(a.Filename, ExtConda)
	if a.Size > maxDescribed {
		return d, nil
	}
	rc, err := open(a)
	if err != nil {
		return d, err
	}
	defer rc.Close()
	var about []byte
	if isConda {
		f, ferr := unnamedFile("package")
		if ferr != nil {
			return d, ferr
		}
		defer f.Close()
		n, cerr := io.Copy(f, io.LimitReader(rc, maxDescribed))
		if cerr != nil {
			return d, cerr
		}
		_, about, err = readZip(f, n, stem)
	} else {
		_, about, err = readTarBz2From(rc, true)
	}
	if err != nil {
		return d, fmt.Errorf("conda: describe %s: %w", a.Coordinates, err)
	}
	var info packageInfo
	info.describe(about)
	d.Description, d.Keywords = info.summary, info.keywords
	return d, nil
}

// PathOf returns where a hosted repository keeps a package that another
// registry has at p, by p's last two segments, the subdir and the file, and
// the version it is of.
func PathOf(p string) (path, name, vers string, ok bool) {
	dir, file, _ := cutLast(p, '/')
	ref, ok := parsePackagePath(dir[strings.LastIndexByte(dir, '/')+1:] + "/" + file)
	return ref.path(), ref.name, ref.coordinates().Version, ok
}
