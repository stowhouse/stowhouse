package rubygems

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/version"
)

// ErrGem is wrapped by the errors of ReadStored that are about the gem,
// not about the blob store.
var ErrGem = errGem

// Stored is a gem as a hosted repository stores it.
type Stored struct {
	// Name and Version are the hosted version's: Version is "<version>"
	// or "<version>-<platform>".
	Name, Version string
	// Path is the file's path in the hosted repository, and ContentType
	// what it is served as.
	Path, ContentType string
	// Metadata is the version's stored metadata, as an upload's.
	Metadata    []byte
	Description string
}

// SameVersion reports whether clients take a and b, versions of a gem with
// their platforms, for one: "1.0" and "1.0.0".
func SameVersion(a, b string) bool {
	_, p, _ := SplitVersion(a)
	_, q, _ := SplitVersion(b)
	n, err := version.CompareRubyGems(a, b)
	return err == nil && n == 0 && p == q
}

// ReadStored checks the stored file d as an upload of it to p, a path
// "gems/<file>.gem", and returns it as a hosted repository stores it.
// Promotion out of a proxy's cache (ADR 0035) and migration (ADR 0074)
// store gems so.
func ReadStored(ctx context.Context, blobs blob.Store, d blob.Digest, p string) (Stored, error) {
	rt := parsePath(p)
	if rt.kind != routeGem {
		return Stored{}, badGem("%.200q is not the path of a gem: gems/<name>-<version>.gem or gems/<name>-<version>-<platform>.gem", p)
	}
	g, err := readStoredGem(ctx, blobs, d)
	if err == nil {
		err = g.checkStorable()
	}
	if err != nil {
		return Stored{}, err
	}
	ref := g.ref()
	if ref.full() != rt.full {
		return Stored{}, badGem("it is of %s, and the file is named %s", ref.full(), rt.full+gemExt)
	}
	metadata, err := g.marshal()
	if err != nil {
		return Stored{}, err
	}
	return Stored{
		Name: ref.name, Version: ref.token, Path: ref.path(), ContentType: ContentType,
		Metadata: metadata, Description: cmp.Or(g.Summary, g.Description),
	}, nil
}

var _ format.CacheDescriber = Format{}

// DescribesCached implements format.CacheDescriber: a proxy caches nothing
// but gems.
func (Format) DescribesCached(k meta.ArtifactKey) bool { return strings.HasSuffix(k.Filename, gemExt) }

// maxDescribed is the largest gem read for its summary.
const maxDescribed = 32 << 20

// DescribeCached implements format.CacheDescriber: the version and summary
// of the gem cached last.
func (Format) DescribeCached(arts []meta.Artifact, open func(meta.Artifact) (io.ReadCloser, error)) (format.Description, error) {
	a := arts[0]
	d := format.Description{Name: a.Coordinates.Name, Version: a.Coordinates.Version}
	if a.Size > maxDescribed {
		return d, nil
	}
	rc, err := open(a)
	if err != nil {
		return d, err
	}
	defer rc.Close()
	g, err := readGem(rc)
	if err != nil {
		return d, fmt.Errorf("rubygems: describe %s: %w", a.Coordinates, err)
	}
	d.Description = cmp.Or(g.Summary, g.Description)
	return d, nil
}

// PathOf returns where a hosted repository keeps a gem that another
// registry has at p, by p's last segment. Which gem and version that is
// only the gem says (ReadStored).
func PathOf(p string) (path string, ok bool) {
	path = gemsDir + p[strings.LastIndexByte(p, '/')+1:]
	return path, parsePath(path).kind == routeGem
}
