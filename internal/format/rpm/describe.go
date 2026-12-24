package rpm

import (
	"fmt"
	"io"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var _ format.CacheDescriber = Format{}

// DescribesCached implements format.CacheDescriber: .rpm files, and not
// delta rpms or the metadata the proxy caches beside them.
func (Format) DescribesCached(k meta.ArtifactKey) bool {
	_, _, ok := CachedFilePath(k.Filename)
	return ok
}

// DescribeCached implements format.CacheDescriber: the version
// ([epoch:]version-release.arch) and summary of the package file cached
// last.
func (Format) DescribeCached(arts []meta.Artifact, open func(meta.Artifact) (io.ReadCloser, error)) (format.Description, error) {
	a := arts[0]
	d := format.Description{Name: a.Coordinates.Name, Version: a.Coordinates.Version}
	rc, err := open(a)
	if err != nil {
		return d, err
	}
	defer rc.Close()
	p, err := readRPM(rc)
	if err != nil {
		return d, fmt.Errorf("rpm: describe %s: %w", a.Coordinates, err)
	}
	d.Description = p.summary
	return d, nil
}
