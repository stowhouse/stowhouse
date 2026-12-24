package apt

import (
	"fmt"
	"io"
	"strings"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var _ format.CacheDescriber = Format{}

// DescribesCached implements format.CacheDescriber: pool files, and not the
// indexes the proxy caches beside them.
func (Format) DescribesCached(k meta.ArtifactKey) bool {
	_, _, ok := CachedPoolPath(k.Filename)
	return ok
}

// DescribeCached implements format.CacheDescriber: the version and synopsis
// of the package file cached last. A source package has no synopsis.
func (Format) DescribeCached(arts []meta.Artifact, open func(meta.Artifact) (io.ReadCloser, error)) (format.Description, error) {
	a := arts[0]
	d := format.Description{Name: a.Coordinates.Name, Version: a.Coordinates.Version}
	if path, _, _ := CachedPoolPath(a.Filename); !strings.HasSuffix(path, ".deb") {
		return d, nil
	}
	rc, err := open(a)
	if err != nil {
		return d, err
	}
	defer rc.Close()
	b, err := readControlFile(rc)
	if err != nil {
		return d, fmt.Errorf("apt: describe %s: %w", a.Coordinates, err)
	}
	ctl, err := parseControl(b)
	if err != nil {
		return d, fmt.Errorf("apt: describe %s: %w", a.Coordinates, err)
	}
	d.Description = ctl.Description
	return d, nil
}
