package oci

import (
	"fmt"
	"io"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var _ format.CacheDescriber = Format{}

// maxDescribedManifests is how many of an image's cached manifests
// DescribeCached reads, the last cached first, to find one that says what
// the image is.
const maxDescribedManifests = 8

// The annotations of the OCI image specification that describe an image.
const (
	annotationTitle       = "org.opencontainers.image.title"
	annotationDescription = "org.opencontainers.image.description"
	annotationVersion     = "org.opencontainers.image.version"
)

// DescribesCached implements format.CacheDescriber: manifests, and not the
// blobs the proxy caches beside them.
func (Format) DescribesCached(k meta.ArtifactKey) bool { return k.Filename == manifestFile }

// DescribeCached implements format.CacheDescriber: the description (or
// title) and version annotations of the manifest cached last that has any,
// signatures and other attached manifests left out. Many images have none
// and are found by name alone: an image's cached versions are digests,
// which say nothing to a reader.
func (Format) DescribeCached(arts []meta.Artifact, open func(meta.Artifact) (io.ReadCloser, error)) (format.Description, error) {
	d := format.Description{Name: arts[0].Coordinates.Name}
	for _, a := range arts[:min(len(arts), maxDescribedManifests)] {
		m, err := describedManifest(a, open)
		if err != nil {
			return d, fmt.Errorf("oci: describe %s: %w", a.Coordinates, err)
		}
		if !m.Subject.IsZero() || m.ArtifactType != "" {
			continue
		}
		d.Version, d.Description = m.Annotations[annotationVersion], m.Annotations[annotationDescription]
		if d.Description == "" {
			d.Description = m.Annotations[annotationTitle]
		}
		if d.Version != "" || d.Description != "" {
			break
		}
	}
	return d, nil
}

func describedManifest(a meta.Artifact, open func(meta.Artifact) (io.ReadCloser, error)) (Manifest, error) {
	rc, err := open(a)
	if err != nil {
		return Manifest{}, err
	}
	defer rc.Close()
	body, err := io.ReadAll(io.LimitReader(rc, MaxManifestBytes))
	if err != nil {
		return Manifest{}, err
	}
	return parseUpstreamManifest(body)
}
