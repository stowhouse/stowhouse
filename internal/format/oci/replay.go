package oci

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// ReplayedManifest reads body, a manifest another registry serves under
// contentType as image name's, and returns it with its references, by kind
// and digest, as a push of it to repo stores them (ADR 0074). The time and
// the author are the caller's to set.
func ReplayedManifest(repo, name, contentType string, body []byte) (meta.OCIManifest, []meta.OCIRef, error) {
	m, err := ParseManifest(contentType, body)
	if err != nil {
		return meta.OCIManifest{}, nil, err
	}
	d := blob.Sum(body)
	annotations, err := storedAnnotations(m.Annotations)
	if err != nil {
		return meta.OCIManifest{}, nil, fmt.Errorf("oci: annotations of manifest %s of %s: %w", d, name, err)
	}
	refs := m.Refs()
	slices.SortFunc(refs, func(a, b meta.OCIRef) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Digest.String(), b.Digest.String()))
	})
	return meta.OCIManifest{Repo: repo, Name: name, Digest: d, MediaType: m.MediaType, ArtifactType: m.ArtifactType,
		Subject: m.Subject, Annotations: annotations, Size: int64(len(body))}, refs, nil
}
