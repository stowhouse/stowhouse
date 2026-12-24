package oci

import (
	"context"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/vex"
)

// VEX documents attached to images (ADR 0101), found where SBOMs are
// (sboms.go): an OpenVEX document as a layer of an artifact manifest whose
// subject is the image (oras attach), or as the predicate of an in-toto
// attestation (cosign attest --type openvex). They count as sent by who
// pushed them, whoever signed them. A CycloneDX document attached to an image
// is indexed as the SBOM it may be; its vulnerabilities are read from an
// upload only.

// isVEX reports whether layer l of a manifest of artifactType is an OpenVEX
// document, by its own media type or the artifact's.
func (h *Handler) isVEX(l Descriptor, artifactType string) bool {
	return h.deps.VEX != nil && (l.MediaType == vex.MediaTypeOpenVEX || artifactType == vex.MediaTypeOpenVEX)
}

// attachVEX stores the document that layer l holds for subject.
func (h *Handler) attachVEX(ctx context.Context, name string, subject blob.Digest, l Descriptor) {
	c := coords(name, subject)
	if l.Size > meta.MaxVEXDocumentBytes {
		h.log.WarnContext(ctx, "oci: a pushed VEX document is too large to read", "repo", h.repo, "coords", c.String(), "bytes", l.Size)
		return
	}
	data, err := readBlob(ctx, h.deps.Blobs, l.Digest, l.Size)
	if err != nil {
		h.log.WarnContext(ctx, "oci: reading a pushed VEX document failed", "repo", h.repo, "coords", c.String(), "err", err)
		return
	}
	h.deps.VEX.AttachDocument(ctx, c, subject, data, auth.Principal(ctx))
}

// bundleVEX stores the VEX document of an attestation bundle that
// provenance.Recorder.Check verified over subject.
func (h *Handler) bundleVEX(ctx context.Context, name string, subject blob.Digest, bundle []byte) {
	if h.deps.VEX == nil {
		return
	}
	b, err := sigstore.ParseBundle(bundle)
	if err != nil || b.Kind != sigstore.KindDSSE {
		return
	}
	if st, err := b.Statement(); err == nil {
		h.deps.VEX.AttachStatement(ctx, coords(name, subject), subject, st, auth.Principal(ctx))
	}
}
