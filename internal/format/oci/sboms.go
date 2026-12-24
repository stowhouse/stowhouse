package oci

import (
	"context"
	"encoding/json/v2"
	"io"
	"slices"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/sigstore"
)

// SBOMs attached to images (ADR 0036). A push of any of these to a hosted
// repository indexes the SBOM for the manifest it is about:
//
//   - a document as a layer of an artifact manifest whose subject is the
//     image (oras attach), or that cosign's tag sha256-<hex>.sbom names
//     (cosign attach sbom);
//   - an in-toto attestation with an SBOM predicate (cosign attest). One
//     signed with a key is indexed too: whoever may push the image may
//     attach an SBOM with no signature at all, so an SBOM's authority is
//     the push, and which signers to trust is for the policy rules;
//   - BuildKit's attestation manifests, unsigned in-toto statements that
//     the image's index lists beside the platform manifests they are about,
//     indexed when that index is pushed.
//
// None of it can fail the push.

const (
	// mediaTypeInToto is the media type of the layers of a BuildKit
	// attestation manifest.
	mediaTypeInToto = "application/vnd.in-toto+json"
	// The annotations of a BuildKit attestation manifest's entry in the
	// image's index: what it is, and the manifest it is about.
	annotationRefType   = "vnd.docker.reference.type"
	annotationRefDigest = "vnd.docker.reference.digest"
	refTypeAttestation  = "attestation-manifest"
	// cosignSPDXJSON is the layer media type cosign attach sbom gives SPDX
	// JSON, whose registered type is sbom.MediaTypeSPDX.
	cosignSPDXJSON = "text/spdx+json"

	// maxStatementBytes bounds an unsigned in-toto statement, which is
	// parsed in memory. A larger one is not indexed.
	maxStatementBytes = 16 << 20
	// maxIndexAttestations bounds the attestation manifests read for one
	// index: one per platform.
	maxIndexAttestations = 32
)

// sbomMediaType returns the media type of the SBOM that layer l of a
// manifest of artifactType is: the layer's own, or for a layer with none
// of its own (oras's default is a plain layer) the artifact's.
func sbomMediaType(l Descriptor, artifactType string) (string, bool) {
	for _, t := range []string{l.MediaType, artifactType} {
		if t == cosignSPDXJSON {
			return sbom.MediaTypeSPDX, true
		}
		if _, ok := sbom.KindForMediaType(t); ok {
			return t, true
		}
	}
	return "", false
}

// indexSBOMs indexes the SBOMs that manifest m with bytes body, just
// stored under image name by a push that set tags, attaches to manifests
// of the image. The signed attestations are recordPushed's.
func (h *Handler) indexSBOMs(ctx context.Context, name string, tags []string, m Manifest, body []byte) {
	if h.deps.SBOMs == nil && h.deps.VEX == nil {
		return
	}
	if m.IsIndex() {
		h.indexAttestations(ctx, name, m, body)
		return
	}
	subject := m.Subject
	for _, t := range tags {
		if !subject.IsZero() {
			break
		}
		subject, _ = meta.FallbackTagSubject(t)
	}
	if !subject.IsZero() {
		h.indexLayers(ctx, name, subject, m)
	}
}

// attestationEntry is an entry of an image index for a BuildKit attestation
// manifest, and the manifest of that index it is about.
type attestationEntry struct {
	Descriptor
	subject blob.Digest
}

// attestationEntries returns the BuildKit attestation manifests that index m,
// with bytes body, lists for other manifests it lists.
func attestationEntries(m Manifest, body []byte) []attestationEntry {
	var raw struct {
		Manifests []struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"manifests"`
	}
	if json.Unmarshal(body, &raw) != nil || len(raw.Manifests) != len(m.Manifests) {
		return nil
	}
	var out []attestationEntry
	for i, e := range m.Manifests {
		a := raw.Manifests[i].Annotations
		if a[annotationRefType] != refTypeAttestation {
			continue
		}
		subject, err := blob.ParseDigest(a[annotationRefDigest])
		if err != nil || subject == e.Digest || !slices.ContainsFunc(m.Manifests, func(d Descriptor) bool { return d.Digest == subject }) {
			continue
		}
		out = append(out, attestationEntry{e, subject})
	}
	return out
}

// indexAttestations indexes the SBOMs of the BuildKit attestation
// manifests that index m lists, each for the manifest of m that its
// annotations say it is about.
func (h *Handler) indexAttestations(ctx context.Context, name string, m Manifest, body []byte) {
	for i, e := range attestationEntries(m, body) {
		if i == maxIndexAttestations {
			h.log.WarnContext(ctx, "oci: an index lists more attestation manifests than are read for SBOMs", "repo", h.repo, "image", name, "read", maxIndexAttestations)
			return
		}
		child, err := readBlob(ctx, h.deps.Blobs, e.Digest, MaxManifestBytes)
		if err != nil {
			h.sbomUnread(ctx, name, e.subject, err)
			continue
		}
		cm, err := parseUpstreamManifest(child)
		if err != nil || cm.IsIndex() {
			continue
		}
		h.indexLayers(ctx, name, e.subject, cm)
	}
}

// indexLayers indexes each layer of m, a manifest attached to subject,
// that is an SBOM, a VEX document or an unsigned statement about subject
// carrying one.
func (h *Handler) indexLayers(ctx context.Context, name string, subject blob.Digest, m Manifest) {
	c := coords(name, subject)
	for _, l := range m.Layers[:min(len(m.Layers), maxEvidenceLayers)] {
		if l.MediaType == mediaTypeInToto {
			if l.Size > maxStatementBytes {
				h.log.WarnContext(ctx, "oci: a pushed attestation is too large to read for an SBOM", "repo", h.repo, "coords", c.String(), "bytes", l.Size)
				continue
			}
			data, err := readBlob(ctx, h.deps.Blobs, l.Digest, l.Size)
			if err != nil {
				h.sbomUnread(ctx, name, subject, err)
				continue
			}
			if st, err := sigstore.ParseStatement(data); err == nil {
				h.attachStatement(ctx, name, subject, st)
			}
			continue
		}
		if h.isVEX(l, m.ArtifactType) {
			h.attachVEX(ctx, name, subject, l)
			continue
		}
		if mt, ok := sbomMediaType(l, m.ArtifactType); ok && h.deps.SBOMs != nil {
			h.deps.SBOMs.AttachDocument(ctx, c, subject, mt, func() (io.ReadCloser, error) {
				rc, _, err := h.deps.Blobs.Get(ctx, l.Digest)
				return rc, err
			}, auth.Principal(ctx))
		}
	}
}

// indexBundle indexes the SBOM or the VEX document of an attestation bundle that
// provenance.Recorder.Check did not verify as a keyless signature over
// subject, one signed with a key, when its statement names subject.
func (h *Handler) indexBundle(ctx context.Context, name string, subject blob.Digest, bundle []byte) {
	if h.deps.SBOMs == nil && h.deps.VEX == nil {
		return
	}
	b, err := sigstore.ParseBundle(bundle)
	if err != nil || b.Kind != sigstore.KindDSSE {
		return
	}
	if st, err := b.Statement(); err == nil {
		h.attachStatement(ctx, name, subject, st)
	}
}

// attachStatement indexes the SBOM or the VEX document st carries, if st
// names subject.
func (h *Handler) attachStatement(ctx context.Context, name string, subject blob.Digest, st *sigstore.Statement) {
	if d, err := sigstore.ParseDigest(subject.String()); err == nil && st.HasSubject(d) {
		if h.deps.SBOMs != nil {
			h.deps.SBOMs.AttachStatement(ctx, coords(name, subject), subject, st, auth.Principal(ctx))
		}
		if h.deps.VEX != nil {
			h.deps.VEX.AttachStatement(ctx, coords(name, subject), subject, st, auth.Principal(ctx))
		}
	}
}

func (h *Handler) sbomUnread(ctx context.Context, name string, subject blob.Digest, err error) {
	h.log.WarnContext(ctx, "oci: reading a pushed attestation for an SBOM failed", "repo", h.repo, "coords", coords(name, subject).String(), "err", err)
}
