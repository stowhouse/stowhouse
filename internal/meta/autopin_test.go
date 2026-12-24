package meta

import (
	"context"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// autoPinned is a Store whose reference-adding writes pin each digest they
// name without a pin first, as a Put through a pinned blob store would:
// the conformance suites of hosted content, oci content, documents and
// artifacts test those semantics, not the blob guard, which the GC suite
// tests on the bare store.
type autoPinned struct {
	Store
}

// autoPin wraps s; the GC suite never uses it.
func autoPin(s Store) Store { return autoPinned{s} }

func (s autoPinned) pin(ctx context.Context, d blob.Digest, pin blob.PinID) blob.PinID {
	if pin != 0 || d.IsZero() {
		return pin
	}
	p, _, err := s.PinBlob(ctx, d, time.Hour)
	if err != nil {
		// The write that follows fails with the guard's error.
		return 0
	}
	return p
}

func (s autoPinned) PutSBOM(ctx context.Context, sb SBOM, components []SBOMComponent) (SBOM, bool, error) {
	sb.Pin = s.pin(ctx, sb.DocumentDigest, sb.Pin)
	return s.Store.PutSBOM(ctx, sb, components)
}

func (s autoPinned) PutDocument(ctx context.Context, d Document) error {
	d.Pin = s.pin(ctx, d.Digest, d.Pin)
	return s.Store.PutDocument(ctx, d)
}

func (s autoPinned) PutArtifact(ctx context.Context, a Artifact) error {
	a.Pin = s.pin(ctx, a.Digest, a.Pin)
	return s.Store.PutArtifact(ctx, a)
}

func (s autoPinned) PutHosted(ctx context.Context, p HostedPublish) (HostedPutResult, error) {
	files := make([]HostedFile, len(p.Files))
	for i, f := range p.Files {
		f.Pin = s.pin(ctx, f.Digest, f.Pin)
		files[i] = f
	}
	p.Files = files
	return s.Store.PutHosted(ctx, p)
}

func (s autoPinned) PutOCIManifest(ctx context.Context, p OCIManifestPut) (OCIPutResult, error) {
	p.Pin = s.pin(ctx, p.Manifest.Digest, p.Pin)
	return s.Store.PutOCIManifest(ctx, p)
}

func (s autoPinned) LinkOCIBlob(ctx context.Context, l OCIBlobLink) error {
	l.Pin = s.pin(ctx, l.Digest, l.Pin)
	return s.Store.LinkOCIBlob(ctx, l)
}

func (s autoPinned) AppendOCIUpload(ctx context.Context, a OCIUploadAppend) (OCIUpload, error) {
	a.Pin = s.pin(ctx, a.Chunk, a.Pin)
	return s.Store.AppendOCIUpload(ctx, a)
}

func (s autoPinned) PutAttestation(ctx context.Context, a Attestation) (Attestation, error) {
	a.Pin = s.pin(ctx, a.BundleDigest, a.Pin)
	return s.Store.PutAttestation(ctx, a)
}
