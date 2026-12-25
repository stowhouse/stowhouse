package testutil

import (
	"slices"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// storeRefs lists every digest Store's own tables reference (hosted files,
// oci manifests, blob links and upload chunks, attestation bundles, SBOM
// documents), with
// repeats: the registered columns beside MemStore's documents and
// artifacts. Each table's mutex is taken on its own.
func (s *Store) storeRefs() []blob.Digest {
	var out []blob.Digest
	h := &s.hosted
	h.mu.Lock()
	for _, f := range h.files {
		out = append(out, f.Digest)
	}
	out = append(out, h.trashRefs()...)
	h.mu.Unlock()
	o := &s.oci
	o.mu.Lock()
	for _, m := range o.manifests {
		out = append(out, m.Digest)
	}
	for _, l := range o.links {
		out = append(out, l.Digest)
	}
	for _, u := range o.uploads {
		out = append(out, u.Chunks...)
	}
	o.mu.Unlock()
	a := &s.attest
	a.mu.Lock()
	for _, r := range a.rows {
		out = append(out, r.BundleDigest)
	}
	a.mu.Unlock()
	sb := &s.sboms
	sb.mu.Lock()
	for _, r := range sb.rows {
		out = append(out, r.DocumentDigest)
	}
	sb.mu.Unlock()
	return append(out, s.importRefs(blob.Digest{}, nil)...)
}

// storeRefsBy names the registered columns of Store's own tables that
// reference d.
func (s *Store) storeRefsBy(d blob.Digest) []string {
	var out []string
	h := &s.hosted
	h.mu.Lock()
	for _, f := range h.files {
		if f.Digest == d {
			out = append(out, "hosted_files.digest")
			break
		}
	}
	if slices.Contains(h.trashRefs(), d) {
		out = append(out, "trash_blobs.digest")
	}
	h.mu.Unlock()
	o := &s.oci
	o.mu.Lock()
	for _, m := range o.manifests {
		if m.Digest == d {
			out = append(out, "oci_manifests.digest")
			break
		}
	}
	for _, l := range o.links {
		if l.Digest == d {
			out = append(out, "oci_blob_links.digest")
			break
		}
	}
	for _, u := range o.uploads {
		if slices.Contains(u.Chunks, d) {
			out = append(out, "oci_uploads.chunks")
			break
		}
	}
	o.mu.Unlock()
	a := &s.attest
	a.mu.Lock()
	for _, r := range a.rows {
		if r.BundleDigest == d {
			out = append(out, "attestations.bundle_digest")
			break
		}
	}
	a.mu.Unlock()
	sb := &s.sboms
	sb.mu.Lock()
	for _, r := range sb.rows {
		if r.DocumentDigest == d {
			out = append(out, "sboms.document_digest")
			break
		}
	}
	sb.mu.Unlock()
	s.importRefs(d, &out)
	return out
}
