package testutil

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// scrubMem is the in-memory half of the blob scrub (meta.BlobScrub),
// guarded by gcMem.mu and on its clock.
type scrubMem struct {
	state    meta.BlobScrubState
	findings map[blob.Digest]meta.BlobScrubFinding
}

// BlobScrubState implements meta.BlobScrub.
func (s *MemStore) BlobScrubState(context.Context) (meta.BlobScrubState, error) {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	return s.gc.scrub.state, nil
}

// SaveBlobScrubState implements meta.BlobScrub.
func (s *MemStore) SaveBlobScrubState(_ context.Context, st meta.BlobScrubState) error {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	s.gc.scrub.state = st
	return nil
}

// RecordBlobProblem implements meta.BlobScrub.
func (s *MemStore) RecordBlobProblem(_ context.Context, d blob.Digest, problem, detail string, limit int) (stored, fresh bool, err error) {
	if d.IsZero() || !slices.Contains(meta.BlobProblems, problem) || limit < 1 || limit > 10000 {
		return false, false, fmt.Errorf("scrub: record %s %q, limit %d: %w", d, problem, limit, meta.ErrInvalid)
	}
	g := &s.gc
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now().UTC()
	f, open := g.scrub.findings[d]
	if !open {
		if len(g.scrub.findings) >= limit {
			return false, true, nil
		}
		f = meta.BlobScrubFinding{Digest: d, FoundAt: now}
	}
	fresh = f.Problem != problem
	f.Problem, f.Detail, f.CheckedAt = problem, meta.BlobScrubDetail(detail), now
	if g.scrub.findings == nil {
		g.scrub.findings = map[blob.Digest]meta.BlobScrubFinding{}
	}
	g.scrub.findings[d] = f
	return true, fresh, nil
}

// ResolveBlobProblem implements meta.BlobScrub.
func (s *MemStore) ResolveBlobProblem(_ context.Context, d blob.Digest) (bool, error) {
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	_, open := s.gc.scrub.findings[d]
	delete(s.gc.scrub.findings, d)
	return open, nil
}

// BlobScrubFindings implements meta.BlobScrub.
func (s *MemStore) BlobScrubFindings(_ context.Context, checkedBefore time.Time, limit int) ([]meta.BlobScrubFinding, error) {
	if limit < 1 || limit > 10000 {
		return nil, fmt.Errorf("scrub: limit %d: %w", limit, meta.ErrInvalid)
	}
	s.gc.mu.Lock()
	defer s.gc.mu.Unlock()
	var out []meta.BlobScrubFinding
	for _, f := range s.gc.scrub.findings {
		if checkedBefore.IsZero() || f.CheckedAt.Before(checkedBefore) {
			out = append(out, f)
		}
	}
	slices.SortFunc(out, func(a, b meta.BlobScrubFinding) int {
		return cmp.Or(a.CheckedAt.Compare(b.CheckedAt), bytes.Compare(a.Digest[:], b.Digest[:]))
	})
	return out[:min(len(out), limit)], nil
}

// BlobReferrers implements meta.BlobScrub.
func (s *MemStore) BlobReferrers(_ context.Context, d blob.Digest, limit int) ([]meta.BlobReferrer, bool, error) {
	if d.IsZero() || limit < 1 || limit > 10000 {
		return nil, false, fmt.Errorf("scrub: referrers of %s, limit %d: %w", d, limit, meta.ErrInvalid)
	}
	s.mu.Lock()
	var out []meta.BlobReferrer
	for _, doc := range s.docs {
		if doc.Digest == d {
			out = append(out, meta.BlobReferrer{Source: "documents.digest", Repo: doc.Repo, Name: doc.Key})
		}
	}
	for _, a := range s.arts {
		if a.Digest == d {
			out = append(out, meta.BlobReferrer{Source: "artifacts.digest", Repo: a.Repo,
				Name: a.Coordinates.Name + "@" + a.Coordinates.Version + " " + a.Filename})
		}
	}
	hook := s.referrersHook
	s.mu.Unlock()
	if hook != nil {
		out = append(out, hook(d)...)
	}
	slices.SortFunc(out, func(a, b meta.BlobReferrer) int {
		return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.Repo, b.Repo), cmp.Compare(a.Name, b.Name))
	})
	out = slices.Compact(out)
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// storeReferrers names the rows of Store's own tables that reference d.
func (s *Store) storeReferrers(d blob.Digest) []meta.BlobReferrer {
	var out []meta.BlobReferrer
	add := func(source, repo, name string) {
		out = append(out, meta.BlobReferrer{Source: source, Repo: repo, Name: name})
	}
	h := &s.hosted
	h.mu.Lock()
	for _, f := range h.files {
		if f.Digest == d {
			add("hosted_files.digest", f.Repo, f.Path)
		}
	}
	for _, e := range h.trash {
		if slices.Contains(e.Content.Digests(), d) {
			add("trash_blobs.digest", e.Repo, fmt.Sprint("trash entry ", e.ID))
		}
	}
	h.mu.Unlock()
	o := &s.oci
	o.mu.Lock()
	for _, m := range o.manifests {
		if m.Digest == d {
			add("oci_manifests.digest", m.Repo, m.Name)
		}
	}
	for _, l := range o.links {
		if l.Digest == d {
			add("oci_blob_links.digest", l.Repo, l.Name)
		}
	}
	for _, u := range o.uploads {
		if slices.Contains(u.Chunks, d) {
			add("oci_uploads.chunks", u.Repo, u.Name)
		}
	}
	o.mu.Unlock()
	a := &s.attest
	a.mu.Lock()
	for _, r := range a.rows {
		if r.BundleDigest == d {
			add("attestations.bundle_digest", "", r.Coordinates.String())
		}
	}
	a.mu.Unlock()
	sb := &s.sboms
	sb.mu.Lock()
	for _, r := range sb.rows {
		if r.DocumentDigest == d {
			add("sboms.document_digest", "", r.Coordinates.String())
		}
	}
	sb.mu.Unlock()
	bi := &s.imports
	bi.mu.Lock()
	for _, r := range bi.rows {
		if r.ManifestDigest == d {
			add("bundle_imports.manifest_digest", "", r.BundleID)
		}
		if r.SignatureDigest == d {
			add("bundle_imports.signature_digest", "", r.BundleID)
		}
	}
	bi.mu.Unlock()
	return out
}
