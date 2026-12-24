package oci

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync/atomic"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/provenance"
)

// Promotion (ADR 0035, PROMO-3) copies an image's closure from one hosted
// repository into another. This file works the closure out from the
// source's store; the promote package judges it and the metadata store
// copies it.

// MaxPromotedManifests bounds the manifests one promotion copies.
const MaxPromotedManifests = 512

// maxPromotedManifestBytes bounds the bytes of the manifests one promotion
// copies, which it holds in memory while it works the closure out: each
// may be MaxManifestBytes, and MaxPromotedManifests of those is more than
// a request may cost. A variable so tests can lower it.
var maxPromotedManifestBytes int64 = 64 << 20

// maxPromotionsManifestBytes bounds the manifest bytes every promotion in
// flight in this process holds together: four closures of
// maxPromotedManifestBytes. Without it, each of any number of concurrent
// promotions could hold its own 64 MiB. A promotion that would pass it
// fails with ErrPromotionsBusy and holds nothing; it does not wait, since
// two promotions each waiting for what the other holds would never end.
// A variable so tests can lower it.
var maxPromotionsManifestBytes int64 = 256 << 20

// promotionsManifestBytes are the manifest bytes the promotions in flight
// hold, of maxPromotionsManifestBytes.
var promotionsManifestBytes atomic.Int64

// ErrPromotionsBusy is wrapped by PromotionClosure's error when the
// promotions in flight together hold as many manifest bytes as the
// process allows (maxPromotionsManifestBytes). The promotion may be tried
// again.
var ErrPromotionsBusy = errors.New("oci: the promotions in flight hold as many manifest bytes as the server allows at once")

// referrerPage is the page size of the referrer listings a closure reads.
const referrerPage = 100

// ErrClosureTooLarge is wrapped by PromotionClosure's error for an image
// whose closure has more than MaxPromotedManifests manifests, or
// manifests of more than 64 MiB in all.
var ErrClosureTooLarge = fmt.Errorf("oci: an image's closure may have at most %d manifests, of 64 MiB in all", MaxPromotedManifests)

// cosignTagSuffixes are the suffixes of the tags the evidence reader
// reads for a manifest digest (collectOne): the referrers tag schema's
// index, and cosign's legacy signature and attestation tags.
var cosignTagSuffixes = []string{"", ".sig", ".att"}

// PromotedManifest is one manifest of an image's closure.
type PromotedManifest struct {
	meta.OCIPromotedManifest
	// Judged reports whether reads judge the manifest as itself, so a
	// promotion judges it at the promote stage too: the image's manifests,
	// and any other that is not evidence of a manifest the promotion
	// copies. An evidence manifest (one provenEvidence accepts, whose
	// subject, or the manifest its cosign tag names, is in the closure) is
	// judged by its subject's verdict; so are a referrers tag schema index
	// of a manifest of the closure and the evidence it lists
	// (closer.isEvidence).
	Judged bool
	// Published is the creation time the target's reads will judge a
	// judged manifest by: that of the target's row when the target holds
	// the manifest already, which the promotion keeps, else the source's.
	Published time.Time
	// Evidence are the bundles the target will hold for a judged manifest
	// once the promotion commits, as its hosted attestation Source will
	// read them, within that reader's bounds: from what the target holds
	// now and what the closure adds, a cosign tag the closure moves
	// pointing where the closure points it.
	Evidence []provenance.Bundle
	// EvidenceErr is the error the reader returned beside Evidence, as a
	// Source returns one (provenance.ErrEvidenceUnreadable for evidence
	// listed and not read); nil when everything listed was read.
	EvidenceErr error
}

// Closure is what promoting one image copies.
type Closure struct {
	// Manifests in copy order: the referrers and the tagged evidence
	// first, then the image, each manifest's children before it, so the
	// root is last.
	Manifests []PromotedManifest
	// Links are the blob links the manifests reference, by digest, each
	// with its size (measured from the blob store when the source's link
	// does not record it).
	Links []meta.OCIBlobLink
	// Tags are the cosign tags (cosignTagSuffixes) of the closure's
	// manifests; MoveTag is left to the caller.
	Tags []meta.OCIPromotedTag
	// Target is everything read from the target while the closure was
	// worked out, which Published and Evidence rest on: the caller hands
	// it to the store (meta.OCIPromotion.Judged), which copies only into
	// a target that still holds it.
	Target meta.OCITargetState
}

// PromotionClosure works out the closure of manifest root of image name in
// hosted repository repo, for a promotion into hosted repository to: root,
// an index's children (nested), the referrers of every manifest of the
// closure (any artifact type, up to meta.MaxOCISubjectDepth hops from the
// image), the manifests the cosign tags of each manifest of the closure
// point at, every blob link they reference, and for each manifest
// promotion judges the evidence to will hold for it afterwards. A
// referrers tag schema index (the tag sha256-<hex>) whose every entry is a
// referrer the closure copies anyway is left out with its tag: to serves
// the referrers API, and the index, which nothing signs, would be judged
// as itself. A root the image does not hold is an error wrapping
// meta.ErrNotFound; a reference the source stopped holding while it was
// read, one wrapping meta.ErrSourceChanged; more than
// MaxPromotedManifests manifests or 64 MiB of them,
// ErrClosureTooLarge; manifest bytes the promotions in flight leave no
// room for, ErrPromotionsBusy; a target that changed while it was read,
// one wrapping meta.ErrTargetChanged.
func PromotionClosure(ctx context.Context, store meta.OCI, blobs blob.Store, repo, to, name string, root blob.Digest) (Closure, error) {
	c := &closer{st: hostedEvidence{repo: repo, store: store, blobs: blobs}, name: name, loaded: map[blob.Digest]*loadedManifest{},
		linked: map[blob.Digest]bool{}, tags: map[string]blob.Digest{}}
	defer c.release()
	if _, err := store.GetOCIManifest(ctx, repo, name, root); err != nil {
		return Closure{}, err
	}
	if err := c.load(ctx, root, true); err != nil {
		return Closure{}, err
	}
	// The image's manifests, then everything attached to a manifest of the
	// closure, breadth first: the referrers and the cosign tags of each
	// manifest loaded, the children an index among them brings included.
	type hop struct {
		d     blob.Digest
		depth int
	}
	var queue []hop
	var evidence []blob.Digest
	for _, d := range c.order {
		queue = append(queue, hop{d, 0})
	}
	var out Closure
	for i := 0; i < len(queue); i++ {
		h := queue[i]
		if h.depth > meta.MaxOCISubjectDepth {
			continue
		}
		from := len(c.order)
		for _, suffix := range cosignTagSuffixes {
			tag := "sha256-" + h.d.Hex() + suffix
			td, err := store.GetOCITag(ctx, repo, name, tag)
			switch {
			case errors.Is(err, meta.ErrNotFound):
				continue
			case err != nil:
				return Closure{}, fmt.Errorf("oci: promotion of %s: tag %s: %w", name, tag, err)
			}
			if suffix == "" && h.depth < meta.MaxOCISubjectDepth {
				redundant, err := c.redundantFallback(ctx, h.d, td)
				if err != nil {
					return Closure{}, err
				}
				if redundant {
					continue
				}
			}
			if err := c.load(ctx, td, false); err != nil {
				return Closure{}, err
			}
			c.loaded[td].tags = append(c.loaded[td].tags, tag)
			c.tags[tag] = td
			out.Tags = append(out.Tags, meta.OCIPromotedTag{Tag: tag, Digest: td})
		}
		if h.depth < meta.MaxOCISubjectDepth {
			if err := c.loadReferrers(ctx, h.d); err != nil {
				return Closure{}, err
			}
		}
		for _, d := range c.order[from:] {
			evidence = append(evidence, d)
			queue = append(queue, hop{d, h.depth + 1})
		}
	}
	// Copy order: the evidence first, then the image; children first.
	emitted := map[blob.Digest]bool{}
	var emit func(d blob.Digest)
	emit = func(d blob.Digest) {
		if emitted[d] {
			return
		}
		emitted[d] = true
		lm := c.loaded[d]
		for _, r := range lm.refs {
			if r.Kind == meta.OCIRefManifest {
				emit(r.Digest)
			}
		}
		out.Manifests = append(out.Manifests, PromotedManifest{OCIPromotedManifest: meta.OCIPromotedManifest{Manifest: lm.row, Refs: lm.refs}})
	}
	for _, d := range evidence {
		emit(d)
	}
	emit(root)
	// Every read of the target goes through seen, which keeps what it
	// answered for the store to check at the commit.
	seen := newTargetRecorder(store, to, name)
	after := prospectiveEvidence{c: c, to: hostedEvidence{repo: to, store: seen, blobs: blobs}}
	for i := range out.Manifests {
		pm := &out.Manifests[i]
		lm := c.loaded[pm.Manifest.Digest]
		if pm.Judged = !c.isEvidence(ctx, lm); !pm.Judged {
			continue
		}
		pm.Published = pm.Manifest.CreatedAt
		switch held, err := seen.GetOCIManifest(ctx, to, name, pm.Manifest.Digest); {
		case err == nil:
			pm.Published = held.CreatedAt
		case !errors.Is(err, meta.ErrNotFound):
			return Closure{}, fmt.Errorf("oci: promotion of %s: manifest %s of %s: %w", name, pm.Manifest.Digest, to, err)
		}
		bundles, err := collectEvidence(ctx, after, name, pm.Manifest.Digest)
		switch {
		case errors.Is(err, meta.ErrTargetChanged):
			// Something the target listed went while it was read.
			return Closure{}, fmt.Errorf("oci: promotion of %s: evidence of %s in %s: %w", name, pm.Manifest.Digest, to, err)
		case errors.Is(err, meta.ErrNotFound):
			// Something the source listed went while it was read: not a
			// missing root.
			return Closure{}, fmt.Errorf("oci: promotion of %s: evidence of %s: %w: %w", name, pm.Manifest.Digest, meta.ErrSourceChanged, err)
		}
		pm.Evidence, pm.EvidenceErr = bundles, err
	}
	if seen.changed != "" {
		return Closure{}, fmt.Errorf("oci: promotion of %s: %s of %s read twice with different answers: %w", name, seen.changed, to, meta.ErrTargetChanged)
	}
	out.Target = seen.state()
	for d := range c.linked {
		l, err := store.GetOCIBlobLink(ctx, repo, name, d)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			return Closure{}, fmt.Errorf("oci: promotion of %s: blob %s: %w", name, d, meta.ErrSourceChanged)
		case err != nil:
			return Closure{}, fmt.Errorf("oci: promotion of %s: blob %s: %w", name, d, err)
		}
		if l.Size <= 0 {
			// A link written without its size (a bundle import, an older
			// replica) is measured, so the target's quota is charged and
			// the log records what the promotion adds.
			info, err := blobs.Stat(ctx, d)
			if err != nil {
				return Closure{}, fmt.Errorf("oci: promotion of %s: blob %s: %w", name, d, err)
			}
			l.Size = info.Size
		}
		out.Links = append(out.Links, l)
	}
	slices.SortFunc(out.Links, func(a, b meta.OCIBlobLink) int { return slices.Compare(a.Digest[:], b.Digest[:]) })
	return out, nil
}

// loadedManifest is a manifest of the closure as read from the source.
type loadedManifest struct {
	row  meta.OCIManifest
	refs []meta.OCIRef
	body []byte
	// tags are the cosign tags pointing at it.
	tags []string
}

// closer reads a closure from a hosted repository.
type closer struct {
	st     hostedEvidence
	name   string
	loaded map[blob.Digest]*loadedManifest
	// order is the order load added manifests in.
	order  []blob.Digest
	linked map[blob.Digest]bool
	// tags are the cosign tags the closure copies, with their targets.
	tags map[string]blob.Digest
	// bytes are the bytes of the manifests loaded.
	bytes int64
	// reserved are the bytes c holds of maxPromotionsManifestBytes.
	reserved int64
}

// reserve takes n manifest bytes (gives them back when n is negative)
// from what the promotions in flight may hold together, or fails with
// ErrPromotionsBusy.
func (c *closer) reserve(n int64) error {
	if promotionsManifestBytes.Add(n) > maxPromotionsManifestBytes && n > 0 {
		promotionsManifestBytes.Add(-n)
		return fmt.Errorf("oci: promotion of %s: %w", c.name, ErrPromotionsBusy)
	}
	c.reserved += n
	return nil
}

// release gives back everything c reserved: its manifests are no longer
// held once the closure is returned.
func (c *closer) release() {
	promotionsManifestBytes.Add(-c.reserved)
	c.reserved = 0
}

// load reads manifest d and its children, which it adds first; the
// first load is the root, which must exist.
func (c *closer) load(ctx context.Context, d blob.Digest, root bool) error {
	if c.loaded[d] != nil {
		return nil
	}
	if len(c.loaded) >= MaxPromotedManifests {
		return fmt.Errorf("oci: promotion of %s: %w", c.name, ErrClosureTooLarge)
	}
	row, err := c.st.store.GetOCIManifest(ctx, c.st.repo, c.name, d)
	switch {
	case errors.Is(err, meta.ErrNotFound) && !root:
		return fmt.Errorf("oci: promotion of %s: manifest %s: %w", c.name, d, meta.ErrSourceChanged)
	case err != nil:
		return fmt.Errorf("oci: promotion of %s: manifest %s: %w", c.name, d, err)
	}
	// Charged before it is read: the bodies are held until the closure is
	// complete.
	if row.Size > maxPromotedManifestBytes-c.bytes {
		return fmt.Errorf("oci: promotion of %s: %w", c.name, ErrClosureTooLarge)
	}
	// And to the process, with every other promotion's.
	if err := c.reserve(max(row.Size, 0)); err != nil {
		return err
	}
	body, err := readBlob(ctx, c.st.blobs, d, MaxManifestBytes)
	if err != nil {
		return fmt.Errorf("oci: promotion of %s: manifest %s: %w", c.name, d, err)
	}
	if int64(len(body)) > maxPromotedManifestBytes-c.bytes {
		return fmt.Errorf("oci: promotion of %s: %w", c.name, ErrClosureTooLarge)
	}
	// The row's size is the body's; should they differ, the body counts.
	if err := c.reserve(int64(len(body)) - max(row.Size, 0)); err != nil {
		return err
	}
	m, err := ParseManifest(row.MediaType, body)
	if err != nil {
		return fmt.Errorf("oci: promotion of %s: stored manifest %s: %w", c.name, d, err)
	}
	lm := &loadedManifest{row: row, refs: m.Refs(), body: body}
	c.loaded[d] = lm
	c.bytes += int64(len(body))
	for _, r := range lm.refs {
		if r.Kind == meta.OCIRefBlob {
			c.linked[r.Digest] = true
			continue
		}
		if err := c.load(ctx, r.Digest, false); err != nil {
			return err
		}
	}
	c.order = append(c.order, d)
	return nil
}

// loadReferrers loads the referrers of subject, of any artifact type,
// with their children.
func (c *closer) loadReferrers(ctx context.Context, subject blob.Digest) error {
	f := meta.OCIReferrerFilter{Repo: c.st.repo, Name: c.name, Subject: subject, Limit: referrerPage}
	for {
		page, err := c.st.store.ListOCIReferrers(ctx, f)
		if err != nil {
			return fmt.Errorf("oci: promotion of %s: referrers of %s: %w", c.name, subject, err)
		}
		for _, m := range page {
			if err := c.load(ctx, m.Digest, false); err != nil {
				return err
			}
		}
		if len(page) < referrerPage {
			return nil
		}
		f.After = page[len(page)-1].Digest
	}
}

// redundantFallback reports whether manifest d, which the referrers tag
// schema's tag of subject points at, is an index that adds nothing to the
// referrers the closure copies for subject: every manifest it lists is
// one the source holds with subject as its subject field, which
// loadReferrers copies and the target's referrers API then lists. An
// index the closure holds already, or one listing anything else, is not.
func (c *closer) redundantFallback(ctx context.Context, subject, d blob.Digest) (bool, error) {
	if c.loaded[d] != nil {
		return false, nil
	}
	row, err := c.st.store.GetOCIManifest(ctx, c.st.repo, c.name, d)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return false, fmt.Errorf("oci: promotion of %s: manifest %s: %w", c.name, d, meta.ErrSourceChanged)
	case err != nil:
		return false, fmt.Errorf("oci: promotion of %s: manifest %s: %w", c.name, d, err)
	}
	if row.Size > maxPromotedManifestBytes-c.bytes {
		return false, nil // load refuses it
	}
	// Held only while it is looked at.
	if err := c.reserve(MaxManifestBytes); err != nil {
		return false, err
	}
	defer func() { _ = c.reserve(-MaxManifestBytes) }()
	body, err := readBlob(ctx, c.st.blobs, d, MaxManifestBytes)
	if err != nil {
		return false, fmt.Errorf("oci: promotion of %s: manifest %s: %w", c.name, d, err)
	}
	m, ok := storedIndex(row.MediaType, body)
	if !ok || len(m.Manifests) > MaxPromotedManifests {
		return false, nil // not that index: load copies it or says why not
	}
	for _, desc := range m.Manifests {
		child, err := c.st.store.GetOCIManifest(ctx, c.st.repo, c.name, desc.Digest)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			return false, nil
		case err != nil:
			return false, fmt.Errorf("oci: promotion of %s: manifest %s: %w", c.name, desc.Digest, err)
		}
		if child.Subject != subject {
			return false, nil
		}
	}
	return true, nil
}

// storedIndex parses body, a stored manifest of mediaType, as an index;
// ok is false for anything else.
func storedIndex(mediaType string, body []byte) (m Manifest, ok bool) {
	m, err := ParseManifest(mediaType, body)
	return m, err == nil && m.IsIndex()
}

// isEvidence reports whether lm is a manifest the target's reads will
// judge by another's verdict (Handler.hostedSubject), which the promotion
// judges: its subject, a manifest of the closure. lm is one of
//   - an evidence manifest by its content (provenEvidence) whose subject
//     field, or without one the manifest a cosign tag of it names, is a
//     manifest of the closure;
//   - a referrers tag schema index (provenReferrersIndex) the closure
//     copies under the tag sha256-<hex> of a manifest of the closure;
//   - an evidence manifest by its content, without a subject field, that
//     such a tag's index lists.
//
// Evidence whose subject the promotion does not copy is judged as itself,
// whether or not the target holds that subject.
func (c *closer) isEvidence(ctx context.Context, lm *loadedManifest) bool {
	subject := lm.row.Subject
	if subject.IsZero() {
		for _, t := range lm.tags {
			if s, ok := meta.FallbackTagSubject(t); ok && c.loaded[s] != nil {
				subject = s
				break
			}
		}
	}
	if !subject.IsZero() && c.loaded[subject] != nil && provenEvidence(ctx, c.st, c.name, lm.body) {
		return true
	}
	if !lm.row.Subject.IsZero() {
		return false
	}
	for _, t := range lm.tags {
		if s, ok := tagSchemaSubject(t); ok && c.loaded[s] != nil && provenReferrersIndex(ctx, c.st, c.name, lm.body) {
			return true
		}
	}
	// Listed by the tag schema index of a manifest of the closure.
	self := meta.OCIRef{Kind: meta.OCIRefManifest, Digest: lm.row.Digest}
	for _, parent := range c.loaded {
		if !slices.Contains(parent.refs, self) {
			continue
		}
		for _, t := range parent.tags {
			if s, ok := tagSchemaSubject(t); ok && c.loaded[s] != nil {
				return provenEvidence(ctx, c.st, c.name, lm.body)
			}
		}
	}
	return false
}

// targetRecorder is the store a promotion reads its target through. It
// answers as the store does and keeps every answer about image name of
// repository repo, so that the store's PromoteOCI can check at its commit
// that the target still holds what the promotion was judged against
// (meta.OCITargetState). Not for concurrent use.
type targetRecorder struct {
	meta.OCI
	repo, name string
	manifests  map[blob.Digest]meta.OCITargetManifest
	links      map[blob.Digest]bool
	tags       map[string]blob.Digest
	referrers  map[blob.Digest]meta.OCITargetList
	indexes    map[blob.Digest]meta.OCITargetList
	// changed names the first thing read twice with different answers.
	changed string
}

func newTargetRecorder(store meta.OCI, repo, name string) *targetRecorder {
	return &targetRecorder{OCI: store, repo: repo, name: name, manifests: map[blob.Digest]meta.OCITargetManifest{},
		links: map[blob.Digest]bool{}, tags: map[string]blob.Digest{},
		referrers: map[blob.Digest]meta.OCITargetList{}, indexes: map[blob.Digest]meta.OCITargetList{}}
}

func (r *targetRecorder) differs(what string) {
	if r.changed == "" {
		r.changed = what
	}
}

func (r *targetRecorder) GetOCIManifest(ctx context.Context, repo, name string, d blob.Digest) (meta.OCIManifest, error) {
	m, err := r.OCI.GetOCIManifest(ctx, repo, name, d)
	if repo != r.repo || name != r.name || (err != nil && !errors.Is(err, meta.ErrNotFound)) {
		return m, err
	}
	got := meta.OCITargetManifest{Digest: d}
	if err == nil {
		got.Held, got.CreatedAt, got.CreatedBy = true, m.CreatedAt, m.CreatedBy
	}
	if old, ok := r.manifests[d]; ok && (old.Held != got.Held || !old.CreatedAt.Equal(got.CreatedAt) || old.CreatedBy != got.CreatedBy) {
		r.differs("manifest " + d.String())
	} else if !ok {
		r.manifests[d] = got
	}
	return m, err
}

func (r *targetRecorder) GetOCIBlobLink(ctx context.Context, repo, name string, d blob.Digest) (meta.OCIBlobLink, error) {
	l, err := r.OCI.GetOCIBlobLink(ctx, repo, name, d)
	if repo != r.repo || name != r.name || (err != nil && !errors.Is(err, meta.ErrNotFound)) {
		return l, err
	}
	if old, ok := r.links[d]; ok && old != (err == nil) {
		r.differs("blob " + d.String())
	} else if !ok {
		r.links[d] = err == nil
	}
	return l, err
}

func (r *targetRecorder) GetOCITag(ctx context.Context, repo, name, tag string) (blob.Digest, error) {
	d, err := r.OCI.GetOCITag(ctx, repo, name, tag)
	if repo != r.repo || name != r.name || (err != nil && !errors.Is(err, meta.ErrNotFound)) {
		return d, err
	}
	if err != nil {
		d = blob.Digest{}
	}
	if old, ok := r.tags[tag]; ok && old != d {
		r.differs("tag " + tag)
	} else if !ok {
		r.tags[tag] = d
	}
	return d, err
}

// ListOCIReferrers records a listing from the start with no filter by
// artifact type, the only kind a promotion reads.
func (r *targetRecorder) ListOCIReferrers(ctx context.Context, f meta.OCIReferrerFilter) ([]meta.OCIManifest, error) {
	ms, err := r.OCI.ListOCIReferrers(ctx, f)
	if f.Repo != r.repo || f.Name != r.name || err != nil || f.ArtifactType != "" || !f.After.IsZero() || f.Limit <= 0 {
		return ms, err
	}
	got := meta.OCITargetList{Of: f.Subject, Limit: f.Limit}
	for _, m := range ms {
		got.Digests = append(got.Digests, m.Digest)
	}
	r.list(r.referrers, got, "the referrers of ")
	return ms, nil
}

func (r *targetRecorder) ListOCIIndexes(ctx context.Context, repo, name string, child blob.Digest, limit int) ([]blob.Digest, error) {
	ds, err := r.OCI.ListOCIIndexes(ctx, repo, name, child, limit)
	if repo != r.repo || name != r.name || err != nil || limit <= 0 {
		return ds, err
	}
	r.list(r.indexes, meta.OCITargetList{Of: child, Limit: limit, Digests: slices.Clone(ds)}, "the indexes listing ")
	return ds, nil
}

func (r *targetRecorder) list(into map[blob.Digest]meta.OCITargetList, got meta.OCITargetList, what string) {
	old, ok := into[got.Of]
	switch {
	case !ok:
		into[got.Of] = got
	case old.Limit != got.Limit || !slices.Equal(old.Digests, got.Digests):
		r.differs(what + got.Of.String())
	}
}

// state is everything r recorded.
func (r *targetRecorder) state() meta.OCITargetState {
	var s meta.OCITargetState
	for _, m := range r.manifests {
		s.Manifests = append(s.Manifests, m)
	}
	for d, held := range r.links {
		s.Links = append(s.Links, meta.OCITargetLink{Digest: d, Held: held})
	}
	for t, d := range r.tags {
		s.Tags = append(s.Tags, meta.OCITargetTag{Tag: t, Digest: d})
	}
	for _, l := range r.referrers {
		s.Referrers = append(s.Referrers, l)
	}
	for _, l := range r.indexes {
		s.Indexes = append(s.Indexes, l)
	}
	return s
}

// prospectiveEvidence is the evidence the target of a promotion will hold
// once it commits, as the target's hostedEvidence will then read it: what
// the target holds now, with the closure's manifests, links and cosign
// tags added (a tag the closure copies points where the closure points
// it, whatever the target's points at now). The promotion judges with it,
// so evidence only the source lists, a referrer the target's reader will
// not reach, or a signature of the target's that the promotion replaces
// does not decide.
type prospectiveEvidence struct {
	c  *closer
	to hostedEvidence
}

func (e prospectiveEvidence) referrers(ctx context.Context, name string, subject blob.Digest) ([]blob.Digest, error) {
	held, err := e.to.store.ListOCIReferrers(ctx, meta.OCIReferrerFilter{Repo: e.to.repo, Name: name, Subject: subject, Limit: maxReferrers})
	if err != nil {
		return nil, err
	}
	types := map[blob.Digest]string{}
	for _, m := range held {
		types[m.Digest] = m.ArtifactType
	}
	for d, lm := range e.c.loaded {
		if lm.row.Subject == subject {
			types[d] = lm.row.ArtifactType
		}
	}
	// The target lists in digest order, the first maxReferrers.
	all := slices.SortedFunc(maps.Keys(types), func(a, b blob.Digest) int { return slices.Compare(a[:], b[:]) })
	var out []blob.Digest
	for _, d := range all[:min(len(all), maxReferrers)] {
		if evidenceArtifact(types[d]) && len(out) < maxEvidenceManifests {
			out = append(out, d)
		}
	}
	return out, nil
}

func (e prospectiveEvidence) tagged(ctx context.Context, name, tag string) ([]byte, error) {
	if d, ok := e.c.tags[tag]; ok {
		return e.c.loaded[d].body, nil
	}
	d, err := e.to.store.GetOCITag(ctx, e.to.repo, name, tag)
	if errors.Is(err, meta.ErrNotFound) {
		return nil, fmt.Errorf("%w: %w", errNoEvidence, err)
	}
	if err != nil {
		return nil, err
	}
	return e.manifest(ctx, name, d)
}

// gone marks err, from a read of something the target listed, as the
// target's change when the target no longer holds it: a manifest's
// references and a tag's manifest are held while they are (a delete of
// either is refused or takes the tag along), so one that is missing went
// while the evidence was read.
func (e prospectiveEvidence) gone(err error) error {
	if errors.Is(err, meta.ErrNotFound) {
		return fmt.Errorf("%w: %w", meta.ErrTargetChanged, err)
	}
	return err
}

func (e prospectiveEvidence) manifest(ctx context.Context, name string, d blob.Digest) ([]byte, error) {
	if lm := e.c.loaded[d]; lm != nil {
		return lm.body, nil
	}
	body, err := e.to.manifest(ctx, name, d)
	return body, e.gone(err)
}

func (e prospectiveEvidence) layer(ctx context.Context, name string, d blob.Digest, size int64) ([]byte, error) {
	if e.c.linked[d] {
		return e.c.st.layer(ctx, name, d, size)
	}
	data, err := e.to.layer(ctx, name, d, size)
	return data, e.gone(err)
}

func (e prospectiveEvidence) indexes(ctx context.Context, name string, child blob.Digest) ([]blob.Digest, error) {
	out, err := e.to.indexes(ctx, name, child)
	if err != nil {
		return nil, err
	}
	for d, lm := range e.c.loaded {
		if slices.Contains(lm.refs, meta.OCIRef{Kind: meta.OCIRefManifest, Digest: child}) && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b blob.Digest) int { return slices.Compare(a[:], b[:]) })
	return out[:min(len(out), maxParentCandidates)], nil
}
