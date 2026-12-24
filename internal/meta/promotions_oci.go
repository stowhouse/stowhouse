package meta

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// OCI promotion (ADR 0035, PROMO-3) copies one image's closure from a
// hosted oci repository into another: manifest rows with their references,
// blob links and tags, never bytes. The caller works out the closure and
// judges it; the store copies exactly that, in one transaction, after
// checking the source still holds it.

// Paths of the files an OCI promotion's log row lists.
const (
	OCIPromotedManifestPrefix = "manifests/"
	OCIPromotedBlobPrefix     = "blobs/"
)

// OCIPromotedManifest is one source manifest an OCI promotion copies,
// with its references.
type OCIPromotedManifest struct {
	// Manifest is the source row, as the caller read and judged it.
	Manifest OCIManifest
	// Refs are what it references: blobs, and for an index its children.
	Refs []OCIRef
}

// OCIPromotedTag is one tag an OCI promotion points in the target.
type OCIPromotedTag struct {
	Tag string
	// Digest is the manifest the tag points at in the source, which it
	// points at in the target.
	Digest blob.Digest
	// MoveTag lets the tag move from another manifest of the target, as
	// OCIManifestPut.MoveTag; without it such a tag fails the promotion
	// with an *OCITagExistsError.
	MoveTag bool
}

// OCITargetManifest is whether the target of an OCI promotion held one
// manifest of the image when the promotion was judged.
type OCITargetManifest struct {
	Digest blob.Digest
	// Held is false for a manifest the target did not hold.
	Held bool
	// CreatedAt and CreatedBy are the held row's.
	CreatedAt time.Time
	CreatedBy string
}

// OCITargetLink is whether the target held one blob link of the image.
type OCITargetLink struct {
	Digest blob.Digest
	Held   bool
}

// OCITargetTag is where one tag of the image pointed in the target.
type OCITargetTag struct {
	Tag string
	// Digest is zero for a tag the target did not hold.
	Digest blob.Digest
}

// OCITargetList is one listing read from the target: the first Limit
// manifests, in digest order, that have Of as their subject (a referrers
// listing) or that list Of as a child (an index listing).
type OCITargetList struct {
	Of      blob.Digest
	Limit   int
	Digests []blob.Digest
}

// OCITargetState is what the caller of PromoteOCI read from the target
// while it judged the promotion (ADR 0035, as amended): PromoteOCI
// refuses with ErrTargetChanged unless the target still holds exactly
// this at the commit. The zero value checks nothing.
//
// Invariants: no digest, tag or listing twice in its slice; every digest
// non-zero, every tag storable, every Limit positive and no listing
// longer than its Limit.
type OCITargetState struct {
	Manifests []OCITargetManifest
	Links     []OCITargetLink
	Tags      []OCITargetTag
	Referrers []OCITargetList
	Indexes   []OCITargetList
}

// normalize checks t's invariants and returns it in the order stores lock
// in: manifests, links and listings by digest, tags in byte order.
func (t OCITargetState) normalize(what string) (OCITargetState, error) {
	byDigest := func(a, b blob.Digest) int { return slices.Compare(a[:], b[:]) }
	out := OCITargetState{Manifests: slices.Clone(t.Manifests), Links: slices.Clone(t.Links), Tags: slices.Clone(t.Tags)}
	seen := map[blob.Digest]bool{}
	for i, m := range out.Manifests {
		if m.Digest.IsZero() || seen[m.Digest] || !storable(m.CreatedBy) {
			return t, invalid("%s: judged target manifest %s", what, m.Digest)
		}
		seen[m.Digest] = true
		out.Manifests[i].CreatedAt = toDB(m.CreatedAt)
	}
	slices.SortFunc(out.Manifests, func(a, b OCITargetManifest) int { return byDigest(a.Digest, b.Digest) })
	seen = map[blob.Digest]bool{}
	for _, l := range out.Links {
		if l.Digest.IsZero() || seen[l.Digest] {
			return t, invalid("%s: judged target link %s", what, l.Digest)
		}
		seen[l.Digest] = true
	}
	slices.SortFunc(out.Links, func(a, b OCITargetLink) int { return byDigest(a.Digest, b.Digest) })
	tags := map[string]bool{}
	for _, tg := range out.Tags {
		if tg.Tag == "" || !storable(tg.Tag) || tags[tg.Tag] {
			return t, invalid("%s: judged target tag %q", what, tg.Tag)
		}
		tags[tg.Tag] = true
	}
	slices.SortFunc(out.Tags, func(a, b OCITargetTag) int { return cmp.Compare(a.Tag, b.Tag) })
	lists := func(in []OCITargetList, kind string) ([]OCITargetList, error) {
		res := slices.Clone(in)
		seen := map[blob.Digest]bool{}
		for i, l := range res {
			if l.Of.IsZero() || seen[l.Of] || l.Limit <= 0 || len(l.Digests) > l.Limit {
				return nil, invalid("%s: judged target %s of %s", what, kind, l.Of)
			}
			seen[l.Of] = true
			res[i].Digests = slices.Clone(l.Digests)
		}
		slices.SortFunc(res, func(a, b OCITargetList) int { return byDigest(a.Of, b.Of) })
		return res, nil
	}
	var err error
	if out.Referrers, err = lists(t.Referrers, "referrers"); err != nil {
		return t, err
	}
	if out.Indexes, err = lists(t.Indexes, "indexes"); err != nil {
		return t, err
	}
	return out, nil
}

// OCIPromotion is one promotion of an OCI image, for PromoteOCI.
//
// Invariants: From, To, Name, Version and Actor are non-empty and
// storable, and From differs from To; Time is non-zero; Manifests is not
// empty, holds no digest twice and each manifest's references are links
// of Links or manifests before it; every link and manifest is of From
// and Name; every tag names a manifest of Manifests.
type OCIPromotion struct {
	From, To, Name string
	// Version is the tag or digest the request named, as the log records
	// it.
	Version string
	// Manifests are written in this order: each one's child manifests
	// before it.
	Manifests []OCIPromotedManifest
	// Links are the source blob links the manifests reference.
	Links []OCIBlobLink
	// Tags are written last, in this order.
	Tags []OCIPromotedTag
	// Judged is what the caller read from To while it judged the
	// promotion; PromoteOCI fails with ErrTargetChanged unless To still
	// holds it.
	Judged OCITargetState
	// Forget are the coordinates whose cached policy decisions the
	// promotion removes in its transaction, as HostedPromotion.Forget.
	Forget []coord.Coordinates
	Actor  string
	Time   time.Time
	// MaxBytes, when positive, is To's quota, as for HostedPublish.
	MaxBytes int64
	// NamespaceMaxBytes, when not empty, is To's limit per namespace, as
	// OCIManifestPut.NamespaceMaxBytes: enforced on the namespace Name is
	// in. It is not stored.
	NamespaceMaxBytes map[string]int64
	// Cache, when not nil, makes From a proxy repository and the source
	// its cache: Manifests and Links are then the caller's reading of the
	// cache's artifact index entries, and Tags of its cached tag
	// documents, which the store locks and compares in their place.
	Cache *OCICachedSource
}

// OCICachedBlobFilename is the artifact filename under which an oci proxy
// indexes a blob it fetched, beside OCICachedManifestFilename for a
// manifest.
const OCICachedBlobFilename = "blob"

// OCICachedSource says where an OCI promotion out of a proxy's cache
// finds its source rows (OCIPromotion.Cache). A manifest of the image is
// the artifact index entry oci:<Name>@<digest> with the file name
// OCICachedManifestFilename, and its row's CreatedAt is the entry's; a
// blob link is the entry of the same coordinates with
// OCICachedBlobFilename; a tag is a cached document whose digest is the
// manifest's.
//
// Invariants: Name is non-empty and storable; TagKeys has a non-empty,
// storable key for every tag of the promotion.
type OCICachedSource struct {
	// Name is the image's name in the cache: the upstream's, which
	// differs from the promotion's Name for a Docker Hub official image
	// ("library/alpine" for "alpine").
	Name string
	// TagKeys are the document cache keys of the promotion's tags, by
	// tag.
	TagKeys map[string]string
}

// OCIPromoteResult is what PromoteOCI did.
type OCIPromoteResult struct {
	// Promotion is the log row written.
	Promotion Promotion
	// Created counts the manifests new to the target.
	Created int
	// Moved are the tags that pointed at another manifest of the target
	// before the promotion moved them.
	Moved []string
}

// Normalize checks p's invariants, truncates its times as the stores keep
// them and sorts each manifest's references. It returns an error wrapping
// ErrInvalid. Stores call it; callers need not.
func (p OCIPromotion) Normalize() (OCIPromotion, error) {
	switch {
	case p.From == "" || p.To == "" || p.Name == "" || p.Version == "" || p.Actor == "":
		return p, invalid("oci promotion: from, to, name, version and actor are required")
	case p.From == p.To:
		return p, invalid("oci promotion %s %q: source and target are the same repository", p.From, p.Name)
	case p.Time.IsZero():
		return p, invalid("oci promotion %s %q: time is required", p.From, p.Name)
	case len(p.Manifests) == 0:
		return p, invalid("oci promotion %s %q: no manifest", p.From, p.Name)
	}
	if err := checkStorable("oci promotion", "from", p.From, "to", p.To, "name", p.Name, "version", p.Version, "actor", p.Actor); err != nil {
		return p, err
	}
	what := fmt.Sprintf("oci promotion %s %q %s", p.From, p.Name, p.Version)
	links := make([]OCIBlobLink, len(p.Links))
	held := map[OCIRef]bool{}
	for i, l := range p.Links {
		l, err := l.Normalize()
		switch {
		case err != nil:
			return p, err
		case l.Repo != p.From || l.Name != p.Name:
			return p, invalid("%s: link %s is of %s %q", what, l.Digest, l.Repo, l.Name)
		case held[OCIRef{Kind: OCIRefBlob, Digest: l.Digest}]:
			return p, invalid("%s: link %s twice", what, l.Digest)
		}
		l.Pin, l.MaxBytes = 0, 0
		links[i] = l
		held[OCIRef{Kind: OCIRefBlob, Digest: l.Digest}] = true
	}
	ms := make([]OCIPromotedManifest, len(p.Manifests))
	for i, pm := range p.Manifests {
		m := pm.Manifest
		if m.Repo != p.From || m.Name != p.Name {
			return p, invalid("%s: manifest %s is of %s %q", what, m.Digest, m.Repo, m.Name)
		}
		m.CreatedAt = toDB(m.CreatedAt)
		if m.CreatedAt.IsZero() {
			return p, invalid("%s: manifest %s has no creation time", what, m.Digest)
		}
		if err := m.validate(); err != nil {
			return p, err
		}
		ref := OCIRef{Kind: OCIRefManifest, Digest: m.Digest}
		if held[ref] {
			return p, invalid("%s: manifest %s twice", what, m.Digest)
		}
		// OCIManifestPut's checks and order, without its actor and time.
		put, err := OCIManifestPut{Manifest: m, Refs: pm.Refs, Actor: m.CreatedBy, Time: m.CreatedAt}.Normalize()
		if err != nil {
			return p, err
		}
		for _, r := range put.Refs {
			if !held[r] {
				return p, invalid("%s: manifest %s references %s %s, which comes neither from its links nor before it", what, m.Digest, r.Kind, r.Digest)
			}
		}
		ms[i] = OCIPromotedManifest{Manifest: m, Refs: put.Refs}
		held[ref] = true
	}
	seen := map[string]bool{}
	for _, t := range p.Tags {
		switch {
		case t.Tag == "" || !storable(t.Tag):
			return p, invalid("%s: tag %q", what, t.Tag)
		case seen[t.Tag]:
			return p, invalid("%s: tag %q twice", what, t.Tag)
		case !held[OCIRef{Kind: OCIRefManifest, Digest: t.Digest}]:
			return p, invalid("%s: tag %q names %s, which the promotion does not copy", what, t.Tag, t.Digest)
		}
		seen[t.Tag] = true
	}
	if c := p.Cache; c != nil {
		if c.Name == "" || !storable(c.Name) {
			return p, invalid("%s: cached image name %q", what, c.Name)
		}
		for _, t := range p.Tags {
			if k := c.TagKeys[t.Tag]; k == "" || !storable(k) {
				return p, invalid("%s: no cached document key for tag %q", what, t.Tag)
			}
		}
	}
	for _, c := range p.Forget {
		if err := validateVersioned(c); err != nil {
			return p, err
		}
	}
	judged, err := p.Judged.normalize(what)
	if err != nil {
		return p, err
	}
	p.Links, p.Manifests, p.Time, p.Judged = links, ms, toDB(p.Time), judged
	return p, nil
}

// Record returns the log row of p, which moved the tags moved.
func (p OCIPromotion) Record(moved []string) Promotion {
	var files []PromotedFile
	for _, m := range p.Manifests {
		files = append(files, PromotedFile{Path: OCIPromotedManifestPrefix + m.Manifest.Digest.String(), Digest: m.Manifest.Digest, Size: m.Manifest.Size})
	}
	for _, l := range p.Links {
		files = append(files, PromotedFile{Path: OCIPromotedBlobPrefix + l.Digest.String(), Digest: l.Digest, Size: l.Size})
	}
	slices.SortFunc(files, func(a, b PromotedFile) int { return cmp.Compare(a.Path, b.Path) })
	return Promotion{From: p.From, To: p.To, Name: p.Name, Version: p.Version, Replaced: len(moved) > 0,
		Files: files, Actor: p.Actor, Time: p.Time}
}

// Digests are the digests of every manifest and link p copies.
func (p OCIPromotion) Digests() []blob.Digest {
	ds := make([]blob.Digest, 0, len(p.Manifests)+len(p.Links))
	for _, m := range p.Manifests {
		ds = append(ds, m.Manifest.Digest)
	}
	for _, l := range p.Links {
		ds = append(ds, l.Digest)
	}
	return ds
}

// errOCITargetChanged returns the ErrTargetChanged error of p, about what.
func errOCITargetChanged(p OCIPromotion, what string) error {
	return fmt.Errorf("meta: oci promotion %s %q %s: %s of %s: %w", p.From, p.Name, p.Version, what, p.To, ErrTargetChanged)
}

// errOCISourceChanged returns the ErrSourceChanged error of p, about what.
func errOCISourceChanged(p OCIPromotion, what string) error {
	return fmt.Errorf("meta: oci promotion %s %q %s: %s: %w", p.From, p.Name, p.Version, what, ErrSourceChanged)
}
