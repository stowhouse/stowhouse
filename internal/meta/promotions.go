package meta

import (
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// Promotion (M4, ADR 0035) copies one version of a package from a hosted
// repository into another hosted repository of the same format: its
// version row and its file rows, never its bytes, which are blobs both
// repositories share through the content-addressed store. A move also
// removes the version from the source. The copy, the removal and the
// promotion's log row are one transaction.

// Audit actions of promotions. ActionPromote is recorded in both
// repositories of a promotion (the coordinates are the version, Reason
// says from or to where); ActionPromoteRefuse in the target repository for
// a promotion that was refused (authorization, policy, a conflict).
const (
	ActionPromote       = "promote"
	ActionPromoteRefuse = "promote_refuse"
)

// ErrSourceChanged is wrapped by the error from PromoteHosted when the
// source version's files are not the ones the caller judged: something
// published, redeployed or deleted them between the caller's read and the
// promotion. It wraps ErrConflict; reading the version again and retrying
// judges what is there now.
var ErrSourceChanged = fmt.Errorf("%w: the source version changed during the promotion", ErrConflict)

// ErrTargetChanged is wrapped by the error from PromoteOCI when the
// target does not hold what the promotion was judged against
// (OCIPromotion.Judged): a referrer, tag, index, manifest or blob link of
// the image was written to or deleted from it since. It wraps ErrConflict;
// the promotion may be tried again.
var ErrTargetChanged = fmt.Errorf("%w: the target changed during the promotion", ErrConflict)

// PromotedFile is one file a promotion copied, as the log records it.
type PromotedFile struct {
	Path   string
	Digest blob.Digest
	Size   int64
	// SourcePath is the file's path in the source where it is another one
	// (FilePromotion), else "".
	SourcePath string
}

// Promotion is one promotion as the log records it.
//
// Invariants: From, To, Name and Actor are non-empty and storable, and From
// differs from To; Time is non-zero. Version is empty for a file of no
// version (FilePromotion), whose Name is its path in To.
type Promotion struct {
	// ID is assigned by PromoteHosted.
	ID      int64
	From    string
	To      string
	Name    string
	Version string
	// Move reports whether the version was removed from From.
	Move bool
	// Replaced reports whether the version replaced one To held
	// (hosted.deployment allow_redeploy).
	Replaced bool
	// Files are the files copied, by path.
	Files []PromotedFile
	// Actor is who promoted: a token name or session subject.
	Actor string
	Time  time.Time
	// Origin identifies a row a bundle import wrote (ImportPromotion):
	// "<source install id>/<source row id>". It is "" for a promotion made
	// here.
	Origin string
}

// HostedPromotion is one promotion of a hosted version, for PromoteHosted.
//
// Invariants: From, To, Name, Version and Actor are non-empty and
// storable, and From differs from To; Time is non-zero; Expect has no path
// twice and passes the files' storable checks.
type HostedPromotion struct {
	From, To      string
	Name, Version string
	// Expect are the source version's files the caller judged (their
	// Path, Digest and Size count). The store compares them with the
	// files it holds, inside the transaction and with the source version
	// locked, and fails with ErrSourceChanged when they differ, so that
	// what is copied is exactly what was judged.
	Expect []HostedFile
	// ExpectVersion is the source version row the caller judged: the
	// store compares its Metadata (by SHA-256), Deprecated, CreatedAt and
	// CreatedBy with the locked row and fails with ErrSourceChanged when
	// they differ, as for Expect, so the row copied is the row judged.
	ExpectVersion HostedVersion
	// Forget are the coordinates whose cached policy decisions
	// (Decisions) the promotion removes, in its transaction: the
	// coordinates the target's reads judge the version by. A decision
	// cached for a copy the promotion replaces (Redeploy), or for one the
	// target held before and deleted, must not answer for the new one.
	Forget []coord.Coordinates
	// Move removes the version, its files and the dist-tags naming it from
	// From in the same transaction.
	Move bool
	// Claim records Name as claimed by To (a HostedClaim) unless it is
	// already: a promotion claims its name where a publish of its format does.
	Claim bool
	// Redeploy replaces the version when To holds it already: its row
	// takes the source's values and its files are replaced by the
	// source's (files of the old version at other paths are removed and
	// returned in HostedPromoteResult.Superseded). Without it, a version
	// or a file path To holds already fails the promotion with an
	// *ExistsError and nothing is written. Of two promotions of the same
	// version into the same repository racing, exactly one wins.
	Redeploy bool
	Actor    string
	Time     time.Time
	// MaxBytes, when positive, is To's quota, as for HostedPublish.
	MaxBytes int64
	// NamespaceMaxBytes, when not empty, is the repository's limit per
	// namespace (quota.namespaces; ADR 0044, amendment), enforced like
	// MaxBytes on the namespace the write's name is in
	// (HostedNamespace, OCINamespace). It is not stored.
	NamespaceMaxBytes map[string]int64
	// CopyDistTags also points, in To, every dist-tag that names Version
	// in the source at Version, in the same transaction: the tags From
	// holds for it, read with the source version locked, or Cache's
	// DistTags. A tag To holds already moves. The tags set are
	// HostedPromoteResult.DistTags.
	CopyDistTags bool
	// Cache, when not nil, makes From a proxy repository and the source
	// its cache: the version row and the files written are Cache's, each
	// file's bytes those of an artifact index entry of From. Expect and
	// ExpectVersion are then unused and must be empty, and Move is
	// invalid: a promotion removes nothing from a cache.
	Cache *CachedSource
}

// CachedSource is a version as a promotion copies it out of a proxy
// repository's cache (HostedPromotion.Cache): the hosted rows its caller
// built from the cached artifacts, and the artifact index entries they
// were built from.
//
// Invariants: Version passes HostedVersion's storable checks, with a
// non-zero CreatedAt and a CreatedBy; Files is not empty and has no path
// and no key twice; each file's Key passes ArtifactKey's invariants once
// its Repo is set, and its File HostedFile's once filled from the
// promotion, with a Digest that is the artifact's.
type CachedSource struct {
	// Version is the version row to write: its Metadata, Deprecated,
	// CreatedAt and CreatedBy count; Repo, Name and Version are set from
	// the promotion.
	Version HostedVersion
	// Files are the file rows to write, with the artifacts they copy.
	Files []CachedFile
	// DistTags are the tags CopyDistTags points at the version.
	DistTags []string
}

// CachedFile is one file of a CachedSource.
type CachedFile struct {
	// Key is the artifact index entry of the source the bytes were read
	// from; its Repo is set from the promotion. The store compares the
	// entry it holds, in the transaction and with the row locked, with
	// File's Digest and Size, and fails with ErrSourceChanged when they
	// differ or the entry is gone, so that what is copied is what was
	// judged.
	Key ArtifactKey
	// File is the row to write: Path, Digest, Size, ContentType, SHA1 and
	// SHA512 count. Repo, Name, Version, CreatedAt and CreatedBy are set
	// from the promotion and the version.
	File HostedFile
}

// HostedPromoteResult is what PromoteHosted did.
type HostedPromoteResult struct {
	// Promotion is the log row written.
	Promotion Promotion
	// Version is the version as To now holds it, and Files its files by
	// path: the source's rows, with their publish time and publisher.
	Version HostedVersion
	Files   []HostedFile
	// Superseded are the files of To's previous copy of the version that
	// the promotion removed (Redeploy), by path.
	Superseded []HostedFile
	// Removed are the files the move removed from From, by path.
	Removed []HostedFile
	// DistTags are the dist-tags the promotion pointed at the version in
	// To (CopyDistTags), in byte order.
	DistTags []string
}

// PromotionFilter selects promotions for ListPromotions. Zero fields do not
// filter.
type PromotionFilter struct {
	// Repo returns only promotions from or to this repository.
	Repo string
	// Name returns only promotions of this package.
	Name string
	// BeforeID returns only promotions with a smaller ID: the cursor of
	// the next page (newest first) is the last ID of the previous one.
	BeforeID int64
	// Readable, unless nil, returns only promotions whose source and
	// target are both in it (ADR 0063); empty, none.
	Readable []string
	// Limit caps the number returned. Zero or negative means
	// DefaultAuditLimit.
	Limit int
}

// Promotions stores promotions and their log.
type Promotions interface {
	// PromoteHosted copies p's version and its files from p.From into p.To
	// in one transaction, with the move's removal and the log row, and
	// returns what it wrote. The copies keep the source rows' metadata,
	// deprecation, publish time and publisher, so a version is as old in
	// To as it is in From. The source version is locked from the first
	// statement to the commit, so a concurrent publish, redeploy or delete
	// of it is ordered before or after the promotion, never inside.
	//
	// A missing source version is an error wrapping ErrNotFound; source
	// files that differ from p.Expect, ErrSourceChanged; a version or file
	// To holds without p.Redeploy, an *ExistsError.
	//
	// With p.Cache the source is a proxy repository's cache: the rows
	// written are p.Cache's, after each of its artifact index entries was
	// locked and found to hold the bytes its file names (ErrSourceChanged
	// otherwise, also for an entry that is gone). With p.CopyDistTags the
	// dist-tags naming the version in the source point at it in To when
	// the promotion commits.
	PromoteHosted(ctx context.Context, p HostedPromotion) (HostedPromoteResult, error)
	// PromoteHostedFile copies the file of no version at p.Path of p.From
	// to p.ToPath of p.To in one transaction, with the move's removal, the
	// claim of the target path and the log row. The copy keeps the source
	// row's publish time, publisher, content type, checksums and
	// properties. A target file with the same bytes is kept as it is
	// (Unchanged): a copy then writes nothing, a move removes the source.
	//
	// A missing source file is an error wrapping ErrNotFound; one that is
	// not p.Expect, ErrSourceChanged; other bytes at the target path
	// without p.Redeploy, an *ExistsError.
	PromoteHostedFile(ctx context.Context, p FilePromotion) (FilePromoteResult, error)
	// PromoteOCI copies p's manifests, blob links and tags from p.From
	// into p.To in one transaction, with the log row, and returns what it
	// wrote. The copies keep the source rows' creation time and creator; a
	// link or manifest p.To holds already is kept. Every manifest of p is
	// recorded as used in p.To at p.Time (an access row, as TouchAccess
	// writes), so retention's untagged_after counts from the promotion
	// and not from the source's push. The source rows are
	// locked from the first statement to the commit and compared with p:
	// a link or manifest p.From no longer holds (or a manifest with
	// another creation time or creator), or a tag that points elsewhere,
	// is an error wrapping ErrSourceChanged. The rows of p.To that
	// p.Judged names are compared with it in the same transaction, before
	// anything is written, and kept as they are to the commit: a
	// difference is an error wrapping ErrTargetChanged. A tag of p.To
	// pointing at another manifest without MoveTag is an
	// *OCITagExistsError.
	PromoteOCI(ctx context.Context, p OCIPromotion) (OCIPromoteResult, error)
	// ListPromotions returns the promotions matching f, newest (highest
	// ID) first; empty, not nil, when there are none.
	ListPromotions(ctx context.Context, f PromotionFilter) ([]Promotion, error)
}

// Normalize checks p's invariants, truncates its time as the stores keep
// it and sorts Expect by path. It returns an error wrapping ErrInvalid.
// Stores call it; callers need not.
func (p HostedPromotion) Normalize() (HostedPromotion, error) {
	switch {
	case p.From == "" || p.To == "" || p.Name == "" || p.Version == "" || p.Actor == "":
		return p, invalid("hosted promotion: from, to, name, version and actor are required")
	case p.From == p.To:
		return p, invalid("hosted promotion %s %q %q: source and target are the same repository", p.From, p.Name, p.Version)
	case p.Time.IsZero():
		return p, invalid("hosted promotion %s %q %q: time is required", p.From, p.Name, p.Version)
	}
	if err := checkStorable("hosted promotion", "from", p.From, "to", p.To, "name", p.Name,
		"version", p.Version, "actor", p.Actor); err != nil {
		return p, err
	}
	if p.Cache != nil {
		c, err := p.normalizeCache()
		if err != nil {
			return p, err
		}
		p.Cache = &c
	}
	expect := slices.Clone(p.Expect)
	slices.SortFunc(expect, func(a, b HostedFile) int { return cmp.Compare(a.Path, b.Path) })
	for i, f := range expect {
		if f.Path == "" || !storable(f.Path) {
			return p, invalid("hosted promotion %s %q %q: expected file path %q", p.From, p.Name, p.Version, f.Path)
		}
		if i > 0 && expect[i-1].Path == f.Path {
			return p, invalid("hosted promotion %s %q %q: expected file %q twice", p.From, p.Name, p.Version, f.Path)
		}
	}
	for _, c := range p.Forget {
		if err := validateVersioned(c); err != nil {
			return p, err
		}
	}
	p.Expect, p.Time = expect, toDB(p.Time)
	p.ExpectVersion.CreatedAt = toDB(p.ExpectVersion.CreatedAt)
	return p, nil
}

// normalizeCache checks p.Cache's invariants and returns it filled from p:
// the version and file rows as they are written into p.To (their Repo is
// p.To), the files by path, the artifact keys in p.From, the dist-tags in
// byte order without repeats.
func (p HostedPromotion) normalizeCache() (CachedSource, error) {
	what := fmt.Sprintf("hosted promotion %s %q %q from the cache", p.From, p.Name, p.Version)
	c := *p.Cache
	switch {
	case p.Move:
		return c, invalid("%s: a move removes nothing from a proxy's cache", what)
	case len(p.Expect) > 0 || p.ExpectVersion.Version != "" || p.ExpectVersion.Metadata != nil:
		return c, invalid("%s: Expect and ExpectVersion are for a hosted source", what)
	case len(c.Files) == 0:
		return c, invalid("%s: no file", what)
	}
	v := c.Version
	v.Repo, v.Name, v.Version, v.CreatedAt = p.To, p.Name, p.Version, toDB(v.CreatedAt)
	if v.Metadata == nil {
		v.Metadata = []byte("{}")
	}
	if v.CreatedAt.IsZero() || v.CreatedBy == "" {
		return c, invalid("%s: the version has no time or publisher", what)
	}
	if err := v.validate(); err != nil {
		return c, err
	}
	if err := checkStorable("hosted promotion", "publisher", v.CreatedBy); err != nil {
		return c, err
	}
	c.Version = v
	files := make([]CachedFile, len(c.Files))
	keys := map[string]bool{}
	for i, f := range c.Files {
		f.Key.Repo = p.From
		if err := f.Key.validate(); err != nil {
			return c, err
		}
		k := f.Key.Coordinates.String() + "\x00" + f.Key.Filename
		if keys[k] {
			return c, invalid("%s: artifact %s %q twice", what, f.Key.Coordinates, f.Key.Filename)
		}
		keys[k] = true
		f.File.Repo, f.File.Name, f.File.Version = p.To, p.Name, p.Version
		f.File.CreatedAt, f.File.CreatedBy, f.File.Pin = v.CreatedAt, v.CreatedBy, 0
		if err := f.File.validate(); err != nil {
			return c, err
		}
		files[i] = f
	}
	slices.SortFunc(files, func(a, b CachedFile) int { return cmp.Compare(a.File.Path, b.File.Path) })
	for i := 1; i < len(files); i++ {
		if files[i].File.Path == files[i-1].File.Path {
			return c, invalid("%s: file %q twice", what, files[i].File.Path)
		}
	}
	c.Files = files
	tags := slices.Clone(c.DistTags)
	slices.Sort(tags)
	tags = slices.Compact(tags)
	for _, t := range tags {
		if err := CheckHostedTag(p.To, p.Name, t, p.Version); err != nil {
			return c, err
		}
	}
	c.DistTags = tags
	return c, nil
}

// HostedFiles are the file rows c writes, by path.
func (c CachedSource) HostedFiles() []HostedFile {
	out := make([]HostedFile, len(c.Files))
	for i, f := range c.Files {
		out[i] = f.File
	}
	return out
}

// CachedMatches reports whether a, the artifact index entry the store
// holds for f's Key, is the one f was built from: the same bytes.
func (f CachedFile) CachedMatches(a Artifact) bool {
	return a.Digest == f.File.Digest && a.Size == f.File.Size
}

// Matches reports whether files, the source version's files by path, are
// the ones p expects: the same paths with the same digests and sizes.
func (p HostedPromotion) Matches(files []HostedFile) bool {
	return slices.EqualFunc(p.Expect, files, func(a, b HostedFile) bool {
		return a.Path == b.Path && a.Digest == b.Digest && a.Size == b.Size
	})
}

// MatchesVersion reports whether v, the locked source version row, is the
// one p expects (ExpectVersion): the same metadata bytes (by SHA-256),
// deprecation, publish time and publisher.
func (p HostedPromotion) MatchesVersion(v HostedVersion) bool {
	e := p.ExpectVersion
	return sha256.Sum256(e.Metadata) == sha256.Sum256(v.Metadata) && e.Deprecated == v.Deprecated &&
		e.CreatedAt.Equal(v.CreatedAt) && e.CreatedBy == v.CreatedBy
}

// Record returns the log row of p after it copied files, replacing
// what To held when replaced.
func (p HostedPromotion) Record(files []HostedFile, replaced bool) Promotion {
	pf := make([]PromotedFile, len(files))
	for i, f := range files {
		pf[i] = PromotedFile{Path: f.Path, Digest: f.Digest, Size: f.Size}
	}
	return Promotion{From: p.From, To: p.To, Name: p.Name, Version: p.Version, Move: p.Move, Replaced: replaced,
		Files: pf, Actor: p.Actor, Time: p.Time}
}

// errSourceChanged returns the ErrSourceChanged error of p.
func errSourceChanged(p HostedPromotion) error {
	return fmt.Errorf("meta: hosted promotion %s %q %q: %w", p.From, p.Name, p.Version, ErrSourceChanged)
}
