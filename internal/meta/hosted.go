package meta

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// Hosted repositories (M3) store what clients publish. The bytes are blobs,
// written with blob.Store.Put before the metadata (content-addressed, so a
// retried or lost publish leaves at most an unreferenced blob, which blob
// garbage collection, M5, reclaims). This store records which blob each
// file is, the versions files belong to, and npm's dist-tags. Deleting a
// repository's configuration leaves these rows: a repository created again
// under the same name serves them again.

// ErrExists is wrapped by the error from PutHosted when a version or file
// it would write already exists and the publish does not redeploy. It wraps
// ErrConflict.
var ErrExists = fmt.Errorf("%w: hosted content already exists", ErrConflict)

// ExistsError is the error, wrapping ErrExists, naming what already
// exists: a version (Path empty) or a file.
type ExistsError struct {
	Repo    string
	Name    string
	Version string
	Path    string
}

func (e *ExistsError) Error() string {
	if e.Path != "" {
		return fmt.Sprintf("hosted repository %s: file %q already exists", e.Repo, e.Path)
	}
	return fmt.Sprintf("hosted repository %s: %s version %s already exists", e.Repo, e.Name, e.Version)
}

// Unwrap makes the error match ErrExists (and so ErrConflict).
func (e *ExistsError) Unwrap() error { return ErrExists }

// HostedVersion is one published version of a package in a hosted
// repository.
//
// Invariants: Repo, Name, Version and CreatedBy are non-empty and storable;
// Metadata is a JSON object; Deprecated is storable; CreatedAt is non-zero.
type HostedVersion struct {
	Repo    string
	Name    string
	Version string
	// Metadata is the format's JSON object for the version (an npm version
	// manifest as published, a PyPI upload's core metadata). The store
	// does not interpret it. Read back, it is the same JSON value as
	// written, though key order and white space may differ.
	Metadata []byte
	// Deprecated is the npm deprecation message, or "" if the version is
	// not deprecated.
	Deprecated string
	// Properties are the version's custom properties, nil for none. See
	// HostedProperties for what a publish does to them.
	Properties Properties
	CreatedAt  time.Time
	CreatedBy  string
}

// HostedVersionSummary is a HostedVersion without what grows with the
// package: its metadata.
type HostedVersionSummary struct {
	Version, Deprecated string
	CreatedAt           time.Time
}

// HostedFile is one stored file of a hosted repository.
//
// Invariants: Repo, Path, Name and CreatedBy are non-empty and storable;
// Version and ContentType are storable; Digest is non-zero; Size is not
// negative; SHA1 has 20 bytes; SHA512 is nil or has 64 bytes; CreatedAt is
// non-zero.
type HostedFile struct {
	Repo string
	// Path is the file's repository-relative path, its key: npm
	// "<name>/-/<file>.tgz", PyPI "<name>/<version>/<file>", a generic
	// file's own path. Its syntax is the format handler's to check.
	Path string
	// Name is the package the file belongs to (a generic file: its path).
	Name string
	// Version is the version the file belongs to, or "" for none.
	Version string
	Digest  blob.Digest
	Size    int64
	// ContentType is served as the file's Content-Type.
	ContentType string
	// SHA1 and SHA512 are the file's other digests, which npm metadata
	// and checksum headers carry. SHA512 is optional.
	SHA1   []byte
	SHA512 []byte
	// Properties are the custom properties of a file of no version, nil
	// for none. A file of a version has none of its own.
	Properties Properties
	CreatedAt  time.Time
	CreatedBy  string
	// Pin is the writer's own pin of the blob (blob.Info.Pin, or
	// BlobGC.PinBlob's), which the store's blob guard checks (ADR 0038).
	// Zero claims an existing reference instead. It is not stored, and
	// reads leave it zero.
	Pin blob.PinID
}

// HostedPublish is one publish: a version, its files and dist-tags, written
// in one transaction, all or nothing.
//
// Invariants: Repo, Name and Actor are non-empty and storable; Time is
// non-zero; at least one of Version and Files is set; each file passes
// HostedFile's invariants once filled from the publish; no two files have
// the same Path; DistTags are set only with a Version and each names it.
type HostedPublish struct {
	Repo string
	Name string
	// Version, when not nil, is the version published. Its Repo, Name,
	// CreatedAt and CreatedBy are set from the publish.
	Version *HostedVersion
	// AddToVersion adds Files to Version when it exists already, keeping
	// the stored version as it is, rather than publishing it anew: PyPI
	// uploads each file of a release in a request of its own. Each file
	// is still checked against Redeploy.
	AddToVersion bool
	// Files are stored by Path. Each file's Repo, Name, CreatedAt and
	// CreatedBy are set from the publish, and its Version from Version
	// when that is set.
	Files []HostedFile
	// DistTags set npm dist-tags (tag to version) of the package; each must
	// name Version.Version.
	DistTags map[string]string
	// SameFile, when set with AddToVersion, reports whether existing, a
	// file of the version already stored at another path, is the same
	// file as published, one of Files: a format whose clients spell one
	// file several ways (PyPI's "ACME-1.0.tar.gz" and "acme-1.0.tar.gz",
	// or the one sdist of a release as .tar.gz or .zip) says so here. The
	// store asks it inside the transaction, with the version locked, so
	// that two publishes of the same file under different paths race like
	// two of the same path: without Redeploy such a file fails the publish
	// with an *ExistsError naming the existing path; with it, the existing
	// file is removed (HostedPutResult.Superseded).
	SameFile func(existing, published HostedFile) bool
	// CheckVersion, when set with AddToVersion, is asked of the version
	// Files are added to when it exists already, inside the transaction
	// and with the version locked: a format whose files must agree with
	// what is stored of their version (conda's two files of one build) is
	// told so of two uploads at once. Its error fails the publish, which
	// returns an error wrapping it.
	CheckVersion func(existing HostedVersion) error
	// Claim records Name as claimed by the repository (a HostedClaim)
	// in the same transaction, unless it is claimed already: npm, PyPI and
	// other publishes claim their package name (a generic file its path), which then stays claimed when
	// every version is unpublished, until an admin releases it.
	Claim bool
	// Redeploy replaces a version (unless AddToVersion) or file that
	// exists. Without it, one existing fails the whole publish with an
	// *ExistsError and nothing is written. Two publishes of the same new
	// version or file racing, from any replicas, have exactly one winner.
	Redeploy bool
	// ExactFiles makes Files the version's whole file set: a publish that
	// replaces Version (Redeploy) also removes the version's files stored
	// at paths not in Files (HostedPutResult.Removed), in the same
	// transaction and before it writes its own, so the bytes they held
	// are free to the quota check. Needs Version, without AddToVersion.
	// A replicated version is written this way (ADR 0045, amendment of
	// 2026-12-19): the source's record lists every file the version
	// holds there, so a file it does not list is one the source deleted.
	ExactFiles bool
	// Actor is who published: a token name or session subject.
	Actor string
	Time  time.Time
	// KeepFileTimes keeps each file's own CreatedAt and CreatedBy, which
	// must then be set, instead of setting them from the publish: a bundle
	// import writes a version whose files were uploaded at other times
	// than the version (ADR 0039).
	KeepFileTimes bool
	// KeepNewerFileTimes dates a file that replaces one stored at the
	// same path no earlier than the file it replaces: it keeps the
	// replaced file's CreatedAt when that is later than its own. The
	// store compares inside the transaction, with the file's row locked,
	// so whatever order writers commit in, the path's time never goes
	// back. A hosted rpm repository's uploaded documents are written
	// this way (ADR 0050): their times date the signed repomd.xml, which
	// clients refuse when it is older than the one they hold.
	KeepNewerFileTimes bool
	// Forget are the coordinates whose cached policy decisions, under
	// every rule set, are deleted in the same transaction when the
	// publish creates a version or replaces a version or file
	// (Redeploy): a verdict reached on the old bytes must not answer for
	// the new, and one cached before the version existed was reached on
	// a copy since deleted (retention, an admin, an unpublish). Each has
	// a version.
	Forget []coord.Coordinates
	// ForgetAdded drops them also when the publish only adds a file to a
	// version that exists: one the version's other files are judged by (a
	// Maven POM, for its licence).
	ForgetAdded bool
	// MaxBytes, when positive, is the repository's quota (ADR 0044): the
	// publish fails with a *QuotaError, writing nothing, if it would take
	// the repository's usage over it. A publish that adds no bytes is
	// never refused.
	MaxBytes int64
	// NamespaceMaxBytes, when not empty, is the repository's limit per
	// namespace (quota.namespaces; ADR 0044, amendment), enforced like
	// MaxBytes on the namespace the write's name is in
	// (HostedNamespace, OCINamespace). It is not stored.
	NamespaceMaxBytes map[string]int64
}

// HostedPutResult is what PutHosted did besides writing the publish.
type HostedPutResult struct {
	// Replaced reports whether it replaced a version or file that existed
	// (Redeploy).
	Replaced bool
	// Superseded are the files at other paths it removed because SameFile
	// matched them (Redeploy), by path.
	Superseded []HostedFile
	// Removed are the files of the version it removed because Files did
	// not list them (ExactFiles), by path.
	Removed []HostedFile
}

// HostedClaim records that a hosted repository has published a package
// name. A claim outlives the package's versions and files: unpublishing or
// deleting them leaves it, and only DeleteHostedClaim (an admin's explicit
// release) removes it. A group repository treats a claimed name as an
// internal one even when the hosted member holds nothing under it any
// more, so that the public package of that name never takes its place
// (ADR 0019).
//
// Invariants: Repo, Name and ClaimedBy are non-empty and storable;
// ClaimedAt is non-zero.
type HostedClaim struct {
	Repo      string
	Name      string
	ClaimedAt time.Time
	// ClaimedBy is the actor of the publish that first claimed the name.
	ClaimedBy string
}

// ErrClaimInUse is wrapped by the error from DeleteHostedClaim when the
// package still has versions or files, or the oci image manifests, blob
// links or upload sessions: a name is released only once nothing is
// published under it. It wraps ErrConflict.
var ErrClaimInUse = fmt.Errorf("%w: the name still has versions, files, manifests, blobs or upload sessions", ErrConflict)

// HostedNameFilter selects package names for ListHostedNames. Zero fields
// do not filter, except Repo, which is required.
type HostedNameFilter struct {
	Repo string
	// Prefix returns only names starting with it, byte for byte.
	Prefix string
	// After returns only names that sort after it byte for byte: the
	// cursor of the next page is the last name of the previous one.
	After string
	// Limit caps the number of names returned. Zero or negative means
	// DefaultPackageLimit.
	Limit int
}

// HostedFileFilter selects files for ListHostedFiles. Zero fields do not
// filter, except Repo, which is required.
type HostedFileFilter struct {
	Repo string
	// Name returns only the files of this package.
	Name string
	// Version, with Name, returns only the files of this version of it.
	Version string
	// Prefix returns only paths starting with it, byte for byte (a generic
	// directory listing passes "<dir>/").
	Prefix string
	// After returns only paths that sort after it byte for byte.
	After string
	// Limit caps the number of files returned. Zero or negative means
	// DefaultArtifactLimit.
	Limit int
}

// Hosted stores hosted repositories' versions, files and npm dist-tags.
// Reads of a value that is not storable find nothing (ErrNotFound or an
// empty result), as for the other read methods.
type Hosted interface {
	// PutHosted writes p in one transaction. It reports whether it
	// replaced a version or file that existed, and the files SameFile
	// superseded (Redeploy). A version or file that exists without
	// Redeploy fails with an *ExistsError and writes nothing.
	//
	// A publish with a Version holds that version's row locked from its
	// first statement to its commit, as DeleteHostedFile and
	// DeleteHostedVersion do, so adding a file to a version and removing
	// the version's last file are ordered: never a file left without its
	// version.
	PutHosted(ctx context.Context, p HostedPublish) (HostedPutResult, error)
	// GetHostedVersion returns the version, or an error wrapping
	// ErrNotFound.
	GetHostedVersion(ctx context.Context, repo, name, version string) (HostedVersion, error)
	// ListHostedVersions returns every version of the package, oldest
	// CreatedAt first and then by version in byte order. A package with
	// none returns an empty slice and no error.
	ListHostedVersions(ctx context.Context, repo, name string) ([]HostedVersion, error)
	// ListHostedVersionSummaries is ListHostedVersions without the
	// versions' metadata, for a caller that picks among the versions of a
	// package with thousands of them.
	ListHostedVersionSummaries(ctx context.Context, repo, name string) ([]HostedVersionSummary, error)
	// ListHostedVersionSummariesOf is ListHostedVersionSummaries of several
	// packages in one query, by name. A package without versions is not in
	// the map.
	ListHostedVersionSummariesOf(ctx context.Context, repo string, names []string) (map[string][]HostedVersionSummary, error)
	// ListHostedNames returns the distinct names of the packages with a
	// version or a file in f.Repo, in byte order (keyset pagination on
	// f.After).
	ListHostedNames(ctx context.Context, f HostedNameFilter) ([]string, error)
	// GetHostedFile returns the file at path, or an error wrapping
	// ErrNotFound.
	GetHostedFile(ctx context.Context, repo, path string) (HostedFile, error)
	// ListHostedFiles returns the files matching f by path in byte order.
	ListHostedFiles(ctx context.Context, f HostedFileFilter) ([]HostedFile, error)
	// GetHostedDistTags returns the package's dist-tags, tag to version;
	// a package with none returns an empty map and no error.
	GetHostedDistTags(ctx context.Context, repo, name string) (map[string]string, error)
	// SetHostedDistTag points tag at version, which must exist (an error
	// wrapping ErrNotFound otherwise).
	SetHostedDistTag(ctx context.Context, repo, name, tag, version string) error
	// DeleteHostedDistTag removes the tag; a missing one is an error
	// wrapping ErrNotFound.
	DeleteHostedDistTag(ctx context.Context, repo, name, tag string) error
	// SetHostedDeprecated sets the version's deprecation message ("" to
	// undeprecate). A missing version is an error wrapping ErrNotFound.
	SetHostedDeprecated(ctx context.Context, repo, name, version, message string) error
	// DeleteHostedVersion removes the version, its files and the dist-tags
	// naming it in one transaction, and returns the files removed (by
	// path). A missing version is an error wrapping ErrNotFound.
	DeleteHostedVersion(ctx context.Context, repo, name, version string) ([]HostedFile, error)
	// DeleteHostedFile removes the file at path and returns it. When it
	// was the last file of its version, the version and the dist-tags
	// naming it go too, in the same transaction, so a version never
	// outlives its files through a deletion; a version with other files,
	// including one a concurrent PutHosted is adding, is kept. A missing
	// file is an error wrapping ErrNotFound.
	DeleteHostedFile(ctx context.Context, repo, path string) (HostedFile, error)
	// DeleteHostedPackage removes every version, file and dist-tag of the
	// package in one transaction and returns the files removed (by path).
	// A package with neither versions nor files is an error wrapping
	// ErrNotFound.
	DeleteHostedPackage(ctx context.Context, repo, name string) ([]HostedFile, error)
	// HostedRevision returns the repository's revision marker: the time of
	// the last change to its files, zero for a repository none was ever
	// written to. Every write that adds, replaces or removes a file (a
	// publish, a deletion, retention's included, a promotion into or out of
	// the repository, a bundle import or replication) advances it in its
	// own transaction to the latest of what it held, the store's clock and
	// the newest time a written file carries. It is therefore never earlier
	// than a file of the repository and never goes back, in commit order.
	// The indexes generated for hosted apt and rpm repositories are dated
	// by it (ADR 0048, ADR 0050).
	HostedRevision(ctx context.Context, repo string) (time.Time, error)
	// GetHostedClaim returns the claim of name in repo, or an error
	// wrapping ErrNotFound.
	GetHostedClaim(ctx context.Context, repo, name string) (HostedClaim, error)
	// ListHostedClaims returns the claims of f.Repo by name in byte order
	// (f.Prefix, keyset pagination on f.After, f.Limit).
	ListHostedClaims(ctx context.Context, f HostedNameFilter) ([]HostedClaim, error)
	// ListHostedClaimsIn returns every claim of the repositories in repos,
	// by name and then repository in byte order, unpaged: the
	// dependency-confusion rule (ADR 0032) holds the set in memory. It is
	// one query on the claims' primary key. A repository that is not
	// storable claims nothing; no repositories, nothing.
	ListHostedClaimsIn(ctx context.Context, repos []string) ([]HostedClaim, error)
	// DeleteHostedClaim releases the claim of name in repo and returns it.
	// A missing claim is an error wrapping ErrNotFound; a package that
	// still has versions or files, or an oci image name that still has a
	// manifest, a blob link or an upload session (expired ones count until
	// they are swept), an error wrapping ErrClaimInUse. It is
	// ordered with a concurrent PutHosted claiming the name: either the
	// publish claims it again after the release, or the release sees the
	// published version and fails.
	DeleteHostedClaim(ctx context.Context, repo, name string) (HostedClaim, error)
}

// Normalize fills p's version and files from the publish (Repo, Name,
// Version, CreatedAt, CreatedBy; Metadata "{}" when nil), sorts the files by
// path and checks the invariants, so that every store writes the same
// thing. It returns an error wrapping ErrInvalid. Stores call it; callers
// need not.
func (p HostedPublish) Normalize() (HostedPublish, error) {
	switch {
	case p.Repo == "" || p.Name == "" || p.Actor == "":
		return p, invalid("hosted publish: repo, name and actor are required")
	case p.Time.IsZero():
		return p, invalid("hosted publish %s %q: time is required", p.Repo, p.Name)
	case p.Version == nil && len(p.Files) == 0:
		return p, invalid("hosted publish %s %q: nothing to publish", p.Repo, p.Name)
	case p.Version == nil && (p.AddToVersion || len(p.DistTags) > 0):
		return p, invalid("hosted publish %s %q: dist-tags and adding to a version need a version", p.Repo, p.Name)
	case p.SameFile != nil && !p.AddToVersion:
		return p, invalid("hosted publish %s %q: SameFile needs AddToVersion", p.Repo, p.Name)
	case p.CheckVersion != nil && !p.AddToVersion:
		return p, invalid("hosted publish %s %q: CheckVersion needs AddToVersion", p.Repo, p.Name)
	case p.ExactFiles && (p.Version == nil || p.AddToVersion):
		return p, invalid("hosted publish %s %q: ExactFiles needs a version and no AddToVersion", p.Repo, p.Name)
	}
	for _, c := range p.Forget {
		if err := validateVersioned(c); err != nil {
			return p, err
		}
	}
	if err := checkStorable("hosted publish", "repo", p.Repo, "name", p.Name, "actor", p.Actor); err != nil {
		return p, err
	}
	at := toDB(p.Time)
	version := ""
	if p.Version != nil {
		v := *p.Version
		v.Repo, v.Name, v.CreatedAt, v.CreatedBy = p.Repo, p.Name, at, p.Actor
		if v.Metadata == nil {
			v.Metadata = []byte("{}")
		}
		if err := v.validate(); err != nil {
			return p, err
		}
		p.Version, version = &v, v.Version
	}
	files := make([]HostedFile, len(p.Files))
	for i, f := range p.Files {
		f.Repo, f.Name = p.Repo, p.Name
		if !p.KeepFileTimes {
			f.CreatedAt, f.CreatedBy = at, p.Actor
		}
		f.CreatedAt = toDB(f.CreatedAt)
		if f.CreatedAt.IsZero() || f.CreatedBy == "" {
			return p, invalid("hosted publish %s %q: file %q has no time or actor of its own", p.Repo, p.Name, f.Path)
		}
		if err := checkStorable("hosted publish", "file actor", f.CreatedBy); err != nil {
			return p, err
		}
		if p.Version != nil {
			f.Version = version
		}
		if err := f.validate(); err != nil {
			return p, err
		}
		files[i] = f
	}
	// Sorted, so concurrent publishes lock rows in one order.
	slices.SortFunc(files, func(a, b HostedFile) int { return cmp.Compare(a.Path, b.Path) })
	for i := 1; i < len(files); i++ {
		if files[i].Path == files[i-1].Path {
			return p, invalid("hosted publish %s %q: file %q twice", p.Repo, p.Name, files[i].Path)
		}
	}
	p.Files = files
	for tag, v := range p.DistTags {
		switch {
		case tag == "":
			return p, invalid("hosted publish %s %q: empty dist-tag", p.Repo, p.Name)
		case v != version:
			return p, invalid("hosted publish %s %q: dist-tag %q names %q, not the version published", p.Repo, p.Name, tag, v)
		}
		if err := checkStorable("hosted publish", "dist-tag", tag); err != nil {
			return p, err
		}
	}
	p.Time = at
	return p, nil
}

// ForgetMoved returns p.Forget and, when it names any, the coordinates of
// the other versions the replaced files (as they were before the publish)
// belonged to, in p.Forget's ecosystem: a redeploy that moves a file to
// another version (an apt or rpm package rebuilt as a new version at the
// same path, a superseded rpm) drops the verdicts reached on the old
// version's bytes too, not only the new version's.
func (p HostedPublish) ForgetMoved(replaced []HostedFile) []coord.Coordinates {
	if len(p.Forget) == 0 {
		return nil
	}
	out := slices.Clone(p.Forget)
	eco := p.Forget[0].Ecosystem
	for _, f := range replaced {
		if f.Version == "" {
			continue
		}
		c := coord.Coordinates{Ecosystem: eco, Name: f.Name, Version: f.Version}
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

// CarriedProperties returns the properties f, one of the publish's files,
// has once it replaces old: the publish's own; else old's when the bytes
// are the same, as an upload that is only repeated changes nothing.
func (f HostedFile) CarriedProperties(old HostedFile) Properties {
	if f.Properties == nil && f.Version == "" && old.Version == "" && old.Digest == f.Digest {
		return old.Properties
	}
	return f.Properties
}

// Unlisted returns the files of existing, files of p's version, stored at
// paths p.Files does not hold, by path: what an ExactFiles publish
// removes. A store calls it with the version locked.
func (p HostedPublish) Unlisted(existing []HostedFile) []HostedFile {
	if !p.ExactFiles {
		return nil
	}
	var out []HostedFile
	for _, e := range existing {
		if !slices.ContainsFunc(p.Files, func(f HostedFile) bool { return f.Path == e.Path }) {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b HostedFile) int { return cmp.Compare(a.Path, b.Path) })
	return out
}

// Supersedes returns the files of existing, files of p's version, that
// p.SameFile matches with one of p.Files at another path, by path. A
// store calls it with the version locked; see SameFile.
func (p HostedPublish) Supersedes(existing []HostedFile) []HostedFile {
	if p.SameFile == nil {
		return nil
	}
	var out []HostedFile
	for _, e := range existing {
		for _, f := range p.Files {
			if e.Path != f.Path && p.SameFile(e, f) {
				out = append(out, e)
				break
			}
		}
	}
	slices.SortFunc(out, func(a, b HostedFile) int { return cmp.Compare(a.Path, b.Path) })
	return out
}

func (v HostedVersion) validate() error {
	switch {
	case v.Version == "":
		return invalid("hosted version %s %q: version is required", v.Repo, v.Name)
	case !jsonObject(v.Metadata):
		return invalid("hosted version %s %q %q: metadata is not a JSON object", v.Repo, v.Name, v.Version)
	case !jsonbStorable(v.Metadata):
		return invalid("hosted version %s %q %q: metadata escapes NUL or an unpaired UTF-16 surrogate", v.Repo, v.Name, v.Version)
	}
	if err := v.Properties.Validate(); err != nil {
		return err
	}
	return checkStorable("hosted version", "version", v.Version, "deprecated", v.Deprecated)
}

func (f HostedFile) validate() error {
	switch {
	case f.Path == "":
		return invalid("hosted file %s %q: path is required", f.Repo, f.Name)
	case f.Digest.IsZero():
		return invalid("hosted file %s %q: digest is required", f.Repo, f.Path)
	case f.Size < 0:
		return invalid("hosted file %s %q: negative size %d", f.Repo, f.Path, f.Size)
	case len(f.SHA1) != 20:
		return invalid("hosted file %s %q: SHA-1 must have 20 bytes, has %d", f.Repo, f.Path, len(f.SHA1))
	case f.SHA512 != nil && len(f.SHA512) != 64:
		return invalid("hosted file %s %q: SHA-512 must have 64 bytes, has %d", f.Repo, f.Path, len(f.SHA512))
	case f.Version != "" && len(f.Properties) > 0:
		return invalid("hosted file %s %q: a file of a version has no properties of its own", f.Repo, f.Path)
	}
	if err := f.Properties.Validate(); err != nil {
		return err
	}
	return checkStorable("hosted file", "path", f.Path, "version", f.Version, "content type", f.ContentType)
}

// CheckHostedTag returns an error wrapping ErrInvalid unless repo, name and
// tag are non-empty and storable and version (when not "") is storable: the
// arguments of SetHostedDistTag and DeleteHostedDistTag.
func CheckHostedTag(repo, name, tag, version string) error {
	if repo == "" || name == "" || tag == "" {
		return invalid("hosted dist-tag: repo, name and tag are required")
	}
	return checkStorable("hosted dist-tag", "repo", repo, "name", name, "tag", tag, "version", version)
}

// errHostedNotFound returns the ErrNotFound error for a hosted read or
// delete of what.
func errHostedNotFound(format string, args ...any) error {
	return fmt.Errorf("meta: %s: %w", fmt.Sprintf(format, args...), ErrNotFound)
}

// jsonbStorable reports whether b, valid JSON, is one Postgres jsonb
// accepts: jsonb, like text, cannot hold U+0000, and refuses a \u escape
// of a UTF-16 surrogate that is not a high one followed by a low one
// (encoding/json would decode either to U+FFFD and pass). Every store
// refuses what this refuses, so memory and Postgres agree.
func jsonbStorable(b []byte) bool {
	hex4 := func(i int) (rune, bool) {
		if i+4 > len(b) {
			return 0, false
		}
		var r rune
		for _, c := range b[i : i+4] {
			switch {
			case c >= '0' && c <= '9':
				r = r<<4 | rune(c-'0')
			case c >= 'a' && c <= 'f':
				r = r<<4 | rune(c-'a'+10)
			case c >= 'A' && c <= 'F':
				r = r<<4 | rune(c-'A'+10)
			default:
				return 0, false
			}
		}
		return r, true
	}
	inString := false
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case c == '"':
			inString = !inString
		case c == '\\' && inString:
			i++
			if i >= len(b) || b[i] != 'u' {
				continue
			}
			r, ok := hex4(i + 1)
			i += 4
			switch {
			case !ok || r == 0 || r >= 0xdc00 && r <= 0xdfff:
				return false
			case r >= 0xd800 && r <= 0xdbff:
				// A high surrogate must be followed by a low one.
				if i+2 >= len(b) || b[i+1] != '\\' || b[i+2] != 'u' {
					return false
				}
				lo, ok := hex4(i + 3)
				if !ok || lo < 0xdc00 || lo > 0xdfff {
					return false
				}
				i += 6
			}
		}
	}
	return true
}
