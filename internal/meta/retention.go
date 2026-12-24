package meta

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
)

// Retention (ADR 0040) deletes old content by rule. It removes metadata
// rows only, in one transaction per unit, and leaves the blobs to garbage
// collection (ADR 0038): removing a reference can only make a blob
// collectable, so none of these writes runs the blob guard. Each delete
// is conditional: under the unit's row lock it re-checks every condition
// the plan used (the Recheck methods below, which both stores share) and
// keeps the unit, with an *RetentionKeptError, when one no longer holds.

// LockRetention serialises retention runs across replicas.
const LockRetention = "retention"

// RetentionRunningGrace is how much older than the history cutoff a run
// recorded as running must be before PurgeRetentionHistory removes it.
const RetentionRunningGrace = 30 * 24 * time.Hour

// LockEviction serialises eviction runs (a proxy's cache.evict_interval,
// ADR 0044) across replicas. It is not LockRetention: an eviction run and
// a retention run may overlap, and the conditional deletes keep that safe.
const LockEviction = "cache-evict"

// Audit actions of retention. ActionRetentionDelete records a deleted
// unit (or, for a proxy whose block audits per package, the units of one
// package), ActionRetentionUntag a removed OCI tag, ActionRetentionRun a
// run.
const (
	ActionRetentionDelete = "retention_delete"
	ActionRetentionUntag  = "retention_untag"
	ActionRetentionRun    = "retention_run"
)

// AuditEcosystemRetention is the Coordinates.Ecosystem of run events,
// which concern no package.
const AuditEcosystemRetention = "retention"

// Retention run modes, as retention_runs records them.
const (
	RetentionModeDryRun = "dry-run"
	RetentionModeDelete = "delete"
)

// Retention run states.
const (
	RetentionRunning = "running"
	RetentionDone    = "done"
	RetentionFailed  = "failed"
)

// Unit kinds, as retention_items records them.
const (
	// RetentionKindVersion is a hosted npm or PyPI version.
	RetentionKindVersion = "version"
	// RetentionKindFile is a hosted generic file.
	RetentionKindFile = "file"
	// RetentionKindCached is a proxy's cached version.
	RetentionKindCached = "cached"
	// RetentionKindTag, RetentionKindManifest and RetentionKindBlobLink
	// are hosted OCI tags, manifests and blob links.
	RetentionKindTag      = "tag"
	RetentionKindManifest = "manifest"
	RetentionKindBlobLink = "blob_link"
	// RetentionKindSnapshotBuild is one timestamped build of a hosted
	// Maven SNAPSHOT version (ADR 0049): its Version is the build's
	// version, "1.0-20261127.120000-3".
	RetentionKindSnapshotBuild = "snapshot_build"
)

// Item actions, as retention_items records them.
const (
	// RetentionDeleted is a unit a run deleted.
	RetentionDeleted = "deleted"
	// RetentionWouldDelete is a unit a dry run would delete.
	RetentionWouldDelete = "would_delete"
	// RetentionProtected is a unit the criteria alone would delete and a
	// protection kept.
	RetentionProtected = "protected"
	// RetentionKeptOnRecheck is a unit the plan nominated and the
	// conditional delete kept.
	RetentionKeptOnRecheck = "kept"
)

// Reasons a conditional delete keeps a unit (RetentionKeptError.Reason).
// Each is also a label of stowhouse_retention_kept_on_recheck_total.
const (
	KeptChanged    = "changed"
	KeptTagged     = "tagged"
	KeptPromoted   = "promoted"
	KeptYoung      = "young"
	KeptUsed       = "used"
	KeptRank       = "rank"
	KeptReferenced = "referenced"
	KeptLatest     = "latest"
	KeptImmutable  = "immutable"
	KeptBuild      = "build"
)

// ErrRetentionKept is wrapped by the error of a conditional delete whose
// re-check kept the unit.
var ErrRetentionKept = errors.New("retention: unit kept on recheck")

// RetentionKeptError is the error, wrapping ErrRetentionKept, naming why a
// conditional delete kept its unit: one of the Kept constants.
type RetentionKeptError struct {
	Reason string
}

func (e *RetentionKeptError) Error() string { return "retention: unit kept on recheck: " + e.Reason }

// Unwrap makes the error match ErrRetentionKept.
func (e *RetentionKeptError) Unwrap() error { return ErrRetentionKept }

func kept(reason string) error { return &RetentionKeptError{Reason: reason} }

// AccessTouch is one use: unit (Repo, Name, Version) was served at
// At. Version is a version, "" for a generic file (whose Name is its
// path), or "sha256:<hex>" for an OCI manifest.
type AccessTouch struct {
	Repo, Name, Version string
	At                  time.Time
	// Downloads is how many downloads to add to the unit's count (ADR
	// 0081), the last of them at DownloadedAt. 0, with a zero DownloadedAt,
	// is a use that is no download. Only TouchAccess reads them.
	Downloads    int64
	DownloadedAt time.Time
}

// RetentionFile is one file a unit holds: a hosted file or a cached
// artifact (Path is then its file name).
type RetentionFile struct {
	Path   string
	Digest blob.Digest
	Size   int64
}

// RetentionVersion is one hosted npm or PyPI version as a plan sees it.
type RetentionVersion struct {
	Name, Version string
	// CreatedAt is the version's publish time (a promoted copy keeps its
	// source's), and PromotedAt the last promotion of it into this
	// repository, zero for none.
	CreatedAt  time.Time
	PromotedAt time.Time
	// LastAccessed is the access row's time, zero for none.
	LastAccessed time.Time
	// ImportedAt is when a bundle import last wrote the unit (the access
	// row's imported_at), zero for none: its age counts from then when
	// later than its own time, so imported content is never younger than
	// min_age the moment it arrives (ADR 0039).
	ImportedAt time.Time
	// DistTags are the dist-tags naming the version, sorted.
	DistTags []string
	// Files are its files, by path.
	Files []RetentionFile
}

// RetentionHostedFile is one hosted file of no version (generic) as a plan
// sees it.
type RetentionHostedFile struct {
	RetentionFile
	CreatedAt time.Time
	// PromotedAt is the last promotion of a file to its path (ADR 0119),
	// zero for none. Its age counts from then when later: a promotion keeps
	// the publish time, and must not hand the target a file to delete.
	PromotedAt   time.Time
	LastAccessed time.Time
	// ImportedAt is when a bundle import last wrote the unit (the access
	// row's imported_at), zero for none: its age counts from then when
	// later than its own time, so imported content is never younger than
	// min_age the moment it arrives (ADR 0039).
	ImportedAt time.Time
}

// RetentionCached is one cached version of a proxy as a plan sees it: the
// artifacts of one (Ecosystem, Name, Version).
type RetentionCached struct {
	Ecosystem, Name, Version string
	// CreatedAt is the newest CreatedAt of its artifacts: a version a file
	// of which was cached recently is as young as that file.
	CreatedAt    time.Time
	LastAccessed time.Time
	// ImportedAt is when a bundle import last wrote the unit (the access
	// row's imported_at), zero for none: its age counts from then when
	// later than its own time, so imported content is never younger than
	// min_age the moment it arrives (ADR 0039).
	ImportedAt time.Time
	// Files are its artifacts, by file name.
	Files []RetentionFile
}

// RetentionOCITag is one tag of an image.
type RetentionOCITag struct {
	Tag    string
	Digest blob.Digest
	// UpdatedAt is when the tag was last pushed (oci_tags.updated_at).
	UpdatedAt time.Time
}

// RetentionOCIManifest is one manifest of an image with what it refers to.
type RetentionOCIManifest struct {
	Digest       blob.Digest
	Subject      blob.Digest
	Size         int64
	CreatedAt    time.Time
	LastAccessed time.Time
	// Children are the manifests an index references, Blobs the blobs it
	// references, each sorted.
	Children []blob.Digest
	Blobs    []blob.Digest
}

// RetentionOCILink is one blob link of an image.
type RetentionOCILink struct {
	Digest    blob.Digest
	CreatedAt time.Time
}

// RetentionOCIImage is everything one image name of a hosted oci
// repository holds, each list sorted (tags by tag, the rest by digest).
type RetentionOCIImage struct {
	Tags      []RetentionOCITag
	Manifests []RetentionOCIManifest
	Links     []RetentionOCILink
}

// OCIDigestVersion is the access and item Version of an OCI manifest.
func OCIDigestVersion(d blob.Digest) string { return d.String() }

// fallbackTagRE matches cosign's fallback tags: "sha256-<64 hex>" and an
// optional ".<suffix>" (".sig", ".att", ".sbom").
var fallbackTagRE = regexp.MustCompile(fallbackTagPattern)

// fallbackTagPattern is fallbackTagRE's expression, which Postgres reads
// the same way (SBOMCoverage).
const fallbackTagPattern = `^sha256-[0-9a-f]{64}(\.[A-Za-z0-9_-]+)?$`

// IsFallbackTag reports whether tag is a cosign fallback tag, which
// retention does not count and which follows its subject (ADR 0040,
// section 2).
func IsFallbackTag(tag string) bool { return fallbackTagRE.MatchString(tag) }

// FallbackTagSubject returns the manifest a cosign fallback tag points at
// as its subject: "sha256-<hex>.sig" names a signature of sha256:<hex>.
// Cosign's tag scheme stores such signatures and attestations with no
// subject field, so the tag is the only link; retention treats the tagged
// manifest as a referrer of that digest.
func FallbackTagSubject(tag string) (blob.Digest, bool) {
	if !IsFallbackTag(tag) {
		return blob.Digest{}, false
	}
	hex, _, _ := strings.Cut(strings.TrimPrefix(tag, "sha256-"), ".")
	d, err := blob.ParseDigest("sha256:" + hex)
	return d, err == nil
}

// OCISubjects returns the manifests a manifest with subject and tags is a
// referrer of: its subject field, if set, and the digests its cosign
// fallback tags point at.
func OCISubjects(subject blob.Digest, tags []string) []blob.Digest {
	var out []blob.Digest
	if !subject.IsZero() {
		out = append(out, subject)
	}
	for _, t := range tags {
		if d, ok := FallbackTagSubject(t); ok {
			out = append(out, d)
		}
	}
	return out
}

// MaxOCISubjectDepth bounds how many referrer hops a subject check
// follows (a signature of an attestation of an image is two). A longer
// chain is treated as live, so the bound can only keep a manifest.
const MaxOCISubjectDepth = 8

// LastUse is a unit's last use: the newest of its last access, its age
// and the start of access tracking (ADR 0040, section 1).
func LastUse(accessed, age, trackingSince time.Time) time.Time {
	t := age
	if accessed.After(t) {
		t = accessed
	}
	if trackingSince.After(t) {
		t = trackingSince
	}
	return t
}

// Newer reports whether a unit at time at with key k ranks newer than one
// at bt with key bk: later first, and between equal times the larger key
// (ADR 0040, section 1).
func Newer(at time.Time, k string, bt time.Time, bk string) bool {
	if c := at.Compare(bt); c != 0 {
		return c > 0
	}
	return k > bk
}

// countNewer counts the entries of others newer than (at, k).
func countNewer[T any](others []T, at time.Time, k string, of func(T) (time.Time, string)) int {
	n := 0
	for _, o := range others {
		if ot, ok := of(o); ok != k && Newer(ot, ok, at, k) {
			n++
		}
	}
	return n
}

// HostedVersionCond is a conditional delete of one hosted version
// (DeleteHostedVersionIf).
//
// Invariants: Repo, Name and Version are non-empty; KeepNewer is at least
// 1; AgeBefore is non-zero.
type HostedVersionCond struct {
	Repo, Name, Version string
	// CreatedAt is the version row the plan judged; another means it was
	// published again.
	CreatedAt time.Time
	// AgeBefore: the version's age (its publish time, or its last
	// promotion in when later) must be before it.
	AgeBefore time.Time
	// UnusedBefore, when non-zero: its last use must be before it.
	UnusedBefore time.Time
	// KeepNewer: at least this many versions of the package must rank
	// newer, by publish time unless NewerThan is set, of those Counts
	// counts.
	KeepNewer int
	// NewerThan, when set, is the ranking KeepNewer counts by instead of
	// publish time (retention order: version): it reports whether a ranks
	// newer than b.
	NewerThan func(a, b VersionTime) bool
	// Counts, when set, reports whether a version is one the block judges
	// (retention release_type and versions): KeepNewer counts only those,
	// and a Version it does not count is kept.
	Counts func(version string) bool
	// ProtectTag reports whether a dist-tag protects the version it names;
	// nil protects with every tag.
	ProtectTag func(tag string) bool
	// ProtectPromoted keeps a version promoted into the repository.
	ProtectPromoted bool
	// RequireLatestTag keeps the version unless the package has a
	// "latest" dist-tag: without one, npm computes "latest", which the
	// plan protected only against the tags it saw.
	RequireLatestTag bool
	// ComputedLatest, when set, is npm's computation of "latest" from a
	// package's versions: without a "latest" dist-tag at apply time, the
	// version it picks then is kept, even if the plan saw another one.
	ComputedLatest func(versions []string) string
	// KeepBuilds, when positive, keeps it while one of the last KeepBuilds
	// builds of a build name recorded it (protect.builds).
	KeepBuilds int
}

// HostedVersionState is what a store reads, with the version locked, to
// re-check a HostedVersionCond.
type HostedVersionState struct {
	CreatedAt time.Time
	// LastPromotion is the newest promotion of the version into the
	// repository, zero for none.
	LastPromotion time.Time
	LastAccessed  time.Time
	TrackingSince time.Time
	// ImportedAt is the access row's imported_at (RetentionVersion).
	ImportedAt time.Time
	// Tags are the package's dist-tags, tag to version.
	Tags map[string]string
	// Versions are every version of the package with its publish time.
	Versions []VersionTime
	// InBuild is whether a build the condition's KeepBuilds counts recorded
	// it.
	InBuild bool
}

// VersionTime is a version and its publish time.
type VersionTime struct {
	Version   string
	CreatedAt time.Time
}

func (c HostedVersionCond) validate() error {
	if c.Repo == "" || c.Name == "" || c.Version == "" || c.KeepNewer < 1 || c.AgeBefore.IsZero() {
		return invalid("retention: hosted version condition %s %q %q needs repo, name, version, keep_newer >= 1 and age_before", c.Repo, c.Name, c.Version)
	}
	return nil
}

// Recheck returns "" when st still satisfies c, otherwise the Kept reason.
func (c HostedVersionCond) Recheck(st HostedVersionState) string {
	if !toDB(st.CreatedAt).Equal(toDB(c.CreatedAt)) {
		return KeptChanged
	}
	if st.InBuild {
		return KeptBuild
	}
	if _, ok := st.Tags["latest"]; !ok {
		if c.RequireLatestTag {
			return KeptLatest
		}
		if c.ComputedLatest != nil {
			names := make([]string, len(st.Versions))
			for i, v := range st.Versions {
				names[i] = v.Version
			}
			if c.ComputedLatest(names) == c.Version {
				return KeptLatest
			}
		}
	}
	for tag, v := range st.Tags {
		if v == c.Version && (c.ProtectTag == nil || c.ProtectTag(tag)) {
			return KeptTagged
		}
	}
	if c.ProtectPromoted && !st.LastPromotion.IsZero() {
		return KeptPromoted
	}
	age := AgeFrom(st.CreatedAt, st.ImportedAt)
	if st.LastPromotion.After(age) {
		age = st.LastPromotion
	}
	if !age.Before(c.AgeBefore) {
		return KeptYoung
	}
	if !c.UnusedBefore.IsZero() && !LastUse(st.LastAccessed, age, st.TrackingSince).Before(c.UnusedBefore) {
		return KeptUsed
	}
	versions := st.Versions
	if c.Counts != nil {
		if !c.Counts(c.Version) {
			return KeptRank
		}
		versions = make([]VersionTime, 0, len(st.Versions))
		for _, v := range st.Versions {
			if c.Counts(v.Version) {
				versions = append(versions, v)
			}
		}
	}
	var n int
	if c.NewerThan != nil {
		self := VersionTime{Version: c.Version, CreatedAt: st.CreatedAt}
		for _, v := range versions {
			if v.Version != c.Version && c.NewerThan(v, self) {
				n++
			}
		}
	} else {
		n = countNewer(versions, st.CreatedAt, c.Version, func(v VersionTime) (time.Time, string) { return v.CreatedAt, v.Version })
	}
	if n < c.KeepNewer {
		return KeptRank
	}
	return ""
}

// HostedFileCond is a conditional delete of one hosted file of no version
// (DeleteHostedFileIf).
//
// Invariants: Repo and Path are non-empty; Digest is non-zero; AgeBefore
// is non-zero; KeepNewer is not negative.
type HostedFileCond struct {
	Repo, Path string
	// Digest and CreatedAt are the file the plan judged.
	Digest    blob.Digest
	CreatedAt time.Time
	// AgeBefore: the file's publish time must be before it.
	AgeBefore time.Time
	// UnusedBefore, when non-zero: its last use must be before it.
	UnusedBefore time.Time
	// KeepNewer, when positive: at least this many files of its directory
	// must rank newer.
	KeepNewer int
	// KeepBuilds, when positive, keeps it while one of the last KeepBuilds
	// builds of a build name recorded it (protect.builds).
	KeepBuilds int
}

// HostedFileState is what a store reads, with the file locked, to
// re-check a HostedFileCond.
type HostedFileState struct {
	Digest        blob.Digest
	CreatedAt     time.Time
	LastPromotion time.Time
	Version       string
	LastAccessed  time.Time
	TrackingSince time.Time
	// ImportedAt is the access row's imported_at (RetentionVersion).
	ImportedAt time.Time
	// Siblings are the files of no version directly in the file's
	// directory (Dir), with their publish times.
	Siblings []VersionTime
	// InBuild is whether a build the condition's KeepBuilds counts recorded
	// it.
	InBuild bool
}

// Dir is the directory of a generic path: up to and including its last
// '/', or "" at the top.
func Dir(path string) string {
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		return path[:i+1]
	}
	return ""
}

func (c HostedFileCond) validate() error {
	if c.Repo == "" || c.Path == "" || c.Digest.IsZero() || c.AgeBefore.IsZero() || c.KeepNewer < 0 {
		return invalid("retention: hosted file condition %s %q needs repo, path, digest and age_before", c.Repo, c.Path)
	}
	return nil
}

// Recheck returns "" when st still satisfies c, otherwise the Kept reason.
func (c HostedFileCond) Recheck(st HostedFileState) string {
	age := AgeFrom(AgeFrom(st.CreatedAt, st.ImportedAt), st.LastPromotion)
	switch {
	case st.Version != "" || st.Digest != c.Digest || !toDB(st.CreatedAt).Equal(toDB(c.CreatedAt)):
		return KeptChanged
	case st.InBuild:
		return KeptBuild
	case !age.Before(c.AgeBefore):
		return KeptYoung
	case !c.UnusedBefore.IsZero() && !LastUse(st.LastAccessed, age, st.TrackingSince).Before(c.UnusedBefore):
		return KeptUsed
	}
	if c.KeepNewer > 0 {
		n := countNewer(st.Siblings, st.CreatedAt, c.Path, func(v VersionTime) (time.Time, string) { return v.CreatedAt, v.Version })
		if n < c.KeepNewer {
			return KeptRank
		}
	}
	return ""
}

// SnapshotBuildCond is a conditional delete of the files of one
// timestamped build of a hosted Maven SNAPSHOT version
// (DeleteSnapshotBuildIf, ADR 0049). The store does not parse file names:
// the plan names the build's files and the newer builds it counted.
//
// Invariants: Repo, Name and Version are non-empty; Files is non-empty,
// each with a path and a digest; AgeBefore is non-zero; Newer is
// non-empty, its paths non-empty and distinct.
type SnapshotBuildCond struct {
	Repo, Name, Version string
	// Files are the build's files as the plan judged them.
	Files []RetentionFile
	// AgeBefore: every file of the build must have been stored before it.
	AgeBefore time.Time
	// Newer are the paths of the files of newer builds that make the
	// build one to delete: for each file of the build, the files of the
	// same kind in the newer builds the plan keeps. Every one of them
	// must still be stored.
	Newer []string
}

// SnapshotBuildState is what a store reads, with the version locked, to
// re-check a SnapshotBuildCond.
type SnapshotBuildState struct {
	// Files are the files of the version stored at the paths of c.Files
	// (a store may read every file of the version instead).
	Files []HostedFile
	// NewerStored is how many of the paths of c.Newer the version still
	// holds a file at. A store counts them: it need not read the files.
	NewerStored int
	// ImportedAt is the version's access row's imported_at
	// (RetentionVersion).
	ImportedAt time.Time
}

func (c SnapshotBuildCond) validate() error {
	ok := c.Repo != "" && c.Name != "" && c.Version != "" && len(c.Files) > 0 && !c.AgeBefore.IsZero() && len(c.Newer) > 0
	for _, f := range c.Files {
		ok = ok && f.Path != "" && !f.Digest.IsZero()
	}
	seen := make(map[string]bool, len(c.Newer))
	for _, p := range c.Newer {
		ok = ok && p != "" && !seen[p]
		seen[p] = true
	}
	if !ok {
		return invalid("retention: snapshot build condition %s %q %q needs repo, name, version, files, age_before and distinct newer files", c.Repo, c.Name, c.Version)
	}
	return nil
}

// Validate returns an error wrapping ErrInvalid when c breaks its
// invariants.
func (c SnapshotBuildCond) Validate() error { return c.validate() }

// Recheck returns "" when st still satisfies c, otherwise the Kept reason:
// KeptChanged when a file of the build is gone or holds other content,
// KeptYoung when one was stored at or after AgeBefore, KeptRank when a
// file of a newer build the plan counted is gone.
func (c SnapshotBuildCond) Recheck(st SnapshotBuildState) string {
	stored := make(map[string]HostedFile, len(st.Files))
	for _, f := range st.Files {
		stored[f.Path] = f
	}
	for _, f := range c.Files {
		if s, ok := stored[f.Path]; !ok || s.Digest != f.Digest {
			return KeptChanged
		}
	}
	for _, f := range c.Files {
		if !AgeFrom(stored[f.Path].CreatedAt, st.ImportedAt).Before(c.AgeBefore) {
			return KeptYoung
		}
	}
	if st.NewerStored < len(c.Newer) {
		return KeptRank
	}
	return ""
}

// CachedCond is a conditional delete of one cached version of a proxy
// (DeleteArtifactsIf).
//
// Invariants: Repo, Ecosystem, Name and Version are non-empty;
// CreatedBefore and UnusedBefore are non-zero.
type CachedCond struct {
	Repo, Ecosystem, Name, Version string
	// CreatedBefore: every artifact of the version must have been cached
	// before it.
	CreatedBefore time.Time
	// UnusedBefore: the version's last use must be before it.
	UnusedBefore time.Time
	// NameWide measures last use over every version of Name in the
	// repository: OCI proxies, whose blobs are units of their own that
	// downloads never touch, keep an image's content while any of it is
	// used.
	NameWide bool
}

// CachedState is what a store reads, with the artifacts locked, to
// re-check a CachedCond.
type CachedState struct {
	// CreatedAt is the newest CreatedAt of the version's artifacts.
	CreatedAt     time.Time
	LastAccessed  time.Time
	TrackingSince time.Time
	// ImportedAt is the access row's imported_at (RetentionVersion).
	ImportedAt time.Time
}

// AgeFrom is the time a unit's age counts from: its own time t, or the
// import (or promotion) that last wrote it when later.
func AgeFrom(t, imported time.Time) time.Time {
	if imported.After(t) {
		return imported
	}
	return t
}

// CachedFileIsDocument reports whether the proxies of ecosystem keep each
// cached file as a document as well, whose key is the artifact's name: a
// generic proxy does, which revalidates its files (ADR 0066). The document
// references the file's blob, so deleting the artifact alone would free
// nothing.
func CachedFileIsDocument(ecosystem string) bool { return ecosystem == config.FormatGeneric }

func (c CachedCond) validate() error {
	if c.Repo == "" || c.Ecosystem == "" || c.Name == "" || c.Version == "" || c.CreatedBefore.IsZero() || c.UnusedBefore.IsZero() {
		return invalid("retention: cached version condition %s %s %q %q is incomplete", c.Repo, c.Ecosystem, c.Name, c.Version)
	}
	return nil
}

// Recheck returns "" when st still satisfies c, otherwise the Kept reason.
func (c CachedCond) Recheck(st CachedState) string {
	switch {
	case !AgeFrom(st.CreatedAt, st.ImportedAt).Before(c.CreatedBefore):
		return KeptYoung
	case !LastUse(st.LastAccessed, AgeFrom(st.CreatedAt, st.ImportedAt), st.TrackingSince).Before(c.UnusedBefore):
		return KeptUsed
	}
	return ""
}

// OCITagCond is a conditional delete of one tag (DeleteOCITagIf).
//
// Invariants: Repo, Name and Tag are non-empty; Digest is non-zero;
// UpdatedBefore is non-zero; KeepNewer is at least 1.
type OCITagCond struct {
	Repo, Name, Tag string
	// Digest and UpdatedAt are the tag the plan judged; a push since
	// keeps it.
	Digest    blob.Digest
	UpdatedAt time.Time
	// UpdatedBefore: the tag must have been pushed before it.
	UpdatedBefore time.Time
	// KeepNewer: at least this many counted tags of the image must rank
	// newer, by push time.
	KeepNewer int
	// Counts reports whether a tag is ranked (not protected, not a
	// fallback tag, one that retention's versions match); nil counts every
	// tag. A Tag it does not count is kept.
	Counts func(tag string) bool
	// Immutable are the repository's immutable tag patterns: a matching
	// tag is never removed.
	Immutable []string
	// KeepBuilds, when positive, keeps it while one of the last KeepBuilds
	// builds of a build name recorded it (protect.builds).
	KeepBuilds int
}

// OCITagState is what a store reads, with the tag locked, to re-check an
// OCITagCond.
type OCITagState struct {
	Digest    blob.Digest
	UpdatedAt time.Time
	// Tags are every tag of the image.
	Tags []RetentionOCITag
	// InBuild is whether a build the condition's KeepBuilds counts recorded
	// it.
	InBuild bool
}

func (c OCITagCond) validate() error {
	if c.Repo == "" || c.Name == "" || c.Tag == "" || c.Digest.IsZero() || c.UpdatedBefore.IsZero() || c.KeepNewer < 1 {
		return invalid("retention: oci tag condition %s %s:%s is incomplete", c.Repo, c.Name, c.Tag)
	}
	return nil
}

// Recheck returns "" when st still satisfies c, otherwise the Kept reason.
func (c OCITagCond) Recheck(st OCITagState) string {
	switch {
	case MatchOCITag(c.Immutable, c.Tag):
		return KeptImmutable
	case st.Digest != c.Digest || !toDB(st.UpdatedAt).Equal(toDB(c.UpdatedAt)):
		return KeptChanged
	case st.InBuild:
		return KeptBuild
	case !st.UpdatedAt.Before(c.UpdatedBefore):
		return KeptYoung
	}
	if c.Counts != nil && !c.Counts(c.Tag) {
		return KeptRank
	}
	counted := make([]RetentionOCITag, 0, len(st.Tags))
	for _, t := range st.Tags {
		if c.Counts == nil || c.Counts(t.Tag) {
			counted = append(counted, t)
		}
	}
	n := countNewer(counted, st.UpdatedAt, c.Tag, func(t RetentionOCITag) (time.Time, string) { return t.UpdatedAt, t.Tag })
	if n < c.KeepNewer {
		return KeptRank
	}
	return ""
}

// OCIManifestCond is a conditional delete of one manifest
// (DeleteOCIManifestIf): the manifest, its fallback tags and its
// references.
//
// Invariants: Repo and Name are non-empty; Digest is non-zero;
// CreatedBefore and UnusedBefore are non-zero.
type OCIManifestCond struct {
	Repo, Name string
	Digest     blob.Digest
	// CreatedBefore: the manifest must have been stored before it.
	CreatedBefore time.Time
	// UnusedBefore: its last use must be before it (untagged_after).
	UnusedBefore time.Time
	// Immutable are the repository's immutable tag patterns.
	Immutable []string
	// KeepBuilds, when positive, keeps it while one of the last KeepBuilds
	// builds of a build name recorded it (protect.builds).
	KeepBuilds int
}

// OCIManifestState is what a store reads, with the manifest locked, to
// re-check an OCIManifestCond.
type OCIManifestState struct {
	CreatedAt     time.Time
	LastAccessed  time.Time
	TrackingSince time.Time
	// Tags are the tags naming the manifest.
	Tags []string
	// ReferencedBy counts the manifests of the image that reference it as
	// a child.
	ReferencedBy int
	// SubjectLive reports that the manifest's subject is held by the
	// image and is tagged, referenced as a child, or used since
	// UnusedBefore.
	SubjectLive bool
	// InBuild is whether a build the condition's KeepBuilds counts recorded
	// it.
	InBuild bool
}

func (c OCIManifestCond) validate() error {
	if c.Repo == "" || c.Name == "" || c.Digest.IsZero() || c.CreatedBefore.IsZero() || c.UnusedBefore.IsZero() {
		return invalid("retention: oci manifest condition %s %q %s is incomplete", c.Repo, c.Name, c.Digest)
	}
	return nil
}

// Recheck returns "" when st still satisfies c, otherwise the Kept reason.
func (c OCIManifestCond) Recheck(st OCIManifestState) string {
	if st.InBuild {
		return KeptBuild
	}
	for _, t := range st.Tags {
		switch {
		case MatchOCITag(c.Immutable, t):
			return KeptImmutable
		case !IsFallbackTag(t):
			return KeptTagged
		}
	}
	switch {
	case st.ReferencedBy > 0:
		return KeptReferenced
	case st.SubjectLive:
		return KeptReferenced
	case !st.CreatedAt.Before(c.CreatedBefore):
		return KeptYoung
	case !LastUse(st.LastAccessed, st.CreatedAt, st.TrackingSince).Before(c.UnusedBefore):
		return KeptUsed
	}
	return ""
}

// OCILinkCond is a conditional delete of one blob link
// (DeleteOCIBlobLinkIf).
//
// Invariants: Repo and Name are non-empty; Digest is non-zero;
// CreatedBefore is non-zero.
type OCILinkCond struct {
	Repo, Name string
	Digest     blob.Digest
	// CreatedBefore: the link must be older; a push in progress links its
	// blobs before its manifest exists.
	CreatedBefore time.Time
}

func (c OCILinkCond) validate() error {
	if c.Repo == "" || c.Name == "" || c.Digest.IsZero() || c.CreatedBefore.IsZero() {
		return invalid("retention: oci blob link condition %s %q %s is incomplete", c.Repo, c.Name, c.Digest)
	}
	return nil
}

// Recheck returns "" when a link created at created and referenced by
// referencedBy manifests may be deleted, otherwise the Kept reason.
func (c OCILinkCond) Recheck(created time.Time, referencedBy int) string {
	switch {
	case referencedBy > 0:
		return KeptReferenced
	case !created.Before(c.CreatedBefore):
		return KeptYoung
	}
	return ""
}

// RetentionRepoSummary is one repository's part of a run's report.
type RetentionRepoSummary struct {
	Repo string `json:"repo"`
	// Hash is the block's hash; ArmedSince when its first dry run was
	// recorded; Armed whether this run could apply it.
	Hash       string    `json:"hash"`
	ArmedSince time.Time `json:"armed_since"`
	Armed      bool      `json:"armed"`
	// DryRun reports that this run only reported on the repository: the
	// run's mode, the block's dry_run, an unarmed block or the brake.
	DryRun bool `json:"dry_run"`
	// Brake, when set, says why the brake refused to delete here, or that
	// the proxy is offline, which holds deletes back as well (ADR 0076).
	Brake string `json:"brake,omitempty"`
	// Considered counts the units read; Delete those the plan nominated
	// (deleted, or that a dry run would delete); Protected those a
	// protection saved; KeptOnRecheck those a conditional delete kept;
	// Deleted those deleted.
	Considered    int64 `json:"considered"`
	Delete        int64 `json:"delete"`
	Protected     int64 `json:"protected"`
	KeptOnRecheck int64 `json:"kept_on_recheck"`
	Deleted       int64 `json:"deleted"`
	// Bytes are the bytes of the files and manifests the nominated units
	// hold: released references, not freed space.
	Bytes int64 `json:"bytes"`
	// Error is why the repository failed, empty when it did not.
	Error string `json:"error,omitempty"`
}

// RetentionSummary is a run's report.
type RetentionSummary struct {
	Repos []RetentionRepoSummary `json:"repos"`
	// Refused says why a delete run ran as a dry run (an untagged
	// session, ADR 0038's P-9 gate), empty when it did not.
	Refused string `json:"refused,omitempty"`
	// OrphanAccess counts the access rows swept, Facts the attestations.
	OrphanAccess int64 `json:"orphan_access"`
	Facts        int64 `json:"facts"`
}

// RetentionRun is a row of retention_runs.
type RetentionRun struct {
	ID         int64
	StartedAt  time.Time
	FinishedAt time.Time
	Mode       string
	Trigger    string
	Principal  string
	State      string
	Forced     bool
	Summary    RetentionSummary
	Error      string
}

func (r RetentionRun) validate() error {
	switch {
	case r.Mode != RetentionModeDryRun && r.Mode != RetentionModeDelete:
		return invalid("retention run: mode %q", r.Mode)
	case r.Trigger == "" || r.Principal == "":
		return invalid("retention run: trigger and principal are required")
	case r.State != RetentionRunning && r.State != RetentionDone && r.State != RetentionFailed:
		return invalid("retention run: state %q", r.State)
	}
	return checkStorable("retention run", "trigger", r.Trigger, "principal", r.Principal, "error", r.Error)
}

// RetentionItem is a row of retention_items: one unit a run deleted,
// would delete, kept on recheck, or saw protected.
type RetentionItem struct {
	RunID     int64
	Repo      string
	Ecosystem string
	Kind      string
	Name      string
	// Version is the version, tag, "sha256:<hex>" of a manifest or blob,
	// or "" for a generic file (Name is its path).
	Version string
	Action  string
	Reason  string
	Bytes   int64
	// Age and LastUsed are the unit's age and last use, zero when not
	// known.
	Age      time.Time
	LastUsed time.Time
}

func (i RetentionItem) validate() error {
	switch {
	case i.RunID <= 0 || i.Repo == "" || i.Kind == "" || i.Name == "" || i.Action == "":
		return invalid("retention item: run, repo, kind, name and action are required")
	case i.Bytes < 0:
		return invalid("retention item %s %q: negative bytes", i.Repo, i.Name)
	}
	return checkStorable("retention item", "repo", i.Repo, "ecosystem", i.Ecosystem, "kind", i.Kind, "name", i.Name,
		"version", i.Version, "action", i.Action, "reason", i.Reason)
}

// RetentionItemFilter selects items of one run for ListRetentionItems.
type RetentionItemFilter struct {
	// RunID is required.
	RunID int64
	// Repo and Action, when set, filter.
	Repo, Action string
	// After returns only items after this position (the Seq of the last
	// item of the previous page); items come in insertion order.
	After int64
	// Limit caps the items returned; 1 to 10000.
	Limit int
}

// RetentionItemPage is a page of items with the position of each.
type RetentionItemPage struct {
	Items []RetentionItem
	// Seqs are the positions of Items, for RetentionItemFilter.After.
	Seqs []int64
}

// Retention is the metadata store's half of retention (ADR 0040).
// Implementations are safe for concurrent use; meta's retention
// conformance suite holds both stores to the same behaviour.
type Retention interface {
	// TouchAccess records uses: each touch's row is inserted, or its last
	// access updated to the touch's time when the stored time is older than
	// it less resolution, in key order. A touch with Downloads always
	// writes its row, adding them to the stored count. It returns the rows
	// written. Up to AccessChunk touches are written by one statement, so
	// that all or none of them are; a failure of a longer call may leave a
	// part written, which a caller counting downloads must not send again.
	TouchAccess(ctx context.Context, touches []AccessTouch, resolution time.Duration) (int64, error)
	// AccessTrackingSince is when access tracking began, or began again
	// after it was last turned off.
	AccessTrackingSince(ctx context.Context) (time.Time, error)
	// SetAccessTracking records whether access tracking is on, as a
	// replica starts: turning it on after it was off moves the tracking
	// start to now (the store's clock), since downloads in between were not
	// recorded. It returns the tracking start.
	SetAccessTracking(ctx context.Context, enabled bool) (time.Time, error)
	// GetAccess returns a unit's last access, or an error wrapping
	// ErrNotFound.
	GetAccess(ctx context.Context, repo, name, version string) (time.Time, error)

	// RetentionHostedVersions returns every version of a hosted package
	// with what a plan needs, by version in byte order.
	RetentionHostedVersions(ctx context.Context, repo, name string) ([]RetentionVersion, error)
	// RetentionHostedFiles returns the files of no version of repo after
	// path after, by path, at most limit (1 to 10000).
	RetentionHostedFiles(ctx context.Context, repo, after string, limit int) ([]RetentionHostedFile, error)
	// RetentionCachedVersions returns the cached versions of a proxy's
	// package, by ecosystem and version in byte order.
	RetentionCachedVersions(ctx context.Context, repo, name string) ([]RetentionCached, error)
	// ListOCINames returns the image names of repo holding a manifest or
	// a blob link, after after, in byte order, at most limit (1 to 10000).
	ListOCINames(ctx context.Context, repo, after string, limit int) ([]string, error)
	// RetentionOCIImage returns everything an image name holds.
	RetentionOCIImage(ctx context.Context, repo, name string) (RetentionOCIImage, error)

	// DeleteHostedVersionIf deletes a hosted version, its files and its
	// dist-tags in one transaction, if c's Recheck passes with the version
	// locked FOR UPDATE, and returns the files removed by path. A missing
	// version is an error wrapping ErrNotFound; a failed recheck an
	// *RetentionKeptError, and nothing is written.
	DeleteHostedVersionIf(ctx context.Context, c HostedVersionCond) ([]HostedFile, error)
	// DeleteHostedFileIf deletes a hosted file of no version, as
	// DeleteHostedVersionIf does a version.
	DeleteHostedFileIf(ctx context.Context, c HostedFileCond) (HostedFile, error)
	// DeleteSnapshotBuildIf deletes the files c names of one hosted
	// version, which stays with its other files and its access row, if
	// c's Recheck passes with the version locked, and returns them by
	// path. A missing version is an error wrapping ErrNotFound; a failed
	// recheck an *RetentionKeptError, and nothing is written.
	DeleteSnapshotBuildIf(ctx context.Context, c SnapshotBuildCond) ([]HostedFile, error)
	// DeleteArtifactsIf deletes every artifact of a cached version, and
	// its access row, as DeleteHostedVersionIf does a version, and returns
	// the artifacts by file name. Where a cached file is a document too
	// (CachedFileIsDocument), that document goes with it.
	DeleteArtifactsIf(ctx context.Context, c CachedCond) ([]Artifact, error)
	// DeleteOCITagIf deletes a tag, as DeleteHostedVersionIf does a
	// version.
	DeleteOCITagIf(ctx context.Context, c OCITagCond) error
	// DeleteOCIManifestIf deletes a manifest with the (fallback) tags
	// naming it, its references and its access row, as
	// DeleteHostedVersionIf does a version, and returns the tags removed.
	DeleteOCIManifestIf(ctx context.Context, c OCIManifestCond) ([]string, error)
	// DeleteOCIBlobLinkIf deletes a blob link, as DeleteHostedVersionIf
	// does a version.
	DeleteOCIBlobLinkIf(ctx context.Context, c OCILinkCond) error

	// SweepOrphanAccess deletes, at most limit, access rows of repo
	// accessed before before whose unit no longer exists, kind telling
	// what repo's units are (RetentionKindVersion, RetentionKindFile,
	// RetentionKindCached, RetentionKindManifest), and returns how many.
	SweepOrphanAccess(ctx context.Context, repo, kind string, before time.Time, limit int) (int64, error)
	// SweepOrphanFacts deletes the attestations, SBOMs (with their
	// components) and VEX documents whose coordinates no repository holds, whatever removed
	// them (retention, an admin delete, an unpublish), when the fact was
	// created, and an attestation last verified, before before. It works
	// in pages of its own transactions and returns how many it deleted.
	SweepOrphanFacts(ctx context.Context, before time.Time) (int64, error)

	// StartRetentionRun records a run (StartedAt is the store's clock) and
	// returns its id; FinishRetentionRun records its outcome.
	StartRetentionRun(ctx context.Context, r RetentionRun) (int64, error)
	FinishRetentionRun(ctx context.Context, r RetentionRun) error
	// AddRetentionItems records items, all or none.
	AddRetentionItems(ctx context.Context, items []RetentionItem) error
	// ListRetentionRuns returns the newest runs first, at most limit (1
	// to 10000); GetRetentionRun one run, or an error wrapping
	// ErrNotFound.
	ListRetentionRuns(ctx context.Context, limit int) ([]RetentionRun, error)
	GetRetentionRun(ctx context.Context, id int64) (RetentionRun, error)
	// ListRetentionItems returns a page of a run's items.
	ListRetentionItems(ctx context.Context, f RetentionItemFilter) (RetentionItemPage, error)
	// PurgeRetentionHistory removes runs (and their items) started before
	// before. A run still recorded as running is kept, since another run
	// (an eviction run beside a retention run) may be the one purging:
	// its items and its finish must find it. One that has been running
	// for RetentionRunningGrace longer is taken for a crashed run's row
	// and removed.
	PurgeRetentionHistory(ctx context.Context, before time.Time) error
	// ArmRetention records that a run reported on repo's block of hash at
	// now, unless that hash is recorded already, and returns when the
	// recorded hash was first reported: the block is armed once that is
	// arm_after old.
	ArmRetention(ctx context.Context, repo, hash string, now time.Time) (time.Time, error)
	// PruneRetentionArming removes the arming of every repository not in
	// repos (those with a retention block).
	PruneRetentionArming(ctx context.Context, repos []string) error
	// PruneRetentionArmingSuffix removes the arming recorded under every
	// key that ends in suffix (not empty) and is not in keep, and no
	// other: eviction on its own schedule arms under keys of its own
	// (ADR 0044, section 4a) and cleans up only those.
	PruneRetentionArmingSuffix(ctx context.Context, suffix string, keep []string) error
	// PreRetentionSessions returns the application names of sessions of
	// stowhouse binaries older than retention: without the GC guard, or
	// with it but without retention's tag (they move OCI tags without
	// bumping updated_at). A delete run refuses while there are any.
	PreRetentionSessions(ctx context.Context) ([]string, error)
}

// validateRetentionLimit checks a page size of the retention listings.
func validateRetentionLimit(limit int) error {
	if limit < 1 || limit > 10000 {
		return invalid("retention: limit %d is not between 1 and 10000", limit)
	}
	return nil
}

// ValidAccessTouch reports whether t can be stored.
func ValidAccessTouch(t AccessTouch) bool {
	return t.Repo != "" && t.Name != "" && !t.At.IsZero() && storable(t.Repo) && storable(t.Name) && storable(t.Version)
}

// AccessChunk is how many touches one statement of TouchAccess writes.
const AccessChunk = 1000

// SortTouches sorts touches by key and merges those of one key, keeping
// the newest times and the sum of the downloads, so that writers lock rows
// in one order. Touches that are not storable are dropped.
func SortTouches(ts []AccessTouch) []AccessTouch {
	out := make([]AccessTouch, 0, len(ts))
	for _, t := range ts {
		if ValidAccessTouch(t) {
			t.At = toDB(t.At)
			if t.Downloads <= 0 {
				t.Downloads, t.DownloadedAt = 0, time.Time{}
			} else {
				t.DownloadedAt = toDB(t.DownloadedAt)
			}
			out = append(out, t)
		}
	}
	slices.SortFunc(out, func(a, b AccessTouch) int {
		return cmp.Or(cmp.Compare(a.Repo, b.Repo), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version), b.At.Compare(a.At))
	})
	merged := out[:0]
	for _, t := range out {
		if n := len(merged); n > 0 && merged[n-1].Repo == t.Repo && merged[n-1].Name == t.Name && merged[n-1].Version == t.Version {
			last := &merged[n-1] // the newer: they sort first
			last.Downloads += t.Downloads
			if t.DownloadedAt.After(last.DownloadedAt) {
				last.DownloadedAt = t.DownloadedAt
			}
			continue
		}
		merged = append(merged, t)
	}
	return merged
}

// errRetention formats a store error of a retention operation.
func errRetention(what string, err error) error {
	return fmt.Errorf("meta: retention: %s: %w", what, err)
}
