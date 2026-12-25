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

// The trash can (ADR 0137). A delete of hosted content whose context
// carries a TrashIntent (WithTrash) does not only remove the rows: in the
// same transaction it writes a trash entry holding everything needed to
// put them back, and the entry references the deleted files' blobs, so
// blob garbage collection keeps them (trash_blobs.digest is a registered
// blob reference column). The live tables never hold deleted rows, so no
// read path knows of the trash. RestoreTrash moves an entry back in one
// transaction, PurgeTrash and PurgeTrashBefore delete entries for good,
// after which nothing references the blobs and GC collects them as it
// does any other.
//
// A delete whose context carries no intent behaves as it did before the
// trash existed.

// Why a delete went to the trash: TrashIntent.Cause and TrashEntry.Cause.
const (
	// TrashCauseAdmin is a delete through the admin API, CLI or web UI.
	TrashCauseAdmin = "admin"
	// TrashCauseClient is a delete or unpublish a package client sent to
	// the repository's own endpoints.
	TrashCauseClient = "client"
	// TrashCauseRetention is a delete by a retention rule.
	TrashCauseRetention = "retention"
)

// Audit actions of the trash can. ActionTrashMove records a delete that
// kept what it removed in the trash (beside the delete's own event),
// ActionTrashRestore an entry put back and ActionTrashPurge an entry
// deleted for good: by the purge job when it expired, or by an
// administrator. Their Coordinates are the entry's, in the repository's
// ecosystem, or in AuditEcosystemTrash when the repository is gone.
const (
	ActionTrashMove    = "trash_move"
	ActionTrashRestore = "trash_restore"
	ActionTrashPurge   = "trash_purge"
	// AuditEcosystemTrash is the Coordinates.Ecosystem of events about
	// entries whose repository no longer exists.
	AuditEcosystemTrash = "trash"
)

// LockTrashPurge serialises the purge of expired trash entries across
// replicas.
const LockTrashPurge = "trash-purge"

// TrashCauses are the causes, in the order they are documented.
var TrashCauses = []string{TrashCauseAdmin, TrashCauseClient, TrashCauseRetention}

// What a trash entry holds: TrashEntry.Kind.
const (
	// TrashKindVersion is files of one version of a package, with the
	// version's row as it was.
	TrashKindVersion = "version"
	// TrashKindFile is one file of no version (a generic file).
	TrashKindFile = "file"
)

// TrashIntent says that a delete keeps what it removes in the trash.
type TrashIntent struct {
	// Actor is who deleted: a token name, a session subject, or
	// AuditPrincipalSystem for retention.
	Actor string
	// Cause is one of the TrashCause constants.
	Cause string
	// Retention is how long the entry is kept before the purge job may
	// delete it; positive.
	Retention time.Duration
	// Now is the time of the delete; zero means the time the store
	// handles it.
	Now time.Time
}

func (i TrashIntent) validate() error {
	switch {
	case i.Actor == "" || !storable(i.Actor):
		return invalid("trash: an actor is required")
	case !slices.Contains(TrashCauses, i.Cause):
		return invalid("trash: unknown cause %q", i.Cause)
	case i.Retention <= 0:
		return invalid("trash: retention must be positive, got %s", i.Retention)
	}
	return nil
}

type trashIntentKey struct{}

// WithTrash returns ctx naming i as the intent of every hosted delete made
// under it: DeleteHostedVersion, DeleteHostedFile, DeleteHostedPackage,
// DeleteHostedVersionIf, DeleteHostedFileIf and DeleteSnapshotBuildIf then
// move what they delete to the trash. Other store methods ignore it.
func WithTrash(ctx context.Context, i TrashIntent) context.Context {
	return context.WithValue(ctx, trashIntentKey{}, i)
}

// TrashFrom returns the intent ctx carries. An intent that is not valid
// is an error wrapping ErrInvalid: a delete then fails and deletes
// nothing, instead of deleting without the trash its caller asked for.
func TrashFrom(ctx context.Context) (TrashIntent, bool, error) {
	i, ok := ctx.Value(trashIntentKey{}).(TrashIntent)
	if !ok {
		return TrashIntent{}, false, nil
	}
	if err := i.validate(); err != nil {
		return TrashIntent{}, false, err
	}
	if i.Now.IsZero() {
		i.Now = time.Now()
	}
	i.Now = toDB(i.Now)
	return i, true, nil
}

// WithoutTrash returns ctx carrying no intent, for a delete inside a
// request that must not go to the trash.
func WithoutTrash(ctx context.Context) context.Context {
	return context.WithValue(ctx, trashIntentKey{}, nil)
}

// TrashContent is what an entry restores.
type TrashContent struct {
	// Version is the version's row as it was when the files were deleted,
	// nil for a file of no version. It is kept also when the version
	// stayed (VersionDeleted false), so that an entry can be restored
	// after the version's last file went in a later delete.
	Version *HostedVersion
	// VersionDeleted reports that the delete removed the version's row
	// with its files.
	VersionDeleted bool
	// Files are the deleted files, by path.
	Files []HostedFile
	// DistTags are the npm dist-tags that named the version and were
	// removed with it, sorted.
	DistTags []string
}

// Digests returns the distinct blobs the content's files are, sorted.
func (c TrashContent) Digests() []blob.Digest {
	ds := make([]blob.Digest, 0, len(c.Files))
	for _, f := range c.Files {
		ds = append(ds, f.Digest)
	}
	slices.SortFunc(ds, blob.Digest.Compare)
	return slices.Compact(ds)
}

// TrashEntry is one deleted version, or file of no version, kept in the
// trash.
type TrashEntry struct {
	// ID identifies the entry; ids grow with time.
	ID   int64
	Repo string
	// Kind is TrashKindVersion or TrashKindFile.
	Kind string
	// Name is the package (a file of no version: its path) and Version
	// the version, "" for a file of no version.
	Name, Version string
	DeletedAt     time.Time
	DeletedBy     string
	// Cause is one of the TrashCause constants.
	Cause string
	// ExpiresAt is when the purge job may delete the entry.
	ExpiresAt time.Time
	// Files counts the entry's files and Size their bytes.
	Files int
	Size  int64
	// Content is what the entry restores. ListTrash leaves it zero.
	Content TrashContent
}

// Coordinates are the entry's coordinates in ecosystem.
func (e TrashEntry) Coordinates(ecosystem string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: ecosystem, Name: e.Name, Version: e.Version}
}

// DefaultTrashLimit and MaxTrashLimit bound a page of ListTrash and a
// batch of PurgeTrashBefore.
const (
	DefaultTrashLimit = 100
	MaxTrashLimit     = 1000
)

// TrashFilter selects entries for ListTrash. Zero fields do not filter.
type TrashFilter struct {
	Repo string
	// Name is the exact package name (a file of no version: its path).
	Name string
	// DeletedBy is the exact actor of the delete.
	DeletedBy string
	// Cause is one of the TrashCause constants.
	Cause string
	// Since and Until bound DeletedAt: at or after Since, before Until.
	Since, Until time.Time
	// Before returns only entries with a smaller id: the cursor of the
	// next page is the last id of the previous one.
	Before int64
	// Limit caps the entries returned; zero or negative means
	// DefaultTrashLimit, and more than MaxTrashLimit means that.
	Limit int
}

// Normalize returns f with its limit and times as every store applies
// them, or an error wrapping ErrInvalid.
func (f TrashFilter) Normalize() (TrashFilter, error) {
	if f.Cause != "" && !slices.Contains(TrashCauses, f.Cause) {
		return f, invalid("trash: unknown cause %q", f.Cause)
	}
	if f.Before < 0 {
		return f, invalid("trash: before %d is negative", f.Before)
	}
	switch {
	case f.Limit <= 0:
		f.Limit = DefaultTrashLimit
	case f.Limit > MaxTrashLimit:
		f.Limit = MaxTrashLimit
	}
	if !f.Since.IsZero() {
		f.Since = toDB(f.Since)
	}
	if !f.Until.IsZero() {
		f.Until = toDB(f.Until)
	}
	return f, nil
}

// Matches reports whether e passes the filter (but for Before and Limit).
func (f TrashFilter) Matches(e TrashEntry) bool {
	switch {
	case f.Repo != "" && e.Repo != f.Repo,
		f.Name != "" && e.Name != f.Name,
		f.DeletedBy != "" && e.DeletedBy != f.DeletedBy,
		f.Cause != "" && e.Cause != f.Cause,
		!f.Since.IsZero() && e.DeletedAt.Before(f.Since),
		!f.Until.IsZero() && !e.DeletedAt.Before(f.Until):
		return false
	}
	return true
}

// TrashRestore asks RestoreTrash to put an entry back.
type TrashRestore struct {
	ID int64
	// Repo, when set, must be the entry's repository: an entry of another
	// is not found.
	Repo string
	// Actor is who restores, named by the published event.
	Actor string
	// Now is the time of the restore; zero means the time the store
	// handles it. Retention counts the restored content's age from it.
	Now time.Time
	// Claim records the entry's name as claimed by the repository unless
	// it is (HostedPublish.Claim).
	Claim bool
	// Forget are the coordinates whose cached policy decisions are
	// deleted with the restore (HostedPublish.Forget).
	Forget []coord.Coordinates
	// MaxBytes and NamespaceMaxBytes are the repository's quotas
	// (HostedPublish): a restore that would take it over one fails with a
	// *QuotaError and the entry stays in the trash.
	MaxBytes          int64
	NamespaceMaxBytes map[string]int64
}

// TrashRestored is what RestoreTrash did.
type TrashRestored struct {
	// Entry is the entry restored, with its content.
	Entry TrashEntry
	// SkippedDistTags are the entry's dist-tags that were not set again
	// because the package has a tag of that name now, sorted. A restore
	// never moves a tag.
	SkippedDistTags []string
}

// TrashUsage is what one repository holds in the trash.
type TrashUsage struct {
	Repo    string
	Entries int64
	Bytes   int64
}

// Trash stores what covered deletes removed until it is restored or
// purged.
type Trash interface {
	// ListTrash returns the entries matching f, newest (largest id)
	// first, without their content.
	ListTrash(ctx context.Context, f TrashFilter) ([]TrashEntry, error)
	// GetTrashEntry returns the entry with its content, or an error
	// wrapping ErrNotFound.
	GetTrashEntry(ctx context.Context, id int64) (TrashEntry, error)
	// RestoreTrash puts the entry's files back, with their version's row
	// if the version is gone, and removes the entry, in one transaction.
	// Everything is as it was deleted: digests, publish times and
	// publishers, metadata, deprecation and properties.
	//
	// It never replaces anything, whatever the repository's deployment
	// policy. It fails with an *ExistsError, leaving the entry in the
	// trash, when a path of the entry holds a file, or when the version
	// exists and is not the one the files were deleted from (it was
	// published again since: its publish time or publisher differ). A
	// version that is the same takes the files back. A missing entry is
	// an error wrapping ErrNotFound.
	RestoreTrash(ctx context.Context, r TrashRestore) (TrashRestored, error)
	// PurgeTrash deletes the entry for good and returns it without its
	// content. Its blobs are then referenced by nothing the trash holds.
	// repo, when set, must be the entry's repository. A missing entry is
	// an error wrapping ErrNotFound.
	PurgeTrash(ctx context.Context, id int64, repo string) (TrashEntry, error)
	// PurgeTrashBefore deletes entries for good, oldest first, at most
	// limit (as TrashFilter.Limit), and returns them without their
	// content: those of repo, or of every repository when repo is "",
	// that expire before expiresBefore, or all of them when that is zero.
	PurgeTrashBefore(ctx context.Context, repo string, expiresBefore time.Time, limit int) ([]TrashEntry, error)
	// TrashUsage returns what each repository with an entry holds in the
	// trash, by repository.
	TrashUsage(ctx context.Context) ([]TrashUsage, error)
}

// NewTrashEntries builds the entries of one delete in repo under intent:
// one per version of files with a version, and one per file of none.
// versions are the rows of the versions concerned as they were before the
// delete, deleted says that the delete removed those rows, files
// are the files it removed, and tags the dist-tags it removed (tag to
// version). A version without a removed file makes no entry: there is
// nothing to restore but a row no client could have fetched a file of.
// The entries are ordered by version, then path, and their content's
// files by path, so every store writes the same.
func NewTrashEntries(intent TrashIntent, repo string, versions []HostedVersion, deleted bool, files []HostedFile, tags map[string]string) []TrashEntry {
	byVersion := map[string]*HostedVersion{}
	for i := range versions {
		byVersion[hostedVersionKey(versions[i].Name, versions[i].Version)] = &versions[i]
	}
	files = slices.Clone(files)
	slices.SortFunc(files, func(a, b HostedFile) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version), cmp.Compare(a.Path, b.Path))
	})
	var out []TrashEntry
	base := TrashEntry{Repo: repo, DeletedAt: intent.Now, DeletedBy: intent.Actor, Cause: intent.Cause, ExpiresAt: toDB(intent.Now.Add(intent.Retention))}
	for i := 0; i < len(files); {
		f := files[i]
		f.Pin = 0
		e := base
		if f.Version == "" {
			e.Kind, e.Name = TrashKindFile, f.Name
			e.Content.Files = []HostedFile{f}
			i++
		} else {
			e.Kind, e.Name, e.Version = TrashKindVersion, f.Name, f.Version
			for ; i < len(files) && files[i].Name == f.Name && files[i].Version == f.Version; i++ {
				g := files[i]
				g.Pin = 0
				e.Content.Files = append(e.Content.Files, g)
			}
			k := hostedVersionKey(f.Name, f.Version)
			if v := byVersion[k]; v != nil {
				c := *v
				e.Content.Version = &c
			}
			if e.Content.VersionDeleted = deleted && e.Content.Version != nil; e.Content.VersionDeleted {
				for tag, version := range tags {
					if version == f.Version {
						e.Content.DistTags = append(e.Content.DistTags, tag)
					}
				}
				slices.Sort(e.Content.DistTags)
			}
		}
		e.Files = len(e.Content.Files)
		for _, g := range e.Content.Files {
			e.Size += g.Size
		}
		out = append(out, e)
	}
	return out
}

func hostedVersionKey(name, version string) string { return name + "\x00" + version }

// RestorePublish is the publish that puts e back under r, and the
// dist-tags to set where the package has none of that name. Stores call
// it; it is exported for the in-memory store.
func (e TrashEntry) RestorePublish(r TrashRestore) (HostedPublish, error) {
	c := e.Content
	if len(c.Files) == 0 {
		return HostedPublish{}, invalid("trash entry %d holds no files", e.ID)
	}
	p := HostedPublish{
		Repo: e.Repo, Name: e.Name, Files: slices.Clone(c.Files), KeepFileTimes: true,
		Claim: r.Claim, Forget: r.Forget, ForgetAdded: true,
		MaxBytes: r.MaxBytes, NamespaceMaxBytes: r.NamespaceMaxBytes,
	}
	if e.Kind == TrashKindFile {
		f := c.Files[0]
		p.Name, p.Actor, p.Time = f.Name, f.CreatedBy, f.CreatedAt
		return p, nil
	}
	if c.Version == nil {
		return HostedPublish{}, invalid("trash entry %d holds files of version %q without the version", e.ID, e.Version)
	}
	v := *c.Version
	p.Version, p.AddToVersion = &v, true
	p.Actor, p.Time = v.CreatedBy, v.CreatedAt
	// A version of the same number published since the delete is another
	// version: the files deleted from the old one are not added to it.
	p.CheckVersion = func(existing HostedVersion) error {
		if !existing.CreatedAt.Equal(v.CreatedAt) || existing.CreatedBy != v.CreatedBy {
			return &ExistsError{Repo: e.Repo, Name: e.Name, Version: e.Version}
		}
		return nil
	}
	return p, nil
}

// RestoreTouch is the access record a restore of e at now leaves: the
// version (or file of no version) counts as imported then, so a retention
// rule counts its age and its last use from the restore (AgeFrom) and
// does not delete at its next run what an operator just restored.
func (e TrashEntry) RestoreTouch(now time.Time) AccessTouch {
	return AccessTouch{Repo: e.Repo, Name: e.Name, Version: e.Version, At: now}
}

func errTrashNotFound(id int64) error {
	return fmt.Errorf("meta: trash entry %d: %w", id, ErrNotFound)
}
