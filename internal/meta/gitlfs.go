package meta

import (
	"context"
	"time"
)

// Bounds of a Git LFS lock (ADR 0148).
const (
	// MaxLFSLockPath bounds a locked path and a project.
	MaxLFSLockPath = 4096
	// MaxLFSLockRef bounds the ref a lock was taken on.
	MaxLFSLockRef = 1024
	// MaxLFSLockPage is the most locks one ListLFSLocks returns.
	MaxLFSLockPage = 1000
)

// LFSLock is a file lock of a Git LFS project (ADR 0148).
//
// Invariants: Repo, Path and Owner are non-empty; (Repo, Project, Path) has
// at most one lock; ID is positive and unique in the store; LockedAt is
// non-zero.
type LFSLock struct {
	// ID is assigned by CreateLFSLock.
	ID   int64
	Repo string
	// Project is the path below the repository's mount the lock belongs
	// to.
	Project string
	// Path is the locked file, as the client names it.
	Path string
	// Owner is the principal that took the lock.
	Owner string
	// Ref is the ref the client took the lock on, or "". It is recorded
	// only.
	Ref      string
	LockedAt time.Time
}

// Validate checks l for CreateLFSLock and returns an error wrapping
// ErrInvalid. Stores call it; callers need not.
func (l LFSLock) Validate() error {
	switch {
	case l.Repo == "":
		return invalid("lfs lock: the repository is required")
	case l.Path == "" || len(l.Path) > MaxLFSLockPath || len(l.Project) > MaxLFSLockPath:
		return invalid("lfs lock: a path of 1 to %d bytes is required, in a project of at most as many", MaxLFSLockPath)
	case l.Owner == "":
		return invalid("lfs lock: the owner is required")
	case len(l.Ref) > MaxLFSLockRef:
		return invalid("lfs lock: a ref of %d bytes", len(l.Ref))
	case l.LockedAt.IsZero():
		return invalid("lfs lock: time is required")
	}
	return checkStorable("lfs lock", "repository", l.Repo, "project", l.Project, "path", l.Path, "owner", l.Owner, "ref", l.Ref)
}

// LFSLockFilter selects locks of one project.
type LFSLockFilter struct {
	Repo, Project string
	// Path, when set, selects the lock of that path.
	Path string
	// ID, when positive, selects that lock.
	ID int64
	// After returns only locks with a greater ID: the last ID of the page
	// before.
	After int64
	// Limit bounds the result; values outside 1..MaxLFSLockPage mean
	// MaxLFSLockPage.
	Limit int
}

// LFSLocks stores the file locks of Git LFS repositories.
type LFSLocks interface {
	// CreateLFSLock records l and returns it with its ID. When the path is
	// locked already it returns that lock and ErrConflict.
	CreateLFSLock(ctx context.Context, l LFSLock) (LFSLock, error)
	// ListLFSLocks returns the locks f selects, by ascending ID.
	ListLFSLocks(ctx context.Context, f LFSLockFilter) ([]LFSLock, error)
	// DeleteLFSLock removes the lock id of the project and returns it.
	// With a non-empty owner it removes only a lock of that owner:
	// another's is returned with ErrConflict and stays. ErrNotFound if the
	// project has no such lock.
	DeleteLFSLock(ctx context.Context, repo, project string, id int64, owner string) (LFSLock, error)
	// DeleteLFSLocks removes every lock of the repository, for one that is
	// removed, and returns how many there were.
	DeleteLFSLocks(ctx context.Context, repo string) (int64, error)
}
