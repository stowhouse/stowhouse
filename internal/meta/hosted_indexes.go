package meta

import (
	"context"
	"time"
)

// MaxHostedIndexBytes bounds the body of one HostedIndex. A larger index
// is not shared: the replica that built it serves it alone.
const MaxHostedIndexBytes = 64 << 20

// HostedIndex is a generated index of a hosted repository that some
// replica served as current (ADR 0054): a hosted apt repository's Packages
// index at its by-hash path. It is derived content, so it is not exported,
// replicated or counted against a quota.
//
// Invariants: Repo and Path are non-empty and storable; Body has at most
// MaxHostedIndexBytes; CurrentAt is non-zero.
type HostedIndex struct {
	Repo string
	// Path is the index's repository-relative path, its key. Paths that
	// name content by its hash make a row immutable in all but CurrentAt.
	Path string
	Body []byte
	// CurrentAt is the latest time a replica reported the index as one of
	// the repository's current ones.
	CurrentAt time.Time
}

// HostedIndexTouch is one report of a repository's current indexes
// (HostedIndexes.TouchHostedIndexes).
//
// Invariants: Repo is non-empty; Repo, Prefix and every path are storable
// and no path is empty; At is non-zero.
type HostedIndexTouch struct {
	Repo string
	// Prefix scopes the pruning: only rows whose path starts with it, byte
	// for byte, are pruned ("" prunes in the whole repository). One
	// distribution of an apt repository reports under its own.
	Prefix string
	// Paths are the current indexes.
	Paths []string
	// At is the time of the report.
	At time.Time
	// Expired is the CurrentAt before which a row that is not current is
	// removed.
	Expired time.Time
	// KeepBytes caps the bodies of the rows that are not current.
	KeepBytes int64
}

// HostedIndexes shares the generated indexes of hosted repositories
// between replicas, for the window in which a client may still ask for an
// index a later build replaced.
type HostedIndexes interface {
	// TouchHostedIndexes reports that the indexes at t.Paths are current
	// ones of t.Repo at the time t.At. It moves their CurrentAt forward to
	// t.At (never back) and returns the paths that have no row, in the
	// order given, for the caller to store with PutHostedIndex.
	//
	// It also prunes the repository's other rows whose path starts with
	// t.Prefix: every one whose CurrentAt is before t.Expired goes, and of
	// the rest the least recently current go while together they hold
	// more than t.KeepBytes (negative keeps none). Rows at t.Paths are
	// never pruned.
	TouchHostedIndexes(ctx context.Context, t HostedIndexTouch) (missing []string, err error)
	// PutHostedIndex stores x, or for a path that has a row replaces its
	// body and moves its CurrentAt forward to x's (never back).
	PutHostedIndex(ctx context.Context, x HostedIndex) error
	// GetHostedIndex returns the index at path, or an error wrapping
	// ErrNotFound. Whether it may still be served is the caller's to
	// judge from CurrentAt.
	GetHostedIndex(ctx context.Context, repo, path string) (HostedIndex, error)
}

// Validate checks x's invariants, so every store refuses the same values.
func (x HostedIndex) Validate() error {
	switch {
	case x.Repo == "" || x.Path == "":
		return invalid("hosted index: repo and path are required")
	case len(x.Body) > MaxHostedIndexBytes:
		return invalid("hosted index %s in %s: %d bytes, over the %d allowed", x.Path, x.Repo, len(x.Body), MaxHostedIndexBytes)
	case x.CurrentAt.IsZero():
		return invalid("hosted index %s in %s: no time", x.Path, x.Repo)
	}
	return checkStorable("hosted index", "repo", x.Repo, "path", x.Path)
}

// Validate checks t's invariants, so every store refuses the same values.
func (t HostedIndexTouch) Validate() error {
	switch {
	case t.Repo == "":
		return invalid("hosted indexes: repo is required")
	case t.At.IsZero():
		return invalid("hosted indexes of %s: no time", t.Repo)
	}
	if err := checkStorable("hosted indexes", "repo", t.Repo, "prefix", t.Prefix); err != nil {
		return err
	}
	for _, p := range t.Paths {
		if p == "" {
			return invalid("hosted indexes of %s: empty path", t.Repo)
		}
		if err := checkStorable("hosted indexes of "+t.Repo, "path", p); err != nil {
			return err
		}
	}
	return nil
}
