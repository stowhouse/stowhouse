package meta

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func testLFSLocks(t *testing.T, s Store) {
	ctx := context.Background()
	at := time.Date(2026, 5, 1, 12, 0, 0, 123456000, time.UTC)
	lock := func(repo, project, path, owner string) (LFSLock, error) {
		return s.CreateLFSLock(ctx, LFSLock{Repo: repo, Project: project, Path: path, Owner: owner, Ref: "refs/heads/main", LockedAt: at})
	}
	a, err := lock("lfs-locks", "acme/app", "art/hero.psd", "ada")
	if err != nil || a.ID <= 0 || !a.LockedAt.Equal(at) || a.Ref != "refs/heads/main" || a.Owner != "ada" {
		t.Fatalf("create = %+v, %v", a, err)
	}
	if held, err := lock("lfs-locks", "acme/app", "art/hero.psd", "bob"); !errors.Is(err, ErrConflict) || held != a {
		t.Errorf("second lock of a path = %+v, %v; want %+v and ErrConflict", held, err, a)
	}
	b, err := lock("lfs-locks", "acme/app", "art/villain.psd", "bob")
	if err != nil || b.ID <= a.ID {
		t.Fatalf("second lock = %+v, %v", b, err)
	}
	// The same path in another project and another repository is free.
	c, err := lock("lfs-locks", "acme/other", "art/hero.psd", "bob")
	if err != nil {
		t.Fatal(err)
	}
	d, err := lock("lfs-locks-2", "acme/app", "art/hero.psd", "bob")
	if err != nil {
		t.Fatal(err)
	}
	for name, l := range map[string]LFSLock{
		"no repository": {Project: "p", Path: "a", Owner: "o", LockedAt: at},
		"no path":       {Repo: "r", Owner: "o", LockedAt: at},
		"no owner":      {Repo: "r", Path: "a", LockedAt: at},
		"no time":       {Repo: "r", Path: "a", Owner: "o"},
		"long path":     {Repo: "r", Path: strings.Repeat("a", MaxLFSLockPath+1), Owner: "o", LockedAt: at},
		"long ref":      {Repo: "r", Path: "a", Owner: "o", Ref: strings.Repeat("a", MaxLFSLockRef+1), LockedAt: at},
		"NUL":           {Repo: "r", Path: "a\x00b", Owner: "o", LockedAt: at},
	} {
		if _, err := s.CreateLFSLock(ctx, l); !errors.Is(err, ErrInvalid) {
			t.Errorf("create with %s = %v, want ErrInvalid", name, err)
		}
	}

	list := func(f LFSLockFilter) []LFSLock {
		t.Helper()
		f.Repo, f.Project = "lfs-locks", "acme/app"
		out, err := s.ListLFSLocks(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := list(LFSLockFilter{}); len(got) != 2 || got[0] != a || got[1] != b {
		t.Errorf("list = %+v", got)
	}
	if got := list(LFSLockFilter{Path: "art/villain.psd"}); len(got) != 1 || got[0] != b {
		t.Errorf("list by path = %+v", got)
	}
	if got := list(LFSLockFilter{ID: a.ID}); len(got) != 1 || got[0] != a {
		t.Errorf("list by id = %+v", got)
	}
	if got := list(LFSLockFilter{ID: c.ID}); len(got) != 0 {
		t.Errorf("list by another project's id = %+v", got)
	}
	if got := list(LFSLockFilter{Limit: 1}); len(got) != 1 || got[0] != a {
		t.Errorf("first page = %+v", got)
	}
	if got := list(LFSLockFilter{Limit: 1, After: a.ID}); len(got) != 1 || got[0] != b {
		t.Errorf("second page = %+v", got)
	}

	// Another's lock stays without force, and is told.
	if held, err := s.DeleteLFSLock(ctx, "lfs-locks", "acme/app", a.ID, "bob"); !errors.Is(err, ErrConflict) || held != a {
		t.Errorf("unlock of another's = %+v, %v", held, err)
	}
	// A lock is unlocked only in its own project.
	if _, err := s.DeleteLFSLock(ctx, "lfs-locks", "acme/other", a.ID, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("unlock through another project = %v, want ErrNotFound", err)
	}
	if _, err := s.DeleteLFSLock(ctx, "lfs-locks-2", "acme/app", a.ID, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("unlock through another repository = %v, want ErrNotFound", err)
	}
	if got, err := s.DeleteLFSLock(ctx, "lfs-locks", "acme/app", a.ID, "ada"); err != nil || got != a {
		t.Errorf("unlock = %+v, %v", got, err)
	}
	if _, err := s.DeleteLFSLock(ctx, "lfs-locks", "acme/app", a.ID, "ada"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second unlock = %v, want ErrNotFound", err)
	}
	if got, err := s.DeleteLFSLock(ctx, "lfs-locks", "acme/app", b.ID, ""); err != nil || got != b {
		t.Errorf("forced unlock = %+v, %v", got, err)
	}
	// The path is free again.
	if _, err := lock("lfs-locks", "acme/app", "art/hero.psd", "bob"); err != nil {
		t.Errorf("lock after an unlock: %v", err)
	}
	if n, err := s.DeleteLFSLocks(ctx, "lfs-locks"); err != nil || n != 2 {
		t.Errorf("delete of a repository's locks = %d, %v; want 2", n, err)
	}
	if out, err := s.ListLFSLocks(ctx, LFSLockFilter{Repo: "lfs-locks-2", Project: "acme/app"}); err != nil || len(out) != 1 || out[0] != d {
		t.Errorf("the other repository's locks = %+v, %v", out, err)
	}
}
