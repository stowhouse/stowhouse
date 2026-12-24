package meta

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// HostedIndexConformance exposes the shared index tests to the external
// test package, for the in-memory store format handler tests use.
var HostedIndexConformance = map[string]func(t *testing.T, s Store){
	"HostedIndexes":         testHostedIndexes,
	"HostedIndexValidation": testHostedIndexValidation,
}

func testHostedIndexes(t *testing.T, s Store) {
	ctx := context.Background()
	const repo = "debs"
	at := t0.Truncate(time.Microsecond)
	touch := func(at, expired time.Time, keep int64, paths ...string) []string {
		t.Helper()
		missing, err := s.TouchHostedIndexes(ctx, HostedIndexTouch{Repo: repo, Paths: paths, At: at, Expired: expired, KeepBytes: keep})
		if err != nil {
			t.Fatal(err)
		}
		return missing
	}
	put := func(repo, path, body string, at time.Time) {
		t.Helper()
		if err := s.PutHostedIndex(ctx, HostedIndex{Repo: repo, Path: path, Body: []byte(body), CurrentAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(path, body string, at time.Time) {
		t.Helper()
		x, err := s.GetHostedIndex(ctx, repo, path)
		if err != nil || x.Repo != repo || x.Path != path || !bytes.Equal(x.Body, []byte(body)) || !x.CurrentAt.Equal(at) || x.CurrentAt.Location() != time.UTC {
			t.Fatalf("GetHostedIndex(%s) = %+v, %v; want body %q current at %v in UTC", path, x, err, body, at)
		}
	}
	gone := func(paths ...string) {
		t.Helper()
		for _, p := range paths {
			if _, err := s.GetHostedIndex(ctx, repo, p); !errors.Is(err, ErrNotFound) {
				t.Fatalf("GetHostedIndex(%s): err = %v, want ErrNotFound", p, err)
			}
		}
	}
	never := time.Time{}

	gone("a")
	// Nothing is stored yet: every path is missing, once, in order.
	if got := touch(at, never, 1<<20, "b", "a", "b"); !slices.Equal(got, []string{"b", "a"}) {
		t.Fatalf("first touch reports %q missing, want [b a]", got)
	}
	put(repo, "a", "aaaa", at)
	put(repo, "b", "bb", at)
	put(repo, "empty", "", at)
	put("other", "a", "other repository", at)
	want("a", "aaaa", at)
	want("empty", "", at)

	// A touch moves the current time forward, never back, and reports
	// only what has no row.
	if got := touch(at.Add(time.Minute), never, 1<<20, "a", "c"); !slices.Equal(got, []string{"c"}) {
		t.Fatalf("touch reports %q missing, want [c]", got)
	}
	want("a", "aaaa", at.Add(time.Minute))
	want("b", "bb", at)
	if got := touch(at.Add(-time.Hour), never, 1<<20, "a"); len(got) != 0 {
		t.Fatalf("touch reports %q missing, want none", got)
	}
	want("a", "aaaa", at.Add(time.Minute))
	// So does a put, which replaces the body.
	put(repo, "a", "AAAA", at.Add(-time.Hour))
	want("a", "AAAA", at.Add(time.Minute))
	put(repo, "a", "aaaa", at.Add(2*time.Minute))
	want("a", "aaaa", at.Add(2*time.Minute))

	// Rows that are not current and are before the expiry go; current
	// ones stay however old, and so does another repository's.
	put(repo, "old", "old", at.Add(-2*time.Hour))
	put(repo, "old-current", "x", at.Add(-2*time.Hour))
	touch(at.Add(-2*time.Hour), at.Add(-time.Hour), 1<<20, "old-current")
	gone("old")
	want("old-current", "x", at.Add(-2*time.Hour))
	want("b", "bb", at)

	// Over the byte cap the least recently current of the others go:
	// a (4 bytes, newest) and empty and b (2 bytes, the same time, by
	// path) fit in 6; old-current, now not current, does not.
	touch(at.Add(3*time.Minute), never, 6, "c")
	want("a", "aaaa", at.Add(2*time.Minute))
	want("b", "bb", at)
	want("empty", "", at)
	gone("old-current", "c")
	touch(at.Add(3*time.Minute), never, 5)
	want("a", "aaaa", at.Add(2*time.Minute))
	gone("b")
	touch(at.Add(3*time.Minute), never, -1, "a")
	want("a", "aaaa", at.Add(3*time.Minute))
	gone("empty")
	touch(at.Add(3*time.Minute), never, -1)
	gone("a")

	// Pruning is scoped to the prefix: one distribution's report leaves
	// another's rows alone, expired or over the cap as they may be.
	put(repo, "dists/x/1", "x1", at)
	put(repo, "dists/y/1", "y1", at)
	put(repo, "dists/xy", "xy", at)
	if _, err := s.TouchHostedIndexes(ctx, HostedIndexTouch{Repo: repo, Prefix: "dists/x/", At: at.Add(time.Hour), Expired: at.Add(time.Minute), KeepBytes: -1}); err != nil {
		t.Fatal(err)
	}
	gone("dists/x/1")
	want("dists/y/1", "y1", at)
	want("dists/xy", "xy", at)
	// A prefix is matched byte for byte, not as a pattern.
	put(repo, "dists/%/1", "pct", at)
	if _, err := s.TouchHostedIndexes(ctx, HostedIndexTouch{Repo: repo, Prefix: "dists/%/", At: at.Add(time.Hour), KeepBytes: -1}); err != nil {
		t.Fatal(err)
	}
	gone("dists/%/1")
	want("dists/y/1", "y1", at)
	if x, err := s.GetHostedIndex(ctx, "other", "a"); err != nil || string(x.Body) != "other repository" {
		t.Fatalf("another repository's index = %+v, %v", x, err)
	}
}

func testHostedIndexValidation(t *testing.T, s Store) {
	ctx := context.Background()
	ok := HostedIndex{Repo: "r", Path: "p", Body: []byte("x"), CurrentAt: t0}
	for name, mod := range map[string]func(x *HostedIndex){
		"no repo":   func(x *HostedIndex) { x.Repo = "" },
		"no path":   func(x *HostedIndex) { x.Path = "" },
		"no time":   func(x *HostedIndex) { x.CurrentAt = time.Time{} },
		"NUL path":  func(x *HostedIndex) { x.Path = "p\x00" },
		"too large": func(x *HostedIndex) { x.Body = make([]byte, MaxHostedIndexBytes+1) },
	} {
		x := ok
		mod(&x)
		if err := s.PutHostedIndex(ctx, x); !errors.Is(err, ErrInvalid) {
			t.Errorf("put, %s: err = %v, want ErrInvalid", name, err)
		}
	}
	for name, touch := range map[string]HostedIndexTouch{
		"no repo":    {At: t0},
		"no time":    {Repo: "r"},
		"empty path": {Repo: "r", Paths: []string{""}, At: t0},
		"NUL path":   {Repo: "r", Paths: []string{"p\x00"}, At: t0},
		"NUL repo":   {Repo: "r\x00", At: t0},
		"NUL prefix": {Repo: "r", Prefix: "\x00", At: t0},
	} {
		if _, err := s.TouchHostedIndexes(ctx, touch); !errors.Is(err, ErrInvalid) {
			t.Errorf("touch, %s: err = %v, want ErrInvalid", name, err)
		}
	}
	if _, err := s.GetHostedIndex(ctx, "r\x00", "p"); !errors.Is(err, ErrNotFound) {
		t.Errorf("get with an unstorable repo: err = %v, want ErrNotFound", err)
	}
}
