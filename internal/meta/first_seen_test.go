package meta

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// FirstSeenConformance exposes the first-seen tests to the external test
// package, for the in-memory store format handler and e2e tests use.
var FirstSeenConformance = map[string]func(t *testing.T, s Store){
	"FirstSeen":           testFirstSeen,
	"FirstSeenArtifact":   testFirstSeenArtifact,
	"FirstSeenConcurrent": testFirstSeenConcurrent,
	"FirstSeenMany":       testFirstSeenMany,
	"FirstSeenValidation": testFirstSeenValidation,
	"FirstSeenPeek":       testFirstSeenPeek,
}

// testFirstSeenPeek: PeekFirstSeen answers as FirstSeen would and records
// nothing.
func testFirstSeenPeek(t *testing.T, s Store) {
	ctx := context.Background()
	c := mustCoord(t, "go:example.com/peek@v1.0.0")
	for _, now := range []time.Time{t0.Add(time.Hour), t0} {
		if got, err := s.PeekFirstSeen(ctx, "go", c, now); err != nil || !got.Equal(us(now)) || got.Location() != time.UTC {
			t.Fatalf("PeekFirstSeen of an unseen version at %v = %v, %v", now, got, err)
		}
	}
	if _, err := s.FirstSeen(ctx, "go", c, t0); err != nil {
		t.Fatal(err)
	}
	if got, err := s.PeekFirstSeen(ctx, "go", c, t0.Add(time.Hour)); err != nil || !got.Equal(us(t0)) {
		t.Errorf("PeekFirstSeen of a version seen at %v = %v, %v", us(t0), got, err)
	}
	if _, err := s.PeekFirstSeen(ctx, "go", coord.Coordinates{}, t0); err == nil {
		t.Error("PeekFirstSeen took empty coordinates")
	}
	// The cached artifact dates the version, as for FirstSeen.
	a := mustCoord(t, "go:example.com/peek-cached@v1.0.0")
	if err := s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: "go", Coordinates: a, Filename: "v1.0.0.zip"},
		Digest: blob.Sum([]byte("peek")), Size: 4, CreatedAt: t0.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	peeked, err := s.PeekFirstSeen(ctx, "go", a, t0)
	if err != nil {
		t.Fatal(err)
	}
	if seen, err := s.FirstSeen(ctx, "go", a, t0); err != nil || !seen.Equal(peeked) {
		t.Errorf("PeekFirstSeen = %v, FirstSeen = %v, %v", peeked, seen, err)
	}
}

func testFirstSeen(t *testing.T, s Store) {
	ctx := context.Background()
	c := mustCoord(t, "go:example.com/mod@v1.0.0")
	got, err := s.FirstSeen(ctx, "go", c, t0)
	if err != nil || !got.Equal(us(t0)) || got.Location() != time.UTC {
		t.Fatalf("first FirstSeen = %v, %v; want %v in UTC", got, err, us(t0))
	}
	// A later call, earlier or later, keeps the first time.
	for _, now := range []time.Time{t0.Add(time.Hour), t0.Add(-time.Hour)} {
		if got, err := s.FirstSeen(ctx, "go", c, now); err != nil || !got.Equal(us(t0)) {
			t.Errorf("FirstSeen at %v = %v, %v; want %v", now, got, err, us(t0))
		}
	}
	// Another repository, ecosystem or version has a clock of its own.
	for _, k := range []struct {
		repo string
		c    coord.Coordinates
	}{
		{"go-other", c},
		{"go", mustCoord(t, "go:example.com/mod@v1.0.1")},
		{"go", mustCoord(t, "apt:example.com/mod@v1.0.0")},
	} {
		later := t0.Add(2 * time.Hour)
		if got, err := s.FirstSeen(ctx, k.repo, k.c, later); err != nil || !got.Equal(us(later)) {
			t.Errorf("FirstSeen(%s, %s) = %v, %v; want %v", k.repo, k.c, got, err, us(later))
		}
	}
}

func testFirstSeenArtifact(t *testing.T, s Store) {
	ctx := context.Background()
	c := mustCoord(t, "apt:hello@2.10-3")
	early, late := t0.Add(-48*time.Hour), t0.Add(-24*time.Hour)
	for _, a := range []Artifact{
		{ArtifactKey: ArtifactKey{Repo: "debian", Coordinates: c, Filename: "hello_2.10-3_arm64.deb"}, Digest: blob.Sum([]byte("arm64")), Size: 5, UpstreamURL: "https://deb.example/arm64", CreatedAt: late},
		{ArtifactKey: ArtifactKey{Repo: "debian", Coordinates: c, Filename: "hello_2.10-3_amd64.deb"}, Digest: blob.Sum([]byte("amd64")), Size: 5, UpstreamURL: "https://deb.example/amd64", CreatedAt: early},
		// Another repository's earlier copy is no evidence for this one.
		{ArtifactKey: ArtifactKey{Repo: "debian-2", Coordinates: c, Filename: "hello_2.10-3_amd64.deb"}, Digest: blob.Sum([]byte("amd64")), Size: 5, UpstreamURL: "https://deb.example/amd64", CreatedAt: early.Add(-time.Hour)},
	} {
		if err := s.PutArtifact(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.FirstSeen(ctx, "debian", c, t0); err != nil || !got.Equal(us(early)) {
		t.Fatalf("FirstSeen of an indexed version = %v, %v; want its earliest artifact %v", got, err, us(early))
	}
	// An artifact indexed after the record does not move it.
	if err := s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: "debian", Coordinates: c, Filename: "hello_2.10-3_i386.deb"},
		Digest: blob.Sum([]byte("i386")), Size: 4, UpstreamURL: "https://deb.example/i386", CreatedAt: early.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.FirstSeen(ctx, "debian", c, t0); err != nil || !got.Equal(us(early)) {
		t.Errorf("FirstSeen after a later index entry = %v, %v; want %v", got, err, us(early))
	}
	// An artifact "created" after now (a skewed clock) does not date the
	// version into the future.
	d := mustCoord(t, "apt:hello@2.10-4")
	if err := s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: "debian", Coordinates: d, Filename: "hello_2.10-4_amd64.deb"},
		Digest: blob.Sum([]byte("new")), Size: 3, UpstreamURL: "https://deb.example/new", CreatedAt: t0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.FirstSeen(ctx, "debian", d, t0); err != nil || !got.Equal(us(t0)) {
		t.Errorf("FirstSeen with a future artifact = %v, %v; want now %v", got, err, us(t0))
	}
}

// testFirstSeenMany: asked for many versions at once, a store records and
// returns what it would have for each alone.
func testFirstSeenMany(t *testing.T, s Store) {
	ctx := context.Background()
	known, cached, fresh := mustCoord(t, "conda:a@1-0.noarch"), mustCoord(t, "conda:a@2-0.noarch"), mustCoord(t, "conda:b@1-0.noarch")
	if _, err := s.FirstSeen(ctx, "forge", known, t0); err != nil {
		t.Fatal(err)
	}
	early := t0.Add(-48 * time.Hour)
	if err := s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: "forge", Coordinates: cached, Filename: "a-2-0.conda"},
		Digest: blob.Sum([]byte("a2")), Size: 2, UpstreamURL: "https://conda.example/a2", CreatedAt: early}); err != nil {
		t.Fatal(err)
	}
	later := t0.Add(time.Hour)
	want := map[coord.Coordinates]time.Time{known: us(t0), cached: us(early), fresh: us(later)}
	for _, now := range []time.Time{later, later.Add(time.Hour)} {
		got, err := s.FirstSeenMany(ctx, "forge", []coord.Coordinates{fresh, known, cached, fresh}, now)
		if err != nil {
			t.Fatal(err)
		}
		for c, w := range want {
			if !got[c].Equal(w) {
				t.Errorf("%s = %v, want %v", c, got[c], w)
			}
		}
		if len(got) != len(want) {
			t.Errorf("%d times, want %d", len(got), len(want))
		}
	}
	if _, err := s.FirstSeenMany(ctx, "forge", []coord.Coordinates{{Ecosystem: "conda", Name: "a"}}, t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("no version: %v, want ErrInvalid", err)
	}
	if got, err := s.FirstSeenMany(ctx, "forge", nil, t0); err != nil || len(got) != 0 {
		t.Errorf("no versions: %v, %v", got, err)
	}
}

func testFirstSeenConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	c := mustCoord(t, "go:example.com/race@v0.0.0-20200101000000-abcdefabcdef")
	const n = 16
	got := make([]time.Time, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			got[i], errs[i] = s.FirstSeen(ctx, "go", c, t0.Add(time.Duration(i)*time.Second))
		})
	}
	wg.Wait()
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("caller %d: %v", i, errs[i])
		}
		if !got[i].Equal(got[0]) {
			t.Fatalf("callers disagree: %v and %v", got[0], got[i])
		}
	}
}

func testFirstSeenValidation(t *testing.T, s Store) {
	ctx := context.Background()
	c := mustCoord(t, "go:example.com/mod@v1.0.0")
	for name, call := range map[string]func() error{
		"no repo": func() error { _, err := s.FirstSeen(ctx, "", c, t0); return err },
		"no version": func() error {
			_, err := s.FirstSeen(ctx, "go", coord.Coordinates{Ecosystem: "go", Name: "example.com/mod"}, t0)
			return err
		},
		"no time":  func() error { _, err := s.FirstSeen(ctx, "go", c, time.Time{}); return err },
		"NUL repo": func() error { _, err := s.FirstSeen(ctx, "go\x00", c, t0); return err },
	} {
		if err := call(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}
