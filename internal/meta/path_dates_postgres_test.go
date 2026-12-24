package meta

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// The migration that adds path_dates closes every second two contents of
// one apt pool path shared as their cache time, so neither keeps the
// shared date, and leaves every other cached file its date.
func TestPostgresPathDatesBackfill(t *testing.T) {
	s := newTestPostgres(t)
	ctx := context.Background()
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	var backfill string
	for _, m := range ms {
		if strings.HasSuffix(m.name, "_path_dates.sql") {
			_, backfill, _ = strings.Cut(m.sql, ");\n")
		}
	}
	if !strings.Contains(backfill, "INSERT INTO path_dates") {
		t.Fatalf("no backfill statement in the path_dates migration: %q", backfill)
	}

	const p = "pool/main/h/hello/hello_2.10-3_amd64.deb"
	sec := t0.Truncate(time.Second)
	a, b, c := blob.Sum([]byte("a")), blob.Sum([]byte("b")), blob.Sum([]byte("c"))
	put := func(repo, eco, name, file string, d blob.Digest, at time.Time) {
		t.Helper()
		art := Artifact{ArtifactKey: ArtifactKey{Repo: repo, Coordinates: mustCoord(t, eco+":"+name+"@1"), Filename: file + "#sha256=" + d.Hex()},
			Digest: d, Size: 1, UpstreamURL: "https://deb.example/" + file, CreatedAt: at}
		art.Pin, _ = gcPin(t, s, d, time.Hour)
		if err := s.PutArtifact(ctx, art); err != nil {
			t.Fatal(err)
		}
	}
	// Two contents of one path in one second, one of them cached under
	// another package name.
	put("debian", "apt", "hello", p, a, sec.Add(100*time.Millisecond))
	put("debian", "apt", "hello-renamed", p, b, sec.Add(900*time.Millisecond))
	// Not shared: the same path a second later, another path, another
	// repository, one content under two names, and another ecosystem.
	put("debian", "apt", "hello", p, c, sec.Add(1500*time.Millisecond))
	put("debian", "apt", "hello", "pool/other.deb", a, sec)
	put("debian-2", "apt", "hello", p, a, sec)
	put("debian", "apt", "one", "pool/same.deb", a, sec)
	put("debian", "apt", "two", "pool/same.deb", a, sec.Add(time.Millisecond))
	put("generic", "generic", "x", p, a, sec)
	put("generic", "generic", "y", p, b, sec)

	if _, err := s.pool.Exec(ctx, backfill); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	rows, err := s.pool.Query(ctx, `SELECT repo, path, modified, digest IS NULL FROM path_dates ORDER BY repo, path, modified`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var repo, path string
		var mod time.Time
		var closed bool
		if err := rows.Scan(&repo, &path, &mod, &closed); err != nil {
			t.Fatal(err)
		}
		if !closed {
			t.Errorf("the backfill recorded a content for %s %s", repo, path)
		}
		got = append(got, repo+" "+path+" "+mod.UTC().Format(time.RFC3339Nano))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if want := "debian " + p + " " + sec.Format(time.RFC3339Nano); len(got) != 1 || got[0] != want {
		t.Fatalf("closed seconds %q, want only %q", got, want)
	}
	// Running it again changes nothing.
	if tag, err := s.pool.Exec(ctx, backfill); err != nil || tag.RowsAffected() != 0 {
		t.Errorf("second backfill: %v, %v", tag, err)
	}

	// Neither content of the shared second is given it: each is dated a
	// later second of its own, the third content (a second later) too.
	dates := map[time.Time]bool{}
	for _, d := range []blob.Digest{a, b, c} {
		got, err := s.PathDate(ctx, "debian", p, d, sec)
		if err != nil {
			t.Fatal(err)
		}
		if !got.After(sec) || dates[got] {
			t.Errorf("content %s dated %v; want a second of its own after the closed %v", d, got, sec)
		}
		dates[got] = true
	}
	// A file that shared nothing keeps its date.
	if got, err := s.PathDate(ctx, "debian", "pool/other.deb", a, sec); err != nil || !got.Equal(sec) {
		t.Errorf("unshared file dated %v, %v; want %v", got, err, sec)
	}
}
