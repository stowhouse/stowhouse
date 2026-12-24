package meta

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func dl(repo, name, version string, n int64, at time.Time) AccessTouch {
	return AccessTouch{Repo: repo, Name: name, Version: version, At: at, Downloads: n, DownloadedAt: at}
}

func mustTouch(t *testing.T, s Store, want int64, ts ...AccessTouch) {
	t.Helper()
	if n, err := s.TouchAccess(t.Context(), ts, time.Hour); err != nil || n != want {
		t.Fatalf("TouchAccess(%+v) = %d, %v; want %d", ts, n, err, want)
	}
}

// downloadsText is the counts of a package on one line, times as minutes
// after t0.
func downloadsText(t *testing.T, s Store, repo, name string, limit int) string {
	t.Helper()
	ds, err := s.PackageDownloads(t.Context(), repo, name, limit)
	if err != nil {
		t.Fatal(err)
	}
	if ds == nil {
		t.Error("PackageDownloads returned nil")
	}
	var out []string
	for _, d := range ds {
		if d.Name != name {
			t.Errorf("PackageDownloads(%s) returned %+v", name, d)
		}
		out = append(out, fmt.Sprintf("%s:%d@%d", d.Version, d.Count, int(d.Last.Sub(us(t0)).Minutes())))
	}
	return strings.Join(out, " ")
}

func testDownloads(t *testing.T, s Store) {
	ctx := context.Background()
	minute := func(n int) time.Time { return t0.Add(time.Duration(n) * time.Minute) }
	mustTouch(t, s, 2, dl("npm", "a", "1", 2, minute(0)), dl("npm", "a", "1", 1, minute(1)), dl("npm", "a", "2", 1, minute(2)))
	// Counted within the resolution, without moving the last access; an
	// older download (another replica's later flush) moves no time back.
	mustTouch(t, s, 1, dl("npm", "a", "1", 4, minute(30)))
	mustTouch(t, s, 1, dl("npm", "a", "1", 1, minute(10)))
	if at, err := s.GetAccess(ctx, "npm", "a", "1"); err != nil || !at.Equal(us(minute(1))) {
		t.Errorf("last access after downloads within the resolution = %v, %v; want %v", at, err, minute(1))
	}
	// A use that is no download moves the last access alone.
	mustTouch(t, s, 2, AccessTouch{Repo: "npm", Name: "a", Version: "1", At: minute(100)}, AccessTouch{Repo: "npm", Name: "a", Version: "3", At: minute(100)})
	mustTouch(t, s, 4, dl("other", "a", "1", 9, minute(0)), dl("npm", "ab", "1", 9, minute(0)), dl("gen", "x/a", "", 3, minute(5)), dl("gen", "x/b", "", 1, minute(6)))
	for limit, want := range map[int]string{0: "1:8@30 2:1@2", 1: "1:8@30", 5: "1:8@30 2:1@2"} {
		if got := downloadsText(t, s, "npm", "a", limit); got != want {
			t.Errorf("PackageDownloads(limit %d) = %q, want %q", limit, got, want)
		}
	}
	// Ties are ordered by version.
	mustTouch(t, s, 3, dl("npm", "tie", "b", 1, minute(0)), dl("npm", "tie", "a", 1, minute(0)), dl("npm", "tie", "C", 1, minute(0)))
	if got := downloadsText(t, s, "npm", "tie", 0); got != "C:1@0 a:1@0 b:1@0" {
		t.Errorf("ties = %q", got)
	}
	for _, name := range []string{"none", "bad\x00"} {
		if got := downloadsText(t, s, "npm", name, 0); got != "" {
			t.Errorf("PackageDownloads(%q) = %q", name, got)
		}
	}
	fs, err := s.FileDownloads(ctx, "gen", []string{"x/a", "x/none", "bad\x00"})
	if err != nil || len(fs) != 1 || fs["x/a"].Count != 3 || !fs["x/a"].Last.Equal(us(minute(5))) {
		t.Errorf("FileDownloads = %+v, %v", fs, err)
	}
	if fs, err := s.FileDownloads(ctx, "npm", []string{"a"}); err != nil || len(fs) != 0 {
		t.Errorf("FileDownloads of a versioned package = %+v, %v", fs, err)
	}
	if fs, err := s.FileDownloads(ctx, "gen", nil); err != nil || len(fs) != 0 {
		t.Errorf("FileDownloads(nil) = %+v, %v", fs, err)
	}
	if since, err := s.DownloadsSince(ctx); err != nil || since.IsZero() {
		t.Errorf("DownloadsSince = %v, %v", since, err)
	}
}

// testDownloadsDeleted deletes content by each route a person or client
// has: published again under the same name it starts from zero, and its
// neighbours keep their counts. Publishing over a version keeps its count.
func testDownloadsDeleted(t *testing.T, s Store) {
	ctx := context.Background()
	publish := func(repo, name, version string) {
		t.Helper()
		path := name + "/" + version + "/f"
		p := HostedPublish{Repo: repo, Name: name, Actor: "ci", Time: t0, Redeploy: true,
			Files: []HostedFile{hostedFile(path, name+version)}}
		if version == "" {
			p.Files[0].Path = name
		} else {
			p.Version = &HostedVersion{Version: version}
		}
		if _, err := s.PutHosted(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []string{"1", "2", "3"} {
		publish("r", "a", v)
	}
	publish("r", "b", "1")
	publish("r", "b", "2")
	publish("gen", "x/f", "")
	mustTouch(t, s, 6, dl("r", "a", "1", 1, t0), dl("r", "a", "2", 2, t0), dl("r", "a", "3", 3, t0),
		dl("r", "b", "1", 1, t0), dl("r", "b", "2", 1, t0), dl("gen", "x/f", "", 1, t0))
	publish("r", "a", "3")
	if _, err := s.DeleteHostedVersion(ctx, "r", "a", "1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteHostedFile(ctx, "r", "a/2/f"); err != nil {
		t.Fatal(err)
	}
	if got := downloadsText(t, s, "r", "a", 0); got != "3:3@0" {
		t.Errorf("after deleting 1 and 2's only file: %q", got)
	}
	// A promoted version starts from zero; the source keeps its count, and
	// loses it with the version when that is moved.
	for i, to := range []string{"copy", "moved"} {
		files, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "r", Prefix: "a/3/"})
		if err != nil {
			t.Fatal(err)
		}
		p := promotion(s, "r", to, "a", "3", files)
		p.Move = i == 1
		if _, err := s.PromoteHosted(ctx, p); err != nil {
			t.Fatal(err)
		}
		want := map[bool]string{false: "3:3@0"}[p.Move]
		if got := downloadsText(t, s, "r", "a", 0); got != want {
			t.Errorf("the source after a promotion (move %t): %q, want %q", p.Move, got, want)
		}
		if got := downloadsText(t, s, to, "a", 0); got != "" {
			t.Errorf("the target of a promotion has downloads: %q", got)
		}
	}
	img := ociManifest("app", "image")
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	mustTouch(t, s, 1, dl("oci", "app", OCIDigestVersion(img.Digest), 1, t0))
	if _, err := s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: "oci", Name: "app", Digest: img.Digest}); err != nil {
		t.Fatal(err)
	}
	if got := downloadsText(t, s, "oci", "app", 0); got != "" {
		t.Errorf("a deleted manifest's count: %q", got)
	}
	if _, err := s.DeleteHostedPackage(ctx, "r", "b"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteHostedFile(ctx, "gen", "x/f"); err != nil {
		t.Fatal(err)
	}
	for repo, name := range map[string]string{"r": "b", "gen": "x/f"} {
		if got := downloadsText(t, s, repo, name, 0); got != "" {
			t.Errorf("%s %s after its deletion: %q", repo, name, got)
		}
	}
}

// TestPostgresDownloadsConcurrent flushes one unit from two stores at once,
// as two replicas do, and deletes the package of another beside them:
// every increment is kept and nothing deadlocks.
func TestPostgresDownloadsConcurrent(t *testing.T) {
	dsn := testDSN(t)
	schema := newTestSchema(t, dsn)
	stores := []*Postgres{openTestPostgres(t, dsn, schema), openTestPostgres(t, dsn, schema)}
	const flushes, units = 50, 20
	var wg sync.WaitGroup
	wg.Go(func() {
		for range flushes / 5 {
			for u := range units {
				v := strconv.Itoa(u)
				if _, err := stores[0].PutHosted(t.Context(), HostedPublish{Repo: "npm", Name: "b", Actor: "ci", Time: t0, Version: &HostedVersion{Version: v}}); err != nil {
					t.Errorf("publish: %v", err)
				}
			}
			if _, err := stores[0].DeleteHostedPackage(t.Context(), "npm", "b"); err != nil {
				t.Errorf("delete beside flushes: %v", err)
			}
		}
	})
	for i, s := range stores {
		wg.Go(func() {
			for f := range flushes {
				var ts []AccessTouch
				for u := range units {
					ts = append(ts, dl("npm", "b", strconv.Itoa(u), 1, t0), dl("npm", "a", fmt.Sprintf("1.%d", (u*7+i)%units), 3, t0.Add(time.Duration(f)*time.Second)))
				}
				if _, err := s.TouchAccess(t.Context(), ts, time.Hour); err != nil {
					t.Errorf("flush: %v", err)
				}
			}
		})
	}
	wg.Wait()
	ds, err := stores[0].PackageDownloads(t.Context(), "npm", "a", 0)
	if err != nil || len(ds) != units {
		t.Fatalf("counts = %+v, %v", ds, err)
	}
	for _, d := range ds {
		if d.Count != 2*flushes*3 || !d.Last.Equal(us(t0.Add((flushes-1)*time.Second))) {
			t.Errorf("%s = %d at %v, want %d", d.Version, d.Count, d.Last, 2*flushes*3)
		}
	}
}

// TestPostgresDownloadsBesidePreviousRelease runs the previous release's
// access flush, by its exact statement, on this schema: it works, and
// leaves the counts alone. Its last use of a unit it inserts is no download.
func TestPostgresDownloadsBesidePreviousRelease(t *testing.T) {
	s := newTestPostgres(t)
	mustTouch(t, s, 1, dl("npm", "a", "1", 5, t0))
	const previous = `INSERT INTO access (repo, name, version, last_accessed)
			SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::timestamptz[])
			ON CONFLICT (repo, name, version) DO UPDATE SET last_accessed = EXCLUDED.last_accessed
			WHERE access.last_accessed < EXCLUDED.last_accessed - make_interval(secs => $5)`
	later := t0.Add(2 * time.Hour)
	tag, err := s.pool.Exec(t.Context(), previous, []string{"npm", "npm"}, []string{"a", "a"}, []string{"1", "2"}, []time.Time{later, later}, time.Hour.Seconds())
	if err != nil || tag.RowsAffected() != 2 {
		t.Fatalf("the previous release's flush = %v, %v", tag, err)
	}
	if got := downloadsText(t, s, "npm", "a", 0); got != "1:5@0" {
		t.Errorf("counts after it = %q", got)
	}
	if at, err := s.GetAccess(t.Context(), "npm", "a", "1"); err != nil || !at.Equal(us(later)) {
		t.Errorf("last access after it = %v, %v", at, err)
	}
	mustTouch(t, s, 1, dl("npm", "a", "2", 1, later))
	if got := downloadsText(t, s, "npm", "a", 0); got != "2:1@120 1:5@0" {
		t.Errorf("counts of this release after it = %q", got)
	}
}

// TestPostgresDownloadsSince checks that counting begins with the
// migration, later than an upgraded database's access tracking, and again
// when tracking is turned back on.
func TestPostgresDownloadsSince(t *testing.T) {
	s := newTestPostgres(t)
	for name, tt := range map[string]struct{ tracking, counting, want time.Time }{
		"upgraded":  {t0, t0.Add(time.Hour), t0.Add(time.Hour)},
		"restarted": {t0.Add(2 * time.Hour), t0.Add(time.Hour), t0.Add(2 * time.Hour)},
	} {
		if _, err := s.pool.Exec(t.Context(), `UPDATE access_state SET tracking_since = $1, counting_since = $2`, tt.tracking, tt.counting); err != nil {
			t.Fatal(err)
		}
		if got, err := s.DownloadsSince(t.Context()); err != nil || !got.Equal(us(tt.want)) {
			t.Errorf("%s: DownloadsSince = %v, %v; want %v", name, got, err, tt.want)
		}
	}
}

// TestPostgresDownloadsHOT checks that counting rewrites no index: the
// updates of a table whose rows leave room on their page are HOT updates.
func TestPostgresDownloadsHOT(t *testing.T) {
	s := newTestPostgres(t)
	var indexed int
	if err := s.pool.QueryRow(t.Context(), `SELECT count(*) FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey)
		WHERE i.indrelid = 'access'::regclass AND a.attname IN ('downloads', 'last_downloaded', 'last_accessed')`).Scan(&indexed); err != nil || indexed != 0 {
		t.Errorf("%d indexed columns that a flush updates (%v): updates are no HOT updates", indexed, err)
	}
}
