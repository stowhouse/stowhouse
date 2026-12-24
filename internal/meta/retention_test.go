package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// The retention conformance suite (ADR 0040): every conditional delete
// keeps its unit when one of the conditions its plan used no longer
// holds, on Postgres (TestPostgresRetention) and the in-memory store
// (TestInMemoryRetention). Postgres's tracking start is the migration's
// time, so the suite puts "unused" cutoffs in the future and "used"
// accesses further still.

func TestPostgresRetention(t *testing.T) {
	testDSN(t)
	for name, fn := range RetentionConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, autoPin(newTestPostgres(t))) })
	}
}

// retFar is a cutoff after every time the suite stores except retLater.
func retFar() time.Time { return time.Now().Add(24 * time.Hour) }

// retLater is a time after retFar.
func retLater() time.Time { return time.Now().Add(48 * time.Hour) }

func retKept(t *testing.T, err error, want string) {
	t.Helper()
	var k *RetentionKeptError
	if !errors.As(err, &k) || k.Reason != want || !errors.Is(err, ErrRetentionKept) {
		t.Fatalf("err = %v, want kept %q", err, want)
	}
}

func retPublish(t *testing.T, s Store, repo, name, version string, at time.Time, tags map[string]string) {
	t.Helper()
	_, err := s.PutHosted(context.Background(), HostedPublish{Repo: repo, Name: name,
		Version: &HostedVersion{Version: version}, Files: []HostedFile{hostedFile(name+"/-/"+name+"-"+version+".tgz", repo+name+version)},
		DistTags: tags, Claim: true, Actor: "ci", Time: at})
	if err != nil {
		t.Fatalf("publish %s %s: %v", name, version, err)
	}
}

func retVersionCond(repo, name, version string, created time.Time) HostedVersionCond {
	return HostedVersionCond{Repo: repo, Name: name, Version: version, CreatedAt: created, AgeBefore: retFar(), KeepNewer: 1}
}

func testRetentionTouchAccess(t *testing.T, s Store) {
	ctx := context.Background()
	if _, err := s.GetAccess(ctx, "npm", "a", "1.0.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetAccess of nothing = %v", err)
	}
	at := t0.Add(time.Hour)
	n, err := s.TouchAccess(ctx, []AccessTouch{
		{Repo: "npm", Name: "a", Version: "1.0.0", At: at},
		{Repo: "npm", Name: "a", Version: "1.0.0", At: at.Add(-time.Minute)}, // coalesced: the newest wins
		{Repo: "npm", Name: "b", Version: "", At: at},
		{Repo: "npm", Name: "bad\x00", Version: "1", At: at}, // not storable: dropped
		{Repo: "", Name: "c", At: at},                        // no repository: dropped
	}, time.Hour)
	if err != nil || n != 2 {
		t.Fatalf("TouchAccess = %d, %v; want 2", n, err)
	}
	if got, err := s.GetAccess(ctx, "npm", "a", "1.0.0"); err != nil || !got.Equal(us(at)) {
		t.Fatalf("GetAccess = %v, %v; want %v", got, err, at)
	}
	// Another replica's touch within resolution of the stored one writes
	// nothing (the cross-replica WHERE).
	if n, err := s.TouchAccess(ctx, []AccessTouch{{Repo: "npm", Name: "a", Version: "1.0.0", At: at.Add(30 * time.Minute)}}, time.Hour); err != nil || n != 0 {
		t.Fatalf("touch within resolution = %d, %v; want 0", n, err)
	}
	// An older touch never moves the time back.
	if n, err := s.TouchAccess(ctx, []AccessTouch{{Repo: "npm", Name: "a", Version: "1.0.0", At: t0}}, time.Hour); err != nil || n != 0 {
		t.Fatalf("older touch = %d, %v; want 0", n, err)
	}
	later := at.Add(2 * time.Hour)
	if n, err := s.TouchAccess(ctx, []AccessTouch{{Repo: "npm", Name: "a", Version: "1.0.0", At: later}}, time.Hour); err != nil || n != 1 {
		t.Fatalf("touch past resolution = %d, %v; want 1", n, err)
	}
	if got, _ := s.GetAccess(ctx, "npm", "a", "1.0.0"); !got.Equal(us(later)) {
		t.Fatalf("GetAccess = %v, want %v", got, later)
	}
	if n, err := s.TouchAccess(ctx, nil, time.Hour); err != nil || n != 0 {
		t.Fatalf("TouchAccess(nil) = %d, %v", n, err)
	}
	since, err := s.AccessTrackingSince(ctx)
	if err != nil || since.IsZero() {
		t.Fatalf("AccessTrackingSince = %v, %v", since, err)
	}
	// Many touches in one call span several statements.
	var many []AccessTouch
	for i := range 2500 {
		many = append(many, AccessTouch{Repo: "big", Name: "p", Version: string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676)), At: at})
	}
	if n, err := s.TouchAccess(ctx, many, time.Hour); err != nil || n != 2500 {
		t.Fatalf("TouchAccess(2500) = %d, %v", n, err)
	}
}

func testRetentionHostedListing(t *testing.T, s Store) {
	ctx := context.Background()
	retPublish(t, s, "staging", "lib", "1.0.0", t0, map[string]string{"latest": "1.0.0"})
	retPublish(t, s, "staging", "lib", "1.1.0", t0.Add(time.Hour), map[string]string{"latest": "1.1.0", "next": "1.1.0"})
	files := publishForPromotion(t, s, "staging", "app", "2.0.0", "ci", t0, "app/-/app-2.0.0.tgz", "app2")
	if _, err := s.PromoteHosted(ctx, promotion(s, "staging", "prod", "app", "2.0.0", files)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TouchAccess(ctx, []AccessTouch{{Repo: "staging", Name: "lib", Version: "1.0.0", At: t0.Add(5 * time.Hour)}}, time.Hour); err != nil {
		t.Fatal(err)
	}
	vs, err := s.RetentionHostedVersions(ctx, "staging", "lib")
	if err != nil || len(vs) != 2 {
		t.Fatalf("RetentionHostedVersions = %+v, %v", vs, err)
	}
	if v := vs[0]; v.Version != "1.0.0" || !v.CreatedAt.Equal(us(t0)) || len(v.DistTags) != 0 ||
		!v.LastAccessed.Equal(us(t0.Add(5*time.Hour))) || !v.PromotedAt.IsZero() || len(v.Files) != 1 || v.Files[0].Size == 0 {
		t.Errorf("1.0.0 = %+v", v)
	}
	if v := vs[1]; v.Version != "1.1.0" || !slices.Equal(v.DistTags, []string{"latest", "next"}) || !v.LastAccessed.IsZero() {
		t.Errorf("1.1.0 = %+v", v)
	}
	pv, err := s.RetentionHostedVersions(ctx, "prod", "app")
	if err != nil || len(pv) != 1 || !pv[0].PromotedAt.Equal(us(t0.Add(time.Hour))) || !pv[0].CreatedAt.Equal(us(t0)) {
		t.Fatalf("promoted = %+v, %v", pv, err)
	}
	if sv, _ := s.RetentionHostedVersions(ctx, "staging", "app"); len(sv) != 1 || !sv[0].PromotedAt.IsZero() {
		t.Errorf("the source of a promotion is not promoted into: %+v", sv)
	}
	if none, err := s.RetentionHostedVersions(ctx, "staging", "missing"); err != nil || len(none) != 0 {
		t.Errorf("missing package = %+v, %v", none, err)
	}
	if none, err := s.RetentionHostedVersions(ctx, "staging", "bad\x00"); err != nil || len(none) != 0 {
		t.Errorf("unstorable package = %+v, %v", none, err)
	}
}

func testRetentionDeleteHostedVersionIf(t *testing.T, s Store) {
	ctx := context.Background()
	retPublish(t, s, "r", "p", "1.0.0", t0, map[string]string{"latest": "1.0.0"})
	retPublish(t, s, "r", "p", "1.1.0", t0.Add(time.Hour), map[string]string{"latest": "1.1.0"})
	if err := s.SetHostedDistTag(ctx, "r", "p", "beta", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	retPublish(t, s, "r", "p", "1.2.0", t0.Add(2*time.Hour), map[string]string{"latest": "1.2.0"})
	if _, err := s.TouchAccess(ctx, []AccessTouch{{Repo: "r", Name: "p", Version: "1.1.0", At: retLater()}}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteHostedVersionIf(ctx, HostedVersionCond{Repo: "r"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("incomplete condition = %v", err)
	}
	if _, err := s.DeleteHostedVersionIf(ctx, retVersionCond("r", "p", "9.9.9", t0)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing version = %v", err)
	}
	if _, err := s.DeleteHostedVersionIf(ctx, retVersionCond("r", "bad\x00", "1", t0)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unstorable version = %v", err)
	}
	// Each kept reason, and nothing written.
	c := retVersionCond("r", "p", "1.0.0", t0)
	c.CreatedAt = t0.Add(time.Minute)
	_, err := s.DeleteHostedVersionIf(ctx, c)
	retKept(t, err, KeptChanged)
	_, err = s.DeleteHostedVersionIf(ctx, retVersionCond("r", "p", "1.0.0", t0))
	retKept(t, err, KeptTagged) // "beta" names it; nil ProtectTag protects with every tag
	c = retVersionCond("r", "p", "1.0.0", t0)
	c.ProtectTag = func(tag string) bool { return tag == "latest" }
	c.AgeBefore = us(t0)
	_, err = s.DeleteHostedVersionIf(ctx, c)
	retKept(t, err, KeptYoung)
	c = retVersionCond("r", "p", "1.1.0", t0.Add(time.Hour))
	c.ProtectTag = func(string) bool { return false }
	c.UnusedBefore = retFar()
	_, err = s.DeleteHostedVersionIf(ctx, c)
	retKept(t, err, KeptUsed)
	c = retVersionCond("r", "p", "1.1.0", t0.Add(time.Hour))
	c.ProtectTag = func(string) bool { return false }
	c.KeepNewer = 2
	_, err = s.DeleteHostedVersionIf(ctx, c)
	retKept(t, err, KeptRank)
	// 1.2.0 is newer but does not count (retention release_type).
	c.KeepNewer, c.Counts = 1, func(v string) bool { return v != "1.2.0" }
	_, err = s.DeleteHostedVersionIf(ctx, c)
	retKept(t, err, KeptRank)
	if v, err := s.ListHostedVersions(ctx, "r", "p"); err != nil || len(v) != 3 {
		t.Fatalf("a kept unit was written: %d versions, %v", len(v), err)
	}
	// RequireLatestTag keeps a package that lost its "latest" tag.
	retPublish(t, s, "r", "q", "1.0.0", t0, nil)
	retPublish(t, s, "r", "q", "2.0.0", t0.Add(time.Hour), nil)
	c = retVersionCond("r", "q", "1.0.0", t0)
	c.RequireLatestTag = true
	_, err = s.DeleteHostedVersionIf(ctx, c)
	retKept(t, err, KeptLatest)
	// Deleted: the version, its files, its tags and its access row.
	if _, err := s.TouchAccess(ctx, []AccessTouch{{Repo: "r", Name: "p", Version: "1.0.0", At: t0}}, time.Hour); err != nil {
		t.Fatal(err)
	}
	c = retVersionCond("r", "p", "1.0.0", t0)
	c.ProtectTag = func(tag string) bool { return tag == "latest" }
	c.UnusedBefore = retFar()
	files, err := s.DeleteHostedVersionIf(ctx, c)
	if err != nil || len(files) != 1 {
		t.Fatalf("DeleteHostedVersionIf = %v, %v", files, err)
	}
	if _, err := s.GetHostedVersion(ctx, "r", "p", "1.0.0"); !errors.Is(err, ErrNotFound) {
		t.Errorf("version still there: %v", err)
	}
	if tags, _ := s.GetHostedDistTags(ctx, "r", "p"); tags["beta"] != "" {
		t.Errorf("dist-tags = %v", tags)
	}
	if _, err := s.GetAccess(ctx, "r", "p", "1.0.0"); !errors.Is(err, ErrNotFound) {
		t.Errorf("access row still there: %v", err)
	}
	if _, err := s.GetHostedClaim(ctx, "r", "p"); err != nil {
		t.Errorf("retention released the claim: %v", err)
	}
}

func testRetentionPromotedVersion(t *testing.T, s Store) {
	ctx := context.Background()
	files := publishForPromotion(t, s, "staging", "app", "1.0.0", "ci", t0, "app/-/app-1.0.0.tgz", "one")
	publishForPromotion(t, s, "staging", "app", "1.1.0", "ci", t0.Add(time.Minute), "app/-/app-1.1.0.tgz", "two")
	if _, err := s.PromoteHosted(ctx, promotion(s, "staging", "prod", "app", "1.0.0", files)); err != nil {
		t.Fatal(err)
	}
	publishForPromotion(t, s, "prod", "app", "1.2.0", "ci", t0.Add(2*time.Hour), "app/-/app-1.2.0.tgz", "three")
	// In the target: protected, and aged from the promotion.
	c := retVersionCond("prod", "app", "1.0.0", t0)
	c.ProtectTag = func(string) bool { return false }
	c.ProtectPromoted = true
	_, err := s.DeleteHostedVersionIf(ctx, c)
	retKept(t, err, KeptPromoted)
	c.ProtectPromoted = false
	c.AgeBefore = us(t0.Add(30 * time.Minute)) // after publish, before the promotion
	_, err = s.DeleteHostedVersionIf(ctx, c)
	retKept(t, err, KeptYoung)
	// In the source: staging content like any other.
	c = retVersionCond("staging", "app", "1.0.0", t0)
	c.ProtectTag = func(string) bool { return false }
	c.ProtectPromoted = true
	if _, err := s.DeleteHostedVersionIf(ctx, c); err != nil {
		t.Fatalf("deleting a promoted-out version: %v", err)
	}
	if _, err := s.GetHostedVersion(ctx, "prod", "app", "1.0.0"); err != nil {
		t.Errorf("the target's copy went with the source's: %v", err)
	}
}

func testRetentionDeleteHostedFileIf(t *testing.T, s Store) {
	ctx := context.Background()
	put := func(path string, at time.Time) HostedFile {
		f := hostedFile(path, path+at.String())
		if _, err := s.PutHosted(ctx, HostedPublish{Repo: "gen", Name: path, Files: []HostedFile{f}, Redeploy: true, Actor: "ci", Time: at}); err != nil {
			t.Fatal(err)
		}
		return f
	}
	a := put("nightly/a.zip", t0)
	put("nightly/b.zip", t0.Add(time.Hour))
	put("nightly/sub/c.zip", t0.Add(2*time.Hour)) // another directory: not a sibling
	put("top.zip", t0)
	cond := func(path string, f HostedFile, at time.Time) HostedFileCond {
		return HostedFileCond{Repo: "gen", Path: path, Digest: f.Digest, CreatedAt: at, AgeBefore: retFar()}
	}
	if _, err := s.DeleteHostedFileIf(ctx, HostedFileCond{Repo: "gen"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("incomplete = %v", err)
	}
	if _, err := s.DeleteHostedFileIf(ctx, cond("nightly/zz", a, t0)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing = %v", err)
	}
	if _, err := s.DeleteHostedFileIf(ctx, cond("bad\x00", a, t0)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unstorable = %v", err)
	}
	c := cond("nightly/a.zip", a, t0)
	c.Digest = blob.Sum([]byte("other"))
	_, err := s.DeleteHostedFileIf(ctx, c)
	retKept(t, err, KeptChanged)
	c = cond("nightly/a.zip", a, t0)
	c.AgeBefore = us(t0)
	_, err = s.DeleteHostedFileIf(ctx, c)
	retKept(t, err, KeptYoung)
	c = cond("nightly/a.zip", a, t0)
	c.KeepNewer = 2 // only b.zip is newer in nightly/
	_, err = s.DeleteHostedFileIf(ctx, c)
	retKept(t, err, KeptRank)
	if _, err := s.TouchAccess(ctx, []AccessTouch{{Repo: "gen", Name: "nightly/a.zip", At: retLater()}}, time.Hour); err != nil {
		t.Fatal(err)
	}
	c = cond("nightly/a.zip", a, t0)
	c.UnusedBefore = retFar()
	_, err = s.DeleteHostedFileIf(ctx, c)
	retKept(t, err, KeptUsed)
	c = cond("nightly/a.zip", a, t0)
	c.KeepNewer = 1
	f, err := s.DeleteHostedFileIf(ctx, c)
	if err != nil || f.Path != "nightly/a.zip" {
		t.Fatalf("DeleteHostedFileIf = %+v, %v", f, err)
	}
	if _, err := s.GetAccess(ctx, "gen", "nightly/a.zip", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("access row kept: %v", err)
	}
	// A versioned file is no generic file.
	retPublish(t, s, "gen2", "p", "1.0.0", t0, nil)
	vf := hostedFile("p/-/p-1.0.0.tgz", "gen2p1.0.0")
	_, err = s.DeleteHostedFileIf(ctx, HostedFileCond{Repo: "gen2", Path: vf.Path, Digest: vf.Digest, CreatedAt: t0, AgeBefore: retFar()})
	retKept(t, err, KeptChanged)
	files, err := s.RetentionHostedFiles(ctx, "gen", "", 10)
	if err != nil || len(files) != 3 || files[0].Path != "nightly/b.zip" {
		t.Fatalf("RetentionHostedFiles = %+v, %v", files, err)
	}
	if page, err := s.RetentionHostedFiles(ctx, "gen", "nightly/b.zip", 1); err != nil || len(page) != 1 || page[0].Path != "nightly/sub/c.zip" {
		t.Errorf("page = %+v, %v", page, err)
	}
	if _, err := s.RetentionHostedFiles(ctx, "gen", "", 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("limit 0 = %v", err)
	}
}

func testRetentionDeleteSnapshotBuildIf(t *testing.T, s Store) {
	ctx := context.Background()
	const name, version, dir = "com.acme:app", "1.0-SNAPSHOT", "com/acme/app/1.0-SNAPSHOT/"
	put := func(file string, at time.Time) RetentionFile {
		f := hostedFile(dir+file, file+at.String())
		_, err := s.PutHosted(ctx, HostedPublish{Repo: "mvn", Name: name, Version: &HostedVersion{Version: version}, AddToVersion: true,
			Files: []HostedFile{f}, Claim: true, Redeploy: true, Actor: "ci", Time: at})
		if err != nil {
			t.Fatal(err)
		}
		return RetentionFile{Path: f.Path, Digest: f.Digest, Size: f.Size}
	}
	old := []RetentionFile{put("app-1.0-20261101.120000-1.jar", t0), put("app-1.0-20261101.120000-1.pom", t0.Add(time.Minute))}
	mid := put("app-1.0-20261102.120000-2.jar", t0.Add(time.Hour))
	top := put("app-1.0-20261103.120000-3.jar", t0.Add(2*time.Hour))
	put("app-1.0-SNAPSHOT.jar", t0)
	cond := func() SnapshotBuildCond {
		return SnapshotBuildCond{Repo: "mvn", Name: name, Version: version, Files: slices.Clone(old), AgeBefore: retFar(),
			Newer: []string{top.Path, mid.Path}}
	}
	for what, c := range map[string]SnapshotBuildCond{
		"no files":        {Repo: "mvn", Name: name, Version: version, AgeBefore: retFar(), Newer: []string{top.Path}},
		"no newer file":   {Repo: "mvn", Name: name, Version: version, Files: old, AgeBefore: retFar()},
		"an empty path":   {Repo: "mvn", Name: name, Version: version, Files: old, AgeBefore: retFar(), Newer: []string{""}},
		"a repeated path": {Repo: "mvn", Name: name, Version: version, Files: old, AgeBefore: retFar(), Newer: []string{top.Path, top.Path}},
		"no age":          {Repo: "mvn", Name: name, Version: version, Files: old, Newer: []string{top.Path}},
		"no version":      {Repo: "mvn", Name: name, Files: old, AgeBefore: retFar(), Newer: []string{top.Path}},
	} {
		if _, err := s.DeleteSnapshotBuildIf(ctx, c); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s = %v, want ErrInvalid", what, err)
		}
	}
	c := cond()
	c.Version = "2.0-SNAPSHOT"
	if _, err := s.DeleteSnapshotBuildIf(ctx, c); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing version = %v", err)
	}
	c = cond()
	c.Files[0].Digest = blob.Sum([]byte("other"))
	_, err := s.DeleteSnapshotBuildIf(ctx, c)
	retKept(t, err, KeptChanged)
	c = cond()
	c.Files = append(c.Files, RetentionFile{Path: dir + "app-1.0-20261101.120000-1.module", Digest: blob.Sum([]byte("gone"))})
	_, err = s.DeleteSnapshotBuildIf(ctx, c)
	retKept(t, err, KeptChanged)
	c = cond()
	c.AgeBefore = us(t0.Add(time.Minute)) // the jar is older, the pom is not
	_, err = s.DeleteSnapshotBuildIf(ctx, c)
	retKept(t, err, KeptYoung)
	c = cond()
	c.Newer = append(c.Newer, dir+"app-1.0-20261104.120000-4.jar") // a file the plan counted, gone since
	_, err = s.DeleteSnapshotBuildIf(ctx, c)
	retKept(t, err, KeptRank)
	// A file of another version does not stand in for one of this one.
	other := hostedFile("com/acme/app/2.0-SNAPSHOT/app-2.0-20261104.120000-1.jar", "other")
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "mvn", Name: name, Version: &HostedVersion{Version: "2.0-SNAPSHOT"},
		Files: []HostedFile{other}, Claim: true, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	c = cond()
	c.Newer = []string{other.Path}
	_, err = s.DeleteSnapshotBuildIf(ctx, c)
	retKept(t, err, KeptRank)
	c = cond()
	c.Newer = []string{top.Path, "a\x00b"}
	_, err = s.DeleteSnapshotBuildIf(ctx, c)
	retKept(t, err, KeptRank)
	if fs, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "mvn", Name: name}); err != nil || len(fs) != 6 {
		t.Fatalf("a kept build lost files: %+v, %v", fs, err)
	}
	if _, err := s.TouchAccess(ctx, []AccessTouch{{Repo: "mvn", Name: name, Version: version, At: retLater()}}, time.Hour); err != nil {
		t.Fatal(err)
	}
	files, err := s.DeleteSnapshotBuildIf(ctx, cond())
	if err != nil || len(files) != 2 || files[0].Path != old[0].Path || files[1].Path != old[1].Path {
		t.Fatalf("DeleteSnapshotBuildIf = %+v, %v", files, err)
	}
	fs, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "mvn", Name: name})
	if err != nil || len(fs) != 4 {
		t.Fatalf("files left = %+v, %v", fs, err)
	}
	// The version and its access row stay: downloads are per version.
	if _, err := s.GetHostedVersion(ctx, "mvn", name, version); err != nil {
		t.Errorf("version went with a build: %v", err)
	}
	if _, err := s.GetAccess(ctx, "mvn", name, version); err != nil {
		t.Errorf("access row went with a build: %v", err)
	}
	// Deleted already: the files are gone, so the condition has changed.
	_, err = s.DeleteSnapshotBuildIf(ctx, cond())
	retKept(t, err, KeptChanged)
}

func retArtifact(t *testing.T, s Store, repo, eco, name, version, file string, at time.Time) {
	t.Helper()
	err := s.PutArtifact(context.Background(), Artifact{ArtifactKey: ArtifactKey{Repo: repo,
		Coordinates: coord.Coordinates{Ecosystem: eco, Name: name, Version: version}, Filename: file},
		Digest: blob.Sum([]byte(repo + name + version + file)), Size: 10, UpstreamURL: "https://up.example/" + file, CreatedAt: at})
	if err != nil {
		t.Fatal(err)
	}
}

func testRetentionDeleteArtifactsIf(t *testing.T, s Store) {
	ctx := context.Background()
	retArtifact(t, s, "pypi", "pypi", "req", "1.0", "req-1.0.tar.gz", t0)
	retArtifact(t, s, "pypi", "pypi", "req", "1.0", "req-1.0-py3-none-any.whl", t0.Add(time.Minute))
	retArtifact(t, s, "pypi", "pypi", "req", "2.0", "req-2.0.tar.gz", t0)
	cs, err := s.RetentionCachedVersions(ctx, "pypi", "req")
	if err != nil || len(cs) != 2 || len(cs[0].Files) != 2 || !cs[0].CreatedAt.Equal(us(t0.Add(time.Minute))) || cs[0].Files[0].Path != "req-1.0-py3-none-any.whl" {
		t.Fatalf("RetentionCachedVersions = %+v, %v", cs, err)
	}
	cond := CachedCond{Repo: "pypi", Ecosystem: "pypi", Name: "req", Version: "1.0", CreatedBefore: retFar(), UnusedBefore: retFar()}
	if _, err := s.DeleteArtifactsIf(ctx, CachedCond{Repo: "pypi"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("incomplete = %v", err)
	}
	missing := cond
	missing.Version = "9"
	if _, err := s.DeleteArtifactsIf(ctx, missing); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing = %v", err)
	}
	young := cond
	young.CreatedBefore = us(t0.Add(time.Minute)) // one file is that young
	_, err = s.DeleteArtifactsIf(ctx, young)
	retKept(t, err, KeptYoung)
	if _, err := s.TouchAccess(ctx, []AccessTouch{{Repo: "pypi", Name: "req", Version: "2.0", At: retLater()}}, time.Hour); err != nil {
		t.Fatal(err)
	}
	// 2.0 is used; 1.0 is not, unless last use is measured name-wide.
	wide := cond
	wide.NameWide = true
	_, err = s.DeleteArtifactsIf(ctx, wide)
	retKept(t, err, KeptUsed)
	arts, err := s.DeleteArtifactsIf(ctx, cond)
	if err != nil || len(arts) != 2 || arts[0].Filename != "req-1.0-py3-none-any.whl" || arts[0].Coordinates.Version != "1.0" {
		t.Fatalf("DeleteArtifactsIf = %+v, %v", arts, err)
	}
	if left, _ := s.RetentionCachedVersions(ctx, "pypi", "req"); len(left) != 1 || left[0].Version != "2.0" || left[0].LastAccessed.IsZero() {
		t.Errorf("left = %+v", left)
	}
	used := cond
	used.Version = "2.0"
	_, err = s.DeleteArtifactsIf(ctx, used)
	retKept(t, err, KeptUsed)

	// A cached generic file is a document too, which goes with it; the
	// document of the same key in another repository, or of another
	// format, stays.
	doc := func(repo, key string) Document {
		return Document{Repo: repo, Key: key, FetchedAt: t0, Digest: blob.Sum([]byte(repo + key)), Size: 1}
	}
	retArtifact(t, s, "raw", "generic", "tools/a.tgz", "-", "a.tgz", t0)
	retArtifact(t, s, "npm", "npm", "tools", "1.0.0", "tools-1.0.0.tgz", t0)
	for _, d := range []Document{doc("raw", "tools/a.tgz"), doc("raw", "tools/b.tgz"), doc("raw2", "tools/a.tgz"), doc("npm", "tools")} {
		if err := s.PutDocument(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []CachedCond{
		{Repo: "raw", Ecosystem: "generic", Name: "tools/a.tgz", Version: "-", CreatedBefore: retFar(), UnusedBefore: retFar()},
		{Repo: "npm", Ecosystem: "npm", Name: "tools", Version: "1.0.0", CreatedBefore: retFar(), UnusedBefore: retFar()},
	} {
		if _, err := s.DeleteArtifactsIf(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.GetDocument(ctx, "raw", "tools/a.tgz"); !errors.Is(err, ErrNotFound) {
		t.Errorf("document of the evicted file: %v, want ErrNotFound", err)
	}
	for _, d := range []Document{doc("raw", "tools/b.tgz"), doc("raw2", "tools/a.tgz"), doc("npm", "tools")} {
		if _, err := s.GetDocument(ctx, d.Repo, d.Key); err != nil {
			t.Errorf("document %s %s: %v", d.Repo, d.Key, err)
		}
	}
}

// retImage pushes an image: config and layer blobs linked, a manifest
// referencing them tagged tag, at at.
func retManifest(t *testing.T, s Store, repo, name, content, tag string, subject blob.Digest, refs []OCIRef, at time.Time) blob.Digest {
	t.Helper()
	ctx := context.Background()
	for _, r := range refs {
		if r.Kind == OCIRefBlob {
			if err := s.LinkOCIBlob(ctx, OCIBlobLink{Repo: repo, Name: name, Digest: r.Digest, CreatedAt: at, CreatedBy: "ci"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	d := blob.Sum([]byte(content))
	_, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: OCIManifest{Repo: repo, Name: name, Digest: d,
		MediaType: "application/vnd.oci.image.manifest.v1+json", Subject: subject, Size: int64(len(content))},
		Refs: refs, Tag: tag, MoveTag: true, Actor: "ci", Time: at})
	if err != nil {
		t.Fatalf("push %s: %v", content, err)
	}
	return d
}

func testRetentionOCI(t *testing.T, s Store) {
	ctx := context.Background()
	layer := blob.Sum([]byte("layer"))
	child := retManifest(t, s, "oci", "app", "child", "", blob.Digest{}, []OCIRef{{Kind: OCIRefBlob, Digest: layer}}, t0)
	index := retManifest(t, s, "oci", "app", "index", "v1", blob.Digest{}, []OCIRef{{Kind: OCIRefManifest, Digest: child}}, t0.Add(time.Minute))
	sig := retManifest(t, s, "oci", "app", "sig", "sha256-"+index.Hex()+".sig", index, nil, t0.Add(2*time.Minute))
	old := retManifest(t, s, "oci", "app", "old", "", blob.Digest{}, nil, t0)
	if err := s.LinkOCIBlob(ctx, OCIBlobLink{Repo: "oci", Name: "other", Digest: layer, CreatedAt: t0, CreatedBy: "ci"}); err != nil {
		t.Fatal(err)
	}
	names, err := s.ListOCINames(ctx, "oci", "", 10)
	if err != nil || !slices.Equal(names, []string{"app", "other"}) {
		t.Fatalf("ListOCINames = %v, %v", names, err)
	}
	if page, _ := s.ListOCINames(ctx, "oci", "app", 1); !slices.Equal(page, []string{"other"}) {
		t.Errorf("page = %v", page)
	}
	if _, err := s.ListOCINames(ctx, "oci", "", 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("limit 0 = %v", err)
	}
	img, err := s.RetentionOCIImage(ctx, "oci", "app")
	if err != nil || len(img.Tags) != 2 || len(img.Manifests) != 4 || len(img.Links) != 1 {
		t.Fatalf("RetentionOCIImage = %+v, %v", img, err)
	}
	if img.Tags[0].Tag != "sha256-"+index.Hex()+".sig" || img.Tags[1].Tag != "v1" || !img.Tags[1].UpdatedAt.Equal(us(t0.Add(time.Minute))) {
		t.Errorf("tags = %+v", img.Tags)
	}
	for _, m := range img.Manifests {
		switch m.Digest {
		case index:
			if !slices.Equal(m.Children, []blob.Digest{child}) {
				t.Errorf("index = %+v", m)
			}
		case child:
			if !slices.Equal(m.Blobs, []blob.Digest{layer}) {
				t.Errorf("child = %+v", m)
			}
		case sig:
			if m.Subject != index {
				t.Errorf("sig = %+v", m)
			}
		}
	}
	// A tag pushed again moves its updated_at.
	retManifest(t, s, "oci", "app", "index", "v1", blob.Digest{}, []OCIRef{{Kind: OCIRefManifest, Digest: child}}, t0.Add(time.Hour))
	img, _ = s.RetentionOCIImage(ctx, "oci", "app")
	if !img.Tags[1].UpdatedAt.Equal(us(t0.Add(time.Hour))) {
		t.Errorf("re-push did not bump updated_at: %+v", img.Tags[1])
	}

	// Tags.
	tc := OCITagCond{Repo: "oci", Name: "app", Tag: "v1", Digest: index, UpdatedAt: t0.Add(time.Minute), UpdatedBefore: retFar(), KeepNewer: 1}
	if err := s.DeleteOCITagIf(ctx, OCITagCond{Repo: "oci"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("incomplete = %v", err)
	}
	missing := tc
	missing.Tag = "nope"
	if err := s.DeleteOCITagIf(ctx, missing); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing = %v", err)
	}
	retKept(t, s.DeleteOCITagIf(ctx, tc), KeptChanged) // pushed again since
	tc.UpdatedAt = t0.Add(time.Hour)
	retKept(t, s.DeleteOCITagIf(ctx, tc), KeptRank) // no newer counted tag
	retManifest(t, s, "oci", "app", "index", "other", blob.Digest{}, []OCIRef{{Kind: OCIRefManifest, Digest: child}}, t0.Add(90*time.Minute))
	left := tc
	left.Counts = func(tag string) bool { return tag != "other" }
	retKept(t, s.DeleteOCITagIf(ctx, left), KeptRank) // "other" is newer but does not count
	left.Counts = func(tag string) bool { return tag != "v1" }
	retKept(t, s.DeleteOCITagIf(ctx, left), KeptRank) // the tag itself does not count
	if _, err := s.DeleteOCITag(ctx, "oci", "app", "other"); err != nil {
		t.Fatal(err)
	}
	imm := tc
	imm.Immutable = []string{"v*"}
	retKept(t, s.DeleteOCITagIf(ctx, imm), KeptImmutable)
	retManifest(t, s, "oci", "app", "index", "v2", blob.Digest{}, []OCIRef{{Kind: OCIRefManifest, Digest: child}}, t0.Add(2*time.Hour))

	// Manifests: tagged, referenced, a referrer of a live subject, used.
	mc := func(d blob.Digest) OCIManifestCond {
		return OCIManifestCond{Repo: "oci", Name: "app", Digest: d, CreatedBefore: retFar(), UnusedBefore: retFar()}
	}
	if _, err := s.DeleteOCIManifestIf(ctx, OCIManifestCond{Repo: "oci"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("incomplete = %v", err)
	}
	if _, err := s.DeleteOCIManifestIf(ctx, mc(blob.Sum([]byte("none")))); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing = %v", err)
	}
	_, err = s.DeleteOCIManifestIf(ctx, mc(index))
	retKept(t, err, KeptTagged)
	_, err = s.DeleteOCIManifestIf(ctx, mc(child))
	retKept(t, err, KeptReferenced)
	_, err = s.DeleteOCIManifestIf(ctx, mc(sig))
	retKept(t, err, KeptReferenced) // its subject is tagged
	young := mc(old)
	young.CreatedBefore = us(t0)
	_, err = s.DeleteOCIManifestIf(ctx, young)
	retKept(t, err, KeptYoung)
	if _, err := s.TouchAccess(ctx, []AccessTouch{{Repo: "oci", Name: "app", Version: OCIDigestVersion(old), At: retLater()}}, time.Hour); err != nil {
		t.Fatal(err)
	}
	_, err = s.DeleteOCIManifestIf(ctx, mc(old))
	retKept(t, err, KeptUsed)
	immTag := mc(sig)
	immTag.Immutable = []string{"sha256-*"}
	_, err = s.DeleteOCIManifestIf(ctx, immTag)
	retKept(t, err, KeptImmutable)

	// The tags go, then the index, then its signature (with its fallback
	// tag) and child; the layer's link last.
	tc = OCITagCond{Repo: "oci", Name: "app", Tag: "v1", Digest: index, UpdatedAt: t0.Add(time.Hour), UpdatedBefore: retFar(), KeepNewer: 1}
	if err := s.DeleteOCITagIf(ctx, tc); err != nil {
		t.Fatalf("DeleteOCITagIf v1: %v", err)
	}
	if _, err := s.DeleteOCITag(ctx, "oci", "app", "v2"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteOCIBlobLinkIf(ctx, OCILinkCond{Repo: "oci"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("incomplete link condition = %v", err)
	}
	lc := OCILinkCond{Repo: "oci", Name: "app", Digest: layer, CreatedBefore: retFar()}
	retKept(t, s.DeleteOCIBlobLinkIf(ctx, lc), KeptReferenced)
	if tags, err := s.DeleteOCIManifestIf(ctx, mc(index)); err != nil || len(tags) != 0 {
		t.Fatalf("delete index = %v, %v", tags, err)
	}
	tags, err := s.DeleteOCIManifestIf(ctx, mc(sig))
	if err != nil || !slices.Equal(tags, []string{"sha256-" + index.Hex() + ".sig"}) {
		t.Fatalf("delete signature = %v, %v", tags, err)
	}
	if _, err := s.DeleteOCIManifestIf(ctx, mc(child)); err != nil {
		t.Fatalf("delete child: %v", err)
	}
	young2 := lc
	young2.CreatedBefore = us(t0)
	retKept(t, s.DeleteOCIBlobLinkIf(ctx, young2), KeptYoung)
	missingLink := lc
	missingLink.Digest = blob.Sum([]byte("none"))
	if err := s.DeleteOCIBlobLinkIf(ctx, missingLink); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing link = %v", err)
	}
	if err := s.DeleteOCIBlobLinkIf(ctx, lc); err != nil {
		t.Fatalf("DeleteOCIBlobLinkIf: %v", err)
	}
	if _, err := s.GetOCIBlobLink(ctx, "oci", "other", layer); err != nil {
		t.Errorf("another image's link went too: %v", err)
	}
	img, _ = s.RetentionOCIImage(ctx, "oci", "app")
	if len(img.Manifests) != 1 || img.Manifests[0].Digest != old || len(img.Tags) != 0 || len(img.Links) != 0 {
		t.Errorf("left = %+v", img)
	}
}

func testRetentionSweepAccess(t *testing.T, s Store) {
	ctx := context.Background()
	retPublish(t, s, "h", "p", "1.0.0", t0, nil)
	retArtifact(t, s, "px", "npm", "q", "1.0.0", "q.tgz", t0)
	d := retManifest(t, s, "o", "img", "m", "", blob.Digest{}, nil, t0)
	put := hostedFile("f.zip", "f")
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "g", Name: "f.zip", Files: []HostedFile{put}, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TouchAccess(ctx, []AccessTouch{
		{Repo: "h", Name: "p", Version: "1.0.0", At: t0}, {Repo: "h", Name: "p", Version: "0.9.0", At: t0},
		{Repo: "h", Name: "p", Version: "0.8.0", At: retLater()}, // too recent to sweep
		{Repo: "px", Name: "q", Version: "1.0.0", At: t0}, {Repo: "px", Name: "q", Version: "0.1", At: t0},
		{Repo: "o", Name: "img", Version: OCIDigestVersion(d), At: t0}, {Repo: "o", Name: "img", Version: "sha256:zz", At: t0},
		{Repo: "g", Name: "f.zip", At: t0}, {Repo: "g", Name: "gone.zip", At: t0},
	}, time.Hour); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ repo, kind, gone string }{
		{"h", RetentionKindVersion, "0.9.0"}, {"px", RetentionKindCached, "0.1"},
		{"o", RetentionKindManifest, "sha256:zz"}, {"g", RetentionKindFile, ""},
	} {
		n, err := s.SweepOrphanAccess(ctx, c.repo, c.kind, retFar(), 100)
		if err != nil || n != 1 {
			t.Errorf("SweepOrphanAccess(%s) = %d, %v; want 1", c.repo, n, err)
		}
	}
	if _, err := s.GetAccess(ctx, "h", "p", "0.8.0"); err != nil {
		t.Errorf("a recent orphan was swept: %v", err)
	}
	for _, k := range [][3]string{{"h", "p", "1.0.0"}, {"px", "q", "1.0.0"}, {"o", "img", OCIDigestVersion(d)}, {"g", "f.zip", ""}} {
		if _, err := s.GetAccess(ctx, k[0], k[1], k[2]); err != nil {
			t.Errorf("a live unit's access row %v was swept: %v", k, err)
		}
	}
	if _, err := s.SweepOrphanAccess(ctx, "h", "nope", retFar(), 10); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown kind = %v", err)
	}
	if _, err := s.SweepOrphanAccess(ctx, "h", RetentionKindVersion, retFar(), 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("limit 0 = %v", err)
	}
	if n, err := s.SweepOrphanAccess(ctx, "bad\x00", RetentionKindVersion, retFar(), 10); err != nil || n != 0 {
		t.Errorf("unstorable repo = %d, %v", n, err)
	}
}

// testRetentionSweepFacts: the facts sweep deletes the attestations and
// SBOMs of coordinates no repository holds, whatever removed them
// (retention, an admin delete, an unpublish), once past the grace, and
// keeps those still held, created inside the grace or re-verified inside
// it.
func testRetentionSweepFacts(t *testing.T, s Store) {
	ctx := context.Background()
	put := func(c string, created, verified time.Time) {
		a := testAttestation(t, c, sha512Digest, "bundle-"+c)
		a.CreatedAt, a.VerifiedAt = created, verified
		if !verified.IsZero() {
			a.TrustedRootID = "public-good"
		}
		if _, err := s.PutAttestation(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	put("npm:gone@1.0.0", t0, time.Time{})          // held nowhere: swept
	put("npm:young@1.0.0", retLater(), time.Time{}) // created inside the grace: kept
	put("npm:verified@1.0.0", t0, retLater())       // a proxy re-verified it inside the grace: kept
	put("npm:copied@1.0.0", t0, time.Time{})        // a promoted copy still holds it: kept
	put("npm:cached@1.0.0", t0, time.Time{})        // a proxy still caches it: kept
	put("npm:deleted@1.0.0", t0, time.Time{})       // an admin deleted its version: swept
	// SBOMs (ADR 0036) follow the same rule as attestations.
	var gone SBOM
	for _, c := range []string{"npm:gone@1.0.0", "npm:young@1.0.0", "npm:copied@1.0.0"} {
		sb := testSBOM(t, c, "artifact-"+c, "sbom-"+c)
		if c == "npm:young@1.0.0" {
			sb.CreatedAt = retLater()
		}
		stored, _, err := s.PutSBOM(ctx, sb, sbomComponents)
		if err != nil {
			t.Fatal(err)
		}
		if c == "npm:gone@1.0.0" {
			gone = stored
		}
	}
	// The swept SBOM's scan result goes with it, which moves the scan
	// generation (ADR 0042): its findings no longer count.
	if _, err := s.PutScanResult(ctx, testScanResult(gone.ID, "trivy", t0, testFindings[:1])); err != nil {
		t.Fatal(err)
	}
	genBefore, err := s.ScanGeneration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	retPublish(t, s, "prod", "copied", "1.0.0", t0, nil)
	retArtifact(t, s, "px", "npm", "cached", "1.0.0", "cached.tgz", t0)
	retPublish(t, s, "staging", "deleted", "1.0.0", t0, nil)
	if _, err := s.DeleteHostedVersion(ctx, "staging", "deleted", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"npm:gone@1.0.0", "npm:copied@1.0.0"} {
		if _, _, err := s.PutVEX(ctx, testVEXDocument(t, c, "artifact-"+c, "vex", "ci")); err != nil {
			t.Fatal(err)
		}
	}
	genBefore += 2 // Those moved it too.
	n, err := s.SweepOrphanFacts(ctx, retFar())
	if err != nil || n != 4 {
		t.Fatalf("SweepOrphanFacts = %d, %v; want 4 (two attestations, an SBOM and a VEX document)", n, err)
	}
	for c, want := range map[string]int{"npm:gone@1.0.0": 0, "npm:copied@1.0.0": 1} {
		got, err := s.ListVEX(ctx, VEXFilter{Coordinates: mustCoord(t, c)})
		if err != nil || len(got) != want {
			t.Errorf("%s: %d VEX documents, %v; want %d", c, len(got), err, want)
		}
	}
	if g, err := s.ScanGeneration(ctx); err != nil || g <= genBefore {
		t.Errorf("scan generation after the sweep = %d, %v; want more than %d", g, err, genBefore)
	}
	for c, want := range map[string]int{"npm:gone@1.0.0": 0, "npm:young@1.0.0": 1, "npm:copied@1.0.0": 1} {
		got, err := s.ListSBOMs(ctx, SBOMFilter{Coordinates: mustCoord(t, c)})
		if err != nil || len(got) != want {
			t.Errorf("%s: %d SBOMs, %v; want %d", c, len(got), err, want)
		}
	}
	for c, want := range map[string]int{"npm:gone@1.0.0": 0, "npm:young@1.0.0": 1, "npm:verified@1.0.0": 1, "npm:copied@1.0.0": 1,
		"npm:cached@1.0.0": 1, "npm:deleted@1.0.0": 0} {
		got, err := s.ListAttestations(ctx, mustCoord(t, c))
		if err != nil || len(got) != want {
			t.Errorf("%s: %d attestations, %v; want %d", c, len(got), err, want)
		}
	}
	// More orphans than one page holds all go in one sweep.
	for i := range factsSweepPage + 1 {
		put(fmt.Sprintf("npm:many@1.0.%d", i), t0, time.Time{})
	}
	if n, err := s.SweepOrphanFacts(ctx, retFar()); err != nil || n != factsSweepPage+1 {
		t.Errorf("sweep of %d orphans = %d, %v", factsSweepPage+1, n, err)
	}
}

func testRetentionRuns(t *testing.T, s Store) {
	ctx := context.Background()
	if _, err := s.StartRetentionRun(ctx, RetentionRun{Mode: "nope", Trigger: "cli", Principal: "a"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad mode = %v", err)
	}
	if _, err := s.StartRetentionRun(ctx, RetentionRun{Mode: RetentionModeDryRun}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no trigger = %v", err)
	}
	id1, err := s.StartRetentionRun(ctx, RetentionRun{Mode: RetentionModeDryRun, Trigger: "cli", Principal: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	id2, err := s.StartRetentionRun(ctx, RetentionRun{Mode: RetentionModeDelete, Trigger: "api", Principal: "bob", Forced: true})
	if err != nil || id2 <= id1 {
		t.Fatalf("second run = %d, %v", id2, err)
	}
	got, err := s.GetRetentionRun(ctx, id1)
	if err != nil || got.State != RetentionRunning || got.StartedAt.IsZero() || !got.FinishedAt.IsZero() {
		t.Fatalf("running run = %+v, %v", got, err)
	}
	sum := RetentionSummary{Repos: []RetentionRepoSummary{{Repo: "npm", Hash: "abc", Considered: 3, Delete: 1, Deleted: 1, Bytes: 9}}, Facts: 2}
	if err := s.FinishRetentionRun(ctx, RetentionRun{ID: id1, Mode: RetentionModeDryRun, Trigger: "cli", Principal: "alice",
		State: RetentionDone, Summary: sum}); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishRetentionRun(ctx, RetentionRun{ID: 999999, Mode: RetentionModeDryRun, Trigger: "cli", Principal: "a", State: RetentionDone}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("finish missing = %v", err)
	}
	if err := s.FinishRetentionRun(ctx, RetentionRun{ID: id1, Mode: RetentionModeDryRun, Trigger: "cli", Principal: "a", State: "odd"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("finish bad state = %v", err)
	}
	got, _ = s.GetRetentionRun(ctx, id1)
	if got.State != RetentionDone || got.FinishedAt.IsZero() || len(got.Summary.Repos) != 1 || got.Summary.Repos[0].Bytes != 9 || got.Summary.Facts != 2 {
		t.Errorf("finished run = %+v", got)
	}
	if _, err := s.GetRetentionRun(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing run = %v", err)
	}
	runs, err := s.ListRetentionRuns(ctx, 10)
	if err != nil || len(runs) != 2 || runs[0].ID != id2 || !runs[0].Forced {
		t.Fatalf("ListRetentionRuns = %+v, %v", runs, err)
	}
	if _, err := s.ListRetentionRuns(ctx, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("limit 0 = %v", err)
	}
	// Items: validated, paged, filtered.
	if err := s.AddRetentionItems(ctx, []RetentionItem{{RunID: id1}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad item = %v", err)
	}
	if err := s.AddRetentionItems(ctx, nil); err != nil {
		t.Fatalf("no items = %v", err)
	}
	var items []RetentionItem
	for i := range 5 {
		action := RetentionDeleted
		if i%2 == 1 {
			action = RetentionProtected
		}
		items = append(items, RetentionItem{RunID: id1, Repo: "npm", Ecosystem: "npm", Kind: RetentionKindVersion, Name: "p",
			Version: "1.0." + string(rune('0'+i)), Action: action, Reason: "r", Bytes: int64(i), Age: t0, LastUsed: t0.Add(time.Hour)})
	}
	items = append(items, RetentionItem{RunID: id2, Repo: "other", Ecosystem: "npm", Kind: RetentionKindVersion, Name: "x", Action: RetentionDeleted})
	if err := s.AddRetentionItems(ctx, items); err != nil {
		t.Fatal(err)
	}
	page, err := s.ListRetentionItems(ctx, RetentionItemFilter{RunID: id1, Limit: 2})
	if err != nil || len(page.Items) != 2 || page.Items[0].Version != "1.0.0" || !page.Items[0].Age.Equal(us(t0)) || len(page.Seqs) != 2 {
		t.Fatalf("first page = %+v, %v", page, err)
	}
	next, _ := s.ListRetentionItems(ctx, RetentionItemFilter{RunID: id1, After: page.Seqs[1], Limit: 10})
	if len(next.Items) != 3 || next.Items[0].Version != "1.0.2" {
		t.Errorf("next page = %+v", next.Items)
	}
	prot, _ := s.ListRetentionItems(ctx, RetentionItemFilter{RunID: id1, Action: RetentionProtected, Limit: 10})
	if len(prot.Items) != 2 {
		t.Errorf("protected = %+v", prot.Items)
	}
	if other, _ := s.ListRetentionItems(ctx, RetentionItemFilter{RunID: id2, Repo: "other", Limit: 10}); len(other.Items) != 1 || !other.Items[0].Age.IsZero() {
		t.Errorf("other = %+v", other.Items)
	}
	if none, err := s.ListRetentionItems(ctx, RetentionItemFilter{RunID: id1, Repo: "bad\x00", Limit: 10}); err != nil || len(none.Items) != 0 {
		t.Errorf("unstorable filter = %+v, %v", none, err)
	}
	if _, err := s.ListRetentionItems(ctx, RetentionItemFilter{RunID: id1}); !errors.Is(err, ErrInvalid) {
		t.Errorf("limit 0 = %v", err)
	}
	// Purge drops runs started before the cutoff, with their items.
	if err := s.PurgeRetentionHistory(ctx, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if runs, _ := s.ListRetentionRuns(ctx, 10); len(runs) != 2 {
		t.Errorf("purged recent runs: %d left", len(runs))
	}
	// (Run 2 is still running: only a cutoff past the grace takes it.)
	if err := s.PurgeRetentionHistory(ctx, retFar().Add(RetentionRunningGrace)); err != nil {
		t.Fatal(err)
	}
	if runs, _ := s.ListRetentionRuns(ctx, 10); len(runs) != 0 {
		t.Errorf("runs left after purge: %+v", runs)
	}
	if left, _ := s.ListRetentionItems(ctx, RetentionItemFilter{RunID: id1, Limit: 10}); len(left.Items) != 0 {
		t.Errorf("items left after purge: %+v", left.Items)
	}
	// A run still running is kept (another run may be the one purging),
	// until it is RetentionRunningGrace older than the cutoff.
	live, err := s.StartRetentionRun(ctx, RetentionRun{Mode: RetentionModeDelete, Trigger: "evict", Principal: "system", State: RetentionRunning})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeRetentionHistory(ctx, retFar()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetRetentionRun(ctx, live); err != nil {
		t.Errorf("a running run was purged: %v", err)
	}
	if err := s.PurgeRetentionHistory(ctx, retFar().Add(RetentionRunningGrace)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetRetentionRun(ctx, live); !errors.Is(err, ErrNotFound) {
		t.Errorf("a run running past the grace was kept: %v", err)
	}
}

func testRetentionArming(t *testing.T, s Store) {
	ctx := context.Background()
	if _, err := s.ArmRetention(ctx, "", "h", t0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no repo = %v", err)
	}
	since, err := s.ArmRetention(ctx, "npm", "h1", t0)
	if err != nil || !since.Equal(us(t0)) {
		t.Fatalf("first = %v, %v", since, err)
	}
	// The same block again keeps its first time.
	if since, _ := s.ArmRetention(ctx, "npm", "h1", t0.Add(time.Hour)); !since.Equal(us(t0)) {
		t.Errorf("same hash = %v", since)
	}
	// A changed block starts over.
	if since, _ := s.ArmRetention(ctx, "npm", "h2", t0.Add(2*time.Hour)); !since.Equal(us(t0.Add(2 * time.Hour))) {
		t.Errorf("changed hash = %v", since)
	}
	if since, _ := s.ArmRetention(ctx, "pypi", "h1", t0.Add(3*time.Hour)); !since.Equal(us(t0.Add(3 * time.Hour))) {
		t.Errorf("another repo = %v", since)
	}
}

func testRetentionConcurrentDelete(t *testing.T, s Store) {
	// Two runs (after a lock takeover) applying the same unit: one
	// deletes, the other finds nothing.
	ctx := context.Background()
	retPublish(t, s, "r", "p", "1.0.0", t0, nil)
	retPublish(t, s, "r", "p", "2.0.0", t0.Add(time.Hour), nil)
	c := retVersionCond("r", "p", "1.0.0", t0)
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := s.DeleteHostedVersionIf(ctx, c)
			errs <- err
		}()
	}
	var ok, gone int
	for range 2 {
		switch err := <-errs; {
		case err == nil:
			ok++
		case errors.Is(err, ErrNotFound):
			gone++
		default:
			t.Errorf("err = %v", err)
		}
	}
	if ok != 1 || gone != 1 {
		t.Errorf("ok = %d, gone = %d", ok, gone)
	}
}

// TestRetentionRechecks covers each predicate of the shared rechecks
// without a store.
func TestRetentionRechecks(t *testing.T) {
	cut := t0.Add(24 * time.Hour)
	vs := []VersionTime{{"1", t0}, {"2", t0.Add(time.Hour)}, {"3", t0.Add(time.Hour)}}
	st := HostedVersionState{CreatedAt: t0, Tags: map[string]string{"latest": "3"}, Versions: vs, TrackingSince: t0}
	hv := HostedVersionCond{Repo: "r", Name: "p", Version: "1", CreatedAt: t0, AgeBefore: cut, UnusedBefore: cut, KeepNewer: 2, RequireLatestTag: true}
	if got := hv.Recheck(st); got != "" {
		t.Errorf("deletable version = %q", got)
	}
	hv3 := hv
	hv3.Version, hv3.CreatedAt = "2", t0.Add(time.Hour)
	st3 := st
	st3.CreatedAt = t0.Add(time.Hour)
	if got := hv3.Recheck(st3); got != KeptRank {
		t.Errorf("tie broken by version: %q (only 3 ranks newer than 2)", got)
	}
	hvc := hv
	hvc.Counts = func(v string) bool { return v != "3" }
	if got := hvc.Recheck(st); got != KeptRank {
		t.Errorf("a newer version that does not count = %q", got)
	}
	hvc.KeepNewer = 1
	if got := hvc.Recheck(st); got != "" {
		t.Errorf("deletable among the versions that count = %q", got)
	}
	hvc.NewerThan = func(a, b VersionTime) bool { return a.Version > b.Version }
	if got := hvc.Recheck(st); got != "" {
		t.Errorf("deletable by version among the versions that count = %q", got)
	}
	hvc.Counts = func(v string) bool { return v != "1" }
	if got := hvc.Recheck(st); got != KeptRank {
		t.Errorf("a version that does not count = %q", got)
	}
	if got := (OCIManifestCond{}).Recheck(OCIManifestState{Tags: []string{"sha256-" + blob.Sum(nil).Hex()}, CreatedAt: cut, TrackingSince: t0}); got != KeptYoung {
		t.Errorf("fallback tag alone does not keep a manifest: %q", got)
	}
	cs := CachedCond{CreatedBefore: cut, UnusedBefore: cut}
	if got := cs.Recheck(CachedState{CreatedAt: t0, TrackingSince: t0}); got != "" {
		t.Errorf("deletable cached = %q", got)
	}
	if got := (OCILinkCond{CreatedBefore: cut}).Recheck(t0, 0); got != "" {
		t.Errorf("deletable link = %q", got)
	}
	ot := OCITagCond{Tag: "a", Digest: blob.Sum([]byte("x")), UpdatedAt: t0, UpdatedBefore: cut, KeepNewer: 1, Counts: func(t string) bool { return t != "skip" }}
	ost := OCITagState{Digest: ot.Digest, UpdatedAt: t0, Tags: []RetentionOCITag{{Tag: "a", UpdatedAt: t0}, {Tag: "skip", UpdatedAt: cut}}}
	if got := ot.Recheck(ost); got != KeptRank {
		t.Errorf("an uncounted newer tag counts: %q", got)
	}
	ost.Tags = append(ost.Tags, RetentionOCITag{Tag: "b", UpdatedAt: t0})
	if got := ot.Recheck(ost); got != "" {
		t.Errorf("a newer counted tag by name = %q", got)
	}
	if hf := (HostedFileCond{Path: "d/a", Digest: ot.Digest, CreatedAt: t0, AgeBefore: cut}); hf.Recheck(HostedFileState{Digest: ot.Digest, CreatedAt: t0, TrackingSince: t0}) != "" {
		t.Error("deletable file kept")
	}
}

func TestRetentionHelpers(t *testing.T) {
	if !IsFallbackTag("sha256-"+blob.Sum(nil).Hex()) || !IsFallbackTag("sha256-"+blob.Sum(nil).Hex()+".sig") ||
		IsFallbackTag("sha256-abc") || IsFallbackTag("latest") || IsFallbackTag("sha256-"+blob.Sum(nil).Hex()+".") {
		t.Error("IsFallbackTag")
	}
	a, b, c := t0, t0.Add(time.Hour), t0.Add(2*time.Hour)
	if !LastUse(a, b, c).Equal(c) || !LastUse(c, a, b).Equal(c) || !LastUse(a, c, b).Equal(c) || !LastUse(time.Time{}, a, time.Time{}).Equal(a) {
		t.Error("LastUse")
	}
	if !Newer(b, "a", a, "z") || Newer(a, "z", b, "a") || !Newer(a, "b", a, "a") || Newer(a, "a", a, "a") {
		t.Error("Newer")
	}
	for path, want := range map[string]string{"a/b/c.zip": "a/b/", "c.zip": "", "a/": "a/"} {
		if got := Dir(path); got != want {
			t.Errorf("Dir(%q) = %q, want %q", path, got, want)
		}
	}
	got := SortTouches([]AccessTouch{
		{Repo: "b", Name: "x", At: a}, {Repo: "a", Name: "y", At: a}, {Repo: "a", Name: "y", At: b}, {Repo: "a", Name: "\xff", At: a}, {Repo: "a", Name: "z"},
	})
	if len(got) != 2 || got[0].Repo != "a" || !got[0].At.Equal(us(b)) || got[1].Repo != "b" {
		t.Errorf("SortTouches = %+v", got)
	}
	if OCIDigestVersion(blob.Sum(nil)) != blob.Sum(nil).String() {
		t.Error("OCIDigestVersion")
	}
	e := &RetentionKeptError{Reason: KeptUsed}
	if e.Error() == "" || !errors.Is(e, ErrRetentionKept) {
		t.Error("RetentionKeptError")
	}
	b2, err := json.Marshal(RetentionSummary{})
	if err != nil || len(b2) == 0 {
		t.Error("RetentionSummary does not marshal")
	}
	if g := GroupCached([]RetentionCached{{Ecosystem: "npm", Version: "1", CreatedAt: a, Files: []RetentionFile{{Path: "b"}}},
		{Ecosystem: "npm", Version: "1", CreatedAt: b, Files: []RetentionFile{{Path: "a"}}}}); len(g) != 1 || !g[0].CreatedAt.Equal(b) || g[0].Files[0].Path != "a" {
		t.Errorf("GroupCached = %+v", g)
	}
	for _, it := range []RetentionItem{{}, {RunID: 1, Repo: "r", Kind: "k", Name: "n", Action: "a", Bytes: -1}, {RunID: 1, Repo: "r", Kind: "k", Name: "\xff", Action: "a"}} {
		if it.validate() == nil {
			t.Errorf("item %+v validates", it)
		}
	}
}
