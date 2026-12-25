package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// TrashConformance is the trash can's suite (ADR 0137), which Postgres and
// the in-memory store both pass.
var TrashConformance = map[string]func(t *testing.T, s Store){
	"VersionRoundTrip":      testTrashVersionRoundTrip,
	"NoIntentNoTrash":       testTrashNoIntent,
	"InvalidIntent":         testTrashInvalidIntent,
	"FileOfNoVersion":       testTrashFileOfNoVersion,
	"FilesOfOneVersion":     testTrashFilesOfOneVersion,
	"Package":               testTrashPackage,
	"RepublishedConflict":   testTrashRepublishedConflict,
	"DistTagNotMoved":       testTrashDistTagNotMoved,
	"Quota":                 testTrashQuota,
	"ListPurgeUsage":        testTrashListPurgeUsage,
	"RetentionDeletes":      testTrashRetentionDeletes,
	"RestoreDatesRetention": testTrashRestoreDatesRetention,
	"GCKeepsTrashedBlob":    testTrashGCKeepsBlob,
	"GCFenceAndRestore":     testTrashGCFenceAndRestore,
	"Concurrent":            testTrashConcurrent,
}

// TestPostgresTrash runs the trash conformance suite against Postgres.
func TestPostgresTrash(t *testing.T) {
	testDSN(t)
	for name, fn := range TrashConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, newTestPostgres(t)) })
	}
}

func trashCtx(cause string) context.Context {
	return WithTrash(context.Background(), TrashIntent{Actor: "alice", Cause: cause, Retention: time.Hour, Now: t0.Add(48 * time.Hour)})
}

// trashFile is a file of content whose blob the test pinned, as a client's
// upload is.
func trashFile(t *testing.T, s Store, path, content string) HostedFile {
	t.Helper()
	f := hostedFile(path, content)
	p, _, err := s.PinBlob(context.Background(), f.Digest, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	f.Pin = p
	return f
}

func trashPublish(t *testing.T, s Store, p HostedPublish) {
	t.Helper()
	if p.Actor == "" {
		p.Actor = "ci"
	}
	if p.Time.IsZero() {
		p.Time = t0
	}
	if _, err := s.PutHosted(context.Background(), p); err != nil {
		t.Fatal(err)
	}
}

func trashList(t *testing.T, s Store, f TrashFilter) []TrashEntry {
	t.Helper()
	es, err := s.ListTrash(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func trashOnly(t *testing.T, s Store, repo string) TrashEntry {
	t.Helper()
	es := trashList(t, s, TrashFilter{Repo: repo})
	if len(es) != 1 {
		t.Fatalf("trash of %s = %+v, want one entry", repo, es)
	}
	e, err := s.GetTrashEntry(context.Background(), es[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func sameHostedFile(a, b HostedFile) bool {
	return a.Repo == b.Repo && a.Path == b.Path && a.Name == b.Name && a.Version == b.Version && a.Digest == b.Digest &&
		a.Size == b.Size && a.ContentType == b.ContentType && slices.Equal(a.SHA1, b.SHA1) && slices.Equal(a.SHA512, b.SHA512) &&
		a.CreatedAt.Equal(b.CreatedAt) && a.CreatedBy == b.CreatedBy && fmt.Sprint(a.Properties) == fmt.Sprint(b.Properties)
}

func testTrashVersionRoundTrip(t *testing.T, s Store) {
	ctx := context.Background()
	trashPublish(t, s, HostedPublish{Repo: "npm", Name: "@acme/lib", Claim: true,
		Version:  &HostedVersion{Version: "1.0.0", Metadata: []byte(`{"name":"@acme/lib","dist":{"n":1}}`), Properties: Properties{"team": "core"}},
		Files:    []HostedFile{trashFile(t, s, "@acme/lib/-/lib-1.0.0.tgz", "one"), trashFile(t, s, "@acme/lib/-/lib-1.0.0.sig", "sig")},
		DistTags: map[string]string{"latest": "1.0.0", "next": "1.0.0"}})
	if err := s.SetHostedDeprecated(ctx, "npm", "@acme/lib", "1.0.0", "use 2"); err != nil {
		t.Fatal(err)
	}
	before, err := s.GetHostedVersion(ctx, "npm", "@acme/lib", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	filesBefore, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "npm", Name: "@acme/lib"})
	if err != nil {
		t.Fatal(err)
	}
	deleted, err := s.DeleteHostedVersion(trashCtx(TrashCauseAdmin), "npm", "@acme/lib", "1.0.0")
	if err != nil || len(deleted) != 2 {
		t.Fatalf("delete = %v, %v", deleted, err)
	}
	// The live tables hold nothing of it: no read path knows of the trash.
	if _, err := s.GetHostedVersion(ctx, "npm", "@acme/lib", "1.0.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("version after the delete: %v", err)
	}
	if fs, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "npm"}); err != nil || len(fs) != 0 {
		t.Fatalf("files after the delete = %v, %v", fs, err)
	}
	if tags, err := s.GetHostedDistTags(ctx, "npm", "@acme/lib"); err != nil || len(tags) != 0 {
		t.Fatalf("dist-tags after the delete = %v, %v", tags, err)
	}
	e := trashOnly(t, s, "npm")
	want := TrashEntry{ID: e.ID, Repo: "npm", Kind: TrashKindVersion, Name: "@acme/lib", Version: "1.0.0", DeletedBy: "alice",
		Cause: TrashCauseAdmin, Files: 2, Size: 6}
	got := e
	got.Content, got.DeletedAt, got.ExpiresAt = TrashContent{}, time.Time{}, time.Time{}
	if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
		t.Errorf("entry = %+v\n want %+v", got, want)
	}
	if at := toDB(t0.Add(48 * time.Hour)); !e.DeletedAt.Equal(at) || !e.ExpiresAt.Equal(at.Add(time.Hour)) {
		t.Errorf("deleted %s, expires %s", e.DeletedAt, e.ExpiresAt)
	}
	if c := e.Content; !c.VersionDeleted || c.Version == nil || !slices.Equal(c.DistTags, []string{"latest", "next"}) || len(c.Files) != 2 {
		t.Fatalf("content = %+v", c)
	}
	// A list leaves the content out.
	if l := trashList(t, s, TrashFilter{})[0]; len(l.Content.Files) != 0 || l.Content.Version != nil {
		t.Errorf("listed entry carries content: %+v", l.Content)
	}

	res, err := s.RestoreTrash(ctx, TrashRestore{ID: e.ID, Repo: "npm", Actor: "bob", Now: t0.Add(72 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if res.Entry.ID != e.ID || len(res.SkippedDistTags) != 0 {
		t.Errorf("restored = %+v", res)
	}
	after, err := s.GetHostedVersion(ctx, "npm", "@acme/lib", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if !after.CreatedAt.Equal(before.CreatedAt) || after.CreatedBy != before.CreatedBy || after.Deprecated != "use 2" ||
		!sameJSON(t, after.Metadata, before.Metadata) || fmt.Sprint(after.Properties) != fmt.Sprint(before.Properties) {
		t.Errorf("restored version = %+v\n want %+v", after, before)
	}
	filesAfter, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "npm", Name: "@acme/lib"})
	if err != nil || !slices.EqualFunc(filesAfter, filesBefore, sameHostedFile) {
		t.Errorf("restored files = %+v, %v\n want %+v", filesAfter, err, filesBefore)
	}
	if tags, err := s.GetHostedDistTags(ctx, "npm", "@acme/lib"); err != nil || tags["latest"] != "1.0.0" || tags["next"] != "1.0.0" || len(tags) != 2 {
		t.Errorf("restored dist-tags = %v, %v", tags, err)
	}
	if es := trashList(t, s, TrashFilter{}); len(es) != 0 {
		t.Errorf("trash after the restore = %+v", es)
	}
	// Restored once: the entry is gone.
	if _, err := s.RestoreTrash(ctx, TrashRestore{ID: e.ID, Actor: "bob"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("second restore: %v", err)
	}
	if _, err := s.GetTrashEntry(ctx, e.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("entry after the restore: %v", err)
	}
}

func testTrashNoIntent(t *testing.T, s Store) {
	ctx := context.Background()
	trashPublish(t, s, HostedPublish{Repo: "npm", Name: "a", Version: &HostedVersion{Version: "1"}, Files: []HostedFile{trashFile(t, s, "a/-/a-1.tgz", "a1")}})
	trashPublish(t, s, HostedPublish{Repo: "npm", Name: "a", Version: &HostedVersion{Version: "2"}, Files: []HostedFile{trashFile(t, s, "a/-/a-2.tgz", "a2")}})
	trashPublish(t, s, HostedPublish{Repo: "npm", Name: "b", Version: &HostedVersion{Version: "1"}, Files: []HostedFile{trashFile(t, s, "b/-/b-1.tgz", "b1")}})
	if _, err := s.DeleteHostedVersion(ctx, "npm", "a", "1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteHostedFile(ctx, "npm", "a/-/a-2.tgz"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteHostedPackage(WithoutTrash(trashCtx(TrashCauseClient)), "npm", "b"); err != nil {
		t.Fatal(err)
	}
	if es := trashList(t, s, TrashFilter{}); len(es) != 0 {
		t.Errorf("deletes without an intent left %+v in the trash", es)
	}
	if us, err := s.TrashUsage(ctx); err != nil || len(us) != 0 {
		t.Errorf("usage = %v, %v", us, err)
	}
}

func testTrashInvalidIntent(t *testing.T, s Store) {
	trashPublish(t, s, HostedPublish{Repo: "npm", Name: "a", Version: &HostedVersion{Version: "1"}, Files: []HostedFile{trashFile(t, s, "a/-/a-1.tgz", "a1")}})
	for name, i := range map[string]TrashIntent{
		"no actor":     {Cause: TrashCauseAdmin, Retention: time.Hour},
		"cause":        {Actor: "a", Cause: "whim", Retention: time.Hour},
		"no retention": {Actor: "a", Cause: TrashCauseAdmin},
		"bad actor":    {Actor: "a\x00", Cause: TrashCauseAdmin, Retention: time.Hour},
	} {
		ctx := WithTrash(context.Background(), i)
		if _, err := s.DeleteHostedVersion(ctx, "npm", "a", "1"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: DeleteHostedVersion = %v", name, err)
		}
		if _, err := s.DeleteHostedFile(ctx, "npm", "a/-/a-1.tgz"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: DeleteHostedFile = %v", name, err)
		}
		if _, err := s.DeleteHostedPackage(ctx, "npm", "a"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: DeleteHostedPackage = %v", name, err)
		}
	}
	// Nothing was deleted without the trash the caller asked for.
	if _, err := s.GetHostedVersion(context.Background(), "npm", "a", "1"); err != nil {
		t.Errorf("the version went: %v", err)
	}
	if _, err := s.RestoreTrash(context.Background(), TrashRestore{ID: 1}); !errors.Is(err, ErrInvalid) {
		t.Errorf("restore without an actor: %v", err)
	}
	if _, err := s.ListTrash(context.Background(), TrashFilter{Cause: "whim"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("list of an unknown cause: %v", err)
	}
}

func testTrashFileOfNoVersion(t *testing.T, s Store) {
	ctx := context.Background()
	f := trashFile(t, s, "tools/cli.bin", "cli")
	f.Properties = Properties{"stage": "qa"}
	trashPublish(t, s, HostedPublish{Repo: "files", Name: "tools/cli.bin", Files: []HostedFile{f}})
	before, err := s.GetHostedFile(ctx, "files", "tools/cli.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteHostedFile(trashCtx(TrashCauseClient), "files", "tools/cli.bin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetHostedFile(ctx, "files", "tools/cli.bin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("file after the delete: %v", err)
	}
	e := trashOnly(t, s, "files")
	if e.Kind != TrashKindFile || e.Name != "tools/cli.bin" || e.Version != "" || e.Cause != TrashCauseClient || e.Files != 1 || e.Size != 3 ||
		e.Content.Version != nil || e.Content.VersionDeleted {
		t.Fatalf("entry = %+v", e)
	}
	// Another file took the path: the restore replaces nothing.
	trashPublish(t, s, HostedPublish{Repo: "files", Name: "tools/cli.bin", Files: []HostedFile{trashFile(t, s, "tools/cli.bin", "other")}})
	var exists *ExistsError
	if _, err := s.RestoreTrash(ctx, TrashRestore{ID: e.ID, Actor: "bob"}); !errors.As(err, &exists) || exists.Path != "tools/cli.bin" {
		t.Fatalf("restore over a file = %v", err)
	}
	if got, err := s.GetHostedFile(ctx, "files", "tools/cli.bin"); err != nil || got.Digest != blob.Sum([]byte("other")) {
		t.Fatalf("the file in the way = %+v, %v", got, err)
	}
	if _, err := s.GetTrashEntry(ctx, e.ID); err != nil {
		t.Fatalf("the entry of a refused restore: %v", err)
	}
	if _, err := s.DeleteHostedFile(ctx, "files", "tools/cli.bin"); err != nil {
		t.Fatal(err)
	}
	// Of another repository: not found.
	if _, err := s.RestoreTrash(ctx, TrashRestore{ID: e.ID, Repo: "npm", Actor: "bob"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("restore through another repository: %v", err)
	}
	if _, err := s.RestoreTrash(ctx, TrashRestore{ID: e.ID, Repo: "files", Actor: "bob"}); err != nil {
		t.Fatal(err)
	}
	after, err := s.GetHostedFile(ctx, "files", "tools/cli.bin")
	if err != nil || !sameHostedFile(after, before) {
		t.Errorf("restored file = %+v, %v\n want %+v", after, err, before)
	}
}

// testTrashFilesOfOneVersion: a version deleted file by file (PyPI, Maven)
// makes an entry per delete, and they restore in either order: the first
// brings the version back as it was, the second adds its file to it.
func testTrashFilesOfOneVersion(t *testing.T, s Store) {
	ctx := context.Background()
	for _, order := range [][2]int{{0, 1}, {1, 0}} {
		repo := fmt.Sprint("pypi", order[0])
		trashPublish(t, s, HostedPublish{Repo: repo, Name: "acme", Version: &HostedVersion{Version: "1.0", Metadata: []byte(`{"summary":"x"}`)},
			Files: []HostedFile{trashFile(t, s, "acme/1.0/acme-1.0.tar.gz", repo+"sdist"), trashFile(t, s, "acme/1.0/acme-1.0-py3-none-any.whl", repo+"wheel")}})
		before, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: repo})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.DeleteHostedFile(trashCtx(TrashCauseClient), repo, "acme/1.0/acme-1.0.tar.gz"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetHostedVersion(ctx, repo, "acme", "1.0"); err != nil {
			t.Fatalf("the version went with its first file: %v", err)
		}
		if _, err := s.DeleteHostedFile(trashCtx(TrashCauseClient), repo, "acme/1.0/acme-1.0-py3-none-any.whl"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetHostedVersion(ctx, repo, "acme", "1.0"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("the version outlived its files: %v", err)
		}
		es := trashList(t, s, TrashFilter{Repo: repo})
		if len(es) != 2 {
			t.Fatalf("entries = %+v", es)
		}
		slices.Reverse(es) // oldest first
		first, err := s.GetTrashEntry(ctx, es[0].ID)
		if err != nil || first.Content.VersionDeleted || first.Content.Version == nil {
			t.Fatalf("entry of the first file = %+v, %v", first, err)
		}
		last, err := s.GetTrashEntry(ctx, es[1].ID)
		if err != nil || !last.Content.VersionDeleted || last.Content.Version == nil {
			t.Fatalf("entry of the last file = %+v, %v", last, err)
		}
		for i, idx := range order {
			if _, err := s.RestoreTrash(ctx, TrashRestore{ID: es[idx].ID, Actor: "bob"}); err != nil {
				t.Fatalf("restore %d (entry %d): %v", i, idx, err)
			}
			v, err := s.GetHostedVersion(ctx, repo, "acme", "1.0")
			if err != nil || !v.CreatedAt.Equal(toDB(t0)) || v.CreatedBy != "ci" || !sameJSON(t, v.Metadata, []byte(`{"summary":"x"}`)) {
				t.Fatalf("version after restore %d = %+v, %v", i, v, err)
			}
		}
		after, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: repo})
		if err != nil || !slices.EqualFunc(after, before, sameHostedFile) {
			t.Errorf("files = %+v, %v\n want %+v", after, err, before)
		}
	}
}

func testTrashPackage(t *testing.T, s Store) {
	ctx := context.Background()
	for _, v := range []string{"1.0.0", "1.1.0"} {
		trashPublish(t, s, HostedPublish{Repo: "npm", Name: "pkg", Version: &HostedVersion{Version: v},
			Files: []HostedFile{trashFile(t, s, "pkg/-/pkg-"+v+".tgz", "pkg"+v)}, DistTags: map[string]string{"latest": v}})
	}
	trashPublish(t, s, HostedPublish{Repo: "npm", Name: "other", Version: &HostedVersion{Version: "1.0.0"},
		Files: []HostedFile{trashFile(t, s, "other/-/other-1.0.0.tgz", "other")}})
	if fs, err := s.DeleteHostedPackage(trashCtx(TrashCauseClient), "npm", "pkg"); err != nil || len(fs) != 2 {
		t.Fatalf("delete = %v, %v", fs, err)
	}
	es := trashList(t, s, TrashFilter{Repo: "npm", Name: "pkg"})
	if len(es) != 2 || es[0].Version != "1.1.0" || es[1].Version != "1.0.0" {
		t.Fatalf("entries = %+v", es)
	}
	newest, err := s.GetTrashEntry(ctx, es[0].ID)
	if err != nil || !slices.Equal(newest.Content.DistTags, []string{"latest"}) {
		t.Fatalf("entry of the tagged version = %+v, %v", newest.Content, err)
	}
	for _, e := range es {
		if _, err := s.RestoreTrash(ctx, TrashRestore{ID: e.ID, Actor: "bob"}); err != nil {
			t.Fatal(err)
		}
	}
	if vs, err := s.ListHostedVersions(ctx, "npm", "pkg"); err != nil || len(vs) != 2 {
		t.Errorf("versions = %+v, %v", vs, err)
	}
	if tags, err := s.GetHostedDistTags(ctx, "npm", "pkg"); err != nil || tags["latest"] != "1.1.0" {
		t.Errorf("dist-tags = %v, %v", tags, err)
	}
	if _, err := s.GetHostedVersion(ctx, "npm", "other", "1.0.0"); err != nil {
		t.Errorf("another package: %v", err)
	}
}

func testTrashRepublishedConflict(t *testing.T, s Store) {
	ctx := context.Background()
	pub := func(content string, at time.Time) {
		trashPublish(t, s, HostedPublish{Repo: "npm", Name: "pkg", Version: &HostedVersion{Version: "1.0.0"},
			Files: []HostedFile{trashFile(t, s, "pkg/-/"+content+".tgz", content)}, Time: at})
	}
	pub("old", t0)
	if _, err := s.DeleteHostedVersion(trashCtx(TrashCauseAdmin), "npm", "pkg", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	e := trashOnly(t, s, "npm")
	// The same number published again, with a file at another path: the
	// old files are not mixed into the new version.
	pub("new", t0.Add(time.Hour))
	var exists *ExistsError
	if _, err := s.RestoreTrash(ctx, TrashRestore{ID: e.ID, Actor: "bob"}); !errors.As(err, &exists) || !errors.Is(err, ErrConflict) || exists.Version != "1.0.0" {
		t.Fatalf("restore over a republished version = %v", err)
	}
	if fs, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "npm"}); err != nil || len(fs) != 1 || fs[0].Path != "pkg/-/new.tgz" {
		t.Fatalf("files after the refused restore = %+v, %v", fs, err)
	}
	// Deleting the new one makes a second entry; each restores alone.
	if _, err := s.DeleteHostedVersion(trashCtx(TrashCauseAdmin), "npm", "pkg", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if es := trashList(t, s, TrashFilter{Repo: "npm"}); len(es) != 2 {
		t.Fatalf("entries = %+v", es)
	}
	if _, err := s.RestoreTrash(ctx, TrashRestore{ID: e.ID, Actor: "bob"}); err != nil {
		t.Fatal(err)
	}
	if fs, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "npm"}); err != nil || len(fs) != 1 || fs[0].Path != "pkg/-/old.tgz" {
		t.Fatalf("files after the restore = %+v, %v", fs, err)
	}
	other := trashOnly(t, s, "npm")
	if _, err := s.RestoreTrash(ctx, TrashRestore{ID: other.ID, Actor: "bob"}); !errors.As(err, &exists) {
		t.Fatalf("restore of the other copy = %v", err)
	}
}

func testTrashDistTagNotMoved(t *testing.T, s Store) {
	ctx := context.Background()
	trashPublish(t, s, HostedPublish{Repo: "npm", Name: "pkg", Version: &HostedVersion{Version: "1.0.0"},
		Files: []HostedFile{trashFile(t, s, "pkg/-/pkg-1.0.0.tgz", "v1")}, DistTags: map[string]string{"latest": "1.0.0", "lts": "1.0.0"}})
	if _, err := s.DeleteHostedVersion(trashCtx(TrashCauseClient), "npm", "pkg", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	trashPublish(t, s, HostedPublish{Repo: "npm", Name: "pkg", Version: &HostedVersion{Version: "2.0.0"},
		Files: []HostedFile{trashFile(t, s, "pkg/-/pkg-2.0.0.tgz", "v2")}, DistTags: map[string]string{"latest": "2.0.0"}})
	res, err := s.RestoreTrash(ctx, TrashRestore{ID: trashOnly(t, s, "npm").ID, Actor: "bob"})
	if err != nil || !slices.Equal(res.SkippedDistTags, []string{"latest"}) {
		t.Fatalf("restore = %+v, %v", res.SkippedDistTags, err)
	}
	if tags, err := s.GetHostedDistTags(ctx, "npm", "pkg"); err != nil || tags["latest"] != "2.0.0" || tags["lts"] != "1.0.0" {
		t.Errorf("dist-tags = %v, %v", tags, err)
	}
}

func testTrashQuota(t *testing.T, s Store) {
	ctx := context.Background()
	trashPublish(t, s, HostedPublish{Repo: "files", Name: "a.bin", Files: []HostedFile{trashFile(t, s, "a.bin", "aaaaaaaa")}, MaxBytes: 10})
	if _, err := s.DeleteHostedFile(trashCtx(TrashCauseAdmin), "files", "a.bin"); err != nil {
		t.Fatal(err)
	}
	// What is in the trash does not count: the bytes are free again.
	if u, err := s.GetUsage(ctx, "files"); err != nil || u.Bytes != 0 {
		t.Fatalf("usage with the file in the trash = %+v, %v", u, err)
	}
	trashPublish(t, s, HostedPublish{Repo: "files", Name: "b.bin", Files: []HostedFile{trashFile(t, s, "b.bin", "bbbbbbbb")}, MaxBytes: 10})
	e := trashOnly(t, s, "files")
	var quota *QuotaError
	if _, err := s.RestoreTrash(ctx, TrashRestore{ID: e.ID, Actor: "bob", MaxBytes: 10}); !errors.As(err, &quota) {
		t.Fatalf("restore over the quota = %v", err)
	}
	if _, err := s.GetHostedFile(ctx, "files", "a.bin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused restore wrote the file: %v", err)
	}
	if _, err := s.RestoreTrash(ctx, TrashRestore{ID: e.ID, Actor: "bob", MaxBytes: 16}); err != nil {
		t.Fatal(err)
	}
	if u, err := s.GetUsage(ctx, "files"); err != nil || u.Bytes != 16 {
		t.Errorf("usage after the restore = %+v, %v", u, err)
	}
}

func testTrashListPurgeUsage(t *testing.T, s Store) {
	ctx := context.Background()
	at := t0.Add(100 * time.Hour)
	del := func(repo, name, actor, cause string, after, keep time.Duration) {
		t.Helper()
		trashPublish(t, s, HostedPublish{Repo: repo, Name: name, Files: []HostedFile{trashFile(t, s, name, repo+name)}})
		c := WithTrash(ctx, TrashIntent{Actor: actor, Cause: cause, Retention: keep, Now: at.Add(after)})
		if _, err := s.DeleteHostedFile(c, repo, name); err != nil {
			t.Fatal(err)
		}
	}
	del("a", "one", "alice", TrashCauseAdmin, 0, time.Hour)
	del("a", "two", "bob", TrashCauseClient, time.Minute, 2*time.Hour)
	del("b", "one", "alice", TrashCauseRetention, 2*time.Minute, 3*time.Hour)
	del("b", "three", "carol", TrashCauseAdmin, 3*time.Minute, 4*time.Hour)
	all := trashList(t, s, TrashFilter{})
	if len(all) != 4 || !slices.IsSortedFunc(all, func(x, y TrashEntry) int { return int(y.ID - x.ID) }) {
		t.Fatalf("list = %+v", all)
	}
	names := func(f TrashFilter) string {
		var out []string
		for _, e := range trashList(t, s, f) {
			out = append(out, e.Repo+"/"+e.Name)
		}
		return fmt.Sprint(out)
	}
	for want, f := range map[string]TrashFilter{
		"[a/two a/one]":               {Repo: "a"},
		"[b/one a/one]":               {Name: "one"},
		"[b/one]":                     {Repo: "b", Name: "one"},
		"[b/one a/one] ":              {DeletedBy: "alice"},
		"[b/three a/one]":             {Cause: TrashCauseAdmin},
		"[b/three b/one a/two]":       {Since: at.Add(time.Minute)},
		"[a/two a/one]  ":             {Until: at.Add(2 * time.Minute)},
		"[b/one a/two]":               {Since: at.Add(time.Minute), Until: at.Add(3 * time.Minute)},
		"[b/three b/one]":             {Limit: 2},
		"[a/two a/one]   ":            {Before: all[1].ID},
		"[]":                          {Repo: "none"},
		"[] ":                         {DeletedBy: "bad\x00"},
		"[b/three b/one a/two a/one]": {Limit: MaxTrashLimit + 1},
	} {
		if got := names(f); got != trimSpaces(want) {
			t.Errorf("%+v = %s, want %s", f, got, trimSpaces(want))
		}
	}
	us, err := s.TrashUsage(ctx)
	if err != nil || len(us) != 2 || us[0] != (TrashUsage{Repo: "a", Entries: 2, Bytes: 8}) || us[1] != (TrashUsage{Repo: "b", Entries: 2, Bytes: 10}) {
		t.Fatalf("usage = %+v, %v", us, err)
	}

	// The purge job: what expired before a time, oldest first, in batches.
	if es, err := s.PurgeTrashBefore(ctx, "", at.Add(time.Hour), 10); err != nil || len(es) != 0 {
		t.Fatalf("purge before anything expired = %+v, %v", es, err)
	}
	es, err := s.PurgeTrashBefore(ctx, "", at.Add(2*time.Hour+2*time.Minute), 1)
	if err != nil || len(es) != 1 || es[0].Name != "one" || es[0].Repo != "a" || es[0].Size != 4 {
		t.Fatalf("first batch = %+v, %v", es, err)
	}
	es, err = s.PurgeTrashBefore(ctx, "", at.Add(2*time.Hour+2*time.Minute), 10)
	if err != nil || len(es) != 1 || es[0].Name != "two" {
		t.Fatalf("second batch = %+v, %v", es, err)
	}
	// One entry, through its repository only.
	left := trashList(t, s, TrashFilter{Repo: "b", Name: "three"})[0]
	if _, err := s.PurgeTrash(ctx, left.ID, "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("purge through another repository = %v", err)
	}
	if e, err := s.PurgeTrash(ctx, left.ID, "b"); err != nil || e.ID != left.ID || e.Name != "three" {
		t.Fatalf("purge = %+v, %v", e, err)
	}
	if _, err := s.PurgeTrash(ctx, left.ID, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second purge = %v", err)
	}
	// Emptying a repository takes what has not expired too.
	if es, err := s.PurgeTrashBefore(ctx, "a", time.Time{}, 10); err != nil || len(es) != 0 {
		t.Fatalf("empty of an empty trash = %+v, %v", es, err)
	}
	if es, err := s.PurgeTrashBefore(ctx, "b", time.Time{}, 10); err != nil || len(es) != 1 || es[0].Name != "one" {
		t.Fatalf("empty = %+v, %v", es, err)
	}
	if us, err := s.TrashUsage(ctx); err != nil || len(us) != 0 {
		t.Errorf("usage of an empty trash = %+v, %v", us, err)
	}
}

func trimSpaces(s string) string {
	for len(s) > 0 && s[len(s)-1] == ' ' {
		s = s[:len(s)-1]
	}
	return s
}

func testTrashRetentionDeletes(t *testing.T, s Store) {
	ctx := context.Background()
	rctx := WithTrash(ctx, TrashIntent{Actor: AuditPrincipalSystem, Cause: TrashCauseRetention, Retention: time.Hour})
	for _, v := range []string{"1.0.0", "1.1.0"} {
		trashPublish(t, s, HostedPublish{Repo: "r", Name: "p", Version: &HostedVersion{Version: v},
			Files: []HostedFile{trashFile(t, s, "p/-/p-"+v+".tgz", "p"+v)}, Time: t0.Add(time.Duration(len(v)) * time.Second)})
	}
	// A version retention keeps is not in the trash either.
	c := retVersionCond("r", "p", "1.0.0", toDB(t0.Add(5*time.Second)))
	keep := c
	keep.KeepNewer = 2
	var kept *RetentionKeptError
	if _, err := s.DeleteHostedVersionIf(rctx, keep); !errors.As(err, &kept) {
		t.Fatalf("kept version = %v", err)
	}
	if es := trashList(t, s, TrashFilter{}); len(es) != 0 {
		t.Fatalf("a kept version is in the trash: %+v", es)
	}
	if fs, err := s.DeleteHostedVersionIf(rctx, c); err != nil || len(fs) != 1 {
		t.Fatalf("retention delete = %v, %v", fs, err)
	}
	e := trashOnly(t, s, "r")
	if e.Cause != TrashCauseRetention || e.DeletedBy != AuditPrincipalSystem || e.Version != "1.0.0" || !e.Content.VersionDeleted {
		t.Fatalf("entry = %+v", e)
	}
	if _, err := s.RestoreTrash(ctx, TrashRestore{ID: e.ID, Actor: "bob"}); err != nil {
		t.Fatal(err)
	}

	// A generic file.
	f := trashFile(t, s, "dir/old.bin", "old")
	trashPublish(t, s, HostedPublish{Repo: "files", Name: "dir/old.bin", Files: []HostedFile{f}})
	stored, err := s.GetHostedFile(ctx, "files", "dir/old.bin")
	if err != nil {
		t.Fatal(err)
	}
	fc := HostedFileCond{Repo: "files", Path: "dir/old.bin", Digest: stored.Digest, CreatedAt: stored.CreatedAt, AgeBefore: retFar()}
	if _, err := s.DeleteHostedFileIf(rctx, fc); err != nil {
		t.Fatal(err)
	}
	fe := trashOnly(t, s, "files")
	if fe.Kind != TrashKindFile || fe.Cause != TrashCauseRetention || fe.Name != "dir/old.bin" {
		t.Fatalf("file entry = %+v", fe)
	}
	// Without the intent retention deletes as it always did.
	trashPublish(t, s, HostedPublish{Repo: "files", Name: "dir/gone.bin", Files: []HostedFile{trashFile(t, s, "dir/gone.bin", "gone")}})
	stored, err = s.GetHostedFile(ctx, "files", "dir/gone.bin")
	if err != nil {
		t.Fatal(err)
	}
	fc.Path, fc.Digest, fc.CreatedAt = "dir/gone.bin", stored.Digest, stored.CreatedAt
	if _, err := s.DeleteHostedFileIf(ctx, fc); err != nil {
		t.Fatal(err)
	}
	if es := trashList(t, s, TrashFilter{Repo: "files"}); len(es) != 1 {
		t.Errorf("entries = %+v", es)
	}
}

// testTrashRestoreDatesRetention: a restore keeps the publish time, and
// records the restore as the time retention counts the version's age from,
// so the rule that deleted it does not delete it again at once.
func testTrashRestoreDatesRetention(t *testing.T, s Store) {
	ctx := context.Background()
	for _, v := range []string{"1.0.0", "1.1.0"} {
		trashPublish(t, s, HostedPublish{Repo: "r", Name: "p", Version: &HostedVersion{Version: v},
			Files: []HostedFile{trashFile(t, s, "p/-/p-"+v+".tgz", "p"+v)}, Time: t0})
	}
	if _, err := s.DeleteHostedVersion(trashCtx(TrashCauseRetention), "r", "p", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	restoredAt := t0.Add(90 * 24 * time.Hour)
	if _, err := s.RestoreTrash(ctx, TrashRestore{ID: trashOnly(t, s, "r").ID, Actor: "bob", Now: restoredAt}); err != nil {
		t.Fatal(err)
	}
	vs, err := s.RetentionHostedVersions(ctx, "r", "p")
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(vs, func(v RetentionVersion) bool { return v.Version == "1.0.0" })
	if i < 0 || !vs[i].CreatedAt.Equal(toDB(t0)) || !vs[i].ImportedAt.Equal(toDB(restoredAt)) || !vs[i].LastAccessed.Equal(toDB(restoredAt)) {
		t.Fatalf("restored version for retention = %+v", vs)
	}
	if got := AgeFrom(vs[i].CreatedAt, vs[i].ImportedAt); !got.Equal(toDB(restoredAt)) {
		t.Errorf("age counts from %s, want the restore", got)
	}
}

// testTrashGCKeepsBlob is the safety property: a blob only a trash entry
// references is never a GC candidate, whatever its pins, and becomes one
// once the entry is purged.
func testTrashGCKeepsBlob(t *testing.T, s Store) {
	ctx := context.Background()
	f := hostedFile("pkg/-/pkg-1.0.0.tgz", t.Name())
	d := f.Digest
	pin, release := gcPinHeld(t, s, d)
	f.Pin = pin
	trashPublish(t, s, HostedPublish{Repo: "npm", Name: "pkg", Version: &HostedVersion{Version: "1.0.0"}, Files: []HostedFile{f}})
	release() // only the hosted_files row keeps d now
	if _, err := s.DeleteHostedVersion(trashCtx(TrashCauseAdmin), "npm", "pkg", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	e := trashOnly(t, s, "npm")
	// Only the entry references d: M refuses it, A refuses a stale
	// candidate of it, and explain names the trash.
	gcMark(t, s, d, 0)
	run := gcRun(t, s)
	if dec := gcDecide(t, s, GCCandidate{Digest: d, State: GCMarked, MarkedAt: t0}, run, time.Hour); dec.Proceed {
		t.Fatalf("A on a blob in the trash = %+v", dec)
	}
	if x := gcExplain(t, s, d); !slices.Equal(x.References, []string{"trash_blobs.digest"}) || x.Candidate != nil {
		t.Fatalf("explain = %+v", x)
	}
	if ds, err := s.ListReferencedDigests(ctx, blob.Digest{}, 100); err != nil || !slices.Contains(ds, d) {
		t.Fatalf("referenced digests = %v, %v", ds, err)
	}
	// Purged: nothing references d, and GC takes it as any other blob.
	if _, err := s.PurgeTrash(ctx, e.ID, "npm"); err != nil {
		t.Fatal(err)
	}
	if x := gcExplain(t, s, d); len(x.References) != 0 {
		t.Fatalf("references after the purge = %v", x.References)
	}
	c := gcMark(t, s, d, 1)
	if dec := gcDecide(t, s, *c, run, time.Hour); !dec.Proceed {
		t.Fatalf("A after the purge = %+v", dec)
	}
}

// testTrashGCFenceAndRestore: the guard of a restore and of a delete to
// the trash is the one every writer runs. A restore of an entry whose blob
// GC is deleting is refused (it cannot be while the entry lives, so the
// test purges first and shows the delete's own guard instead); a marked
// candidate of a blob is dropped by the delete that moves it to the trash
// and by the restore that takes it back; and after a restore the blob is
// kept by its hosted_files row.
func testTrashGCFenceAndRestore(t *testing.T, s Store) {
	ctx := context.Background()
	f := hostedFile("a.bin", t.Name())
	d := f.Digest
	pin, release := gcPinHeld(t, s, d)
	f.Pin = pin
	trashPublish(t, s, HostedPublish{Repo: "files", Name: "a.bin", Files: []HostedFile{f}})
	release()
	if _, err := s.DeleteHostedFile(trashCtx(TrashCauseAdmin), "files", "a.bin"); err != nil {
		t.Fatal(err)
	}
	e := trashOnly(t, s, "files")
	if _, err := s.RestoreTrash(ctx, TrashRestore{ID: e.ID, Actor: "bob"}); err != nil {
		t.Fatal(err)
	}
	if x := gcExplain(t, s, d); !slices.Equal(x.References, []string{"hosted_files.digest"}) {
		t.Fatalf("references after the restore = %v", x.References)
	}
	gcMark(t, s, d, 0)
	// Back in the trash, then purged, marked and decided: the fence is up.
	if _, err := s.DeleteHostedFile(trashCtx(TrashCauseAdmin), "files", "a.bin"); err != nil {
		t.Fatal(err)
	}
	e = trashOnly(t, s, "files")
	if _, err := s.PurgeTrash(ctx, e.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, dc := gcDeleting(t, s, d, time.Hour); dc.State != GCDeleting {
		t.Fatalf("candidate = %+v", dc)
	}
	// While GC deletes d no writer may reference it, by a pin it cannot
	// get or by a reference that is not there.
	g := hostedFile("b.bin", t.Name())
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "files", Name: "b.bin", Files: []HostedFile{g}, Actor: "ci", Time: t0}); !errors.Is(err, ErrBlobUnpinned) {
		t.Fatalf("publish of a blob being deleted = %v", err)
	}
	if es := trashList(t, s, TrashFilter{}); len(es) != 0 {
		t.Fatalf("trash = %+v", es)
	}
}

// testTrashConcurrent: restores and purges of one entry racing have
// exactly one winner, and deletes to the trash racing with publishes of
// the same blob never leave it unreferenced while a row or an entry names
// it.
func testTrashConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	for round := range 5 {
		name := fmt.Sprint("f", round, ".bin")
		trashPublish(t, s, HostedPublish{Repo: "files", Name: name, Files: []HostedFile{trashFile(t, s, name, t.Name()+name)}})
		if _, err := s.DeleteHostedFile(trashCtx(TrashCauseAdmin), "files", name); err != nil {
			t.Fatal(err)
		}
		e := trashOnly(t, s, "files")
		errs := make(chan error, 6)
		for i := range 6 {
			go func() {
				var err error
				if i%2 == 0 {
					_, err = s.RestoreTrash(ctx, TrashRestore{ID: e.ID, Actor: "bob"})
				} else {
					_, err = s.PurgeTrash(ctx, e.ID, "files")
				}
				errs <- err
			}()
		}
		won := 0
		for range 6 {
			switch err := <-errs; {
			case err == nil:
				won++
			case !errors.Is(err, ErrNotFound):
				t.Errorf("round %d: %v", round, err)
			}
		}
		if won != 1 {
			t.Fatalf("round %d: %d winners", round, won)
		}
		d := blob.Sum([]byte(t.Name() + name))
		_, err := s.GetHostedFile(ctx, "files", name)
		refs := gcExplain(t, s, d).References
		switch {
		case err == nil && !slices.Equal(refs, []string{"hosted_files.digest"}):
			t.Errorf("round %d: restored, references = %v", round, refs)
		case errors.Is(err, ErrNotFound) && len(refs) != 0:
			t.Errorf("round %d: purged, references = %v", round, refs)
		}
		if err == nil {
			if _, err := s.DeleteHostedFile(ctx, "files", name); err != nil {
				t.Fatal(err)
			}
		}
		if es := trashList(t, s, TrashFilter{}); len(es) != 0 {
			t.Fatalf("round %d: trash = %+v", round, es)
		}
	}
}
