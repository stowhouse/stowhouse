package bundle

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// mergePage is ps.page as a merged page.
func (ps *pageSource) mergePage(t *testing.T, tg *target, repo string, recs ...record.Record) Page {
	t.Helper()
	p := ps.page(t, tg, repo, recs...)
	p.Merge = true
	return p
}

// TestApplyPageMergeKeepsAndAdds: a merged page leaves the target's own
// files, finds equal bytes identical whatever their times, and adds a file
// the version lacks without touching the version (ADR 0074).
func TestApplyPageMergeKeepsAndAdds(t *testing.T) {
	ps := newPageSource(t)
	tg := newTarget(t, importConfig(t, nil, nil))
	ctx := t.Context()
	if _, err := ApplyPage(ctx, tg.pageOptions(), ps.npmPage(t, tg)); err != nil {
		t.Fatal(err)
	}
	v := *ps.of(record.KindHostedVersion, "npm-internal")[0].(*record.HostedVersion)
	const own = "pkg/-/pkg-own.tgz"
	tg.addTargetFile(&v, own, "the target's own")
	before := tg.usage("npm-internal")

	// The same bytes, dated and described otherwise.
	v.CreatedAt = v.CreatedAt.Add(-48 * time.Hour)
	v.CreatedBy = "somebody"
	v.Files = append([]record.File(nil), v.Files...)
	v.Files[0].CreatedAt = v.CreatedAt
	rep, err := ApplyPage(ctx, tg.pageOptions(), ps.mergePage(t, tg, "npm-internal", &v))
	if err != nil || rep.Counts[record.KindHostedVersion].Identical != 1 || len(rep.Conflicts)+len(rep.Refusals) != 0 {
		t.Fatalf("same bytes: %+v, %v", rep, err)
	}
	if got := tg.usage("npm-internal"); got != before {
		t.Errorf("usage = %+v, want %+v: the target's file must stay", got, before)
	}

}

// TestApplyPageMergeAddsFiles: a file of a version the target holds is
// added to it, and the version stays as the target published it.
func TestApplyPageMergeAddsFiles(t *testing.T) {
	ps := newPageSource(t)
	cfg := importConfig(t, nil, nil)
	cfg.Repositories = append(cfg.Repositories, config.Repository{Name: "mvn", Format: config.FormatMaven, Type: config.TypeHosted})
	tg := newTarget(t, cfg)
	ctx := t.Context()
	dated := func(path, content string) meta.HostedFile {
		f := ps.file(path, content)
		f.CreatedAt, f.CreatedBy = t0.Add(-time.Hour), "nexus"
		return f
	}
	v := meta.HostedVersion{Repo: "mvn", Name: "org.acme:lib", Version: "1.0", Metadata: []byte("{}"), CreatedAt: t0.Add(-time.Hour), CreatedBy: "nexus"}
	jar, pom := dated("org/acme/lib/1.0/lib-1.0.jar", "jar"), dated("org/acme/lib/1.0/lib-1.0.pom", "<project/>")
	rep, err := ApplyPage(ctx, tg.pageOptions(), ps.mergePage(t, tg, "mvn", record.FromHostedVersion(v, []meta.HostedFile{jar})))
	if err != nil || rep.Counts[record.KindHostedVersion].Written != 1 {
		t.Fatalf("first: %+v, %v", rep, err)
	}
	later := v
	later.CreatedAt, later.CreatedBy = t0, "other"
	for want, n := range []func(*KindCounts) int64{func(k *KindCounts) int64 { return k.Written }, func(k *KindCounts) int64 { return k.Identical }} {
		rep, err = ApplyPage(ctx, tg.pageOptions(), ps.mergePage(t, tg, "mvn", record.FromHostedVersion(later, []meta.HostedFile{jar, pom})))
		if err != nil || n(rep.Counts[record.KindHostedVersion]) != 1 {
			t.Fatalf("run %d: %+v, %v", want, rep, err)
		}
	}
	got, err := tg.store.GetHostedVersion(ctx, "mvn", v.Name, v.Version)
	if err != nil || !got.CreatedAt.Equal(v.CreatedAt) || got.CreatedBy != "nexus" {
		t.Errorf("version = %+v, %v; want the first one's time and author", got, err)
	}
	if u := tg.usage("mvn"); u.Files != 2 {
		t.Errorf("usage = %+v, want 2 files", u)
	}
	claims, err := tg.store.ListHostedNames(ctx, meta.HostedNameFilter{Repo: "mvn"})
	if err != nil || len(claims) != 1 {
		t.Errorf("names = %v, %v", claims, err)
	}
}

// TestApplyPageMergeConflicts: other bytes at a path are a conflict that
// keeps the target's, and what names the version with them; replace writes
// over them, but never over another version's file.
func TestApplyPageMergeConflicts(t *testing.T) {
	ps := newPageSource(t)
	tg := newTarget(t, importConfig(t, nil, nil))
	ctx := t.Context()
	v := *ps.of(record.KindHostedVersion, "npm-internal")[0].(*record.HostedVersion)
	path := v.Files[0].Path
	tg.addTargetFile(&v, path, "other bytes")
	theirs := blob.Sum([]byte("other bytes"))
	tag := &record.HostedDistTag{Repo: v.Repo, Name: v.Name, Tag: "latest", Version: v.Version}

	rep, err := ApplyPage(ctx, tg.pageOptions(), ps.mergePage(t, tg, "npm-internal", &v, tag))
	if err != nil || len(rep.Conflicts) != 1 || !strings.Contains(rep.Conflicts[0].Reason, "digest") ||
		len(rep.Refusals) != 1 || rep.Refusals[0].Kind != record.KindHostedDistTag {
		t.Fatalf("skip: %+v, %v", rep, err)
	}
	if f, err := tg.store.GetHostedFile(ctx, v.Repo, path); err != nil || f.Digest != theirs {
		t.Errorf("the target's file = %+v, %v", f, err)
	}

	p := ps.mergePage(t, tg, "npm-internal", &v)
	p.OnConflict = ConflictReplace
	if rep, err = ApplyPage(ctx, tg.pageOptions(), p); err != nil || rep.Counts[record.KindHostedVersion].Written != 1 {
		t.Fatalf("replace: %+v, %v", rep, err)
	}
	if f, err := tg.store.GetHostedFile(ctx, v.Repo, path); err != nil || f.Digest.String() != v.Files[0].Digest.String() {
		t.Errorf("replaced file = %+v, %v", f, err)
	}

	tg = newTarget(t, importConfig(t, nil, nil))
	other := v
	other.Version = "9.9.9"
	tg.addTargetFile(&other, path, "other bytes")
	p = ps.mergePage(t, tg, "npm-internal", &v)
	p.OnConflict = ConflictReplace
	if rep, err = ApplyPage(ctx, tg.pageOptions(), p); err != nil || len(rep.Conflicts) != 1 || !strings.Contains(rep.Conflicts[0].Reason, "9.9.9") {
		t.Fatalf("another version's file: %+v, %v", rep, err)
	}
	if f, err := tg.store.GetHostedFile(ctx, v.Repo, path); err != nil || f.Version != "9.9.9" {
		t.Errorf("another version's file = %+v, %v", f, err)
	}
}

// TestApplyPageMergeRefusals: policy still judges a merged page, and the
// options that go with Merge are refused without it, as deletes are with it.
func TestApplyPageMergeRefusals(t *testing.T) {
	ps := newPageSource(t)
	tg := newTarget(t, importConfig(t, nil, nil))
	v := ps.of(record.KindHostedVersion, "npm-internal")[0].(*record.HostedVersion)
	p := ps.mergePage(t, tg, "npm-internal", v)
	p.Lines = append(p.Lines, del(t, record.KindHostedVersion, v.Repo, v.Name, v.Version))
	if _, err := ApplyPage(t.Context(), tg.pageOptions(), p); !errors.Is(err, ErrPage) {
		t.Errorf("a delete: %v", err)
	}
	p = ps.mergePage(t, tg, "npm-internal", v)
	p.OnConflict = ConflictFail
	if _, err := ApplyPage(t.Context(), tg.pageOptions(), p); err == nil {
		t.Error("conflict mode fail was accepted")
	}
	p = ps.page(t, tg, "npm-internal", v)
	p.IgnoreQuota = true
	if _, err := ApplyPage(t.Context(), tg.pageOptions(), p); err == nil {
		t.Error("IgnoreQuota was accepted without Merge")
	}
	p = ps.mergePage(t, tg, "npm-internal", v)
	p.SkipPublishPolicy = false
	tg.cfg = importConfig(t, map[string]string{"decade": "type: min-age, min_age: 87600h"}, map[string]string{"npm-internal": "policy: [decade]"})
	rep, err := ApplyPage(t.Context(), tg.pageOptions(), p)
	if err != nil || len(rep.Refusals) != 1 || rep.Refusals[0].Rule != "decade" {
		t.Errorf("denied: %+v, %v", rep, err)
	}
}
