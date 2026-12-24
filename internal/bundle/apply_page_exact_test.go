package bundle

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// addTargetFile adds a file of content at path to the target's version v,
// as the source's own earlier state left it there.
func (tg *target) addTargetFile(v *record.HostedVersion, path, content string) {
	tg.t.Helper()
	info, err := tg.blobs.Put(tg.t.Context(), strings.NewReader(content), blob.Sum([]byte(content)))
	if err != nil {
		tg.t.Fatal(err)
	}
	f := meta.HostedFile{Path: path, Digest: info.Digest, Size: int64(len(content)), ContentType: "application/octet-stream", SHA1: make([]byte, 20), Pin: info.Pin}
	if _, err := tg.store.PutHosted(tg.t.Context(), meta.HostedPublish{Repo: v.Repo, Name: v.Name, AddToVersion: true,
		Version: &meta.HostedVersion{Version: v.Version}, Files: []meta.HostedFile{f}, Actor: "source", Time: t0}); err != nil {
		tg.t.Fatal(err)
	}
}

func (tg *target) usage(repo string) meta.RepoUsage {
	tg.t.Helper()
	u, err := tg.store.GetUsage(tg.t.Context(), repo)
	if err != nil {
		tg.t.Fatal(err)
	}
	return u
}

// TestApplyPageRemovesUnlistedFiles: a replicated version put is the
// version as the source holds it, so a file the target holds beside the
// record's (a SNAPSHOT build the source's retention trimmed, one file a
// client deleted there) is removed with the write, its bytes leave the
// usage, the removal is audited as a delete, and the next identical page
// writes nothing (ADR 0045, amendment of 2026-12-19).
func TestApplyPageRemovesUnlistedFiles(t *testing.T) {
	ps := newPageSource(t)
	tg := newTarget(t, importConfig(t, nil, nil))
	ctx := t.Context()
	if _, err := ApplyPage(ctx, tg.pageOptions(), ps.npmPage(t, tg)); err != nil {
		t.Fatal(err)
	}
	v := ps.of(record.KindHostedVersion, "npm-internal")[0].(*record.HostedVersion)
	before := tg.usage("npm-internal")
	const extra = "pkg/-/pkg-trimmed.tgz"
	tg.addTargetFile(v, extra, "trimmed at the source")
	if got := tg.usage("npm-internal"); got.Files != before.Files+1 {
		t.Fatalf("usage with the extra file = %+v, before %+v", got, before)
	}

	rep, err := ApplyPage(ctx, tg.pageOptions(), ps.page(t, tg, "npm-internal", v))
	if err != nil || rep.Counts[record.KindHostedVersion].Written != 1 {
		t.Fatalf("ApplyPage = %+v, %v", rep, err)
	}
	if _, err := tg.store.GetHostedFile(ctx, "npm-internal", extra); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the file the source dropped is still there: %v", err)
	}
	for _, f := range v.Files {
		if _, err := tg.store.GetHostedFile(ctx, "npm-internal", f.Path); err != nil {
			t.Errorf("the source's file %s: %v", f.Path, err)
		}
	}
	if got := tg.usage("npm-internal"); got.Bytes != before.Bytes || got.Files != before.Files {
		t.Errorf("usage = %+v, want %+v again", got, before)
	}
	if err := tg.rec.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	es, err := tg.store.ListAudit(ctx, meta.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(es, func(e meta.AuditEvent) bool {
		return e.Action == meta.ActionHostedDelete && strings.Contains(e.Reason, extra) && strings.Contains(e.Reason, pageActor)
	}) {
		t.Errorf("no hosted_delete audit event names %s", extra)
	}

	rep, err = ApplyPage(ctx, tg.pageOptions(), ps.page(t, tg, "npm-internal", v))
	if err != nil || rep.Counts[record.KindHostedVersion].Identical != 1 {
		t.Fatalf("second ApplyPage = %+v, %v", rep, err)
	}
}

// TestImportKeepsTargetOnlyFiles: a bundle's target may hold files of its
// own in a version the bundle carries, and an import, even one that
// replaces the version, leaves them.
func TestImportKeepsTargetOnlyFiles(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, nil, nil))
	if _, err := tg.importBytes(b, tg.opts(s.pub)); err != nil {
		t.Fatal(err)
	}
	v := decodeAll(t, b)[record.KindHostedVersion][0].(*record.HostedVersion)
	const own = "pkg/-/pkg-own.tgz"
	tg.addTargetFile(v, own, "the target's own")
	if err := tg.store.SetHostedDeprecated(t.Context(), v.Repo, v.Name, v.Version, "changed at the target"); err != nil {
		t.Fatal(err)
	}
	opts := tg.opts(s.pub)
	opts.OnConflict = ConflictReplace
	rep, err := tg.importBytes(b, opts)
	if err != nil || rep.Counts[record.KindHostedVersion].Written == 0 {
		t.Fatalf("import = %+v, %v", rep, err)
	}
	if _, err := tg.store.GetHostedFile(t.Context(), v.Repo, own); err != nil {
		t.Errorf("the target's own file: %v", err)
	}
}
