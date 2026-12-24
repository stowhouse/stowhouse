package bundle

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/retention"
)

// retentionAfterEachPut runs retention, deleting, after every hosted
// write of an import: the run that falls between a unit's write and the
// end of its batch.
type retentionAfterEachPut struct {
	meta.Store
	run  func() error
	runs *int
}

func (r retentionAfterEachPut) PutHosted(ctx context.Context, p meta.HostedPublish) (meta.HostedPutResult, error) {
	res, err := r.Store.PutHosted(ctx, p)
	if err != nil {
		return res, err
	}
	*r.runs++
	return res, r.run()
}

// TestImportMarksBeforeItWrites: a unit is written with its source's
// times, so a retention run between its write and the end of its batch
// must already find it marked imported; marked only afterwards, it would
// be aged from the source's times and deleted before min_age, while the
// import reports it written. keep_last would delete the older version,
// older_than the generic file.
func TestImportMarksBeforeItWrites(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	cfg := importConfig(t, nil, map[string]string{
		"npm-internal": "retention: {keep_last: 1, protect: {dist_tags: []}}",
		"files":        "retention: {older_than: 1d}",
	})
	cfg.Retention.MinAge, cfg.Access.Resolution = config.Duration(time.Hour), config.Duration(time.Minute)
	tg := newTarget(t, cfg)
	r, err := retention.New(retention.Options{Config: cfg.Retention, Store: tg.store,
		Repositories: func() []config.Repository { return cfg.Repositories }})
	if err != nil {
		t.Fatal(err)
	}
	runs := 0
	// Retention runs on the wall clock: the import is half an hour old,
	// the source's content older than min_age and older_than.
	imported := time.Now().Add(-30 * time.Minute).Truncate(time.Microsecond)
	opts := tg.opts(s.pub)
	opts.SkipPublishPolicy, opts.Now = true, func() time.Time { return imported }
	opts.Store = retentionAfterEachPut{Store: tg.store, runs: &runs, run: func() error {
		_, err := r.Do(t.Context(), retention.Request{Mode: meta.RetentionModeDelete, Force: true, Trigger: retention.TriggerCLI})
		return err
	}}
	if _, err := tg.importBytes(b, opts); err != nil {
		t.Fatal(err)
	}
	if runs < 3 {
		t.Fatalf("retention ran %d times between the import's writes, want one per hosted write", runs)
	}
	for _, v := range []string{"1.0.0", "2.0.0"} {
		if _, err := tg.store.GetHostedVersion(t.Context(), "npm-internal", "pkg", v); err != nil {
			t.Errorf("pkg@%s, which the import reports written, after a retention run in the batch: %v", v, err)
		}
	}
	if !tg.held("docs/readme.txt") {
		t.Error("the generic file, which the import reports written, was deleted by a retention run in the batch")
	}
	if at := importedAt(t, tg.store); !at.Equal(imported) {
		t.Errorf("pkg@1.0.0: imported_at %v, want the import's %v", at, imported)
	}
}

// refuseSecondPut refuses every PutHosted after the first with a quota
// error, as a repository that filled during the batch.
type refuseSecondPut struct {
	meta.Store
	calls *int
}

func (f refuseSecondPut) PutHosted(ctx context.Context, p meta.HostedPublish) (meta.HostedPutResult, error) {
	*f.calls++
	if *f.calls > 1 {
		return meta.HostedPutResult{}, &meta.QuotaError{Repo: p.Repo, Used: 1, Adding: 1, Max: 1}
	}
	return f.Store.PutHosted(ctx, p)
}

// TestImportMarkOfARefusedWriteOnlyKeeps: a unit marked before a write
// that is then refused is not in the target, and its mark changes nothing
// of what is: the unit a later import writes is marked by that import.
func TestImportMarkOfARefusedWriteOnlyKeeps(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, nil, nil))
	calls := 0
	opts := tg.opts(s.pub)
	opts.SkipPublishPolicy, opts.OnConflict = true, ConflictSkip
	opts.Store = refuseSecondPut{Store: tg.store, calls: &calls}
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Refusals) == 0 || !strings.Contains(rep.Refusals[0].String(), "quota") {
		t.Fatalf("refusals %+v, want the writes after the first refused by the quota", rep.Refusals)
	}
	if _, err := tg.store.GetHostedVersion(t.Context(), "npm-internal", "pkg", "2.0.0"); !errors.Is(err, meta.ErrNotFound) {
		t.Fatalf("pkg@2.0.0 after a refused write: %v", err)
	}
	later := t0.Add(96 * time.Hour)
	opts.Store, opts.Now = tg.store, func() time.Time { return later }
	if _, err := tg.importBytes(b, opts); err != nil {
		t.Fatal(err)
	}
	vs, err := tg.store.RetentionHostedVersions(t.Context(), "npm-internal", "pkg")
	if err != nil {
		t.Fatal(err)
	}
	for _, rv := range vs {
		if rv.Version == "2.0.0" && !rv.ImportedAt.Equal(later) {
			t.Errorf("pkg@2.0.0: imported_at %v, want the import that wrote it, %v", rv.ImportedAt, later)
		}
	}
	if len(vs) != 2 {
		t.Errorf("versions %+v, want both", vs)
	}
}
