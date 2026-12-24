package bundle

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// failSecondPut fails every PutHosted after the first, as a store that
// goes away mid-batch.
type failSecondPut struct {
	meta.Store
	calls *int
}

func (f failSecondPut) PutHosted(ctx context.Context, p meta.HostedPublish) (meta.HostedPutResult, error) {
	*f.calls++
	if *f.calls > 1 {
		return meta.HostedPutResult{}, errInjected
	}
	return f.Store.PutHosted(ctx, p)
}

// noMarks drops MarkImported, as a run that died before marking did.
type noMarks struct{ meta.Store }

func (noMarks) MarkImported(context.Context, []meta.AccessTouch, bool) error { return nil }

// importedAt returns when an import last wrote npm-internal pkg@1.0.0.
func importedAt(t *testing.T, s meta.Store) time.Time {
	t.Helper()
	vs, err := s.RetentionHostedVersions(t.Context(), "npm-internal", "pkg")
	if err != nil {
		t.Fatal(err)
	}
	for _, rv := range vs {
		if rv.Version == "1.0.0" {
			return rv.ImportedAt
		}
	}
	t.Fatal("pkg@1.0.0 not in the target")
	return time.Time{}
}

// TestImportMarksOnEveryExit: a unit written before the run fails is
// still marked imported; and a unit an earlier run left unmarked is
// marked when a later run finds it identical, once.
func TestImportMarksOnEveryExit(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	t.Run("failed batch", func(t *testing.T) {
		tg := newTarget(t, importConfig(t, nil, nil))
		calls := 0
		opts := tg.opts(s.pub)
		opts.SkipPublishPolicy, opts.Store = true, failSecondPut{Store: tg.store, calls: &calls}
		if _, err := tg.importBytes(b, opts); !errors.Is(err, errInjected) {
			t.Fatalf("import = %v", err)
		}
		if at := importedAt(t, tg.store); !at.Equal(t0.Add(48 * time.Hour)) {
			t.Errorf("version written before the failure: imported_at %v", at)
		}
	})
	t.Run("heal", func(t *testing.T) {
		tg := newTarget(t, importConfig(t, nil, nil))
		opts := tg.opts(s.pub)
		opts.SkipPublishPolicy, opts.Store = true, noMarks{tg.store}
		if _, err := tg.importBytes(b, opts); err != nil {
			t.Fatal(err)
		}
		if at := importedAt(t, tg.store); !at.IsZero() {
			t.Fatalf("setup: imported_at %v", at)
		}
		later := t0.Add(72 * time.Hour)
		opts.Store, opts.Now = tg.store, func() time.Time { return later }
		if _, err := tg.importBytes(b, opts); err != nil {
			t.Fatal(err)
		}
		if at := importedAt(t, tg.store); !at.Equal(later) {
			t.Errorf("identical unit left unmarked: imported_at %v", at)
		}
		// A third run does not make it younger again.
		opts.Now = func() time.Time { return later.Add(time.Hour) }
		if _, err := tg.importBytes(b, opts); err != nil {
			t.Fatal(err)
		}
		if at := importedAt(t, tg.store); !at.Equal(later) {
			t.Errorf("a repeat import moved imported_at to %v", at)
		}
	})
}

// TestImportReplaceForgetsJudgedCoordinates: a replaced PyPI version
// forgets the cached decisions under the coordinates it is judged by,
// whose version is normalised from the file path (PEP 440), not under
// the version as stored.
func TestImportReplaceForgetsJudgedCoordinates(t *testing.T) {
	s := newSource(t)
	s.repos = append(s.repos, config.Repository{Name: "pypi-internal", Format: config.FormatPyPI, Type: config.TypeHosted})
	publish := func(store meta.Store, bs blob.Store, content string) {
		info, err := bs.Put(t.Context(), strings.NewReader(content), blob.Sum([]byte(content)))
		if err != nil {
			t.Fatal(err)
		}
		f := newSource(t).file("lib/1.0-post1/lib-1.0-post1.tar.gz", content)
		f.Pin = info.Pin
		if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "pypi-internal", Name: "lib",
			Version: &meta.HostedVersion{Version: "1.0-post1", Metadata: []byte(`{}`)}, Files: []meta.HostedFile{f},
			Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	publish(s.store, s.blobs, "the bundle's sdist")
	opts := s.opts()
	opts.Repos = []string{"pypi-internal"}
	b, _ := s.export(opts)

	tg := newTarget(t, importConfig(t, nil, nil))
	publish(tg.store, tg.blobs, "the target's own sdist")
	judged := coord.Coordinates{Ecosystem: config.FormatPyPI, Name: "lib", Version: "1.0.post1"}
	if err := tg.store.PutDecision(t.Context(), meta.Decision{Coordinates: judged, RuleSetHash: "rules", Verdict: "allow", Reason: "ok",
		DecidedAt: t0, ExpiresAt: t0.Add(1000 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	io := tg.opts(s.pub)
	io.OnConflict, io.SkipPublishPolicy = ConflictReplace, true
	if _, err := tg.importBytes(b, io); err != nil {
		t.Fatal(err)
	}
	if _, err := tg.store.GetDecision(t.Context(), judged, "rules", t0.Add(time.Hour)); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("decision under the judged coordinates kept after the replace: %v", err)
	}

	// A target that deleted its own copy still holds the decisions cached
	// on it: importing the version anew forgets them too.
	fresh := newTarget(t, importConfig(t, nil, nil))
	if err := fresh.store.PutDecision(t.Context(), meta.Decision{Coordinates: judged, RuleSetHash: "rules", Verdict: "allow", Reason: "ok",
		DecidedAt: t0, ExpiresAt: t0.Add(1000 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	fo := fresh.opts(s.pub)
	fo.SkipPublishPolicy = true
	if _, err := fresh.importBytes(b, fo); err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.store.GetDecision(t.Context(), judged, "rules", t0.Add(time.Hour)); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("decision under the judged coordinates kept after importing the version anew: %v", err)
	}
}
