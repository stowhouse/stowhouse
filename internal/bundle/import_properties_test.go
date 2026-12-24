package bundle

import (
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// setProperties makes p the properties of a unit of store: a version, or
// with version "" a file.
func setProperties(t *testing.T, store meta.Store, repo, name, version string, p meta.Properties) {
	t.Helper()
	if _, err := store.ChangeHostedProperties(t.Context(), repo, name, version, meta.PropertyChange{Set: p, Replace: true}); err != nil {
		t.Fatal(err)
	}
}

func (tg *target) properties(repo, name, version string) meta.Properties {
	tg.t.Helper()
	if version == "" {
		f, err := tg.store.GetHostedFile(tg.t.Context(), repo, name)
		if err != nil {
			tg.t.Fatal(err)
		}
		return f.Properties
	}
	v, err := tg.store.GetHostedVersion(tg.t.Context(), repo, name, version)
	if err != nil {
		tg.t.Fatal(err)
	}
	return v.Properties
}

// genericFile is a file of s's generic repository.
func (s *source) genericFile(t *testing.T) meta.HostedFile {
	t.Helper()
	for _, r := range decodeAll(t, fullExport(s))[record.KindHostedFile] {
		return r.(*record.HostedFile).Meta()
	}
	t.Fatal("the source has no generic file")
	return meta.HostedFile{}
}

// TestImportProperties: a bundle carries properties; those of a target that
// has the version already are written where it has none, and are a conflict
// of their own where it has others.
func TestImportProperties(t *testing.T) {
	s := importableSource(t)
	if strings.Contains(string(fullExport(s)), `"properties"`) {
		t.Error("a bundle without properties names them: an earlier release would refuse it")
	}
	file := s.genericFile(t)
	units := []struct{ repo, name, version string }{{"npm-internal", "pkg", "1.0.0"}, {file.Repo, file.Path, ""}}
	want, other := meta.Properties{"build": "7", "note": `"<&>" é`}, meta.Properties{"own": "1"}
	tg := newTarget(t, importConfig(t, nil, nil))
	if _, err := tg.importBytes(fullExport(s), tg.opts(s.pub)); err != nil {
		t.Fatal(err)
	}
	for _, u := range units {
		setProperties(t, s.store, u.repo, u.name, u.version, want)
	}
	b := fullExport(s)
	check := func(tg *target, what string, want meta.Properties) {
		t.Helper()
		for _, u := range units {
			if got := tg.properties(u.repo, u.name, u.version); !maps.Equal(got, want) {
				t.Errorf("%s: %v has %v, want %v", what, u, got, want)
			}
		}
	}
	empty := newTarget(t, importConfig(t, nil, nil))
	if _, err := empty.importBytes(b, empty.opts(s.pub)); err != nil {
		t.Fatal(err)
	}
	check(empty, "an empty target", want)

	if _, err := tg.importBytes(b, tg.opts(s.pub)); err != nil {
		t.Fatal(err)
	}
	check(tg, "a target without any", want)
	rep, err := tg.importBytes(b, tg.opts(s.pub))
	if err != nil || rep.Counts[record.KindHostedVersion].Written != 0 || rep.Counts[record.KindHostedFile].Written != 0 {
		t.Errorf("the second import wrote: %+v, %v", rep, err)
	}

	for _, u := range units {
		setProperties(t, tg.store, u.repo, u.name, u.version, other)
	}
	opts := tg.opts(s.pub)
	if _, err := tg.importBytes(b, opts); !errors.Is(err, ErrStopped) || !strings.Contains(err.Error(), "properties") {
		t.Errorf("fail: %v, want ErrStopped naming the properties", err)
	}
	if err := tg.store.SetHostedDistTag(t.Context(), "npm-internal", "pkg", "own", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	opts.OnConflict = ConflictSkip
	rep, err = tg.importBytes(b, opts)
	if err != nil || len(rep.Conflicts) != 2 || len(rep.Refusals) != 0 {
		t.Errorf("skip: %+v, %v; want the two units' conflicts and nothing refused", rep, err)
	}
	check(tg, "skip", other)
	opts.OnConflict = ConflictReplace
	if _, err := tg.importBytes(b, opts); err != nil {
		t.Fatal(err)
	}
	check(tg, "replace", want)
}

// TestApplyPageProperties: a replica's properties become the source's,
// removals too; a source that says nothing of them leaves the target's, as
// long as the bytes are the same.
func TestApplyPageProperties(t *testing.T) {
	ps := newPageSource(t)
	tg := newTarget(t, importConfig(t, nil, nil))
	if _, err := ApplyPage(t.Context(), tg.pageOptions(), ps.npmPage(t, tg)); err != nil {
		t.Fatal(err)
	}
	v := *ps.of(record.KindHostedVersion, "npm-internal")[0].(*record.HostedVersion)
	apply := func(what string, edit func(*record.HostedVersion), written int64, want meta.Properties) {
		t.Helper()
		edit(&v)
		rep, err := ApplyPage(t.Context(), tg.pageOptions(), ps.page(t, tg, v.Repo, &v))
		if err != nil || rep.Counts[record.KindHostedVersion].Written != written {
			t.Fatalf("%s: %+v, %v; want %d written", what, rep, err, written)
		}
		if got := tg.properties(v.Repo, v.Name, v.Version); !maps.Equal(got, want) {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	one, two := meta.Properties{"a": "1"}, meta.Properties{"b": "2"}
	apply("set", func(v *record.HostedVersion) { v.Properties = one }, 1, one)
	apply("again", func(*record.HostedVersion) {}, 0, one)
	apply("others", func(v *record.HostedVersion) { v.Properties = two }, 1, two)
	apply("a silent source", func(v *record.HostedVersion) { v.Properties = nil }, 0, two)
	apply("a silent source that deprecates", func(v *record.HostedVersion) { v.Deprecated = "old" }, 1, two)
	apply("none", func(v *record.HostedVersion) { v.Properties = meta.Properties{} }, 1, nil)
	apply("with another change", func(v *record.HostedVersion) { v.Properties, v.Deprecated = one, "older" }, 1, one)
	apply("a silent source with other bytes", func(v *record.HostedVersion) {
		v.Properties = nil
		v.Files = append([]record.File(nil), v.Files...)
		f := ps.file(v.Files[0].Path, "rebuilt")
		mf := meta.HostedFile{Path: f.Path, Digest: f.Digest, Size: f.Size, ContentType: f.ContentType, SHA1: f.SHA1, SHA512: f.SHA512, CreatedAt: t0, CreatedBy: "alice"}
		v.Files[0] = record.FromHostedVersion(meta.HostedVersion{}, []meta.HostedFile{mf}).Files[0]
	}, 1, nil)
}
