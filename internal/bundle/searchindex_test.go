package bundle

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// indexed is the search index of repo at the target.
func (tg *target) indexed(repo string) string {
	tg.t.Helper()
	es, err := tg.store.SearchPackages(tg.t.Context(), meta.SearchQuery{Repos: []string{repo}, Limit: 100})
	if err != nil {
		tg.t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, fmt.Sprintf("%s@%s: %s", e.Name, e.Version, e.Description))
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

// described publishes version of the package ord to npm-internal at the source, at
// hour h, with a description that names it, and returns its record.
func (ps *pageSource) described(t *testing.T, version string, h int) *record.HostedVersion {
	t.Helper()
	const name = "ord"
	f := ps.file(name+"/-/"+name+"-"+version+".tgz", name+version)
	at := t0.Add(time.Duration(h) * time.Hour)
	if _, err := ps.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "npm-internal", Name: name,
		Version: &meta.HostedVersion{Version: version, Metadata: fmt.Appendf(nil, `{"name":%q,"version":%q,"description":"about %s"}`, name, version, version)},
		Files:   []meta.HostedFile{f}, Actor: "alice", Time: at}); err != nil {
		t.Fatal(err)
	}
	v, err := ps.store.GetHostedVersion(t.Context(), "npm-internal", name, version)
	if err != nil {
		t.Fatal(err)
	}
	files, err := ps.store.ListHostedFiles(t.Context(), meta.HostedFileFilter{Repo: "npm-internal", Name: name, Version: version, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	return record.FromHostedVersion(v, files)
}

// TestApplyPageIndexes: a replicated package is found by search as the
// version published last at the source describes it, whatever the order
// its versions arrive in, follows a dist-tag that arrives alone, and is
// gone with its last version. A generic file is found by its path.
func TestApplyPageIndexes(t *testing.T) {
	ps := newPageSource(t)
	v1, v2, v3 := ps.described(t, "1.0.0", 1), ps.described(t, "2.0.0", 2), ps.described(t, "3.0.0", 3)
	for name, pages := range map[string][][]record.Record{
		"at once":              {{v1, v2, v3}},
		"in order":             {{v1}, {v2}, {v3}},
		"newest first":         {{v3}, {v2}, {v1}},
		"at once, any order":   {{v2, v3, v1}},
		"the same again":       {{v3, v1}, {v2}, {v3}},
		"newest in the middle": {{v1}, {v3}, {v2}},
	} {
		t.Run(name, func(t *testing.T) {
			tg := newTarget(t, importConfig(t, nil, nil))
			for _, recs := range pages {
				if rep, err := ApplyPage(t.Context(), tg.pageOptions(), ps.page(t, tg, "npm-internal", recs...)); err != nil || len(rep.Refusals)+len(rep.Conflicts) != 0 {
					t.Fatalf("ApplyPage = %+v, %v", rep, err)
				}
			}
			if got := tg.indexed("npm-internal"); got != "ord@3.0.0: about 3.0.0" {
				t.Errorf("index = %q", got)
			}
			if left, err := tg.store.ListUnindexedHosted(t.Context(), "npm-internal", "", 10); err != nil || len(left) != 0 {
				t.Errorf("left to the backfill: %v, %v", left, err)
			}
		})
	}

	tg := newTarget(t, importConfig(t, nil, nil))
	apply := func(want string, p Page) {
		t.Helper()
		if _, err := ApplyPage(t.Context(), tg.pageOptions(), p); err != nil {
			t.Fatal(err)
		}
		if got := tg.indexed(p.Repo); got != want {
			t.Errorf("index of %s = %q, want %q", p.Repo, got, want)
		}
	}
	lines := func(l ...record.Line) Page { return Page{Repo: "npm-internal", Actor: pageActor, Lines: l} }
	apply("ord@3.0.0: about 3.0.0", ps.page(t, tg, "npm-internal", v1, v2, v3))
	tag := &record.HostedDistTag{Repo: "npm-internal", Name: "ord", Tag: "latest", Version: "1.0.0"}
	apply("ord@1.0.0: about 1.0.0", ps.page(t, tg, "npm-internal", tag))
	apply("ord@3.0.0: about 3.0.0", lines(del(t, record.KindHostedDistTag, "npm-internal", "ord", "latest")))
	apply("ord@2.0.0: about 2.0.0", lines(del(t, record.KindHostedVersion, "npm-internal", "ord", "3.0.0")))
	apply("", lines(del(t, record.KindHostedVersion, "npm-internal", "ord", "1.0.0"), del(t, record.KindHostedVersion, "npm-internal", "ord", "2.0.0")))

	file := ps.of(record.KindHostedFile, "files")[0].(*record.HostedFile)
	apply(file.Path+"@: ", ps.page(t, tg, "files", file))
	apply("", Page{Repo: "files", Actor: pageActor, Lines: []record.Line{del(t, record.KindHostedFile, "files", file.Path)}})

	// A migration writes the entries itself.
	apply("", ps.mergePage(t, tg, "npm-internal", v1))
}

// TestImportIndexes: a bundle's hosted packages and files are found by
// search where they were imported.
func TestImportIndexes(t *testing.T) {
	ps := newPageSource(t)
	ps.described(t, "2.0.0", 2)
	ps.described(t, "1.0.0", 1)
	tg := newTarget(t, importConfig(t, nil, nil))
	opts := tg.opts(ps.pub)
	opts.SkipPublishPolicy = true
	if _, err := tg.importBytes(fullExport(ps.source), opts); err != nil {
		t.Fatal(err)
	}
	if got := tg.indexed("npm-internal"); !strings.Contains(got, "ord@2.0.0: about 2.0.0") || !strings.Contains(got, "pkg@") {
		t.Errorf("index of npm-internal = %q", got)
	}
	for _, repo := range []string{"npm-internal", "npm-prod", "files", "pypi-internal", "mvn-internal"} {
		if left, err := tg.store.ListUnindexedHosted(t.Context(), repo, "", 10); err != nil || len(left) != 0 {
			t.Errorf("not indexed in %s: %v, %v", repo, left, err)
		}
	}
	if got := tg.indexed("files"); got == "" {
		t.Error("no file is indexed")
	}
	if got := tg.indexed("images"); got != "" {
		t.Errorf("images are indexed, as no push is: %q", got)
	}
}

type noIndex struct{ *testutil.Store }

func (noIndex) PutSearchEntry(context.Context, meta.SearchEntry) error {
	return errors.New("index down")
}

// TestApplyPageIndexFails: a page is applied, and says so, when its
// packages cannot be indexed; the backfill finds them.
func TestApplyPageIndexFails(t *testing.T) {
	ps := newPageSource(t)
	tg := newTarget(t, importConfig(t, nil, nil))
	opts := tg.pageOptions()
	var logs testutil.SyncBuffer
	opts.Store, opts.Logger = noIndex{tg.store}, slog.New(slog.NewTextHandler(&logs, nil))
	rep, err := ApplyPage(t.Context(), opts, ps.page(t, tg, "npm-internal", ps.described(t, "1.0.0", 1)))
	if err != nil || rep.Counts[record.KindHostedVersion].Written != 1 || len(rep.Refusals) != 0 {
		t.Fatalf("ApplyPage = %+v, %v", rep, err)
	}
	if !strings.Contains(logs.String(), "index down") {
		t.Errorf("the failure is not logged: %s", logs.String())
	}
	if left, err := tg.store.ListUnindexedHosted(t.Context(), "npm-internal", "", 10); err != nil || !slices.Equal(left, []string{"ord"}) {
		t.Errorf("left to the backfill: %v, %v", left, err)
	}
}
