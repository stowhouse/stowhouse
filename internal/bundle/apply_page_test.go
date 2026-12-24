package bundle

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const pageActor = "replication:https://source.example#npm-internal"

// pageSource is a seeded source and its records by kind, as a feed
// would carry them.
type pageSource struct {
	*source
	recs map[string][]record.Record
}

func newPageSource(t *testing.T) *pageSource {
	t.Helper()
	s := importableSource(t)
	return &pageSource{source: s, recs: decodeAll(t, fullExport(s))}
}

// of returns the records of kind naming repo (facts name none: all of
// them).
func (ps *pageSource) of(kind, repo string) []record.Record {
	var out []record.Record
	for _, r := range ps.recs[kind] {
		if name, _, ok := recordNeed(r); !ok || name == repo {
			out = append(out, r)
		}
	}
	return out
}

// page copies the blobs recs reference into tg's blob store, pinned,
// and returns the page of recs as puts.
func (ps *pageSource) page(t *testing.T, tg *target, repo string, recs ...record.Record) Page {
	t.Helper()
	p := Page{Repo: repo, Pins: map[blob.Digest]blob.PinID{}, Actor: pageActor}
	for _, r := range recs {
		for _, d := range r.Digests() {
			if _, ok := p.Pins[d]; ok {
				continue
			}
			rc, _, err := ps.blobs.Get(t.Context(), d)
			if err != nil {
				t.Fatal(err)
			}
			info, err := tg.blobs.Put(t.Context(), rc, d)
			_ = rc.Close()
			if err != nil {
				t.Fatal(err)
			}
			p.Pins[d] = info.Pin
		}
		p.Lines = append(p.Lines, record.Line{Kind: r.Kind(), V: 1, Op: record.OpPut, Rec: r})
	}
	return p
}

// pageOptions are tg's options for ApplyPage.
func (tg *target) pageOptions() PageOptions {
	return PageOptions{Store: tg.store, Blobs: tg.blobs, Config: tg.cfg, Engines: PolicyEngines(tg.store, nil), Audit: tg.rec,
		Now: func() time.Time { return t0.Add(48 * time.Hour) }}
}

// del is a delete line.
func del(t *testing.T, kind string, key ...string) record.Line {
	t.Helper()
	d, err := record.NewDeleted(kind, key)
	if err != nil {
		t.Fatal(err)
	}
	return record.Line{Kind: kind, V: 1, Op: record.OpDelete, Rec: d}
}

// npmPage is the page of npm-internal's records, dependants before what
// they depend on, as kind order must fix.
func (ps *pageSource) npmPage(t *testing.T, tg *target) Page {
	t.Helper()
	var recs []record.Record
	recs = append(recs, ps.of(record.KindHostedDistTag, "npm-internal")...)
	recs = append(recs, ps.of(record.KindHostedVersion, "npm-internal")...)
	recs = append(recs, ps.of(record.KindHostedName, "npm-internal")...)
	// The facts of pkg only, as the puller lets through (checkFacts).
	for _, r := range append(ps.of(record.KindAttestation, ""), ps.of(record.KindSBOM, "")...) {
		if a, ok := r.(*record.Attestation); ok && a.Name == "pkg" {
			recs = append(recs, r)
		}
		if sb, ok := r.(*record.SBOM); ok && sb.Name == "pkg" {
			recs = append(recs, r)
		}
	}
	return ps.page(t, tg, "npm-internal", recs...)
}

// imagesPage is the page of the images repository's records.
func (ps *pageSource) imagesPage(t *testing.T, tg *target) Page {
	t.Helper()
	var recs []record.Record
	for _, k := range []string{record.KindOCITag, record.KindOCIManifest, record.KindOCIBlobLink} {
		recs = append(recs, ps.of(k, "images")...)
	}
	return ps.page(t, tg, "images", recs...)
}

// TestApplyPage checks a page is applied as an import of the same
// records would be: versions with their claim, dist-tags and facts, a
// generic file, an image's links, manifests, index, referrer and tag, in
// kind order whatever the page's, audited as the page's actor; and that
// applying it again writes nothing.
func TestApplyPage(t *testing.T) {
	ps := newPageSource(t)
	tg := newTarget(t, importConfig(t, nil, nil))
	ctx := t.Context()
	for _, p := range []Page{ps.npmPage(t, tg), ps.imagesPage(t, tg), ps.page(t, tg, "files", ps.of(record.KindHostedFile, "files")...)} {
		rep, err := ApplyPage(ctx, tg.pageOptions(), p)
		if err != nil {
			t.Fatalf("%s: %v", p.Repo, err)
		}
		if len(rep.Refusals)+len(rep.Kept)+rep.Deleted != 0 {
			t.Errorf("%s: report %+v", p.Repo, rep)
		}
	}
	if v, err := tg.store.GetHostedVersion(ctx, "npm-internal", "pkg", "2.0.0"); err != nil || v.CreatedBy != "alice" {
		t.Errorf("version = %+v, %v", v, err)
	}
	if tags, _ := tg.store.GetHostedDistTags(ctx, "npm-internal", "pkg"); tags["latest"] != "2.0.0" {
		t.Errorf("dist-tags %v", tags)
	}
	if _, err := tg.store.GetHostedClaim(ctx, "npm-internal", "pkg"); err != nil {
		t.Errorf("claim: %v", err)
	}
	if d, err := tg.store.GetOCITag(ctx, "images", "app", "v1"); err != nil || d.IsZero() {
		t.Errorf("tag = %v, %v", d, err)
	}
	if _, err := tg.store.GetHostedFile(ctx, "files", "docs/readme.txt"); err != nil {
		t.Errorf("generic file: %v", err)
	}
	link, err := tg.store.GetOCIBlobLink(ctx, "images", "app", blob.Sum([]byte("layer")))
	if err != nil || link.Size != int64(len("layer")) {
		t.Errorf("link %+v, %v: want it with its size", link, err)
	}
	if err := tg.rec.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tg.audit.String(), `"replication":"`+pageActor+`"`) || !strings.Contains(tg.audit.String(), "from "+pageActor) {
		t.Errorf("audit does not name the page's actor:\n%s", tg.audit.String())
	}
	sboms, err := tg.store.ListSBOMs(ctx, meta.SBOMFilter{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "pkg", Version: "1.0.0"}})
	if err != nil || len(sboms) != 1 {
		t.Errorf("the SBOM of a written version: %+v, %v", sboms, err)
	}
	again, err := ApplyPage(ctx, tg.pageOptions(), ps.npmPage(t, tg))
	if err != nil {
		t.Fatal(err)
	}
	for k, c := range again.Counts {
		if c.Written != 0 {
			t.Errorf("%s written again: %+v", k, c)
		}
	}
}

// TestApplyPageReplaces checks a page replaces the target's version of a
// key (the page is the source's current state).
func TestApplyPageReplaces(t *testing.T) {
	ps := newPageSource(t)
	tg := newTarget(t, importConfig(t, nil, nil))
	ctx := t.Context()
	if _, err := ApplyPage(ctx, tg.pageOptions(), ps.npmPage(t, tg)); err != nil {
		t.Fatal(err)
	}
	v := ps.of(record.KindHostedVersion, "npm-internal")[0].(*record.HostedVersion)
	changed := *v
	changed.Deprecated = "use 2.x"
	rep, err := ApplyPage(ctx, tg.pageOptions(), ps.page(t, tg, "npm-internal", &changed))
	if err != nil || rep.Counts[record.KindHostedVersion].Written != 1 {
		t.Fatalf("ApplyPage = %+v, %v", rep, err)
	}
	if got, _ := tg.store.GetHostedVersion(ctx, "npm-internal", v.Name, v.Version); got.Deprecated != "use 2.x" {
		t.Errorf("not replaced: %+v", got)
	}
}

// TestApplyPageDeletes checks each delete kind goes through the store's
// delete method of its kind: a dist-tag; a version with its files and
// remaining dist-tags; a claim once its versions are gone; a generic
// file; an image's tag, manifest and blob link. Deleting what the target
// lacks is a no-op, and a key something of the target's still refers to
// is kept and reported.
func TestApplyPageDeletes(t *testing.T) {
	ps := newPageSource(t)
	tg := newTarget(t, importConfig(t, nil, nil))
	ctx := t.Context()
	for _, p := range []Page{ps.npmPage(t, tg), ps.imagesPage(t, tg), ps.page(t, tg, "files", ps.of(record.KindHostedFile, "files")...)} {
		if _, err := ApplyPage(ctx, tg.pageOptions(), p); err != nil {
			t.Fatal(err)
		}
	}
	index := ps.of(record.KindOCITag, "images")[0].(*record.OCITag).Digest
	var manifest, referrer blob.Digest
	for _, r := range ps.of(record.KindOCIManifest, "images") {
		m := r.(*record.OCIManifest)
		switch {
		case m.Subject != nil:
			referrer = m.Digest
		case m.Digest != index:
			manifest = m.Digest
		}
	}
	layer := blob.Sum([]byte("layer")).String()

	// Kept: the claim while versions remain, the manifest an index lists,
	// the link a manifest references.
	rep, err := ApplyPage(ctx, tg.pageOptions(), Page{Repo: "npm-internal", Actor: pageActor, Lines: []record.Line{
		del(t, record.KindHostedName, "npm-internal", "pkg"),
	}})
	if err != nil || len(rep.Kept) != 1 || rep.Deleted != 0 {
		t.Fatalf("claim in use: %+v, %v", rep, err)
	}
	rep, err = ApplyPage(ctx, tg.pageOptions(), Page{Repo: "images", Actor: pageActor, Lines: []record.Line{
		del(t, record.KindOCIManifest, "images", "app", manifest.String()),
		del(t, record.KindOCIBlobLink, "images", "app", layer),
	}})
	if err != nil || len(rep.Kept) != 2 {
		t.Fatalf("referenced: %+v, %v", rep, err)
	}

	rep, err = ApplyPage(ctx, tg.pageOptions(), Page{Repo: "npm-internal", Actor: pageActor, Lines: []record.Line{
		del(t, record.KindHostedDistTag, "npm-internal", "pkg", "latest"),
		del(t, record.KindHostedVersion, "npm-internal", "pkg", "1.0.0"),
		del(t, record.KindHostedVersion, "npm-internal", "pkg", "2.0.0"),
		del(t, record.KindHostedVersion, "npm-internal", "pkg", "9.9.9"),
		del(t, record.KindHostedName, "npm-internal", "pkg"),
	}})
	if err != nil || rep.Deleted != 4 || len(rep.Kept) != 0 {
		t.Fatalf("npm deletes: %+v, %v", rep, err)
	}
	if vs, _ := tg.store.ListHostedVersions(ctx, "npm-internal", "pkg"); len(vs) != 0 {
		t.Errorf("versions left %v", vs)
	}
	if _, err := tg.store.GetHostedClaim(ctx, "npm-internal", "pkg"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("claim = %v", err)
	}
	if files, _ := tg.store.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: "npm-internal", Name: "pkg"}); len(files) != 0 {
		t.Errorf("files left %v", files)
	}

	rep, err = ApplyPage(ctx, tg.pageOptions(), Page{Repo: "images", Actor: pageActor, Lines: []record.Line{
		del(t, record.KindOCITag, "images", "app", "v1"),
		del(t, record.KindOCIManifest, "images", "app", index.String()),
		del(t, record.KindOCIManifest, "images", "app", referrer.String()),
		del(t, record.KindOCIManifest, "images", "app", manifest.String()),
		del(t, record.KindOCIBlobLink, "images", "app", layer),
	}})
	if err != nil || rep.Deleted != 5 || len(rep.Kept) != 0 {
		t.Fatalf("OCI deletes: %+v, %v", rep, err)
	}
	if _, err := tg.store.GetOCIManifest(ctx, "images", "app", manifest); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("manifest = %v", err)
	}

	rep, err = ApplyPage(ctx, tg.pageOptions(), Page{Repo: "files", Actor: pageActor, Lines: []record.Line{
		del(t, record.KindHostedFile, "files", "docs/readme.txt"),
	}})
	if err != nil || rep.Deleted != 1 {
		t.Fatalf("file delete: %+v, %v", rep, err)
	}
	if acts := tg.auditActions(t); !slices.Contains(acts, meta.ActionHostedDelete) {
		t.Errorf("audit %v lacks the deletes", acts)
	}
}

// TestApplyPageRefusals checks the target's policy refuses a version as
// it would a client's, with the dist-tag naming it; each is reported
// with its kind, key, stage and rule, nothing of them is written, and
// the rest of the page is; SkipPublishPolicy lifts it. A quota refusal
// is reported the same way.
func TestApplyPageRefusals(t *testing.T) {
	ps := newPageSource(t)
	cfg := importConfig(t, map[string]string{"decade": "type: min-age, min_age: 87600h"}, map[string]string{"npm-internal": "policy: [decade]"})
	t.Run("policy", func(t *testing.T) {
		tg := newTarget(t, cfg)
		rep, err := ApplyPage(t.Context(), tg.pageOptions(), ps.npmPage(t, tg))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range rep.Refusals {
			got = append(got, r.Kind+" "+strings.Join(r.Key, "|"))
			if r.Kind == record.KindHostedVersion && (r.Rule != "decade" || r.Stage == "") {
				t.Errorf("refusal %+v", r)
			}
		}
		for _, want := range []string{"hosted_version npm-internal|pkg|1.0.0", "hosted_version npm-internal|pkg|2.0.0",
			"hosted_dist_tag npm-internal|pkg|latest", "hosted_name npm-internal|pkg"} {
			if !slices.Contains(got, want) {
				t.Errorf("refusals %q lack %s", got, want)
			}
		}
		if _, err := tg.store.GetHostedVersion(t.Context(), "npm-internal", "pkg", "1.0.0"); !errors.Is(err, meta.ErrNotFound) {
			t.Errorf("a refused version was written: %v", err)
		}
		if c := rep.Counts[record.KindAttestation]; c == nil || c.Written == 0 {
			t.Errorf("attestations were not written: %+v", c)
		}
		// The SBOM of a refused version is not stored: SBOMs are keyed by
		// coordinates and read unverified. It is refused, to be retried
		// with its version.
		sboms, err := tg.store.ListSBOMs(t.Context(), meta.SBOMFilter{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "pkg", Version: "1.0.0"}})
		if err != nil || len(sboms) != 0 {
			t.Errorf("the SBOM of a refused version was stored: %+v, %v", sboms, err)
		}
		if !slices.ContainsFunc(got, func(g string) bool { return strings.HasPrefix(g, "sbom npm|pkg|1.0.0|") }) {
			t.Errorf("refusals %q lack the held SBOM", got)
		}
		if acts := tg.auditActions(t); !slices.Contains(acts, meta.ActionImportRefuse) {
			t.Errorf("audit %v lacks import_refuse", acts)
		}
	})
	t.Run("skip-publish-policy", func(t *testing.T) {
		tg := newTarget(t, cfg)
		p := ps.npmPage(t, tg)
		p.SkipPublishPolicy = true
		o := tg.pageOptions()
		o.Engines = nil
		rep, err := ApplyPage(t.Context(), o, p)
		if err != nil || len(rep.Refusals) != 0 {
			t.Fatalf("ApplyPage = %+v, %v", rep, err)
		}
	})
	t.Run("quota", func(t *testing.T) {
		tg := newTarget(t, importConfig(t, nil, nil))
		o := tg.pageOptions()
		o.Quota = quotaOf("images")
		rep, err := ApplyPage(t.Context(), o, ps.imagesPage(t, tg))
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Refusals) == 0 || rep.Refusals[0].Stage != "quota" {
			t.Fatalf("refusals %+v", rep.Refusals)
		}
		if _, err := tg.store.GetOCITag(t.Context(), "images", "app", "v1"); !errors.Is(err, meta.ErrNotFound) {
			t.Errorf("tag of a refused image = %v", err)
		}
	})
}

// TestApplyPageRefusesMisfits checks a page holding a record of another
// repository, of a kind its repository does not hold, or of a kind a page
// never carries is refused whole before anything is written; so are
// missing options, and a put whose blob the caller did not pin.
func TestApplyPageRefusesMisfits(t *testing.T) {
	ps := newPageSource(t)
	tg := newTarget(t, importConfig(t, nil, nil))
	ctx := t.Context()
	version := ps.of(record.KindHostedVersion, "npm-internal")[0]
	for name, p := range map[string]Page{
		"other repository":   ps.page(t, tg, "npm-prod", version),
		"no such repository": ps.page(t, tg, "nope", version),
		"wrong format":       ps.page(t, tg, "images", version),
		"proxy content":      ps.page(t, tg, "npm-internal", ps.recs[record.KindDocument][0]),
		"runtime config":     ps.page(t, tg, "npm-internal", ps.recs[record.KindRuntimeRule][0]),
		"delete elsewhere":   {Repo: "npm-internal", Actor: pageActor, Lines: []record.Line{del(t, record.KindHostedVersion, "npm-prod", "pkg", "1.0.0")}},
		"delete wrong kind":  {Repo: "images", Actor: pageActor, Lines: []record.Line{del(t, record.KindHostedDistTag, "images", "app", "v1")}},
	} {
		if _, err := ApplyPage(ctx, tg.pageOptions(), p); !errors.Is(err, ErrPage) {
			t.Errorf("%s: ApplyPage = %v, want ErrPage", name, err)
		}
	}
	if vs, _ := tg.store.ListHostedVersions(ctx, "npm-prod", "pkg"); len(vs) != 0 {
		t.Errorf("a refused page wrote %v", vs)
	}

	p := ps.page(t, tg, "npm-internal", version)
	o := tg.pageOptions()
	for name, bad := range map[string]func(*PageOptions, *Page){
		"no store":   func(o *PageOptions, _ *Page) { o.Store = nil },
		"no engines": func(o *PageOptions, _ *Page) { o.Engines = nil },
		"no actor":   func(_ *PageOptions, p *Page) { p.Actor = "" },
	} {
		o, p := o, p
		bad(&o, &p)
		if _, err := ApplyPage(ctx, o, p); err == nil {
			t.Errorf("%s: ApplyPage succeeded", name)
		}
	}
	p.Pins = nil
	if _, err := ApplyPage(ctx, tg.pageOptions(), p); !errors.Is(err, meta.ErrBlobUnpinned) {
		t.Errorf("unpinned: ApplyPage = %v", err)
	}
}

// failingStore fails the deletes of hosted versions.
type failingStore struct{ meta.Store }

var errDelete = errors.New("delete failed")

func (failingStore) DeleteHostedVersion(context.Context, string, string, string) ([]meta.HostedFile, error) {
	return nil, errDelete
}

// TestApplyPageStoreErrors checks a store failure fails the page.
func TestApplyPageStoreErrors(t *testing.T) {
	tg := newTarget(t, importConfig(t, nil, nil))
	o := tg.pageOptions()
	o.Store = failingStore{tg.store}
	_, err := ApplyPage(t.Context(), o, Page{Repo: "npm-internal", Actor: pageActor, Lines: []record.Line{
		del(t, record.KindHostedVersion, "npm-internal", "pkg", "1.0.0"),
	}})
	if !errors.Is(err, errDelete) {
		t.Fatalf("ApplyPage = %v", err)
	}
	cfg := importConfig(t, nil, nil)
	cfg.RuntimeRepositories = config.RuntimeRepositories{}
	o.Store, o.Config = tg.store, cfg
	if _, err := ApplyPage(t.Context(), o, Page{Repo: "npm-internal", Actor: pageActor}); err != nil {
		t.Errorf("an empty page: %v", err)
	}
}

// TestApplyPageMissingChild checks an index whose child manifest the
// target does not hold (refused earlier, or held back for retry because
// its blob is gone from the source) is refused as a dependency, with the
// tag naming it, instead of failing the page; the rest is written.
func TestApplyPageMissingChild(t *testing.T) {
	ps := newPageSource(t)
	tg := newTarget(t, importConfig(t, nil, nil))
	index := ps.of(record.KindOCITag, "images")[0].(*record.OCITag).Digest
	var recs []record.Record
	for _, k := range []string{record.KindOCITag, record.KindOCIManifest, record.KindOCIBlobLink} {
		for _, r := range ps.of(k, "images") {
			if m, ok := r.(*record.OCIManifest); ok && m.Subject == nil && m.Digest != index {
				continue // the child
			}
			recs = append(recs, r)
		}
	}
	rep, err := ApplyPage(t.Context(), tg.pageOptions(), ps.page(t, tg, "images", recs...))
	if err != nil {
		t.Fatalf("a missing child failed the page: %v", err)
	}
	var got []string
	for _, r := range rep.Refusals {
		got = append(got, r.Kind+" "+r.Stage)
	}
	if !slices.Contains(got, "oci_manifest dependency") || !slices.Contains(got, "oci_tag dependency") {
		t.Errorf("refusals %q: want the index and its tag", got)
	}
	if _, err := tg.store.GetOCIManifest(t.Context(), "images", "app", index); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("index = %v", err)
	}
	if _, err := tg.store.GetOCIBlobLink(t.Context(), "images", "app", blob.Sum([]byte("layer"))); err != nil {
		t.Errorf("the rest of the page was not written: %v", err)
	}
}
