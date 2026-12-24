package bundle

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// generic publishes a generic file of content at path in the source's
// files repository.
func (s *source) generic(path, content string) {
	s.t.Helper()
	f := s.file(path, content)
	if _, err := s.store.PutHosted(s.t.Context(), meta.HostedPublish{Repo: "files", Name: path, Files: []meta.HostedFile{f}, Actor: "carol", Time: t0}); err != nil {
		s.t.Fatal(err)
	}
}

// held reports whether tg holds the generic file at path.
func (tg *target) held(path string) bool {
	tg.t.Helper()
	_, err := tg.store.GetHostedFile(tg.t.Context(), "files", path)
	if err != nil && !errors.Is(err, meta.ErrNotFound) {
		tg.t.Fatal(err)
	}
	return err == nil
}

// TestImportNamespaceQuotaStopsBeforeWriting: under ConflictFail a batch
// whose units together pass their namespace's limit stops before any of
// them is written, as one over quota.max_bytes does: the batch's bytes
// are counted per namespace when it is planned.
func TestImportNamespaceQuotaStopsBeforeWriting(t *testing.T) {
	s := newSource(t)
	s.generic("team/a", "aaaa")
	s.generic("team/b", "bbbb")
	b, _ := s.export(s.opts())
	tg := newTarget(t, importConfig(t, nil, map[string]string{"files": "quota: {namespaces: {team: 7}}"}))
	opts := tg.opts(s.pub)
	opts.OnConflict = ConflictFail
	if _, err := tg.importBytes(b, opts); !errors.Is(err, ErrStopped) {
		t.Fatalf("import = %v, want ErrStopped", err)
	}
	if tg.held("team/a") || tg.held("team/b") {
		t.Errorf("the stopped batch wrote: team/a %v, team/b %v", tg.held("team/a"), tg.held("team/b"))
	}
}

// TestImportNamespaceRefusalReservesNothing: a unit its namespace refuses
// takes nothing of the repository's quota, so a unit of another namespace
// in the same batch that fits is written.
func TestImportNamespaceRefusalReservesNothing(t *testing.T) {
	s := newSource(t)
	s.generic("a/file", "12345")
	s.generic("b/file", "123456")
	b, _ := s.export(s.opts())
	tg := newTarget(t, importConfig(t, nil, map[string]string{"files": "quota: {max_bytes: 10, namespaces: {a: 1}}"}))
	opts := tg.opts(s.pub)
	opts.OnConflict = ConflictSkip
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatal(err)
	}
	if tg.held("a/file") || !tg.held("b/file") {
		t.Errorf("a/file held %v, b/file held %v; want only b/file", tg.held("a/file"), tg.held("b/file"))
	}
	if len(rep.Refusals) != 1 || rep.Refusals[0].Rule != "quota.namespaces" {
		t.Errorf("refusals %+v, want one by quota.namespaces", rep.Refusals)
	}
}

// TestImportNamespaceQuotaBindsInTheWrite: the planning check is the early
// answer. A namespace that fills between the plan and the write is
// refused by the write's transaction, and nothing over the limit is
// stored.
func TestImportNamespaceQuotaBindsInTheWrite(t *testing.T) {
	s := newSource(t)
	s.generic("team/a", "aaaa")
	b, _ := s.export(s.opts())
	tg := newTarget(t, importConfig(t, nil, map[string]string{"files": "quota: {namespaces: {team: 7}}"}))
	opts := tg.opts(s.pub)
	opts.OnConflict = ConflictSkip
	opts.beforeWrite = func(kind string, _ int) error {
		if kind != record.KindHostedFile {
			return nil
		}
		info, err := tg.blobs.Put(t.Context(), strings.NewReader("cccc"), blob.Sum([]byte("cccc")))
		if err != nil {
			return err
		}
		f := meta.HostedFile{Path: "team/c", Digest: info.Digest, Size: 4, ContentType: "application/octet-stream", SHA1: make([]byte, 20), Pin: info.Pin}
		_, err = tg.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "files", Name: "team/c", Files: []meta.HostedFile{f}, Actor: "client", Time: t0})
		return err
	}
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatal(err)
	}
	if tg.held("team/a") || !tg.held("team/c") {
		t.Errorf("team/a held %v, team/c held %v; want only the client's team/c", tg.held("team/a"), tg.held("team/c"))
	}
	if len(rep.Refusals) != 1 || rep.Refusals[0].Rule != "quota.namespaces" {
		t.Errorf("refusals %+v, want one by quota.namespaces", rep.Refusals)
	}
}

// TestImportRefusedChildRefusesItsIndex: a child manifest its namespace's
// limit refuses is refused when the batch is planned, so the index that
// lists it is a dependency refusal and a ConflictSkip import goes on.
func TestImportRefusedChildRefusesItsIndex(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	// Each namespace's limit is what its blob links hold: they are
	// written first and fit, and no manifest does.
	links := map[string]int64{}
	recs := decodeAll(t, b)
	for _, r := range recs[record.KindOCIBlobLink] {
		l := r.(*record.OCIBlobLink)
		_, info, err := s.blobs.Get(t.Context(), l.Digest)
		if err != nil {
			t.Fatal(err)
		}
		links[meta.OCINamespace(l.Name)] += info.Size
	}
	var limits []string
	for _, ns := range slices.Sorted(maps.Keys(links)) {
		limits = append(limits, fmt.Sprintf("%s: %d", ns, links[ns]))
	}
	tg := newTarget(t, importConfig(t, nil, map[string]string{"images": "quota: {namespaces: {" + strings.Join(limits, ", ") + "}}"}))
	opts := tg.opts(s.pub)
	opts.OnConflict, opts.SkipPublishPolicy = ConflictSkip, true
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatalf("a refused child failed the import: %v", err)
	}
	var quota, dependency int
	for _, i := range rep.Refusals {
		if i.Kind != record.KindOCIManifest {
			continue
		}
		switch i.Stage {
		case "quota":
			quota++
		case "dependency":
			dependency++
		}
	}
	if quota == 0 || dependency == 0 {
		t.Errorf("manifest refusals: %d by quota, %d by dependency; want both (%+v)", quota, dependency, rep.Refusals)
	}
	for _, r := range recs[record.KindOCIManifest] {
		m := r.(*record.OCIManifest)
		if _, err := tg.store.GetOCIManifest(t.Context(), m.Repo, m.Name, m.Digest); !errors.Is(err, meta.ErrNotFound) {
			t.Errorf("manifest %s of %s: %v, want not found", m.Digest, m.Name, err)
		}
	}
}

// TestImportRefusesFalseSizes: a record declaring a size its blob does
// not have is refused before anything is written, whatever the quota
// would have made of the declared size.
func TestImportRefusesFalseSizes(t *testing.T) {
	s := newSource(t)
	s.generic("ok/first", "first")
	f := s.file("team/big", "a file of some size")
	f.Size = 0
	if _, err := s.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "files", Name: f.Path, Files: []meta.HostedFile{f}, Actor: "carol", Time: t0}); err != nil {
		t.Fatal(err)
	}
	b, _ := s.export(s.opts())
	tg := newTarget(t, importConfig(t, nil, map[string]string{"files": "quota: {namespaces: {team: 1}}"}))
	opts := tg.opts(s.pub)
	opts.OnConflict = ConflictSkip
	// A false size is wrong whatever the target: the bundle is invalid,
	// not refused by this target.
	if _, err := tg.importBytes(b, opts); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrPreflight) {
		t.Fatalf("import = %v, want ErrInvalid and not ErrPreflight", err)
	}
	if tg.held("ok/first") || tg.held("team/big") {
		t.Error("the refused bundle wrote files")
	}
}

// TestApplyPageRefusesFalseSizes is the same for a replicated page, for a
// version's file, a generic file and a manifest.
func TestApplyPageRefusesFalseSizes(t *testing.T) {
	ps := newPageSource(t)
	tg := newTarget(t, importConfig(t, nil, nil))
	version := *ps.of(record.KindHostedVersion, "npm-internal")[0].(*record.HostedVersion)
	version.Files = slices.Clone(version.Files)
	version.Files[0].Size++
	file := *ps.of(record.KindHostedFile, "files")[0].(*record.HostedFile)
	file.Size = 0
	manifest := *ps.of(record.KindOCIManifest, "images")[0].(*record.OCIManifest)
	manifest.Size--
	for repo, rec := range map[string]record.Record{"npm-internal": &version, "files": &file, "images": &manifest} {
		_, err := ApplyPage(t.Context(), tg.pageOptions(), ps.page(t, tg, repo, rec))
		if !errors.Is(err, ErrPage) || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: ApplyPage = %v, want ErrPage and ErrInvalid", repo, err)
		}
		if u, err := tg.store.GetUsage(t.Context(), repo); err != nil || u.Files != 0 {
			t.Errorf("%s: usage %+v, %v after a refused page", repo, u, err)
		}
	}
}

// mavenVersion is a hosted_version record of version 1.0 of name in
// mvn-internal with one file at path, stored in the source.
func (s *source) mavenVersion(name, path string) *record.HostedVersion {
	f := s.file(path, "a jar of "+path)
	f.CreatedAt, f.CreatedBy = t0, "erin"
	return record.FromHostedVersion(meta.HostedVersion{Repo: "mvn-internal", Name: name, Version: "1.0",
		Metadata: []byte(`{}`), CreatedAt: t0, CreatedBy: "erin"}, []meta.HostedFile{f})
}

// TestApplyPageRefusesMisplacedMavenFile: a Maven version whose file lies
// in another artifact's directory would be counted in its own namespace
// and served, and authorized, as the other's. It is refused; the same
// file under its own coordinates is written.
func TestApplyPageRefusesMisplacedMavenFile(t *testing.T) {
	ps := newPageSource(t)
	tg := newTarget(t, importConfig(t, nil, map[string]string{"mvn-internal": "quota: {namespaces: {com.acme: 1}}"}))
	for name, rec := range map[string]*record.HostedVersion{
		"another group":    ps.mavenVersion("free:lib", "com/acme/lib/1.0/lib-1.0.jar"),
		"another artifact": ps.mavenVersion("org.free:lib", "org/free/other/1.0/other-1.0.jar"),
		"another version":  ps.mavenVersion("org.free:lib", "org/free/lib/2.0/lib-2.0.jar"),
		"a subdirectory":   ps.mavenVersion("org.free:lib", "org/free/lib/1.0/sub/lib-1.0.jar"),
		// In the version's directory, but no file the handler serves
		// there: its name must start with "<artifactId>-<version>".
		"another artifact's file name": ps.mavenVersion("org.free:lib", "org/free/lib/1.0/other-1.0.jar"),
		"another version's file name":  ps.mavenVersion("org.free:lib", "org/free/lib/1.0/lib-2.0.jar"),
		"a stored checksum":            ps.mavenVersion("org.free:lib", "org/free/lib/1.0/lib-1.0.jar.sha1"),
		"no extension":                 ps.mavenVersion("org.free:lib", "org/free/lib/1.0/lib-1.0"),
		// Served as com.acme:lib, counted in namespace "com".
		"a slash in the group":    ps.mavenVersion("com/acme:lib", "com/acme/lib/1.0/lib-1.0.jar"),
		"a slash in the artifact": ps.mavenVersion("com:acme/lib", "com/acme/lib/1.0/lib-1.0.jar"),
		"an empty group segment":  ps.mavenVersion("com..acme:lib", "com//acme/lib/1.0/lib-1.0.jar"),
	} {
		if err := rec.Validate(); err != nil {
			t.Fatalf("%s: the record itself is invalid: %v", name, err)
		}
		_, err := ApplyPage(t.Context(), tg.pageOptions(), ps.page(t, tg, "mvn-internal", rec))
		if !errors.Is(err, ErrPage) || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: ApplyPage = %v, want ErrPage and ErrInvalid", name, err)
		}
	}
	if u, err := tg.store.GetUsage(t.Context(), "mvn-internal"); err != nil || u.Files != 0 {
		t.Errorf("usage %+v, %v after refused pages", u, err)
	}
	// In its own directory the version is judged by its own namespace:
	// com.acme is over its limit, org.free has none.
	rep, err := ApplyPage(t.Context(), tg.pageOptions(), ps.page(t, tg, "mvn-internal",
		ps.mavenVersion("com.acme:lib", "com/acme/lib/1.0/lib-1.0.jar"), ps.mavenVersion("org.free:lib", "org/free/lib/1.0/lib-1.0.jar")))
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Refusals) != 1 || rep.Refusals[0].Rule != "quota.namespaces" {
		t.Errorf("refusals %+v, want com.acme:lib by quota.namespaces", rep.Refusals)
	}
	if _, err := tg.store.GetHostedFile(t.Context(), "mvn-internal", "org/free/lib/1.0/lib-1.0.jar"); err != nil {
		t.Errorf("org.free:lib was not written: %v", err)
	}
}

// TestImportRefusesMisplacedMavenFile is the same for a bundle: it is
// refused before anything of it is written.
func TestImportRefusesMisplacedMavenFile(t *testing.T) {
	s := newSource(t)
	s.repos = append(s.repos, config.Repository{Name: "mvn-internal", Format: config.FormatMaven, Type: config.TypeHosted})
	s.generic("ok/first", "first")
	f := s.file("com/acme/lib/1.0/lib-1.0.jar", "a jar")
	if _, err := s.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "mvn-internal", Name: "free:lib",
		Version: &meta.HostedVersion{Version: "1.0", Metadata: []byte(`{}`)}, Files: []meta.HostedFile{f}, Actor: "erin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	b, _ := s.export(s.opts())
	tg := newTarget(t, importConfig(t, nil, map[string]string{"mvn-internal": "quota: {namespaces: {com.acme: 1}}"}))
	opts := tg.opts(s.pub)
	opts.OnConflict, opts.SkipPublishPolicy = ConflictSkip, true
	// Where a file belongs is the target repository's format to say: the
	// preflight's refusal, of a bundle that is invalid for it.
	if _, err := tg.importBytes(b, opts); !errors.Is(err, ErrPreflight) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("import = %v, want ErrPreflight and ErrInvalid", err)
	}
	if tg.held("ok/first") {
		t.Error("the refused bundle wrote files")
	}
	if u, err := tg.store.GetUsage(t.Context(), "mvn-internal"); err != nil || u.Files != 0 {
		t.Errorf("usage %+v, %v after a refused bundle", u, err)
	}
}

// TestHostedFileRecordNameIsItsPath: a hosted_file record named otherwise
// than by its path is invalid, so verification refuses its bundle before
// an import applies anything.
func TestHostedFileRecordNameIsItsPath(t *testing.T) {
	ps := newPageSource(t)
	file := *ps.of(record.KindHostedFile, "files")[0].(*record.HostedFile)
	if err := file.Validate(); err != nil {
		t.Fatal(err)
	}
	file.Name = "free/" + file.Path
	if err := file.Validate(); !errors.Is(err, record.ErrInvalid) {
		t.Errorf("Validate = %v, want ErrInvalid", err)
	}
}

// npmVersion is a hosted_version record of version 1.0.0 of name in
// npm-internal with one file at path, stored in the source.
func (s *source) npmVersion(name, path string) *record.HostedVersion {
	f := s.file(path, "a tarball of "+name+" at "+path)
	f.CreatedAt, f.CreatedBy = t0, "erin"
	return record.FromHostedVersion(meta.HostedVersion{Repo: "npm-internal", Name: name, Version: "1.0.0",
		Metadata: []byte(`{"name":"` + name + `","version":"1.0.0"}`), CreatedAt: t0, CreatedBy: "erin"}, []meta.HostedFile{f})
}

// TestApplyPageRefusesMisplacedNPMFile: the npm handler serves the file
// at "<name>/-/<base>-<version>.tgz" as that version of that package, so
// a version whose file lies at another package's tarball path would be
// counted in its own scope and served as the other's. It is refused; the
// tarball under its own name is judged by its own scope.
func TestApplyPageRefusesMisplacedNPMFile(t *testing.T) {
	ps := newPageSource(t)
	tg := newTarget(t, importConfig(t, nil, map[string]string{"npm-internal": `quota: {namespaces: {"@acme": 1}}`}))
	for name, rec := range map[string]*record.HostedVersion{
		"another package":   ps.npmVersion("free", "@acme/pkg/-/pkg-1.0.0.tgz"),
		"another scope":     ps.npmVersion("@free/pkg", "@acme/pkg/-/pkg-1.0.0.tgz"),
		"another version":   ps.npmVersion("free", "free/-/free-2.0.0.tgz"),
		"not a tarball":     ps.npmVersion("free", "free/-/free-1.0.0.zip"),
		"a slash, no scope": ps.npmVersion("acme/pkg", "acme/pkg/-/pkg-1.0.0.tgz"),
	} {
		if err := rec.Validate(); err != nil {
			t.Fatalf("%s: the record itself is invalid: %v", name, err)
		}
		_, err := ApplyPage(t.Context(), tg.pageOptions(), ps.page(t, tg, "npm-internal", rec))
		if !errors.Is(err, ErrPage) || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: ApplyPage = %v, want ErrPage and ErrInvalid", name, err)
		}
	}
	if u, err := tg.store.GetUsage(t.Context(), "npm-internal"); err != nil || u.Files != 0 {
		t.Errorf("usage %+v, %v after refused pages", u, err)
	}
	p := ps.page(t, tg, "npm-internal", ps.npmVersion("@acme/pkg", "@acme/pkg/-/pkg-1.0.0.tgz"), ps.npmVersion("free", "free/-/free-1.0.0.tgz"))
	p.SkipPublishPolicy = true
	rep, err := ApplyPage(t.Context(), tg.pageOptions(), p)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Refusals) != 1 || rep.Refusals[0].Rule != "quota.namespaces" {
		t.Errorf("refusals %+v, want @acme/pkg by quota.namespaces", rep.Refusals)
	}
	if _, err := tg.store.GetHostedFile(t.Context(), "npm-internal", "free/-/free-1.0.0.tgz"); err != nil {
		t.Errorf("free was not written: %v", err)
	}
}

// TestImportRefusesMisplacedNPMFile is the same for a bundle: it is
// refused before anything of it is written.
func TestImportRefusesMisplacedNPMFile(t *testing.T) {
	s := newSource(t)
	s.generic("ok/first", "first")
	f := s.file("@acme/pkg/-/pkg-1.0.0.tgz", "a tarball")
	if _, err := s.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "npm-internal", Name: "free",
		Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{}`)}, Files: []meta.HostedFile{f}, Actor: "erin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	b, _ := s.export(s.opts())
	tg := newTarget(t, importConfig(t, nil, map[string]string{"npm-internal": `quota: {namespaces: {"@acme": 1}}`}))
	opts := tg.opts(s.pub)
	opts.OnConflict, opts.SkipPublishPolicy = ConflictSkip, true
	if _, err := tg.importBytes(b, opts); !errors.Is(err, ErrPreflight) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("import = %v, want ErrPreflight and ErrInvalid", err)
	}
	if u, err := tg.store.GetUsage(t.Context(), "npm-internal"); err != nil || u.Files != 0 || tg.held("ok/first") {
		t.Errorf("usage %+v, %v, ok/first held %v after a refused bundle", u, err, tg.held("ok/first"))
	}
}

// put stores a generic file of content at path in tg's files repository,
// as a client did, under no limit.
func (tg *target) put(path, content string) {
	tg.t.Helper()
	info, err := tg.blobs.Put(tg.t.Context(), strings.NewReader(content), blob.Sum([]byte(content)))
	if err != nil {
		tg.t.Fatal(err)
	}
	f := meta.HostedFile{Path: path, Digest: info.Digest, Size: int64(len(content)), ContentType: "application/octet-stream", SHA1: make([]byte, 20), Pin: info.Pin}
	if _, err := tg.store.PutHosted(tg.t.Context(), meta.HostedPublish{Repo: "files", Name: path, Files: []meta.HostedFile{f}, Actor: "client", Time: t0}); err != nil {
		tg.t.Fatal(err)
	}
}

// TestImportNamespaceGrowthAfterAShrink: a unit that grows a namespace is
// held to its limit although an earlier unit of the batch shrank the
// namespace by more. The namespace holds 100 bytes over a limit lowered
// to 85: after the 10-byte shrink it holds 90, and the 5 new bytes are
// refused when the batch is planned, so they reserve nothing of the
// repository's quota and the file of another namespace, which fits, is
// written.
func TestImportNamespaceGrowthAfterAShrink(t *testing.T) {
	s := newSource(t)
	s.generic("team/a", strings.Repeat("a", 10))
	s.generic("team/b", "bbbbb")
	s.generic("zz/c", "cccccc")
	b, _ := s.export(s.opts())
	tg := newTarget(t, importConfig(t, nil, map[string]string{"files": "quota: {max_bytes: 96, namespaces: {team: 85}}"}))
	tg.put("team/a", strings.Repeat("x", 20))
	tg.put("team/z", strings.Repeat("z", 80))
	opts := tg.opts(s.pub)
	opts.OnConflict = ConflictReplace
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Refusals) != 1 || rep.Refusals[0].Rule != "quota.namespaces" || !slices.Contains(rep.Refusals[0].Key, "team/b") {
		t.Errorf("refusals %+v, want team/b by quota.namespaces", rep.Refusals)
	}
	if tg.held("team/b") || !tg.held("zz/c") {
		t.Errorf("team/b held %v, zz/c held %v; want only zz/c", tg.held("team/b"), tg.held("zz/c"))
	}
	if u, err := tg.store.GetUsage(t.Context(), "files"); err != nil || u.Bytes != 96 {
		t.Errorf("usage %+v, %v; want 96 bytes", u, err)
	}
}

// listCounter counts the namespace usage an import asks for: listings of
// a repository's every namespace, and reads of one counter.
type listCounter struct {
	meta.Store
	lists, gets int
}

func (c *listCounter) ListNamespaceUsage(ctx context.Context, repo string) ([]meta.NamespaceUsage, error) {
	c.lists++
	return c.Store.ListNamespaceUsage(ctx, repo)
}

func (c *listCounter) GetNamespaceUsage(ctx context.Context, repo, ns string) (meta.NamespaceUsage, error) {
	c.gets++
	return c.Store.GetNamespaceUsage(ctx, repo, ns)
}

// TestImportReadsNamespaceUsageOncePerBatch: the planning check reads one
// counter per limited namespace per batch, however many units of the
// batch grow it, and never lists the repository's every namespace: a
// repository may have thousands.
func TestImportReadsNamespaceUsageOncePerBatch(t *testing.T) {
	s := newSource(t)
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		s.generic("team/"+name, "file "+name)
		s.generic("other/"+name, "file "+name)
	}
	b, _ := s.export(s.opts())
	tg := newTarget(t, importConfig(t, nil, map[string]string{"files": "quota: {namespaces: {team: 1000, other: 1000}}"}))
	counter := &listCounter{Store: tg.store}
	opts := tg.opts(s.pub)
	opts.Store, opts.OnConflict = counter, ConflictSkip
	if _, err := tg.importBytes(b, opts); err != nil {
		t.Fatal(err)
	}
	if !tg.held("team/e") || !tg.held("other/e") {
		t.Fatal("the files were not imported")
	}
	if counter.lists != 0 || counter.gets != 2 {
		t.Errorf("one batch of ten files in two namespaces: %d listings of every namespace and %d counter reads, want 0 and 2", counter.lists, counter.gets)
	}
}
