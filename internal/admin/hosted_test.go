package admin

import (
	"context"
	"crypto/sha1" //nolint:gosec // npm metadata carries SHA-1; not used for security here.
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// hostedStore lets a test fail the store's hosted and runtime reads.
type hostedStore struct {
	*testutil.Store
	getRepoErr, namesErr, versionsErr, filesErr, tagsErr, deleteErr, claimsErr error
}

func (s *hostedStore) ListHostedClaims(ctx context.Context, f meta.HostedNameFilter) ([]meta.HostedClaim, error) {
	if s.claimsErr != nil {
		return nil, s.claimsErr
	}
	return s.Store.ListHostedClaims(ctx, f)
}

func (s *hostedStore) DeleteHostedClaim(ctx context.Context, repo, name string) (meta.HostedClaim, error) {
	if s.claimsErr != nil {
		return meta.HostedClaim{}, s.claimsErr
	}
	return s.Store.DeleteHostedClaim(ctx, repo, name)
}

func (s *hostedStore) GetRuntimeRepository(ctx context.Context, name string) (meta.RuntimeRepository, error) {
	if s.getRepoErr != nil {
		return meta.RuntimeRepository{}, s.getRepoErr
	}
	return s.Store.GetRuntimeRepository(ctx, name)
}

func (s *hostedStore) ListHostedNames(ctx context.Context, f meta.HostedNameFilter) ([]string, error) {
	if s.namesErr != nil {
		return nil, s.namesErr
	}
	return s.Store.ListHostedNames(ctx, f)
}

func (s *hostedStore) ListHostedVersions(ctx context.Context, repo, name string) ([]meta.HostedVersion, error) {
	if s.versionsErr != nil {
		return nil, s.versionsErr
	}
	return s.Store.ListHostedVersions(ctx, repo, name)
}

func (s *hostedStore) ListHostedFolder(ctx context.Context, f meta.HostedFolderFilter) ([]meta.HostedEntry, error) {
	if s.filesErr != nil {
		return nil, s.filesErr
	}
	return s.Store.ListHostedFolder(ctx, f)
}

func (s *hostedStore) ListHostedFiles(ctx context.Context, f meta.HostedFileFilter) ([]meta.HostedFile, error) {
	if s.filesErr != nil {
		return nil, s.filesErr
	}
	return s.Store.ListHostedFiles(ctx, f)
}

func (s *hostedStore) GetHostedDistTags(ctx context.Context, repo, name string) (map[string]string, error) {
	if s.tagsErr != nil {
		return nil, s.tagsErr
	}
	return s.Store.GetHostedDistTags(ctx, repo, name)
}

func (s *hostedStore) DeleteHostedVersion(ctx context.Context, repo, name, version string) ([]meta.HostedFile, error) {
	if s.deleteErr != nil {
		return nil, s.deleteErr
	}
	return s.Store.DeleteHostedVersion(ctx, repo, name, version)
}

func (s *hostedStore) DeleteHostedFile(ctx context.Context, repo, path string) (meta.HostedFile, error) {
	if s.deleteErr != nil {
		return meta.HostedFile{}, s.deleteErr
	}
	return s.Store.DeleteHostedFile(ctx, repo, path)
}

type hostedEnv struct {
	svc   *Service
	store *hostedStore
	audit *fakeAuditor
}

// newHostedEnv returns a Service with runtime hosted repositories npm-int
// (npm), py (pypi) and files (generic), and a runtime repository whose
// stored specification no longer validates.
func newHostedEnv(t *testing.T) *hostedEnv {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(base))
	if err != nil {
		t.Fatal(err)
	}
	e := &hostedEnv{store: &hostedStore{Store: testutil.NewStore()}, audit: &fakeAuditor{}}
	e.svc, err = New(Options{Config: cfg, Store: e.store, Resolver: resolver, Hosted: e.store, Audit: e.audit, Search: e.store})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	h := config.DefaultHosted()
	for _, r := range []config.Repository{
		{Name: "npm-int", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h},
		{Name: "py", Format: config.FormatPyPI, Type: config.TypeHosted, Hosted: &h},
		{Name: "files", Format: config.FormatGeneric, Type: config.TypeHosted, Hosted: &h},
	} {
		if _, err := e.svc.Create(ctx, "alice", r); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "broken", Spec: []byte(`{"name": "broken"}`), Actor: "a", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	return e
}

func hostedTestFile(path, content string) meta.HostedFile {
	sum := sha1.Sum([]byte(content)) //nolint:gosec // See the import.
	return meta.HostedFile{Path: path, Digest: blob.Sum([]byte(content)), Size: int64(len(content)), SHA1: sum[:]}
}

func (e *hostedEnv) put(t *testing.T, p meta.HostedPublish) {
	t.Helper()
	p.Actor, p.Time = "ci", time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	testutil.PinFiles(t, e.store, p.Files)
	if _, err := e.store.PutHosted(context.Background(), p); err != nil {
		t.Fatal(err)
	}
}

// TestHostedContent lists and reads the content of hosted repositories.
func TestHostedContent(t *testing.T) {
	e := newHostedEnv(t)
	ctx := context.Background()
	e.put(t, meta.HostedPublish{Repo: "npm-int", Name: "@acme/widget", Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{"name": "@acme/widget"}`)},
		Files: []meta.HostedFile{hostedTestFile("@acme/widget/-/widget-1.0.0.tgz", "a")}, DistTags: map[string]string{"latest": "1.0.0"}})
	e.put(t, meta.HostedPublish{Repo: "npm-int", Name: "@acme/widget", Version: &meta.HostedVersion{Version: "1.1.0"},
		Files: []meta.HostedFile{hostedTestFile("@acme/widget/-/widget-1.1.0.tgz", "b")}})
	e.put(t, meta.HostedPublish{Repo: "files", Name: "dist/app.tar.gz", Files: []meta.HostedFile{hostedTestFile("dist/app.tar.gz", "c")}})
	e.put(t, meta.HostedPublish{Repo: "files", Name: "dist/app.sha256", Files: []meta.HostedFile{hostedTestFile("dist/app.sha256", "d")}})

	if names, err := e.svc.HostedNames(ctx, "files", "dist/", "", 10); err != nil || !slices.Equal(names, []string{"dist/app.sha256", "dist/app.tar.gz"}) {
		t.Errorf("HostedNames = %q, %v", names, err)
	}
	if names, err := e.svc.HostedNames(ctx, "files", "", "dist/app.sha256", 10); err != nil || !slices.Equal(names, []string{"dist/app.tar.gz"}) {
		t.Errorf("HostedNames after = %q, %v", names, err)
	}
	if files, err := e.svc.HostedFiles(ctx, "npm-int", "@acme/", "", 1); err != nil || len(files) != 1 || files[0].Path != "@acme/widget/-/widget-1.0.0.tgz" {
		t.Errorf("HostedFiles = %+v, %v", files, err)
	}

	p, err := e.svc.HostedPackage(ctx, "npm-int", "@acme/widget")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Versions) != 2 || p.Versions[0].Version != "1.0.0" || len(p.Versions[0].Files) != 1 || len(p.Versions[1].Files) != 1 ||
		len(p.Files) != 0 || p.DistTags["latest"] != "1.0.0" || string(p.Versions[0].Metadata) == "" {
		t.Errorf("npm package = %+v", p)
	}
	p, err = e.svc.HostedPackage(ctx, "files", "dist/app.tar.gz")
	if err != nil || len(p.Versions) != 0 || len(p.Files) != 1 || len(p.DistTags) != 0 {
		t.Errorf("generic package = %+v, %v", p, err)
	}
	if _, err := e.svc.HostedPackage(ctx, "npm-int", "nope"); !errors.Is(err, ErrContentNotFound) || !errors.Is(err, ErrNotFound) {
		t.Errorf("missing package: %v", err)
	}

	for _, repo := range []string{"npm", "missing", "broken"} {
		if _, err := e.svc.HostedNames(ctx, repo, "", "", 10); !errors.Is(err, ErrNotHosted) {
			t.Errorf("HostedNames(%s): %v, want ErrNotHosted", repo, err)
		}
	}
	if _, err := e.svc.HostedFiles(ctx, "npm", "", "", 10); !errors.Is(err, ErrNotHosted) {
		t.Errorf("HostedFiles(npm): %v", err)
	}
	if _, err := e.svc.HostedPackage(ctx, "npm", "x"); !errors.Is(err, ErrNotHosted) {
		t.Errorf("HostedPackage(npm): %v", err)
	}
	if _, err := e.svc.HostedNames(ctx, "broken", "", "", 10); err == nil || !strings.Contains(err.Error(), "broken repository") {
		t.Errorf("HostedNames(broken): %v", err)
	}
}

// TestHostedPackageManyFiles reads a package with more files than one page
// of the store holds.
func TestHostedPackageManyFiles(t *testing.T) {
	e := newHostedEnv(t)
	files := make([]meta.HostedFile, meta.DefaultArtifactLimit+1)
	for i := range files {
		files[i] = hostedTestFile(fmt.Sprintf("demo/1.0/demo-1.0-%04d.whl", i), fmt.Sprint(i))
	}
	e.put(t, meta.HostedPublish{Repo: "py", Name: "demo", Version: &meta.HostedVersion{Version: "1.0"}, Files: files})
	p, err := e.svc.HostedPackage(context.Background(), "py", "demo")
	if err != nil || len(p.Versions) != 1 || len(p.Versions[0].Files) != len(files) {
		t.Fatalf("package = %d versions, %v", len(p.Versions), err)
	}
}

// TestDeleteHostedContent deletes versions and files, whatever their
// policy, and audits each file removed.
func TestDeleteHostedContent(t *testing.T) {
	e := newHostedEnv(t)
	ctx := context.Background()
	e.put(t, meta.HostedPublish{Repo: "npm-int", Name: "widget", Version: &meta.HostedVersion{Version: "1.0.0"},
		Files: []meta.HostedFile{hostedTestFile("widget/-/widget-1.0.0.tgz", "a")}, DistTags: map[string]string{"latest": "1.0.0"}})
	e.put(t, meta.HostedPublish{Repo: "py", Name: "demo", Version: &meta.HostedVersion{Version: "2.0"},
		Files: []meta.HostedFile{hostedTestFile("demo/2.0/demo-2.0.tar.gz", "s"), hostedTestFile("demo/2.0/demo-2.0-py3-none-any.whl", "w")}})
	e.put(t, meta.HostedPublish{Repo: "py", Name: "empty", Version: &meta.HostedVersion{Version: "0.1"}})
	e.put(t, meta.HostedPublish{Repo: "files", Name: "a/b.txt", Files: []meta.HostedFile{hostedTestFile("a/b.txt", "x")}})

	// An npm tarball goes with its version only.
	if _, err := e.svc.DeleteHostedFile(ctx, "bob", "npm-int", "widget/-/widget-1.0.0.tgz"); !errors.Is(err, ErrVersionedFile) {
		t.Errorf("delete npm tarball: %v, want ErrVersionedFile", err)
	}
	if _, err := e.svc.DeleteHostedFile(ctx, "bob", "npm-int", "widget/-/nope.tgz"); !errors.Is(err, ErrContentNotFound) {
		t.Errorf("delete missing npm tarball: %v", err)
	}
	files, err := e.svc.DeleteHostedVersion(ctx, "bob", "npm-int", "widget", "1.0.0")
	if err != nil || len(files) != 1 {
		t.Fatalf("delete npm version = %+v, %v", files, err)
	}
	if tags, _ := e.store.GetHostedDistTags(ctx, "npm-int", "widget"); len(tags) != 0 {
		t.Errorf("dist-tags after delete = %v", tags)
	}
	if _, err := e.svc.DeleteHostedVersion(ctx, "bob", "npm-int", "widget", "1.0.0"); !errors.Is(err, ErrContentNotFound) {
		t.Errorf("delete again: %v", err)
	}
	if _, err := e.svc.DeleteHostedVersion(ctx, "bob", "npm-int", "widget", "bad\x00version"); !errors.Is(err, ErrContentNotFound) {
		t.Errorf("delete an unstorable version: %v", err)
	}
	// A PyPI file alone, then its version with the other file.
	if f, err := e.svc.DeleteHostedFile(ctx, "bob", "py", "demo/2.0/demo-2.0.tar.gz"); err != nil || f.Version != "2.0" {
		t.Fatalf("delete pypi file = %+v, %v", f, err)
	}
	if files, err := e.svc.DeleteHostedVersion(ctx, "bob", "py", "demo", "2.0"); err != nil || len(files) != 1 {
		t.Fatalf("delete pypi version = %+v, %v", files, err)
	}
	if files, err := e.svc.DeleteHostedVersion(ctx, "bob", "py", "empty", "0.1"); err != nil || len(files) != 0 {
		t.Fatalf("delete a version without files = %+v, %v", files, err)
	}
	if _, err := e.svc.DeleteHostedFile(ctx, "bob", "files", "a/b.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.DeleteHostedFile(ctx, "bob", "files", "a/b.txt"); !errors.Is(err, ErrContentNotFound) {
		t.Errorf("delete a missing file: %v", err)
	}
	for _, repo := range []string{"npm", "missing"} {
		if _, err := e.svc.DeleteHostedVersion(ctx, "bob", repo, "x", "1"); !errors.Is(err, ErrNotHosted) {
			t.Errorf("DeleteHostedVersion(%s): %v", repo, err)
		}
		if _, err := e.svc.DeleteHostedFile(ctx, "bob", repo, "x"); !errors.Is(err, ErrNotHosted) {
			t.Errorf("DeleteHostedFile(%s): %v", repo, err)
		}
	}

	var got []string
	for i, a := range e.audit.events {
		if a.Action != meta.ActionHostedDelete || e.audit.actors[i] != "bob" {
			t.Errorf("event %d = %+v by %s", i, a, e.audit.actors[i])
		}
		got = append(got, a.Coordinates.String()+" "+a.Reason)
	}
	want := []string{
		"npm:widget@1.0.0 deleted widget/-/widget-1.0.0.tgz through the admin API",
		"pypi:demo@2.0 deleted demo/2.0/demo-2.0.tar.gz through the admin API",
		"pypi:demo@2.0 deleted demo/2.0/demo-2.0-py3-none-any.whl through the admin API",
		"pypi:empty@0.1 deleted pypi:empty@0.1 through the admin API",
		"generic:a/b.txt deleted a/b.txt through the admin API",
	}
	if !slices.Equal(got, want) {
		t.Errorf("audit events:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestHostedStoreErrors checks that a store failure is passed on, not
// reported as missing content, and that a failed audit write does not fail
// a delete.
func TestHostedStoreErrors(t *testing.T) {
	boom := errors.New("boom")
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		set  func(*hostedStore)
		call func(*Service) error
	}{
		{"get repository", func(s *hostedStore) { s.getRepoErr = boom }, func(s *Service) error { _, err := s.HostedNames(ctx, "py", "", "", 1); return err }},
		{"names", func(s *hostedStore) { s.namesErr = boom }, func(s *Service) error { _, err := s.HostedNames(ctx, "py", "", "", 1); return err }},
		{"files", func(s *hostedStore) { s.filesErr = boom }, func(s *Service) error { _, err := s.HostedFiles(ctx, "py", "", "", 1); return err }},
		{"folder", func(s *hostedStore) { s.filesErr = boom }, func(s *Service) error { _, err := s.HostedFolder(ctx, "py", "", "", 1); return err }},
		{"versions", func(s *hostedStore) { s.versionsErr = boom }, func(s *Service) error { _, err := s.HostedPackage(ctx, "py", "demo"); return err }},
		{"package files", func(s *hostedStore) { s.filesErr = boom }, func(s *Service) error { _, err := s.HostedPackage(ctx, "py", "demo"); return err }},
		{"dist-tags", func(s *hostedStore) { s.tagsErr = boom }, func(s *Service) error { _, err := s.HostedPackage(ctx, "py", "demo"); return err }},
		{"delete version", func(s *hostedStore) { s.deleteErr = boom }, func(s *Service) error { _, err := s.DeleteHostedVersion(ctx, "bob", "py", "demo", "1.0"); return err }},
		{"claims", func(s *hostedStore) { s.claimsErr = boom }, func(s *Service) error { _, err := s.HostedClaims(ctx, "py", "", "", 1); return err }},
		{"release claim", func(s *hostedStore) { s.claimsErr = boom }, func(s *Service) error { _, err := s.ReleaseHostedClaim(ctx, "bob", "py", "demo"); return err }},
		{"delete file", func(s *hostedStore) { s.deleteErr = boom }, func(s *Service) error {
			_, err := s.DeleteHostedFile(ctx, "bob", "py", "demo/1.0/demo-1.0.tar.gz")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newHostedEnv(t)
			e.put(t, meta.HostedPublish{Repo: "py", Name: "demo", Version: &meta.HostedVersion{Version: "1.0"},
				Files: []meta.HostedFile{hostedTestFile("demo/1.0/demo-1.0.tar.gz", "s")}})
			tc.set(e.store)
			if err := tc.call(e.svc); !errors.Is(err, boom) || errors.Is(err, ErrNotFound) {
				t.Errorf("err = %v, want boom", err)
			}
		})
	}

	e := newHostedEnv(t)
	e.put(t, meta.HostedPublish{Repo: "files", Name: "x", Files: []meta.HostedFile{hostedTestFile("x", "x")}})
	e.audit.err = boom
	if _, err := e.svc.DeleteHostedFile(ctx, "bob", "files", "x"); err != nil {
		t.Errorf("delete with a failing audit: %v", err)
	}
	if len(e.audit.events) != 1 {
		t.Errorf("audit events = %d", len(e.audit.events))
	}

	cfg, err := config.Parse(strings.NewReader(base))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{Config: cfg, Store: testutil.NewStore()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.HostedNames(ctx, "npm", "", "", 1); !errors.Is(err, errNoHosted) {
		t.Errorf("without a hosted store: %v", err)
	}
	// Without an auditor a delete goes through unrecorded.
	e.svc.audit = nil
	e.put(t, meta.HostedPublish{Repo: "files", Name: "y", Files: []meta.HostedFile{hostedTestFile("y", "y")}})
	if _, err := e.svc.DeleteHostedFile(ctx, "bob", "files", "y"); err != nil {
		t.Errorf("delete without an auditor: %v", err)
	}
}

// TestHostedClaims lists claims, keeps them through the admin deletes and
// releases them only once the package is gone, audited.
func TestHostedClaims(t *testing.T) {
	e := newHostedEnv(t)
	ctx := context.Background()
	e.put(t, meta.HostedPublish{Repo: "npm-int", Name: "@acme/widget", Version: &meta.HostedVersion{Version: "1.0.0"},
		Files: []meta.HostedFile{hostedTestFile("@acme/widget/-/widget-1.0.0.tgz", "a")}, Claim: true})
	e.put(t, meta.HostedPublish{Repo: "npm-int", Name: "zed", Version: &meta.HostedVersion{Version: "1.0.0"},
		Files: []meta.HostedFile{hostedTestFile("zed/-/zed-1.0.0.tgz", "z")}, Claim: true})
	if cs, err := e.svc.HostedClaims(ctx, "npm-int", "", "", 10); err != nil || len(cs) != 2 || cs[0].Name != "@acme/widget" || cs[0].ClaimedBy != "ci" {
		t.Fatalf("HostedClaims = %+v, %v", cs, err)
	}
	if cs, err := e.svc.HostedClaims(ctx, "npm-int", "z", "", 10); err != nil || len(cs) != 1 || cs[0].Name != "zed" {
		t.Errorf("HostedClaims by prefix = %+v, %v", cs, err)
	}
	if _, err := e.svc.ReleaseHostedClaim(ctx, "bob", "npm-int", "@acme/widget"); !errors.Is(err, ErrClaimInUse) {
		t.Errorf("release with a version left: %v", err)
	}
	if _, err := e.svc.DeleteHostedVersion(ctx, "bob", "npm-int", "@acme/widget", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if cs, _ := e.svc.HostedClaims(ctx, "npm-int", "@", "", 10); len(cs) != 1 {
		t.Errorf("the admin delete released the claim: %+v", cs)
	}
	e.audit.events, e.audit.actors = nil, nil
	c, err := e.svc.ReleaseHostedClaim(ctx, "bob", "npm-int", "@acme/widget")
	if err != nil || c.Name != "@acme/widget" {
		t.Fatalf("release = %+v, %v", c, err)
	}
	if len(e.audit.events) != 1 || e.audit.events[0].Action != meta.ActionHostedClaimRelease || e.audit.actors[0] != "bob" ||
		e.audit.events[0].Coordinates.String() != "npm:@acme/widget" || !strings.Contains(e.audit.events[0].Reason, "by ci") {
		t.Errorf("audit = %+v by %v", e.audit.events, e.audit.actors)
	}
	if _, err := e.svc.ReleaseHostedClaim(ctx, "bob", "npm-int", "@acme/widget"); !errors.Is(err, ErrContentNotFound) {
		t.Errorf("release again: %v", err)
	}
	for _, repo := range []string{"npm", "missing"} {
		if _, err := e.svc.HostedClaims(ctx, repo, "", "", 1); !errors.Is(err, ErrNotHosted) {
			t.Errorf("HostedClaims(%s): %v", repo, err)
		}
		if _, err := e.svc.ReleaseHostedClaim(ctx, "bob", repo, "x"); !errors.Is(err, ErrNotHosted) {
			t.Errorf("ReleaseHostedClaim(%s): %v", repo, err)
		}
	}
	// A failing audit write does not fail the release; no auditor records
	// nothing.
	e.audit.err = errors.New("audit down")
	if _, err := e.svc.DeleteHostedVersion(ctx, "bob", "npm-int", "zed", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ReleaseHostedClaim(ctx, "bob", "npm-int", "zed"); err != nil {
		t.Errorf("release with a failing audit: %v", err)
	}
	e.svc.audit = nil
	e.put(t, meta.HostedPublish{Repo: "py", Name: "demo", Version: &meta.HostedVersion{Version: "1"},
		Files: []meta.HostedFile{hostedTestFile("demo/1/demo-1.tar.gz", "d")}, Claim: true})
	if _, err := e.svc.DeleteHostedFile(ctx, "bob", "py", "demo/1/demo-1.tar.gz"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ReleaseHostedClaim(ctx, "bob", "py", "demo"); err != nil {
		t.Errorf("release without an auditor: %v", err)
	}
}

// TestDeleteHostedGoAndCargoFiles: a go module's files and a crate go
// with their version (ADR 0053), as an npm tarball does: a version left
// without its zip, go.mod or crate would still be listed.
func TestDeleteHostedGoAndCargoFiles(t *testing.T) {
	e := newHostedEnv(t)
	ctx := context.Background()
	h := config.DefaultHosted()
	for _, r := range []config.Repository{
		{Name: "gomods", Format: config.FormatGo, Type: config.TypeHosted, Hosted: &h},
		{Name: "crates", Format: config.FormatCargo, Type: config.TypeHosted, Hosted: &h},
		{Name: "charts", Format: config.FormatHelm, Type: config.TypeHosted, Hosted: &h},
		{Name: "php", Format: config.FormatComposer, Type: config.TypeHosted, Hosted: &h},
		{Name: "cpp", Format: config.FormatConan, Type: config.TypeHosted, Hosted: &h},
		{Name: "dotnet", Format: config.FormatNuGet, Type: config.TypeHosted, Hosted: &h},
	} {
		if _, err := e.svc.Create(ctx, "alice", r); err != nil {
			t.Fatal(err)
		}
	}
	e.put(t, meta.HostedPublish{Repo: "gomods", Name: "example.com/lib", Version: &meta.HostedVersion{Version: "v1.0.0"},
		Files: []meta.HostedFile{hostedTestFile("example.com/lib/@v/v1.0.0.zip", "z"), hostedTestFile("example.com/lib/@v/v1.0.0.mod", "m")}})
	e.put(t, meta.HostedPublish{Repo: "crates", Name: "acme", Version: &meta.HostedVersion{Version: "1.0.0"},
		Files: []meta.HostedFile{hostedTestFile("acme/1.0.0.crate", "c")}})
	e.put(t, meta.HostedPublish{Repo: "php", Name: "acme/web", Version: &meta.HostedVersion{Version: "1.0.0"},
		Files: []meta.HostedFile{hostedTestFile("dists/acme/web/1.0.0.zip", "p")}})
	const recipe = "v2/conans/web/1.0/_/_/revisions/0123456789abcdef0123456789abcdef/files/conanfile.py"
	e.put(t, meta.HostedPublish{Repo: "cpp", Name: "web", Version: &meta.HostedVersion{Version: "1.0#0123456789abcdef0123456789abcdef"}, Files: []meta.HostedFile{hostedTestFile(recipe, "r")}})
	const chart = "charts/web/web-1.0.0.tgz"
	e.put(t, meta.HostedPublish{Repo: "charts", Name: "web", Version: &meta.HostedVersion{Version: "1.0.0"},
		Files: []meta.HostedFile{hostedTestFile(chart, "w"), hostedTestFile(chart+".prov", "p")}})
	const nupkg = "v3/flatcontainer/acme.core/1.0.0/acme.core.1.0.0.nupkg"
	e.put(t, meta.HostedPublish{Repo: "dotnet", Name: "acme.core", Version: &meta.HostedVersion{Version: "1.0.0"},
		Files: []meta.HostedFile{hostedTestFile(nupkg, "n")}})
	if _, err := e.svc.DeleteHostedFile(ctx, "bob", "charts", chart+".prov"); err != nil {
		t.Errorf("delete a chart's provenance file: %v", err)
	}
	for repo, path := range map[string]string{"gomods": "example.com/lib/@v/v1.0.0.mod", "crates": "acme/1.0.0.crate", "charts": chart, "php": "dists/acme/web/1.0.0.zip", "cpp": recipe, "dotnet": nupkg} {
		if _, err := e.svc.DeleteHostedFile(ctx, "bob", repo, path); !errors.Is(err, ErrVersionedFile) {
			t.Errorf("%s: delete %s: %v, want ErrVersionedFile", repo, path, err)
		}
		if _, err := e.svc.DeleteHostedFile(ctx, "bob", repo, "nope"); !errors.Is(err, ErrContentNotFound) {
			t.Errorf("%s: delete a missing file: %v", repo, err)
		}
	}
	if files, err := e.svc.DeleteHostedVersion(ctx, "bob", "gomods", "example.com/lib", "v1.0.0"); err != nil || len(files) != 2 {
		t.Errorf("delete the go version = %+v, %v", files, err)
	}
	if files, err := e.svc.DeleteHostedVersion(ctx, "bob", "crates", "acme", "1.0.0"); err != nil || len(files) != 1 {
		t.Errorf("delete the crate version = %+v, %v", files, err)
	}
}
