package ui_test

import (
	"context"
	"crypto/sha1" //nolint:gosec // npm metadata carries SHA-1; not used for security here.
	"errors"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// hpFaults is the in-memory store with the hosted content, SBOM,
// and promotion reads and writes failing on demand.
type hpFaults struct {
	*testutil.Store
	mu   sync.Mutex
	fail map[string]bool
}

func (f *hpFaults) set(on bool, methods ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range methods {
		f.fail[m] = on
	}
}

func (f *hpFaults) fault(method string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail[method] {
		return errors.New(faultText + ": " + method)
	}
	return nil
}

func (f *hpFaults) ListHostedNames(ctx context.Context, fl meta.HostedNameFilter) ([]string, error) {
	if err := f.fault("ListHostedNames"); err != nil {
		return nil, err
	}
	return f.Store.ListHostedNames(ctx, fl)
}

func (f *hpFaults) ListHostedFiles(ctx context.Context, fl meta.HostedFileFilter) ([]meta.HostedFile, error) {
	if err := f.fault("ListHostedFiles"); err != nil {
		return nil, err
	}
	return f.Store.ListHostedFiles(ctx, fl)
}

func (f *hpFaults) ListHostedFolder(ctx context.Context, fl meta.HostedFolderFilter) ([]meta.HostedEntry, error) {
	if err := f.fault("ListHostedFolder"); err != nil {
		return nil, err
	}
	return f.Store.ListHostedFolder(ctx, fl)
}

func (f *hpFaults) ListHostedVersions(ctx context.Context, repo, name string) ([]meta.HostedVersion, error) {
	if err := f.fault("ListHostedVersions"); err != nil {
		return nil, err
	}
	return f.Store.ListHostedVersions(ctx, repo, name)
}

func (f *hpFaults) ListHostedClaims(ctx context.Context, fl meta.HostedNameFilter) ([]meta.HostedClaim, error) {
	if err := f.fault("ListHostedClaims"); err != nil {
		return nil, err
	}
	return f.Store.ListHostedClaims(ctx, fl)
}

func (f *hpFaults) DeleteHostedVersion(ctx context.Context, repo, name, version string) ([]meta.HostedFile, error) {
	if err := f.fault("DeleteHostedVersion"); err != nil {
		return nil, err
	}
	return f.Store.DeleteHostedVersion(ctx, repo, name, version)
}

func (f *hpFaults) ChangeHostedProperties(ctx context.Context, repo, name, version string, c meta.PropertyChange) (meta.PropertyResult, error) {
	if err := f.fault("ChangeHostedProperties"); err != nil {
		return meta.PropertyResult{}, err
	}
	return f.Store.ChangeHostedProperties(ctx, repo, name, version, c)
}

func (f *hpFaults) DeleteHostedFile(ctx context.Context, repo, path string) (meta.HostedFile, error) {
	if err := f.fault("DeleteHostedFile"); err != nil {
		return meta.HostedFile{}, err
	}
	return f.Store.DeleteHostedFile(ctx, repo, path)
}

func (f *hpFaults) DeleteHostedClaim(ctx context.Context, repo, name string) (meta.HostedClaim, error) {
	if err := f.fault("DeleteHostedClaim"); err != nil {
		return meta.HostedClaim{}, err
	}
	return f.Store.DeleteHostedClaim(ctx, repo, name)
}

func (f *hpFaults) ListSBOMs(ctx context.Context, fl meta.SBOMFilter) ([]meta.SBOM, error) {
	if err := f.fault("ListSBOMs"); err != nil {
		return nil, err
	}
	return f.Store.ListSBOMs(ctx, fl)
}

func (f *hpFaults) ListScanResults(ctx context.Context, ids []int64) ([]meta.ScanResult, error) {
	if err := f.fault("ListScanResults"); err != nil {
		return nil, err
	}
	return f.Store.ListScanResults(ctx, ids)
}

func (f *hpFaults) ListPromotions(ctx context.Context, fl meta.PromotionFilter) ([]meta.Promotion, error) {
	if err := f.fault("ListPromotions"); err != nil {
		return nil, err
	}
	return f.Store.ListPromotions(ctx, fl)
}

// hpFile is a stored file with the given content.
func hpFile(path, content string) meta.HostedFile {
	sum := sha1.Sum([]byte(content)) //nolint:gosec // See the import.
	return meta.HostedFile{Path: path, Digest: blob.Sum([]byte(content)), Size: int64(len(content)), SHA1: sum[:]}
}

// hpEnv is newEnv on hpFaults with hosted repositories npm-int (npm, with
// a scoped package of two versions and a plain one), files (generic, with
// nested paths), py (pypi, empty) and live (npm, a promotion target).
func hpEnv(t *testing.T) (*env, *hpFaults) {
	t.Helper()
	var fs *hpFaults
	e := newEnvWith(t, true, func(s *testutil.Store) meta.Store {
		fs = &hpFaults{Store: s, fail: map[string]bool{}}
		return fs
	})
	createHosted(t, e, "npm-int", config.FormatNPM, nil)
	createHosted(t, e, "files", config.FormatGeneric, nil)
	createHosted(t, e, "py", config.FormatPyPI, nil)
	createHosted(t, e, "live", config.FormatNPM, nil)
	now := time.Now()
	for _, p := range []meta.HostedPublish{
		{Repo: "npm-int", Name: "@acme/widget", Version: &meta.HostedVersion{Version: "1.0.0"},
			Files: []meta.HostedFile{hpFile("@acme/widget/-/widget-1.0.0.tgz", "a")}},
		{Repo: "npm-int", Name: "@acme/widget", Version: &meta.HostedVersion{Version: "1.1.0", Deprecated: "use <2>"},
			Files: []meta.HostedFile{hpFile("@acme/widget/-/widget-1.1.0.tgz", "b")}, DistTags: map[string]string{"latest": "1.1.0", "next": "1.1.0"}},
		{Repo: "npm-int", Name: "plain", Version: &meta.HostedVersion{Version: "0.1.0"}, Files: []meta.HostedFile{hpFile("plain/-/plain-0.1.0.tgz", "p")}},
		{Repo: "files", Name: "dist/a.txt", Files: []meta.HostedFile{hpFile("dist/a.txt", "1")}},
		{Repo: "files", Name: "dist/b.txt", Files: []meta.HostedFile{hpFile("dist/b.txt", "2")}},
		{Repo: "files", Name: "dist/sub/c.txt", Files: []meta.HostedFile{hpFile("dist/sub/c.txt", "3")}},
	} {
		p.Actor, p.Time, p.Claim = "ci", now, p.Repo == "npm-int"
		testutil.PinFiles(t, e.store, p.Files)
		if _, err := e.store.PutHosted(t.Context(), p); err != nil {
			t.Fatal(err)
		}
	}
	return e, fs
}

func hpAbsent(t *testing.T, what string, r reply, absent ...string) {
	t.Helper()
	for _, s := range absent {
		if strings.Contains(r.body, s) {
			t.Errorf("%s: body has %q", what, s)
		}
	}
}

func hpRedirect(t *testing.T, what string, r reply, to string) {
	t.Helper()
	if r.code != http.StatusSeeOther || r.header.Get("Location") != to {
		t.Errorf("%s = %d to %q, want 303 to %q\n%s", what, r.code, r.header.Get("Location"), to, r.body)
	}
}

// TestHostedContentTabs checks the packages, files and claims tabs of a
// hosted repository's content page: what a viewer and an admin see, the
// prefix filter, paging, the empty states and a repository that is not
// hosted.
func TestHostedContentTabs(t *testing.T) {
	e, _ := hpEnv(t)
	admin, _ := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")

	if r := e.get(t, "/ui/hosted/npm-int", nil); r.code != http.StatusSeeOther || !strings.Contains(r.header.Get("Location"), "/ui/auth/login") {
		t.Errorf("anonymous = %d to %q", r.code, r.header.Get("Location"))
	}

	r := e.get(t, "/ui/hosted/npm-int", viewer)
	expect(t, "packages", r, http.StatusOK, `<span class="plate" title="npm format">npm</span>npm-int</h1>`,
		`<a href="/ui/repositories/npm-int">npm-int</a> / Content`, `<a href="/ui/hosted/npm-int" aria-current="page">Packages</a>`,
		`<a href="/ui/repositories" aria-current="page">`, `href="/ui/hosted/npm-int/packages/@acme%2Fwidget">@acme/widget</a>`,
		`href="/ui/hosted/npm-int/packages/plain">plain</a>`)
	hpAbsent(t, "packages, viewer", r, "Promote a version", "Next page")
	expect(t, "packages, admin", e.get(t, "/ui/hosted/npm-int", admin), http.StatusOK, `href="/ui/repositories/npm-int#promote">Promote a version</a>`)
	hpAbsent(t, "generic, admin", e.get(t, "/ui/hosted/files", admin), "Promote a version")

	r = e.get(t, "/ui/hosted/npm-int?limit=1", viewer)
	expect(t, "first page", r, http.StatusOK, `href="/ui/hosted/npm-int?after=%40acme%2Fwidget&amp;limit=1" rel="next">Next page</a>`)
	hpAbsent(t, "first page", r, ">plain</a>")
	r = e.get(t, "/ui/hosted/npm-int?after=%40acme%2Fwidget&limit=1", viewer)
	expect(t, "last page", r, http.StatusOK, ">plain</a>")
	hpAbsent(t, "last page", r, "Next page", ">@acme/widget</a>")
	expect(t, "past the end", e.get(t, "/ui/hosted/npm-int?after=plain", viewer), http.StatusOK, "No more packages.")
	r = e.get(t, "/ui/hosted/npm-int?prefix=%40acme", viewer)
	expect(t, "prefix", r, http.StatusOK, ">@acme/widget</a>", `value="@acme"`, `<a href="/ui/hosted/npm-int">Clear</a>`)
	hpAbsent(t, "prefix", r, ">plain</a>")
	expect(t, "prefix, none", e.get(t, "/ui/hosted/npm-int?prefix=zzz", viewer), http.StatusOK, "No package name starts with that.")
	expect(t, "bad limit", e.get(t, "/ui/hosted/npm-int?limit=x", viewer), http.StatusBadRequest, "The page size (limit) must be a whole number")
	expect(t, "limit too large", e.get(t, "/ui/hosted/npm-int?limit=501", viewer), http.StatusBadRequest, "limit")
	expect(t, "empty", e.get(t, "/ui/hosted/py", viewer), http.StatusOK, `<span class="plate" title="pypi format">pypi</span>py</h1>`, "Nothing published yet.")

	// Files.
	r = e.get(t, "/ui/hosted/npm-int/files?prefix=", viewer)
	expect(t, "files", r, http.StatusOK, `<a href="/ui/hosted/npm-int/files" aria-current="page">Files</a>`, "@acme/widget/-/widget-1.0.0.tgz",
		`<td class="pkg"><a href="/ui/hosted/npm-int/packages/@acme%2Fwidget">@acme/widget</a></td>`, "<td>1.1.0</td>", "Path starts with")
	hpAbsent(t, "files, viewer", r, "Delete file")
	expect(t, "files, admin", e.get(t, "/ui/hosted/npm-int/files?prefix=", admin), http.StatusOK,
		`<a href="/ui/hosted/npm-int/files/delete/@acme/widget/-/widget-1.0.0.tgz">Delete file</a>`)
	r = e.get(t, "/ui/hosted/files/files?prefix=dist/&limit=2", admin)
	expect(t, "files page", r, http.StatusOK, "dist/a.txt", "dist/b.txt", `<span class="muted">none</span>`,
		`href="/ui/hosted/files/files?after=dist%2Fb.txt&amp;limit=2&amp;prefix=dist%2F" rel="next">Next page</a>`,
		`href="/ui/hosted/files/files/delete/dist/a.txt"`, `href="/ui/hosted/files/packages/dist%2Fa.txt">dist/a.txt</a>`)
	hpAbsent(t, "files page", r, "dist/sub/c.txt")
	expect(t, "files past the end", e.get(t, "/ui/hosted/files/files?after=dist/sub/c.txt", viewer), http.StatusOK, "No more files.")
	expect(t, "files, none", e.get(t, "/ui/hosted/files/files?prefix=zzz", viewer), http.StatusOK, "No file path starts with that.")
	expect(t, "files, empty", e.get(t, "/ui/hosted/py/files", viewer), http.StatusOK, "No files stored yet.")
	expect(t, "files, bad limit", e.get(t, "/ui/hosted/files/files?limit=0", viewer), http.StatusBadRequest, "limit")

	// Claims.
	r = e.get(t, "/ui/hosted/npm-int/claims", viewer)
	expect(t, "claims", r, http.StatusOK, `<a href="/ui/hosted/npm-int/claims" aria-current="page">Claims</a>`,
		`href="/ui/hosted/npm-int/packages/@acme%2Fwidget">@acme/widget</a>`, "<td>ci</td>", "A name is claimed when")
	hpAbsent(t, "claims, viewer", r, "Release claim")
	r = e.get(t, "/ui/hosted/npm-int/claims?limit=1", admin)
	expect(t, "claims, admin", r, http.StatusOK, `<a href="/ui/hosted/npm-int/claims/@acme%2Fwidget/release">Release claim</a>`,
		`href="/ui/hosted/npm-int/claims?after=%40acme%2Fwidget&amp;limit=1" rel="next"`)
	expect(t, "claims past the end", e.get(t, "/ui/hosted/npm-int/claims?after=plain", viewer), http.StatusOK, "No more claims.")
	expect(t, "claims, none", e.get(t, "/ui/hosted/npm-int/claims?prefix=zzz", viewer), http.StatusOK, "No claimed name starts with that.")
	expect(t, "claims, empty", e.get(t, "/ui/hosted/py/claims", viewer), http.StatusOK, "No names claimed yet.")

	// Repositories that are not hosted.
	expect(t, "proxy", e.get(t, "/ui/hosted/npm", viewer), http.StatusNotFound, "npm is a proxy repository, which holds no published content")
	expect(t, "missing", e.get(t, "/ui/hosted/missing/files", viewer), http.StatusNotFound, "There is no such repository.")
	expect(t, "proxy package", e.get(t, "/ui/hosted/npm/packages/left-pad", viewer), http.StatusNotFound, "is a proxy repository")
}

// TestHostedPackagePage checks a package's page: versions oldest first
// with their files, dist-tags and deprecation, scoped names escaped or
// not, a generic file's package, and the admin's delete and promote
// controls.
func TestHostedPackagePage(t *testing.T) {
	e, _ := hpEnv(t)
	admin, _ := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")

	r := e.get(t, "/ui/hosted/npm-int/packages/@acme%2Fwidget", viewer)
	expect(t, "package", r, http.StatusOK, `<span class="plate" title="npm format">npm</span>@acme/widget</h1>`,
		`<a href="/ui/hosted/npm-int">Content</a>`, `<div><dt>latest</dt><dd>1.1.0</dd></div>`, `<span class="badge accent">latest</span> <span class="badge accent">next</span>`,
		`<span class="badge warn" title="use &lt;2&gt;">deprecated</span>`, "@acme/widget/-/widget-1.0.0.tgz", "1 B", "by ci",
		`href="/repository/npm-int/-/npm/v1/attestations/@acme%2fwidget@1.0.0"`, "No SBOM is stored for this version.")
	if i, j := strings.Index(r.body, `id="delete-0-h">1.0.0`), strings.Index(r.body, `id="delete-1-h">1.1.0`); i < 0 || j < i {
		t.Errorf("versions not oldest first (%d, %d)", i, j)
	}
	hpAbsent(t, "package, viewer", r, "Delete version", "popover", ">Promote</a>")
	expect(t, "hand-typed scoped name", e.get(t, "/ui/hosted/npm-int/packages/@acme/widget", viewer), http.StatusOK, "@acme/widget/-/widget-1.1.0.tgz")

	r = e.get(t, "/ui/hosted/npm-int/packages/@acme%2Fwidget", admin)
	expect(t, "package, admin", r, http.StatusOK, `<button type="button" class="danger" popovertarget="delete-0">Delete version</button>`,
		`<div id="delete-0" popover>`, `action="/ui/hosted/npm-int/packages/@acme%2Fwidget/versions/1.0.0/delete"`, `name="csrf" value="`,
		`<a href="/ui/hosted/npm-int/packages/@acme%2Fwidget/versions/1.0.0/delete">Open as a page</a>`,
		`href="/ui/repositories/npm-int?package=%40acme%2Fwidget&amp;version=1.0.0#promote">Promote</a>`)

	r = e.get(t, "/ui/hosted/files/packages/dist%2Fsub%2Fc.txt", admin)
	expect(t, "generic package", r, http.StatusOK, "Files without a version", `<a href="/ui/hosted/files/files/delete/dist/sub/c.txt">Delete file</a>`)
	hpAbsent(t, "generic package", r, "attestations", ">Promote</a>")
	hpAbsent(t, "generic package, viewer", e.get(t, "/ui/hosted/files/packages/dist%2Fsub%2Fc.txt", viewer), "Delete file")

	expect(t, "unscoped package", e.get(t, "/ui/hosted/npm-int/packages/plain", viewer), http.StatusOK, `href="/repository/npm-int/-/npm/v1/attestations/plain@0.1.0"`)
	expect(t, "missing package", e.get(t, "/ui/hosted/npm-int/packages/nope", viewer), http.StatusNotFound, "There is no package nope in npm-int.")
	expect(t, "no package name", e.get(t, "/ui/hosted/npm-int/packages/", viewer), http.StatusNotFound, "There is no such package.")
}

// TestHostedPackageSBOMs shows a version's SBOMs with their scans and a
// link to the components as JSON.
func TestHostedPackageSBOMs(t *testing.T) {
	e, _ := hpEnv(t)
	viewer, _ := e.signIn(t, "victor", "viewers")
	c := coord.Coordinates{Ecosystem: "npm", Name: "@acme/widget", Version: "1.0.0"}
	row := meta.SBOM{Coordinates: c, ArtifactDigest: blob.Sum([]byte("a")), Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.6",
		Tool: "syft 1.18.0", DocumentDigest: blob.Sum([]byte("doc a")), DocumentSize: 10, Components: 2, Source: meta.SBOMSourceUpload,
		CreatedAt: time.Now(), CreatedBy: "ci"}
	row.Pin = testutil.PinBlob(t, e.store, row.DocumentDigest)
	stored, _, err := e.store.PutSBOM(t.Context(), row, []meta.SBOMComponent{{Name: "x"}, {Name: "y"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.PutScanResult(t.Context(), meta.ScanResult{SBOMID: stored.ID, Scanner: "trivy", Driver: "trivy", ScannedAt: time.Now(),
		Findings: []meta.ScanFinding{{ID: "CVE-1", Package: "x", Severity: meta.SeverityHigh}}}); err != nil {
		t.Fatal(err)
	}
	r := e.get(t, "/ui/hosted/npm-int/packages/@acme%2Fwidget", viewer)
	expect(t, "sbom", r, http.StatusOK, "CycloneDX 1.6", "syft 1.18.0", "trivy: 1 high", "@acme/widget/-/widget-1.0.0.tgz",
		`href="/api/v1/packages/npm-int/@acme%2Fwidget/1.0.0/sbom">SBOMs and components as JSON</a>`)
	if strings.Count(r.body, "No SBOM is stored for this version.") != 1 {
		t.Error("the version without an SBOM is not the only one saying so")
	}
}

// TestHostedDeletes checks deleting a version and a file and releasing a
// claim: confirmation pages, the posts and their notices, a viewer's
// refusal, CSRF and origin refusal, conflicts and content already gone.
func TestHostedDeletes(t *testing.T) {
	e, _ := hpEnv(t)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, viewerCSRF := e.signIn(t, "victor", "viewers")
	const version = "/ui/hosted/npm-int/packages/@acme%2Fwidget/versions/1.0.0/delete"

	// Viewers may look but not delete.
	expect(t, "version confirm, viewer", e.get(t, version, viewer), http.StatusForbidden, "may only look")
	expect(t, "version, viewer", e.post(t, version, url.Values{"csrf": {viewerCSRF}}, viewer), http.StatusForbidden, "may only look")
	expect(t, "file confirm, viewer", e.get(t, "/ui/hosted/files/files/delete/dist/a.txt", viewer), http.StatusForbidden)
	expect(t, "file, viewer", e.post(t, "/ui/hosted/files/files/delete/dist/a.txt", url.Values{"csrf": {viewerCSRF}}, viewer), http.StatusForbidden)
	expect(t, "claim confirm, viewer", e.get(t, "/ui/hosted/npm-int/claims/plain/release", viewer), http.StatusForbidden)
	expect(t, "claim, viewer", e.post(t, "/ui/hosted/npm-int/claims/plain/release", url.Values{"csrf": {viewerCSRF}}, viewer), http.StatusForbidden)

	// Without the session's token, or from another origin, nothing runs.
	expect(t, "no token", e.post(t, version, url.Values{}, admin), http.StatusForbidden, "Request refused")
	expect(t, "other origin", e.send(t, http.MethodPost, version, url.Values{"csrf": {csrf}}, map[string]string{"Origin": "https://evil.example"}, admin),
		http.StatusForbidden, "Request refused")
	if _, err := e.store.GetHostedVersion(t.Context(), "npm-int", "@acme/widget", "1.0.0"); err != nil {
		t.Fatalf("version gone after refused posts: %v", err)
	}

	// A version.
	r := e.get(t, version, admin)
	expect(t, "version confirm", r, http.StatusOK, "Delete @acme/widget 1.0.0?", "@acme/widget/-/widget-1.0.0.tgz",
		`action="/ui/hosted/npm-int/packages/@acme%2Fwidget/versions/1.0.0/delete"`, `<a href="/ui/hosted/npm-int/packages/@acme%2Fwidget">Cancel</a>`,
		`<a href="/ui/hosted/npm-int/packages/@acme%2Fwidget">@acme/widget</a> /`)
	expect(t, "version confirm, missing version", e.get(t, "/ui/hosted/npm-int/packages/@acme%2Fwidget/versions/9.9.9/delete", admin),
		http.StatusNotFound, "There is no version 9.9.9 of @acme/widget in npm-int.")
	expect(t, "version confirm, missing package", e.get(t, "/ui/hosted/npm-int/packages/nope/versions/1/delete", admin),
		http.StatusNotFound, "There is no version 1 of nope in npm-int.")
	expect(t, "version confirm, proxy", e.get(t, "/ui/hosted/npm/packages/x/versions/1/delete", admin), http.StatusNotFound, "is a proxy repository")
	hpRedirect(t, "delete version", e.post(t, version, url.Values{"csrf": {csrf}}, admin), "/ui/hosted/npm-int/packages/@acme%2Fwidget?done=version-deleted")
	expect(t, "version notice", e.get(t, "/ui/hosted/npm-int/packages/@acme%2Fwidget?done=version-deleted", admin), http.StatusOK, `<p class="notice" role="status">Version deleted.</p>`)
	if _, err := e.store.GetHostedVersion(t.Context(), "npm-int", "@acme/widget", "1.0.0"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("version not deleted: %v", err)
	}
	expect(t, "delete version again", e.post(t, version, url.Values{"csrf": {csrf}}, admin), http.StatusNotFound, "It may have been deleted already.")
	hpRedirect(t, "delete last version", e.post(t, "/ui/hosted/npm-int/packages/@acme%2Fwidget/versions/1.1.0/delete", url.Values{"csrf": {csrf}}, admin),
		"/ui/hosted/npm-int?done=version-deleted")
	expect(t, "last version notice", e.get(t, "/ui/hosted/npm-int?done=version-deleted", admin), http.StatusOK, "Version deleted.")
	if l := e.audit.String(); !strings.Contains(l, `"principal":"alice"`) || !strings.Contains(l, "1.0.0") {
		t.Errorf("delete not audited: %s", l)
	}

	// A file, at a nested path.
	const file = "/ui/hosted/files/files/delete/dist/sub/c.txt"
	r = e.get(t, file, admin)
	expect(t, "file confirm", r, http.StatusOK, "Delete dist/sub/c.txt?", `action="/ui/hosted/files/files/delete/dist/sub/c.txt"`,
		`<button type="submit" class="danger">Delete file</button>`, `<a href="/ui/hosted/files/files">Files</a> /`)
	expect(t, "file confirm, missing", e.get(t, "/ui/hosted/files/files/delete/dist/sub", admin), http.StatusNotFound, "There is no file dist/sub in files.")
	expect(t, "file confirm, no path", e.get(t, "/ui/hosted/files/files/delete/", admin), http.StatusNotFound, "There is no file  in files.")
	expect(t, "file confirm, proxy", e.get(t, "/ui/hosted/npm/files/delete/x", admin), http.StatusNotFound, "is a proxy repository")
	r = e.get(t, "/ui/hosted/npm-int/files/delete/plain/-/plain-0.1.0.tgz", admin)
	expect(t, "npm tarball confirm", r, http.StatusOK, "Not deleted here.", "Delete version 0.1.0 of plain instead.", `<a href="/ui/hosted/npm-int/packages/plain">Open plain</a>`)
	hpAbsent(t, "npm tarball confirm", r, `<form method="post" action="/ui/hosted/npm-int/files`)
	expect(t, "npm tarball", e.post(t, "/ui/hosted/npm-int/files/delete/plain/-/plain-0.1.0.tgz", url.Values{"csrf": {csrf}}, admin),
		http.StatusConflict, "Not deleted", "An npm tarball is deleted with its version", `href="/ui/hosted/npm-int/packages/plain"`)
	// A go module file and a crate go with their version too (ADR 0053).
	for _, tc := range []struct{ repo, format, pkg, path, want string }{
		{"go-int", config.FormatGo, "example.com/team/lib", "example.com/team/lib/@v/v1.0.0.zip", "The zip and go.mod of a module are deleted with their version"},
		{"crates-int", config.FormatCargo, "acme-lib", "acme-lib/1.0.0.crate", "A crate file is deleted with its version"},
	} {
		hosted := config.DefaultHosted()
		if _, err := e.srv.Admin().Create(t.Context(), "alice", config.Repository{Name: tc.repo, Format: tc.format, Type: config.TypeHosted, Hosted: &hosted}); err != nil {
			t.Fatal(err)
		}
		p := meta.HostedPublish{Repo: tc.repo, Name: tc.pkg, Version: &meta.HostedVersion{Version: "v1.0.0"},
			Files: []meta.HostedFile{hpFile(tc.path, tc.repo)}, Actor: "ci", Time: time.Now(), Claim: true}
		testutil.PinFiles(t, e.store, p.Files)
		if _, err := e.store.PutHosted(t.Context(), p); err != nil {
			t.Fatal(err)
		}
		confirm := "/ui/hosted/" + tc.repo + "/files/delete/" + tc.path
		r = e.get(t, confirm, admin)
		expect(t, tc.repo+" file confirm", r, http.StatusOK, "Not deleted here.", tc.want, "Delete version v1.0.0 of "+tc.pkg+" instead.")
		hpAbsent(t, tc.repo+" file confirm", r, `<form method="post" action="/ui/hosted/`+tc.repo+`/files`)
		expect(t, tc.repo+" file", e.post(t, confirm, url.Values{"csrf": {csrf}}, admin),
			http.StatusConflict, "Not deleted", "This file is deleted with its version", `href="/ui/hosted/`+tc.repo+`/files"`)
		if _, err := e.store.GetHostedFile(t.Context(), tc.repo, tc.path); err != nil {
			t.Errorf("%s: the file is gone: %v", tc.repo, err)
		}
	}
	hpRedirect(t, "delete file", e.post(t, file, url.Values{"csrf": {csrf}}, admin), "/ui/hosted/files/files?done=file-deleted")
	expect(t, "file notice", e.get(t, "/ui/hosted/files/files?done=file-deleted", admin), http.StatusOK, "File deleted.")
	expect(t, "delete file again", e.post(t, file, url.Values{"csrf": {csrf}}, admin), http.StatusNotFound, "There is no file dist/sub/c.txt in files. It may have been deleted already.")

	// A claim: refused while the package has versions.
	r = e.get(t, "/ui/hosted/npm-int/claims/plain/release", admin)
	expect(t, "claim confirm", r, http.StatusOK, "Release the claim of plain?", `action="/ui/hosted/npm-int/claims/plain/release"`, "Release claim")
	expect(t, "claim confirm, missing", e.get(t, "/ui/hosted/npm-int/claims/nope/release", admin), http.StatusNotFound, "npm-int has no claim of the name nope.")
	expect(t, "claim confirm, proxy", e.get(t, "/ui/hosted/npm/claims/x/release", admin), http.StatusNotFound, "is a proxy repository")
	expect(t, "claim in use", e.post(t, "/ui/hosted/npm-int/claims/plain/release", url.Values{"csrf": {csrf}}, admin),
		http.StatusConflict, "Not released", "still has versions or files in npm-int", `href="/ui/hosted/npm-int/packages/plain"`)
	expect(t, "scoped claim confirm", e.get(t, "/ui/hosted/npm-int/claims/@acme%2Fwidget/release", admin), http.StatusOK,
		`action="/ui/hosted/npm-int/claims/@acme%2Fwidget/release"`)
	hpRedirect(t, "release", e.post(t, "/ui/hosted/npm-int/claims/@acme%2Fwidget/release", url.Values{"csrf": {csrf}}, admin),
		"/ui/hosted/npm-int/claims?done=claim-released")
	expect(t, "claim notice", e.get(t, "/ui/hosted/npm-int/claims?done=claim-released", admin), http.StatusOK, "Claim released.")
	expect(t, "release again", e.post(t, "/ui/hosted/npm-int/claims/@acme%2Fwidget/release", url.Values{"csrf": {csrf}}, admin),
		http.StatusNotFound, "It may have been released already.")
}

// TestHostedStoreFaults fails each store call under the pages and posts
// that make it: a generic 500 that names nothing of the error.
func TestHostedStoreFaults(t *testing.T) {
	e, fs := hpEnv(t)
	admin, csrf := e.signIn(t, "alice", "admins")
	form := url.Values{"csrf": {csrf}}
	for _, tc := range []struct {
		method string
		r      func() reply
	}{
		{"ListHostedNames", func() reply { return e.get(t, "/ui/hosted/npm-int", admin) }},
		{"ListHostedFiles", func() reply { return e.get(t, "/ui/hosted/npm-int/files?prefix=", admin) }},
		{"ListHostedFolder", func() reply { return e.get(t, "/ui/hosted/npm-int/files", admin) }},
		{"ListHostedFiles", func() reply { return e.get(t, "/ui/hosted/files/files/delete/dist/a.txt", admin) }},
		{"ListHostedClaims", func() reply { return e.get(t, "/ui/hosted/npm-int/claims", admin) }},
		{"ListHostedClaims", func() reply { return e.get(t, "/ui/hosted/npm-int/claims/plain/release", admin) }},
		{"ListHostedVersions", func() reply { return e.get(t, "/ui/hosted/npm-int/packages/plain", admin) }},
		{"ListHostedVersions", func() reply { return e.get(t, "/ui/hosted/npm-int/packages/plain/versions/0.1.0/delete", admin) }},
		{"ListSBOMs", func() reply { return e.get(t, "/ui/hosted/npm-int/packages/plain", admin) }},
		{"ListScanResults", func() reply { return e.get(t, "/ui/hosted/npm-int/packages/plain", admin) }},
		{"DeleteHostedVersion", func() reply { return e.post(t, "/ui/hosted/npm-int/packages/plain/versions/0.1.0/delete", form, admin) }},
		{"DeleteHostedFile", func() reply { return e.post(t, "/ui/hosted/files/files/delete/dist/a.txt", form, admin) }},
		{"DeleteHostedClaim", func() reply { return e.post(t, "/ui/hosted/npm-int/claims/plain/release", form, admin) }},
		{"ListPromotions", func() reply { return e.get(t, "/ui/promotions", admin) }},
	} {
		fs.set(true, tc.method)
		expectInternal(t, tc.method, tc.r())
		fs.set(false, tc.method)
	}
	if !strings.Contains(e.logs.String(), faultText) {
		t.Errorf("the faults were not logged: %s", e.logs.String())
	}
}

var nextPromotions = regexp.MustCompile(`href="(/ui/promotions\?[^"]*)" rel="next"`)

// TestPromotionsLog checks the promotions log: its empty state, rows
// newest first, the filters, paging and refused parameters.
func TestPromotionsLog(t *testing.T) {
	e, _ := hpEnv(t)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")

	r := e.get(t, "/ui/promotions", viewer)
	expect(t, "empty", r, http.StatusOK, `<a href="/ui/promotions" aria-current="page">Promotions`, "No promotions yet.",
		`<a href="/ui/repositories">Repositories</a> and use its promote form`)
	hpAbsent(t, "empty", r, "Older promotions", "Newest")

	publishNPM(t, e.store, "npm-int", "lib", "1.0.0")
	publishNPM(t, e.store, "npm-int", "lib", "2.0.0")
	publishNPM(t, e.store, "npm-int", "other", "1.0.0")
	for _, p := range []struct {
		pkg, version string
		move         bool
	}{{"lib", "1.0.0", false}, {"lib", "2.0.0", true}, {"other", "1.0.0", false}} {
		v := url.Values{"csrf": {csrf}, "package": {p.pkg}, "version": {p.version}, "to": {"live"}}
		if p.move {
			v.Set("move", "on")
		}
		expect(t, "promote "+p.pkg+" "+p.version, e.post(t, "/ui/repositories/npm-int/promote", v, admin), http.StatusOK)
	}

	r = e.get(t, "/ui/promotions", viewer)
	expect(t, "log", r, http.StatusOK, `href="/ui/hosted/live/packages/lib">lib</a>`, `<a href="/ui/hosted/npm-int">npm-int</a>`,
		`<a href="/ui/hosted/live">live</a>`, `<span class="badge warn">moved</span>`, `<span class="badge muted">copied</span>`,
		"<td>alice</td>", "lib/-/lib-2.0.0.tgz")
	if i, j := strings.Index(r.body, ">other</a>"), strings.Index(r.body, ">lib</a>"); i < 0 || j < i {
		t.Errorf("not newest first (%d, %d)", i, j)
	}
	r = e.get(t, "/ui/promotions?package=lib&repo=live", viewer)
	expect(t, "filtered", r, http.StatusOK, ">lib</a>", `value="lib"`, `value="live"`, `<a href="/ui/promotions">Clear</a>`)
	hpAbsent(t, "filtered", r, ">other</a>")
	expect(t, "no match", e.get(t, "/ui/promotions?repo=nope", viewer), http.StatusOK, "No promotion matches these filters.")

	// The visible inputs are the named GET inputs, usable without script, and
	// an exact name that no catalog entry holds still round-trips.
	r = e.get(t, "/ui/promotions?repo=deleted-repo&package=gone-pkg", viewer)
	expect(t, "exact names", r, http.StatusOK, `name="repo" value="deleted-repo"`, `name="package" value="gone-pkg"`, "No promotion matches these filters.")
	hpAbsent(t, "exact names", r, "disabled", "Enable JavaScript")

	// Paging, one at a time, keeping the filters.
	r = e.get(t, "/ui/promotions?limit=1&package=lib", viewer)
	m := nextPromotions.FindStringSubmatch(r.body)
	if m == nil || !strings.Contains(m[1], "package=lib") || !strings.Contains(m[1], "limit=1") {
		t.Fatalf("first page has no next link with the filters:\n%s", r.body)
	}
	hpAbsent(t, "first page", r, "Newest", "lib-1.0.0.tgz")
	r = e.get(t, html.UnescapeString(m[1]), viewer)
	expect(t, "second page", r, http.StatusOK, "lib/-/lib-1.0.0.tgz", `<a href="/ui/promotions?limit=1&amp;package=lib">Newest</a>`)
	hpAbsent(t, "second page", r, "lib-2.0.0.tgz")
	r = e.get(t, "/ui/promotions?before=1", viewer)
	expect(t, "past the end", r, http.StatusOK, "No older promotions.", `<a href="/ui/promotions">Newest</a>`)

	for _, q := range []string{"before=x", "before=0", "limit=0", "limit=501"} {
		expect(t, q, e.get(t, "/ui/promotions?"+q, viewer), http.StatusBadRequest, "must be a")
	}
	if r := e.get(t, "/ui/promotions", nil); r.code != http.StatusSeeOther {
		t.Errorf("anonymous = %d", r.code)
	}
}

// TestDepthYankPage: a PyPI release is yanked and unyanked from its
// package page by who may delete in the repository (ADR 0154).
func TestDepthYankPage(t *testing.T) {
	e, _ := hpEnv(t)
	p := meta.HostedPublish{Repo: "py", Name: "acme-widget", Version: &meta.HostedVersion{Version: "1"},
		Files: []meta.HostedFile{hpFile("acme-widget/1.0/acme_widget-1.0-py3-none-any.whl", "w")}, Actor: "ci", Time: time.Now()}
	p.Files[0].Name, p.Files[0].Version = "acme-widget", "1"
	testutil.PinFiles(t, e.store, p.Files)
	if _, err := e.store.PutHosted(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	admin, csrf := e.signIn(t, "ada", "admins")
	viewer, viewerCSRF := e.signIn(t, "victor", "viewers")
	const page, yank = "/ui/hosted/py/packages/acme-widget", "/ui/hosted/py/packages/acme-widget/versions/1/yank"
	deprecated := func() string {
		t.Helper()
		v, err := e.store.GetHostedVersion(t.Context(), "py", "acme-widget", "1")
		if err != nil {
			t.Fatal(err)
		}
		return v.Deprecated
	}

	expect(t, "page", e.get(t, page, admin), http.StatusOK, `action="`+yank+`"`, "Yank acme-widget 1?", `name="reason" maxlength="512"`)
	hpAbsent(t, "page, viewer", e.get(t, page, viewer), yank)
	// Another format's versions have no yank.
	hpAbsent(t, "npm page", e.get(t, "/ui/hosted/npm-int/packages/@acme%2Fwidget", admin), "/yank", "Yank ")

	expect(t, "yank, viewer", e.post(t, yank, url.Values{"csrf": {viewerCSRF}}, viewer), http.StatusForbidden)
	expect(t, "yank, no token", e.post(t, yank, url.Values{}, admin), http.StatusForbidden, "Request refused")
	expect(t, "yank, two lines", e.post(t, yank, url.Values{"csrf": {csrf}, "reason": {"a\nb"}}, admin), http.StatusBadRequest, "one line of text")
	expect(t, "yank, missing", e.post(t, "/ui/hosted/py/packages/acme-widget/versions/9/yank", url.Values{"csrf": {csrf}}, admin),
		http.StatusNotFound, "There is no version 9 of acme-widget in py.")
	expect(t, "yank, npm", e.post(t, "/ui/hosted/npm-int/packages/plain/versions/0.1.0/yank", url.Values{"csrf": {csrf}}, admin),
		http.StatusBadRequest, "Only a release of a PyPI repository")
	if got := deprecated(); got != "" {
		t.Fatalf("refused yanks marked the release: %q", got)
	}

	hpRedirect(t, "yank", e.post(t, yank, url.Values{"csrf": {csrf}, "reason": {" broken <b> "}}, admin), page+"?done=yanked#v-1")
	if got := deprecated(); got != "yanked: broken <b>" {
		t.Errorf("mark = %q", got)
	}
	r := e.get(t, page+"?done=yanked", admin)
	expect(t, "yanked page", r, http.StatusOK, "Release yanked.", `<span class="badge warn" title="broken &lt;b&gt;">yanked</span>`,
		"Yanked: broken &lt;b&gt;.", `name="undo" value="1"`, "Take the yank back")
	hpAbsent(t, "yanked page", r, "Deprecated:", "<b>")

	hpRedirect(t, "unyank", e.post(t, yank, url.Values{"csrf": {csrf}, "undo": {"1"}}, admin), page+"?done=unyanked#v-1")
	if got := deprecated(); got != "" {
		t.Errorf("mark after unyank = %q", got)
	}
	expect(t, "unyanked page", e.get(t, page+"?done=unyanked", admin), http.StatusOK, "Yank taken back.")
}
