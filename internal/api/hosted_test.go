package api_test

import (
	"crypto/sha1" //nolint:gosec // npm metadata carries SHA-1; not used for security here.
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

func hostedFile(path, content string) meta.HostedFile {
	sum := sha1.Sum([]byte(content)) //nolint:gosec // See the import.
	return meta.HostedFile{Path: path, Digest: blob.Sum([]byte(content)), Size: int64(len(content)), SHA1: sum[:], ContentType: "application/octet-stream"}
}

// hostedEnv is newEnv with runtime hosted repositories npm-int (npm, under
// the week rule, so a version published now is refused), py (pypi) and
// files (generic), and some content in each.
func hostedEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t, true)
	for _, spec := range []map[string]any{
		{"name": "npm-int", "format": "npm", "type": "hosted", "policy": []string{"week"}},
		{"name": "py", "format": "pypi", "type": "hosted"},
		{"name": "files", "format": "generic", "type": "hosted"},
	} {
		expect(t, "create "+spec["name"].(string), e.do(t, http.MethodPost, "/api/v1/repositories", admin(), spec), http.StatusCreated, "")
	}
	now := time.Now()
	for _, p := range []meta.HostedPublish{
		{Repo: "npm-int", Name: "@acme/widget", Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{"name": "@acme/widget", "version": "1.0.0"}`)},
			Files: []meta.HostedFile{hostedFile("@acme/widget/-/widget-1.0.0.tgz", "a")}, DistTags: map[string]string{"latest": "1.0.0"}},
		{Repo: "npm-int", Name: "@acme/widget", Version: &meta.HostedVersion{Version: "1.1.0", Deprecated: "use 2"},
			Files: []meta.HostedFile{hostedFile("@acme/widget/-/widget-1.1.0.tgz", "b")}},
		{Repo: "npm-int", Name: "plain", Version: &meta.HostedVersion{Version: "0.1.0"}, Files: []meta.HostedFile{hostedFile("plain/-/plain-0.1.0.tgz", "p")}},
		{Repo: "py", Name: "demo", Version: &meta.HostedVersion{Version: "1.0"}, Files: []meta.HostedFile{hostedFile("demo/1.0/demo-1.0.tar.gz", "s")}},
		{Repo: "files", Name: "dist/a.txt", Files: []meta.HostedFile{hostedFile("dist/a.txt", "1")}},
		{Repo: "files", Name: "dist/b.txt", Files: []meta.HostedFile{hostedFile("dist/b.txt", "2")}},
		{Repo: "files", Name: "dist/sub/c.txt", Files: []meta.HostedFile{hostedFile("dist/sub/c.txt", "3")}},
	} {
		p.Actor, p.Time = "ci", now
		testutil.PinFiles(t, e.store, p.Files)
		if _, err := e.store.PutHosted(t.Context(), p); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

type hostedFileReply struct {
	Path, Package, Version, SHA256, SHA1 string
	ContentType                          string `json:"content_type"`
	Size                                 int64
	CreatedBy                            string `json:"created_by"`
}

// TestHostedPackagesAPI lists packages and versions of hosted
// repositories, scoped npm names included.
func TestHostedPackagesAPI(t *testing.T) {
	e := hostedEnv(t)
	h := admin()
	var page struct {
		Repository string
		Packages   []string
		NextAfter  string `json:"next_after"`
	}
	r := e.do(t, http.MethodGet, "/api/v1/hosted/npm-int/packages?limit=1", h, nil)
	if expect(t, "packages", r, http.StatusOK, ""); decode(t, r, &page) != nil || !slices.Equal(page.Packages, []string{"@acme/widget"}) || page.NextAfter != "@acme/widget" {
		t.Errorf("first page = %s", body(r))
	}
	r = e.do(t, http.MethodGet, "/api/v1/hosted/npm-int/packages?after="+url.QueryEscape(page.NextAfter), h, nil)
	page.NextAfter = ""
	if expect(t, "packages after", r, http.StatusOK, ""); decode(t, r, &page) != nil || !slices.Equal(page.Packages, []string{"plain"}) || page.NextAfter != "" {
		t.Errorf("second page = %s", body(r))
	}
	r = e.do(t, http.MethodGet, "/api/v1/hosted/files/packages?prefix=dist/sub/", h, nil)
	if expect(t, "packages prefix", r, http.StatusOK, ""); decode(t, r, &page) != nil || !slices.Equal(page.Packages, []string{"dist/sub/c.txt"}) {
		t.Errorf("prefix page = %s", body(r))
	}
	for _, bad := range []string{"0", "501", "x"} {
		expect(t, "limit="+bad, e.do(t, http.MethodGet, "/api/v1/hosted/files/packages?limit="+bad, h, nil), http.StatusBadRequest, "limit")
	}

	// The scoped name is one segment, its slash sent as %2F (or %2f).
	var pkg struct {
		Repository, Package string
		DistTags            map[string]string `json:"dist_tags"`
		Versions            []struct {
			Version, Deprecated string
			Metadata            map[string]any
			Files               []hostedFileReply
		}
		Files []hostedFileReply
	}
	for _, name := range []string{"@acme%2Fwidget", "@acme%2fwidget"} {
		r = e.do(t, http.MethodGet, "/api/v1/hosted/npm-int/packages/"+name+"/versions", h, nil)
		expect(t, "versions of "+name, r, http.StatusOK, "")
	}
	if err := decode(t, r, &pkg); err != nil {
		t.Fatal(err)
	}
	// 1.1.0 is younger than the week rule allows, and listed all the same.
	v := pkg.Versions
	if pkg.Package != "@acme/widget" || pkg.DistTags["latest"] != "1.0.0" || len(v) != 2 || v[0].Version != "1.0.0" ||
		v[0].Metadata["version"] != "1.0.0" || v[1].Deprecated != "use 2" || len(v[1].Files) != 1 || len(pkg.Files) != 0 {
		t.Errorf("versions = %s", body(r))
	}
	f := v[0].Files[0]
	if f.Path != "@acme/widget/-/widget-1.0.0.tgz" || f.Version != "1.0.0" || f.Size != 1 || len(f.SHA256) != 64 || len(f.SHA1) != 40 || f.CreatedBy != "ci" {
		t.Errorf("file = %+v", f)
	}
	r = e.do(t, http.MethodGet, "/api/v1/hosted/files/packages/dist%2Fa.txt/versions", h, nil)
	if expect(t, "generic versions", r, http.StatusOK, ""); decode(t, r, &pkg) != nil || len(pkg.Versions) != 0 || len(pkg.Files) != 1 {
		t.Errorf("generic versions = %s", body(r))
	}
	expect(t, "unknown package", e.do(t, http.MethodGet, "/api/v1/hosted/npm-int/packages/nope/versions", h, nil), http.StatusNotFound, "")
	for _, repo := range []string{"npm", "missing"} {
		for _, path := range []string{"/packages", "/packages/x/versions", "/files"} {
			r := e.do(t, http.MethodGet, "/api/v1/hosted/"+repo+path, h, nil)
			if expect(t, repo+path, r, http.StatusNotFound, ""); !strings.Contains(body(r), "no hosted repository") {
				t.Errorf("%s%s: %s", repo, path, body(r))
			}
		}
	}
}

// TestHostedFilesAPI lists and deletes files and versions.
func TestHostedFilesAPI(t *testing.T) {
	e := hostedEnv(t)
	h := admin()
	var files struct {
		Files     []hostedFileReply
		NextAfter string `json:"next_after"`
	}
	r := e.do(t, http.MethodGet, "/api/v1/hosted/files/files?prefix=dist/&limit=2", h, nil)
	if expect(t, "files", r, http.StatusOK, ""); decode(t, r, &files) != nil || len(files.Files) != 2 || files.NextAfter != "dist/b.txt" ||
		files.Files[0].ContentType != "application/octet-stream" {
		t.Errorf("files = %s", body(r))
	}
	r = e.do(t, http.MethodGet, "/api/v1/hosted/files/files?after=dist/b.txt", h, nil)
	files.NextAfter = ""
	if expect(t, "files after", r, http.StatusOK, ""); decode(t, r, &files) != nil || len(files.Files) != 1 || files.NextAfter != "" {
		t.Errorf("files after = %s", body(r))
	}
	expect(t, "files limit", e.do(t, http.MethodGet, "/api/v1/hosted/files/files?limit=0", h, nil), http.StatusBadRequest, "limit")

	var deleted struct{ Deleted []hostedFileReply }
	r = e.do(t, http.MethodDelete, "/api/v1/hosted/files/files/dist/sub/c.txt", h, nil)
	if expect(t, "delete file", r, http.StatusOK, ""); decode(t, r, &deleted) != nil || len(deleted.Deleted) != 1 || deleted.Deleted[0].Path != "dist/sub/c.txt" {
		t.Errorf("delete file = %s", body(r))
	}
	expect(t, "delete file again", e.do(t, http.MethodDelete, "/api/v1/hosted/files/files/dist/sub/c.txt", h, nil), http.StatusNotFound, "")
	r = e.do(t, http.MethodDelete, "/api/v1/hosted/py/files/demo/1.0/demo-1.0.tar.gz", h, nil)
	if expect(t, "delete pypi file", r, http.StatusOK, ""); decode(t, r, &deleted) != nil || deleted.Deleted[0].Version != "1.0" {
		t.Errorf("delete pypi file = %s", body(r))
	}
	r = e.do(t, http.MethodDelete, "/api/v1/hosted/npm-int/files/plain/-/plain-0.1.0.tgz", h, nil)
	if expect(t, "delete npm tarball", r, http.StatusConflict, ""); !strings.Contains(body(r), "versions/{version}") {
		t.Errorf("delete npm tarball = %s", body(r))
	}

	// A version the week rule refuses, which npm could not see to
	// unpublish, is deleted with its tarball and tags.
	r = e.do(t, http.MethodDelete, "/api/v1/hosted/npm-int/packages/@acme%2Fwidget/versions/1.0.0", h, nil)
	if expect(t, "delete version", r, http.StatusOK, ""); decode(t, r, &deleted) != nil || len(deleted.Deleted) != 1 || deleted.Deleted[0].Path != "@acme/widget/-/widget-1.0.0.tgz" {
		t.Errorf("delete version = %s", body(r))
	}
	if tags, _ := e.store.GetHostedDistTags(t.Context(), "npm-int", "@acme/widget"); len(tags) != 0 {
		t.Errorf("dist-tags after delete = %v", tags)
	}
	expect(t, "delete version again", e.do(t, http.MethodDelete, "/api/v1/hosted/npm-int/packages/@acme%2Fwidget/versions/1.0.0", h, nil), http.StatusNotFound, "")
	expect(t, "delete version of a proxy", e.do(t, http.MethodDelete, "/api/v1/hosted/npm/packages/x/versions/1", h, nil), http.StatusNotFound, "")
	expect(t, "delete file of a missing repository", e.do(t, http.MethodDelete, "/api/v1/hosted/missing/files/x", h, nil), http.StatusNotFound, "")
}

// TestHostedFolderAPI pages through the folders of hosted repositories.
func TestHostedFolderAPI(t *testing.T) {
	e := hostedEnv(t)
	h := admin()
	expect(t, "create images", e.do(t, http.MethodPost, "/api/v1/repositories", h, map[string]any{"name": "img", "format": "oci", "type": "hosted"}), http.StatusCreated, "")
	type page struct {
		Repository, Path string
		Folders          []struct {
			Name, Path string
			FileCount  int   `json:"file_count"`
			More       *bool `json:"file_count_more"`
		}
		Files     []hostedFileReply
		NextAfter string `json:"next_after"`
	}
	get := func(rest string) page {
		t.Helper()
		var p page
		r := e.do(t, http.MethodGet, "/api/v1/hosted/"+rest, h, nil)
		if expect(t, rest, r, http.StatusOK, ""); decode(t, r, &p) != nil || p.Folders == nil || p.Files == nil {
			t.Fatalf("%s = %s", rest, body(r))
		}
		return p
	}
	if p := get("files/tree"); p.Repository != "files" || p.Path != "" || len(p.Files) != 0 || len(p.Folders) != 1 || p.Folders[0].Name != "dist" ||
		p.Folders[0].Path != "dist/" || p.Folders[0].FileCount != 3 || p.Folders[0].More != nil || p.NextAfter != "" {
		t.Errorf("root = %+v", p)
	}
	if p := get("files/tree?path=dist&limit=2"); p.Path != "dist/" || len(p.Folders) != 0 || len(p.Files) != 2 || p.Files[1].Path != "dist/b.txt" ||
		p.Files[1].SHA256 != hostedFile("", "2").Digest.Hex() || p.NextAfter != "dist/b.txt" {
		t.Errorf("first page = %+v", p)
	}
	if p := get("files/tree?path=dist/&limit=2&after=dist/b.txt"); len(p.Files) != 0 || len(p.Folders) != 1 || p.Folders[0].Path != "dist/sub/" || p.NextAfter != "" {
		t.Errorf("last page = %+v", p)
	}
	if p := get("files/tree?path=dist/&after=dist/sub/"); len(p.Files)+len(p.Folders) != 0 {
		t.Errorf("past the end = %+v", p)
	}
	if p := get("npm-int/tree?path=@acme%2Fwidget%2F-%2F"); len(p.Files) != 2 || p.Files[0].Package != "@acme/widget" || p.Files[0].Version != "1.0.0" {
		t.Errorf("npm = %+v", p)
	}
	for rest, want := range map[string]struct {
		code  int
		field string
	}{
		"files/tree?path=nope":                         {http.StatusNotFound, ""},
		"files/tree?path=dist/a.txt":                   {http.StatusNotFound, ""},
		"files/tree?limit=501":                         {http.StatusBadRequest, "limit"},
		"files/tree?path=" + strings.Repeat("x", 4097): {http.StatusBadRequest, "path"},
		"img/tree":     {http.StatusBadRequest, ""},
		"npm/tree":     {http.StatusNotFound, ""},
		"missing/tree": {http.StatusNotFound, ""},
	} {
		expect(t, rest[:min(len(rest), 40)], e.do(t, http.MethodGet, "/api/v1/hosted/"+rest, h, nil), want.code, want.field)
	}
	expect(t, "anonymous", e.do(t, http.MethodGet, "/api/v1/hosted/files/tree", nil, nil), http.StatusUnauthorized, "")
	c, _ := e.signIn(t, "vera", "viewers")
	expect(t, "viewer", e.do(t, http.MethodGet, "/api/v1/hosted/files/tree", nil, nil, c), http.StatusOK, "")
}

// TestHostedViewer checks that a viewer may list hosted content and may
// not delete it, and that an unauthenticated caller learns nothing.
func TestHostedViewer(t *testing.T) {
	e := hostedEnv(t)
	c, csrf := e.signIn(t, "vera", "viewers")
	hdr := map[string]string{session.CSRFHeader: csrf}
	for _, path := range []string{"/api/v1/hosted/files/packages", "/api/v1/hosted/files/files", "/api/v1/hosted/npm-int/packages/plain/versions"} {
		expect(t, "viewer "+path, e.do(t, http.MethodGet, path, hdr, nil, c), http.StatusOK, "")
	}
	for _, path := range []string{"/api/v1/hosted/files/files/dist/a.txt", "/api/v1/hosted/npm-int/packages/plain/versions/0.1.0"} {
		expect(t, "viewer delete "+path, e.do(t, http.MethodDelete, path, hdr, nil, c), http.StatusForbidden, "")
		expect(t, "anonymous delete "+path, e.do(t, http.MethodDelete, path, nil, nil), http.StatusUnauthorized, "")
	}
	if _, err := e.store.GetHostedFile(t.Context(), "files", "dist/a.txt"); err != nil {
		t.Errorf("file after refused deletes: %v", err)
	}
	expect(t, "anonymous list", e.do(t, http.MethodGet, "/api/v1/hosted/files/files", nil, nil), http.StatusUnauthorized, "")
}

// TestHostedServiceAuthorizes checks every hosted operation of Service
// authorizes before anything else.
func TestHostedServiceAuthorizes(t *testing.T) {
	e := newEnv(t, true)
	svc, ctx, nobody := e.srv.API(), t.Context(), session.Identity{Principal: "mallory"}
	viewer := session.Identity{Principal: "vera", Role: "viewer"}
	for name, err := range map[string]error{
		"packages": func() error { _, err := svc.HostedPackages(ctx, nobody, "x", "", "", 0); return err }(),
		"package":  func() error { _, err := svc.HostedPackage(ctx, nobody, "x", "y"); return err }(),
		"files":    func() error { _, err := svc.HostedFiles(ctx, nobody, "x", "", "", 0); return err }(),
		"folder":   func() error { _, err := svc.HostedFolder(ctx, nobody, "x", "", "", 0); return err }(),
		"delete version": func() error {
			_, err := svc.DeleteHostedVersion(ctx, viewer, "x", "y", "1")
			return err
		}(),
		"delete file":   func() error { _, err := svc.DeleteHostedFile(ctx, viewer, "x", "y"); return err }(),
		"claims":        func() error { _, err := svc.HostedClaims(ctx, nobody, "x", "", "", 0); return err }(),
		"release claim": func() error { _, err := svc.ReleaseHostedClaim(ctx, viewer, "x", "y"); return err }(),
	} {
		if !errors.Is(err, api.ErrForbidden) {
			t.Errorf("%s: %v, want ErrForbidden", name, err)
		}
	}
	if _, err := svc.HostedFiles(ctx, viewer, "x", "", "", -1); err == nil {
		t.Error("negative limit accepted")
	}
	if _, err := svc.HostedFolder(ctx, viewer, "x", "", "", -1); err == nil {
		t.Error("negative limit accepted")
	}
	if _, err := svc.HostedPackages(ctx, viewer, "x", "", "", -1); err == nil {
		t.Error("negative limit accepted")
	}
	if _, err := svc.HostedClaims(ctx, viewer, "x", "", "", -1); err == nil {
		t.Error("negative limit accepted")
	}
	if got := api.ActionDeleteContent.String(); got != "delete hosted content" {
		t.Errorf("ActionDeleteContent = %q", got)
	}
}

// TestHostedClaimsAPI lists claimed names, keeps a claim through the
// component delete and releases it explicitly.
func TestHostedClaimsAPI(t *testing.T) {
	e := hostedEnv(t)
	h := admin()
	for _, name := range []string{"@acme/gone", "@acme/kept", "zed"} {
		files := []meta.HostedFile{hostedFile(name+"/-/x-1.0.0.tgz", name)}
		testutil.PinFiles(t, e.store, files)
		if _, err := e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "npm-int", Name: name, Version: &meta.HostedVersion{Version: "1.0.0"},
			Files: files, Claim: true, Actor: "ci", Time: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	expect(t, "delete version", e.do(t, http.MethodDelete, "/api/v1/hosted/npm-int/packages/@acme%2Fgone/versions/1.0.0", h, nil), http.StatusOK, "")
	var page struct {
		Repository string
		Claims     []struct {
			Package   string
			ClaimedBy string `json:"claimed_by"`
		}
		NextAfter string `json:"next_after"`
	}
	r := e.do(t, http.MethodGet, "/api/v1/hosted/npm-int/claims?prefix=@acme/&limit=1", h, nil)
	if expect(t, "claims", r, http.StatusOK, ""); decode(t, r, &page) != nil || len(page.Claims) != 1 || page.Claims[0].Package != "@acme/gone" ||
		page.Claims[0].ClaimedBy != "ci" || page.NextAfter != "@acme/gone" {
		t.Errorf("claims = %s", body(r))
	}
	r = e.do(t, http.MethodGet, "/api/v1/hosted/npm-int/claims?after="+url.QueryEscape(page.NextAfter), h, nil)
	page.NextAfter = ""
	if expect(t, "claims after", r, http.StatusOK, ""); decode(t, r, &page) != nil || len(page.Claims) != 2 || page.NextAfter != "" {
		t.Errorf("claims after = %s", body(r))
	}
	expect(t, "claims limit", e.do(t, http.MethodGet, "/api/v1/hosted/npm-int/claims?limit=0", h, nil), http.StatusBadRequest, "limit")
	expect(t, "claims of a proxy", e.do(t, http.MethodGet, "/api/v1/hosted/npm/claims", h, nil), http.StatusNotFound, "")

	r = e.do(t, http.MethodDelete, "/api/v1/hosted/npm-int/claims/@acme%2Fkept", h, nil)
	if expect(t, "release a claim in use", r, http.StatusConflict, ""); !strings.Contains(body(r), "still has versions") {
		t.Errorf("release in use = %s", body(r))
	}
	var released struct {
		Released struct{ Package string }
	}
	r = e.do(t, http.MethodDelete, "/api/v1/hosted/npm-int/claims/@acme%2Fgone", h, nil)
	if expect(t, "release", r, http.StatusOK, ""); decode(t, r, &released) != nil || released.Released.Package != "@acme/gone" {
		t.Errorf("release = %s", body(r))
	}
	expect(t, "release again", e.do(t, http.MethodDelete, "/api/v1/hosted/npm-int/claims/@acme%2Fgone", h, nil), http.StatusNotFound, "")
	if _, err := e.store.GetHostedClaim(t.Context(), "npm-int", "@acme/gone"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("claim after release: %v", err)
	}
	c, csrf := e.signIn(t, "vera", "viewers")
	hdr := map[string]string{session.CSRFHeader: csrf}
	expect(t, "viewer list", e.do(t, http.MethodGet, "/api/v1/hosted/npm-int/claims", hdr, nil, c), http.StatusOK, "")
	expect(t, "viewer release", e.do(t, http.MethodDelete, "/api/v1/hosted/npm-int/claims/zed", hdr, nil, c), http.StatusForbidden, "")
}
