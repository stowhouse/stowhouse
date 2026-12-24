package pypi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// Tokens of the hosted test configuration, each granted every repository.
const (
	tokWriter    = "stw_pypi_writer"    // read, write
	tokReader    = "stw_pypi_reader"    // read
	tokDeleter   = "stw_pypi_deleter"   // read, delete
	tokWriteOnly = "stw_pypi_writeonly" // write
	tokScoped    = "stw_pypi_scoped"    // read, write, delete on acme-*
	tokAdmin     = "stw_pypi_admin"     // admin
)

// Hosted test repositories.
const (
	repoPkgs     = "pkgs"     // disable_redeploy (the default)
	repoRedeploy = "redeploy" // allow_redeploy
	repoFrozen   = "frozen"   // read_only
	repoSmall    = "small"    // max_upload_bytes: smallLimit
	repoAged     = "aged"     // min-age 7d: every fresh upload is refused
	repoGuarded  = "guarded"  // osv-malicious; evil 1.0 is malicious
	repoDry      = "dry"      // min-age 7d in dry-run
)

const smallLimit = 64

// failingHosted is testutil.Store whose hosted reads and deletes fail on
// demand.
type failingHosted struct {
	*testutil.Store
	err     error
	failFor string // the method that fails; "" for every one
	// blind makes ListHostedFiles find nothing, as if a concurrent
	// upload had not committed yet when a handler looked.
	blind bool
}

func (s *failingHosted) fail(method string) error {
	if s.err != nil && (s.failFor == "" || s.failFor == method) {
		return s.err
	}
	return nil
}

func (s *failingHosted) GetHostedFile(ctx context.Context, repo, path string) (meta.HostedFile, error) {
	if err := s.fail("GetHostedFile"); err != nil {
		return meta.HostedFile{}, err
	}
	return s.Store.GetHostedFile(ctx, repo, path)
}

func (s *failingHosted) GetHostedClaim(ctx context.Context, repo, name string) (meta.HostedClaim, error) {
	if err := s.fail("GetHostedClaim"); err != nil {
		return meta.HostedClaim{}, err
	}
	return s.Store.GetHostedClaim(ctx, repo, name)
}

func (s *failingHosted) ListHostedFiles(ctx context.Context, f meta.HostedFileFilter) ([]meta.HostedFile, error) {
	if err := s.fail("ListHostedFiles"); err != nil {
		return nil, err
	}
	if s.blind {
		return []meta.HostedFile{}, nil
	}
	return s.Store.ListHostedFiles(ctx, f)
}

func (s *failingHosted) ListHostedNames(ctx context.Context, f meta.HostedNameFilter) ([]string, error) {
	if err := s.fail("ListHostedNames"); err != nil {
		return nil, err
	}
	return s.Store.ListHostedNames(ctx, f)
}

func (s *failingHosted) ListHostedVersions(ctx context.Context, repo, name string) ([]meta.HostedVersion, error) {
	if err := s.fail("ListHostedVersions"); err != nil {
		return nil, err
	}
	return s.Store.ListHostedVersions(ctx, repo, name)
}

func (s *failingHosted) GetHostedVersion(ctx context.Context, repo, name, version string) (meta.HostedVersion, error) {
	if err := s.fail("GetHostedVersion"); err != nil {
		return meta.HostedVersion{}, err
	}
	return s.Store.GetHostedVersion(ctx, repo, name, version)
}

func (s *failingHosted) DeleteHostedFile(ctx context.Context, repo, path string) (meta.HostedFile, error) {
	if err := s.fail("DeleteHostedFile"); err != nil {
		return meta.HostedFile{}, err
	}
	return s.Store.DeleteHostedFile(ctx, repo, path)
}

func (s *failingHosted) DeleteHostedVersion(ctx context.Context, repo, name, version string) ([]meta.HostedFile, error) {
	if err := s.fail("DeleteHostedVersion"); err != nil {
		return nil, err
	}
	return s.Store.DeleteHostedVersion(ctx, repo, name, version)
}

// hostedEnv is a set of hosted PyPI repositories behind the
// authentication middleware the server mounts them with.
type hostedEnv struct {
	t        *testing.T
	store    *failingHosted
	blobs    *blob.FS
	audit    *testutil.SyncBuffer
	registry *metrics.Registry
	handlers map[string]http.Handler
	cfg      *config.Config
	authn    *auth.Authenticator
}

func newHostedEnv(t *testing.T) *hostedEnv {
	t.Helper()
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: pkgs, format: pypi, type: hosted}
  - {name: redeploy, format: pypi, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: frozen, format: pypi, type: hosted, hosted: {deployment: read_only}}
  - {name: small, format: pypi, type: hosted, hosted: {max_upload_bytes: %d}}
  - {name: aged, format: pypi, type: hosted, policy: [min-age]}
  - {name: guarded, format: pypi, type: hosted, policy: [osv]}
  - {name: dry, format: pypi, type: hosted, policy: [min-age], dry_run: true}
  - {name: quota, format: pypi, type: hosted, quota: {max_bytes: 40}}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 7d}
    - {name: osv, type: osv-malicious}
auth:
  tokens:
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %s, repositories: ["*"], scopes: [read, delete]}
    - {name: writeonly, sha256: %s, repositories: ["*"], scopes: [write]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write, delete], paths: ["acme-*"]}
    - {name: admin, sha256: %s, repositories: ["*"], scopes: [admin]}
`, smallLimit, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokWriteOnly),
		auth.Hash(tokScoped), auth.Hash(tokAdmin))
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	e := &hostedEnv{t: t, store: &failingHosted{Store: testutil.NewStore()}, audit: &testutil.SyncBuffer{},
		registry: metrics.NewRegistry(), handlers: map[string]http.Handler{}}
	ctx := t.Context()
	err = e.store.ReplaceMalicious(ctx, "PyPI", []meta.MaliciousRecord{malVersions("evil", "MAL-0001", "1.0")}, meta.FeedState{
		Ecosystem: "PyPI", ETag: `"feed-1"`, LastSuccess: time.Now(), LastAttempt: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if e.blobs, err = blob.NewFS(ctx, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	testutil.Pin(e.blobs, e.store)
	m := metrics.New(e.registry)
	rec, err := audit.New(audit.Options{Output: e.audit, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	e.cfg, e.authn = cfg, authn
	for _, repo := range cfg.Repositories {
		eng, err := policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), Store: e.store, DryRun: cfg.DryRunFor(repo)})
		if err != nil {
			t.Fatal(err)
		}
		h, err := Format{}.NewHostedHandler(repo, format.Deps{
			Hosted: e.store, Blobs: e.blobs, Policy: eng, Audit: rec, Metrics: m, Auth: authn, Usage: e.store,
		})
		if err != nil {
			t.Fatal(err)
		}
		e.handlers[repo.Name] = authn.WritableMiddleware(repo.Name, h)
	}
	return e
}

// do sends method to /repository/<repo><path> with token (none if "") and
// hdr pairs.
func (e *hostedEnv) do(method, repo, path, token string, body io.Reader, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, "/repository/"+repo+path, body)
	if token != "" {
		// pip and uv send Basic credentials with the token as password.
		req.SetBasicAuth("__token__", token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	e.handlers[repo].ServeHTTP(rec, req)
	return rec
}

func (e *hostedEnv) get(repo, path, token string, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do(http.MethodGet, repo, path, token, nil, hdr...)
}

// page fetches a project page as JSON and decodes it.
func (e *hostedEnv) page(repo, project, token string) pageDoc {
	e.t.Helper()
	rec := e.get(repo, "/simple/"+project+"/", token, "Accept", mediaJSON)
	expect(e.t, "GET page "+project, rec, http.StatusOK)
	return decodePage(e.t, rec.Body.Bytes())
}

// projects fetches /simple/ of repoPkgs as JSON and returns the project
// names.
func (e *hostedEnv) projects(token string) []string {
	e.t.Helper()
	rec := e.get(repoPkgs, "/simple/", token, "Accept", mediaJSON)
	expect(e.t, "GET /simple/", rec, http.StatusOK)
	var doc struct {
		Meta     map[string]string `json:"meta"`
		Projects []struct {
			Name string `json:"name"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		e.t.Fatal(err)
	}
	if doc.Meta["api-version"] != apiVersion {
		e.t.Errorf("project list meta = %v", doc.Meta)
	}
	out := []string{}
	for _, p := range doc.Projects {
		out = append(out, p.Name)
	}
	return out
}

func (e *hostedEnv) auditActions(repo string) []string {
	var out []string
	for _, l := range e.audit.Lines(e.t) {
		if l["repo"] == repo {
			out = append(out, fmt.Sprintf("%v %v", l["action"], l["coords"]))
		}
	}
	return out
}

func (e *hostedEnv) metrics() string {
	var b bytes.Buffer
	e.registry.WriteTo(&b)
	return b.String()
}

// expect fails unless rec has status code.
func expect(t *testing.T, what string, rec *httptest.ResponseRecorder, code int) {
	t.Helper()
	if rec.Code != code {
		t.Fatalf("%s = %d, want %d: %s", what, rec.Code, code, rec.Body.String())
	}
}

// formPart is one part of an upload form: a field, or (file set) the
// content.
type formPart struct {
	name, value, file string
}

// dist is a distribution file to upload.
type dist struct {
	name, version, filetype, file string
	content                       []byte
}

func wheel(name, version string) dist {
	norm := strings.ReplaceAll(normalize(name), "-", "_")
	return dist{name: name, version: version, filetype: "bdist_wheel",
		file: norm + "-" + version + "-py3-none-any.whl", content: []byte("wheel " + name + " " + version)}
}

func sdist(name, version string) dist {
	norm := strings.ReplaceAll(normalize(name), "-", "_")
	return dist{name: name, version: version, filetype: "sdist",
		file: norm + "-" + version + ".tar.gz", content: []byte("sdist " + name + " " + version)}
}

func (d dist) sha256() string {
	s := sha256.Sum256(d.content)
	return hex.EncodeToString(s[:])
}

// fields are the form fields twine and uv send for d, plus extra.
func (d dist) fields(extra ...formPart) []formPart {
	return append([]formPart{
		{name: ":action", value: "file_upload"},
		{name: "protocol_version", value: "1"},
		{name: "name", value: d.name},
		{name: "version", value: d.version},
		{name: "filetype", value: d.filetype},
		{name: "pyversion", value: "py3"},
		{name: "metadata_version", value: "2.4"},
		{name: "sha256_digest", value: d.sha256()},
		{name: "md5_digest", value: "ignored"},
	}, extra...)
}

func (d dist) contentPart() formPart {
	return formPart{name: "content", value: string(d.content), file: d.file}
}

// form is d's upload with its content last, as twine and uv send it.
func (d dist) form(extra ...formPart) []formPart {
	return append(d.fields(extra...), d.contentPart())
}

// encodeForm writes parts as a multipart/form-data body.
func encodeForm(t testing.TB, parts []formPart) (*bytes.Buffer, string) {
	t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	for _, p := range parts {
		var err error
		var w io.Writer
		if p.file != "" {
			w, err = mw.CreateFormFile(p.name, p.file)
		} else {
			w, err = mw.CreateFormField(p.name)
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, p.value); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return &b, mw.FormDataContentType()
}

// upload POSTs parts to /legacy/ of repo.
func (e *hostedEnv) upload(repo, token string, parts []formPart) *httptest.ResponseRecorder {
	e.t.Helper()
	body, ct := encodeForm(e.t, parts)
	return e.do(http.MethodPost, repo, "/legacy/", token, body, "Content-Type", ct)
}

func TestHostedUploadAndServe(t *testing.T) {
	e := newHostedEnv(t)
	whl := wheel("Acme.Widget", "1.0")
	rec := e.upload(repoPkgs, tokWriter, whl.form(
		formPart{name: "requires_python", value: ">=3.9"},
		formPart{name: "summary", value: "A widget"},
		formPart{name: "classifiers", value: "License :: OSI Approved"},
		formPart{name: "classifiers", value: "Programming Language :: Python :: 3"},
		formPart{name: "comment", value: "not stored"},
	))
	expect(t, "upload wheel", rec, http.StatusOK)

	sd := sdist("acme-widget", "1.0")
	rec = e.upload(repoPkgs, tokWriter, sd.form(formPart{name: "requires_python", value: ">=3.12"}))
	expect(t, "upload sdist", rec, http.StatusOK)

	// The version keeps its first upload's metadata, under its canonical
	// version.
	v, err := e.store.GetHostedVersion(t.Context(), repoPkgs, "acme-widget", "1")
	if err != nil {
		t.Fatal(err)
	}
	var md map[string]any
	if err := json.Unmarshal(v.Metadata, &md); err != nil {
		t.Fatal(err)
	}
	if md["requires_python"] != ">=3.9" || md["summary"] != "A widget" || md["name"] != "Acme.Widget" ||
		fmt.Sprint(md["classifiers"]) != "[License :: OSI Approved Programming Language :: Python :: 3]" ||
		md["comment"] != nil || md["sha256_digest"] != nil || v.CreatedBy != "writer" {
		t.Errorf("version metadata = %s by %s", v.Metadata, v.CreatedBy)
	}

	if got := e.projects(tokReader); !slices.Equal(got, []string{"acme-widget"}) {
		t.Errorf("projects = %v", got)
	}

	page := e.page(repoPkgs, "acme-widget", tokReader)
	if page.Name != "acme-widget" || page.Meta.APIVersion != apiVersion || !slices.Equal(page.Versions, []string{"1.0"}) {
		t.Errorf("page = %+v", page)
	}
	if got := page.filenames(); !slices.Equal(got, []string{whl.file, sd.file}) {
		t.Fatalf("files = %v", got)
	}
	f := page.Files[0]
	hashes, _ := f["hashes"].(map[string]any)
	if f["url"] != "http://example.com/repository/pkgs/files/acme-widget/1.0/"+whl.file ||
		hashes["sha256"] != whl.sha256() || f["requires-python"] != ">=3.9" || f["size"] != float64(len(whl.content)) {
		t.Errorf("wheel entry = %v", f)
	}
	if ut, _ := f["upload-time"].(string); ut == "" || !strings.HasSuffix(ut, "Z") {
		t.Errorf("upload-time = %v", f["upload-time"])
	} else if _, err := time.Parse(time.RFC3339Nano, ut); err != nil {
		t.Errorf("upload-time %q: %v", ut, err)
	}

	rec = e.get(repoPkgs, "/simple/acme-widget/", tokReader)
	expect(t, "GET page HTML", rec, http.StatusOK)
	html := rec.Body.String()
	for _, want := range []string{
		`href="http://example.com/repository/pkgs/files/acme-widget/1.0/` + whl.file + `#sha256=` + whl.sha256() + `"`,
		`data-requires-python="&gt;=3.9"`,
		">" + sd.file + "</a>",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML page lacks %s:\n%s", want, html)
		}
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Errorf("HTML Content-Type = %q", ct)
	}
	etag := rec.Header().Get("ETag")
	expect(t, "GET page If-None-Match", e.get(repoPkgs, "/simple/acme-widget/", tokReader, "If-None-Match", etag), http.StatusNotModified)
	rec = e.do(http.MethodHead, repoPkgs, "/simple/acme-widget/", tokReader, nil)
	expect(t, "HEAD page", rec, http.StatusOK)
	if rec.Body.Len() != 0 {
		t.Error("HEAD page has a body")
	}

	rec = e.get(repoPkgs, "/simple/", tokReader)
	expect(t, "GET /simple/ HTML", rec, http.StatusOK)
	if !strings.Contains(rec.Body.String(), `<a href="http://example.com/repository/pkgs/simple/acme-widget/">acme-widget</a>`) {
		t.Errorf("project list HTML:\n%s", rec.Body.String())
	}
	rec = e.get(repoPkgs, "/simple/", tokReader, "Accept", mediaHTMLv1)
	expect(t, "GET /simple/ v1 HTML", rec, http.StatusOK)
	if rec.Header().Get("Content-Type") != mediaHTMLv1 {
		t.Errorf("v1 HTML Content-Type = %q", rec.Header().Get("Content-Type"))
	}
	expect(t, "HEAD /simple/", e.do(http.MethodHead, repoPkgs, "/simple/", tokReader, nil), http.StatusOK)

	for _, p := range []string{"/simple/Acme.Widget/", "/simple/acme-widget"} {
		rec = e.get(repoPkgs, p, tokReader)
		expect(t, "GET "+p, rec, http.StatusMovedPermanently)
		if loc := rec.Header().Get("Location"); loc != "http://example.com/repository/pkgs/simple/acme-widget/" {
			t.Errorf("%s Location = %q", p, loc)
		}
	}

	filePath := "/files/acme-widget/1.0/" + whl.file
	rec = e.get(repoPkgs, filePath, tokReader)
	expect(t, "GET file", rec, http.StatusOK)
	if rec.Body.String() != string(whl.content) || rec.Header().Get("ETag") != `"`+whl.sha256()+`"` ||
		rec.Header().Get("Content-Type") != fileContentType || rec.Header().Get("Content-Length") != fmt.Sprint(len(whl.content)) ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("file: %q %v", rec.Body.String(), rec.Header())
	}
	rec = e.do(http.MethodHead, repoPkgs, filePath, tokReader, nil)
	expect(t, "HEAD file", rec, http.StatusOK)
	if rec.Body.Len() != 0 || rec.Header().Get("Content-Length") != fmt.Sprint(len(whl.content)) {
		t.Errorf("HEAD file: %q %v", rec.Body.String(), rec.Header())
	}
	expect(t, "GET file If-None-Match", e.get(repoPkgs, filePath, tokReader, "If-None-Match", `"`+whl.sha256()+`"`), http.StatusNotModified)
	expect(t, "GET core metadata", e.get(repoPkgs, filePath+".metadata", tokReader), http.StatusNotFound)
	expect(t, "GET missing file", e.get(repoPkgs, "/files/acme-widget/1.0/acme_widget-1.0-py2-none-any.whl", tokReader), http.StatusNotFound)
	expect(t, "GET missing project", e.get(repoPkgs, "/simple/nothing/", tokReader), http.StatusNotFound)

	got := e.auditActions(repoPkgs)
	wantEvents := []string{"hosted_publish pypi:acme-widget@1.0", "hosted_publish pypi:acme-widget@1.0", "serve pypi:acme-widget@1.0"}
	if strings.Join(got, "\n") != strings.Join(wantEvents, "\n") {
		t.Errorf("audit events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(wantEvents, "\n"))
	}
	m := e.metrics()
	for _, w := range []string{
		`stowhouse_hosted_uploads_total{repo="pkgs",format="pypi",result="created"} 2`,
		fmt.Sprintf(`stowhouse_hosted_upload_bytes_total{repo="pkgs"} %d`, len(whl.content)+len(sd.content)),
		`stowhouse_blob_bytes_served_total{repo="pkgs"}`,
	} {
		if !strings.Contains(m, w) {
			t.Errorf("metrics lack %s\n%s", w, m)
		}
	}
}

func TestHostedRedeploy(t *testing.T) {
	e := newHostedEnv(t)
	whl := wheel("tool", "2.0")
	expect(t, "first upload", e.upload(repoPkgs, tokWriter, whl.form()), http.StatusOK)
	rec := e.upload(repoPkgs, tokWriter, whl.form())
	expect(t, "second upload", rec, http.StatusConflict)
	if !strings.Contains(rec.Body.String(), "disable_redeploy") {
		t.Errorf("conflict body: %s", rec.Body.String())
	}
	expect(t, "redeploy first", e.upload(repoRedeploy, tokWriter, whl.form()), http.StatusOK)
	whl2 := whl
	whl2.content = []byte("rebuilt")
	expect(t, "redeploy second", e.upload(repoRedeploy, tokWriter, whl2.form()), http.StatusOK)
	if body := e.get(repoRedeploy, "/files/tool/2.0/"+whl.file, tokReader).Body.String(); body != "rebuilt" {
		t.Errorf("after redeploy: %q", body)
	}
	m := e.metrics()
	for _, w := range []string{
		`stowhouse_hosted_uploads_total{repo="pkgs",format="pypi",result="conflict"} 1`,
		`stowhouse_hosted_uploads_total{repo="redeploy",format="pypi",result="replaced"} 1`,
	} {
		if !strings.Contains(m, w) {
			t.Errorf("metrics lack %s\n%s", w, m)
		}
	}
}

// A release is keyed by its canonical version and holds one sdist and one
// wheel per tag set, however their names spell the project, the version
// and the case: a second spelling is 409 without allow_redeploy, and
// replaces the first with it.
func TestHostedReleaseIdentity(t *testing.T) {
	e := newHostedEnv(t)
	spelled := func(d dist, version, file string) dist {
		d.version, d.file, d.content = version, file, []byte("other bytes of "+file)
		return d
	}
	sd := sdist("acme", "1.0")
	whl := wheel("acme", "1.0")
	expect(t, "sdist", e.upload(repoPkgs, tokWriter, sd.form()), http.StatusOK)
	expect(t, "wheel", e.upload(repoPkgs, tokWriter, whl.form()), http.StatusOK)
	for _, d := range []dist{
		spelled(sd, "1.0", "ACME-1.0.tar.gz"),
		spelled(sd, "1.0", "acme-1.0.zip"),
		spelled(sd, "1.0.0", "acme-1.0.0.tar.gz"),
		spelled(sd, "1.0.0", "Acme-1.0.0.ZIP"),
		spelled(whl, "1.0.0", "Acme-1.0.0-py3-none-any.whl"),
		spelled(whl, "1", "acme-1-PY3-none-ANY.whl"),
	} {
		rec := e.upload(repoPkgs, tokWriter, d.form())
		expect(t, d.file+" beside "+sd.file, rec, http.StatusConflict)
		if !strings.Contains(rec.Body.String(), "same distribution") {
			t.Errorf("%s: conflict body %s", d.file, rec.Body.String())
		}
	}
	// Another tag set is another file of the release.
	expect(t, "wheel for other tags", e.upload(repoPkgs, tokWriter, spelled(whl, "1.0.0", "acme-1.0.0-cp312-cp312-win_amd64.whl").form()), http.StatusOK)
	if vs, _ := e.store.ListHostedVersions(t.Context(), repoPkgs, "acme"); len(vs) != 1 || vs[0].Version != "1" {
		t.Errorf("releases = %+v, want one, 1", vs)
	}
	if got := e.page(repoPkgs, "acme", tokReader).filenames(); len(got) != 3 {
		t.Errorf("files = %v", got)
	}

	// A publish whose pre-check missed the other spelling (it was not yet
	// committed) is refused by the store's transaction.
	e.store.blind = true
	rec := e.upload(repoPkgs, tokWriter, spelled(sd, "1.0", "acme-1.0.zip").form())
	e.store.blind = false
	expect(t, "zip, unseen by the pre-check", rec, http.StatusConflict)
	if !strings.Contains(rec.Body.String(), "acme/1.0/acme-1.0.tar.gz") {
		t.Errorf("conflict body %s", rec.Body.String())
	}

	// With allow_redeploy the new spelling replaces the old file, audited
	// as deleted.
	expect(t, "redeploy sdist", e.upload(repoRedeploy, tokWriter, sd.form()), http.StatusOK)
	expect(t, "redeploy zip", e.upload(repoRedeploy, tokWriter, spelled(sd, "1.0.0", "acme-1.0.0.zip").form()), http.StatusOK)
	if got := e.page(repoRedeploy, "acme", tokReader).filenames(); !slices.Equal(got, []string{"acme-1.0.0.zip"}) {
		t.Errorf("files after the redeploy = %v", got)
	}
	var superseded bool
	for _, l := range e.audit.Lines(t) {
		if l["repo"] == repoRedeploy && l["action"] == meta.ActionHostedDelete && l["path"] == "acme/1.0/"+sd.file {
			superseded = true
		}
	}
	if !superseded {
		t.Errorf("no audit event for the superseded sdist:\n%s", strings.Join(e.auditActions(repoRedeploy), "\n"))
	}
}

// Deleting a release's only file while another file of it is uploaded
// never leaves the new file without its release.
func TestHostedDeleteRacesUpload(t *testing.T) {
	e := newHostedEnv(t)
	for i := range 20 {
		ver := fmt.Sprintf("1.%d", i)
		sd, whl := sdist("acme", ver), wheel("acme", ver)
		expect(t, "sdist", e.upload(repoPkgs, tokWriter, sd.form()), http.StatusOK)
		var wg sync.WaitGroup
		var del, up *httptest.ResponseRecorder
		wg.Go(func() { del = e.do(http.MethodDelete, repoPkgs, "/files/acme/"+ver+"/"+sd.file, tokAdmin, nil) })
		wg.Go(func() { up = e.upload(repoPkgs, tokWriter, whl.form()) })
		wg.Wait()
		expect(t, "DELETE", del, http.StatusNoContent)
		expect(t, "upload", up, http.StatusOK)
		expect(t, "GET the wheel", e.get(repoPkgs, "/files/acme/"+ver+"/"+whl.file, tokReader), http.StatusOK)
		release, _ := canonicalVersion(ver)
		if _, err := e.store.GetHostedVersion(t.Context(), repoPkgs, "acme", release); err != nil {
			t.Fatalf("round %d: the wheel's release: %v", i, err)
		}
	}
}

func TestHostedReadOnly(t *testing.T) {
	e := newHostedEnv(t)
	whl := wheel("tool", "1.0")
	rec := e.upload(repoFrozen, tokAdmin, whl.form())
	expect(t, "upload read-only", rec, http.StatusMethodNotAllowed)
	if !strings.Contains(rec.Body.String(), "read_only") || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("read-only: %v %s", rec.Header(), rec.Body.String())
	}
	expect(t, "delete read-only", e.do(http.MethodDelete, repoFrozen, "/files/tool/1.0/"+whl.file, tokAdmin, nil), http.StatusMethodNotAllowed)
}

// chunked hides its length from the request, so limits are checked while
// the body streams.
type chunked struct{ io.Reader }

func TestHostedUploadLimit(t *testing.T) {
	e := newHostedEnv(t)
	big := wheel("big", "1.0")
	big.content = bytes.Repeat([]byte("x"), smallLimit+1)
	body, ct := encodeForm(t, big.form())
	rec := e.do(http.MethodPost, repoSmall, "/legacy/", tokWriter, chunked{body}, "Content-Type", ct)
	expect(t, "streamed", rec, http.StatusRequestEntityTooLarge)
	if !strings.Contains(rec.Body.String(), fmt.Sprint(smallLimit)) {
		t.Errorf("413 body %s", rec.Body.String())
	}
	// A declared length past the limit and the form bounds is refused
	// before any of it is read.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/repository/small/", strings.NewReader("x"))
	req.ContentLength = smallLimit + int64(maxFormBytes) + 1<<20 + 1
	req.SetBasicAuth("__token__", tokWriter)
	rec = httptest.NewRecorder()
	e.handlers[repoSmall].ServeHTTP(rec, req)
	expect(t, "declared too large", rec, http.StatusRequestEntityTooLarge)

	fits := wheel("fits", "1.0")
	fits.content = bytes.Repeat([]byte("x"), smallLimit)
	expect(t, "at the limit", e.upload(repoSmall, tokWriter, fits.form()), http.StatusOK)
	if m := e.metrics(); !strings.Contains(m, `stowhouse_hosted_uploads_total{repo="small",format="pypi",result="too_large"} 2`) {
		t.Errorf("metrics lack too_large:\n%s", m)
	}
}

// setLimit sets *p to v for the rest of the test.
func setLimit(t *testing.T, p *int, v int) {
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func TestHostedUploadInvalid(t *testing.T) {
	e := newHostedEnv(t)
	whl := wheel("tool", "1.0")
	sd := sdist("tool", "1.0")
	replace := func(d dist, name, value string) []formPart {
		var out []formPart
		for _, p := range d.form() {
			if p.name == name {
				if value == "\x00drop" {
					continue
				}
				p.value = value
			}
			out = append(out, p)
		}
		return out
	}
	other := sha256.Sum256([]byte("other"))
	tests := []struct {
		name  string
		parts []formPart
		code  int
		msg   string
	}{
		{"no sha256_digest", replace(whl, "sha256_digest", "\x00drop"), 400, `"sha256_digest" is required`},
		{"sha256 mismatch", replace(whl, "sha256_digest", hex.EncodeToString(other[:])), 400, "SHA-256"},
		{"sha256 upper case", replace(whl, "sha256_digest", strings.ToUpper(whl.sha256())), 200, ""},
		{"sha256 malformed", replace(whl, "sha256_digest", "abc"), 400, "64 hex"},
		{"no action", replace(whl, ":action", "\x00drop"), 400, `":action" is required`},
		{"other action", replace(whl, ":action", "submit"), 400, "file_upload only"},
		{"protocol 2", replace(whl, "protocol_version", "2"), 400, "protocol_version"},
		{"bad name", replace(whl, "name", "-tool"), 400, "invalid project name"},
		{"bad version", replace(whl, "version", "1 0"), 400, "invalid version"},
		{"wheel as sdist", replace(whl, "filetype", "sdist"), 400, ".tar.gz or .zip"},
		{"sdist as wheel", replace(sd, "filetype", "bdist_wheel"), 400, ".whl"},
		{"egg", replace(whl, "filetype", "bdist_egg"), 400, "unsupported filetype"},
		{"other project", replace(whl, "name", "other"), 400, "not a distribution of other 1.0"},
		{"other version", replace(whl, "version", "1.1"), 400, "not a distribution of tool 1.1"},
		{"not PEP 440", replace(wheel("tool", "latest"), "version", "latest"), 400, "not a valid PEP 440 version"},
		{"ambiguous sdist", replace(func() dist { d := sdist("foo", "1.0"); d.file = "foo-bar-1.0.tar.gz"; return d }(), "version", "1.0"), 400, "not a distribution of foo 1.0"},
		{"sdist of version bar-1.0", replace(func() dist { d := sdist("foo", "bar-1.0"); d.file = "foo-bar-1.0.tar.gz"; return d }(), "version", "bar-1.0"), 400, "PEP 440"},
		{"file name too long", func() []formPart {
			d := wheel("tool", "1.0")
			d.file = "tool-1.0-py3-none-" + strings.Repeat("x", 240) + ".whl"
			return d.form()
		}(), 400, "longer than 255 bytes"},
		{"content first", append([]formPart{whl.contentPart()}, whl.fields()...), 400, `":action" is required before the "content" part`},
		{"content before the digest", append(replace(whl, "sha256_digest", "\x00drop")[:len(whl.fields())-1], whl.contentPart(), formPart{name: "sha256_digest", value: whl.sha256()}), 400, `"sha256_digest" is required before`},
		{"name twice", append(whl.fields(formPart{name: "name", value: "tool"}), whl.contentPart()), 400, "more than once"},
		{"no content", whl.fields(), 400, `no "content" part`},
		{"content twice", append(whl.form(), whl.contentPart()), 400, `more than one "content"`},
		{"content without file name", append(whl.fields(), formPart{name: "content", value: "x"}), 400, "no file name"},
		{"bad file name", append(whl.fields(), formPart{name: "content", value: "x", file: "a b.whl"}), 400, "invalid file name"},
		{"name changed after content", append(whl.form(), formPart{name: "name", value: "tool"}), 400, "more than once"},
		{"field without name", append(whl.form(), formPart{name: "", value: "x"}), 400, "without a field name"},
		{"field not UTF-8", whl.form(formPart{name: "summary", value: "\xff"}), 400, "not UTF-8"},
		{"field with NUL", whl.form(formPart{name: "summary", value: "a\x00b"}), 400, "not UTF-8"},
		{"invalid coordinates", replace(wheel("tool", "1.0"), "version", "1.0\x7f"), 400, "invalid version"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := e.upload(repoRedeploy, tokWriter, tc.parts)
			expect(t, tc.name, rec, tc.code)
			if !strings.Contains(rec.Body.String(), tc.msg) {
				t.Errorf("body %q lacks %q", rec.Body.String(), tc.msg)
			}
		})
	}

	t.Run("not multipart", func(t *testing.T) {
		rec := e.do(http.MethodPost, repoPkgs, "/", tokWriter, strings.NewReader("name=x"), "Content-Type", "application/x-www-form-urlencoded")
		expect(t, "urlencoded", rec, http.StatusBadRequest)
	})
	t.Run("truncated", func(t *testing.T) {
		body, ct := encodeForm(t, whl.form())
		cut := body.Bytes()[:body.Len()-20]
		rec := e.do(http.MethodPost, repoPkgs, "/", tokWriter, bytes.NewReader(cut), "Content-Type", ct)
		expect(t, "truncated", rec, http.StatusBadRequest)
		if !strings.Contains(rec.Body.String(), "malformed multipart") {
			t.Errorf("body: %s", rec.Body.String())
		}
		cut = body.Bytes()[:bytes.Index(body.Bytes(), whl.content)+3]
		rec = e.do(http.MethodPost, repoPkgs, "/", tokWriter, bytes.NewReader(cut), "Content-Type", ct)
		expect(t, "truncated in content", rec, http.StatusBadRequest)
	})
	t.Run("field too large", func(t *testing.T) {
		setLimit(t, &maxFieldBytes, 16)
		rec := e.upload(repoPkgs, tokWriter, whl.form(formPart{name: "summary", value: strings.Repeat("x", 17)}))
		expect(t, "field", rec, http.StatusRequestEntityTooLarge)
	})
	t.Run("fields too large", func(t *testing.T) {
		setLimit(t, &maxFormBytes, 200)
		rec := e.upload(repoPkgs, tokWriter, whl.form(formPart{name: "summary", value: strings.Repeat("x", 150)}))
		expect(t, "fields", rec, http.StatusRequestEntityTooLarge)
	})
	t.Run("too many parts", func(t *testing.T) {
		setLimit(t, &maxFormParts, 5)
		expect(t, "parts", e.upload(repoPkgs, tokWriter, whl.form()), http.StatusBadRequest)
	})
	t.Run("body over its limit", func(t *testing.T) {
		// Fields over the body limit (upload limit, form bound and 1 MiB)
		// with no declared length: the MaxBytesReader stops them.
		setLimit(t, &maxFieldBytes, 4<<20)
		setLimit(t, &maxFormBytes, 0)
		body, ct := encodeForm(t, whl.form(formPart{name: "description", value: strings.Repeat("x", 2<<20)}))
		rec := e.do(http.MethodPost, repoSmall, "/", tokWriter, chunked{body}, "Content-Type", ct)
		expect(t, "body", rec, http.StatusRequestEntityTooLarge)
	})
	if m := e.metrics(); !strings.Contains(m, `stowhouse_hosted_uploads_total{repo="redeploy",format="pypi",result="invalid"}`) {
		t.Errorf("metrics lack invalid uploads:\n%s", m)
	}
}

func TestHostedAuthorization(t *testing.T) {
	e := newHostedEnv(t)
	whl := wheel("acme-tool", "1.0")
	other := wheel("other", "1.0")

	expect(t, "anonymous upload", e.upload(repoPkgs, "", whl.form()), http.StatusUnauthorized)
	expect(t, "reader upload", e.upload(repoPkgs, tokReader, whl.form()), http.StatusForbidden)
	expect(t, "reader upload, content first", e.upload(repoPkgs, tokReader, append([]formPart{whl.contentPart()}, whl.fields()...)), http.StatusForbidden)
	expect(t, "scoped upload outside its paths", e.upload(repoPkgs, tokScoped, other.form()), http.StatusForbidden)
	expect(t, "scoped upload", e.upload(repoPkgs, tokScoped, whl.form()), http.StatusOK)
	expect(t, "write-only upload", e.upload(repoPkgs, tokWriteOnly, other.form()), http.StatusOK)

	// Write does not imply read.
	expect(t, "write-only GET", e.get(repoPkgs, "/simple/other/", tokWriteOnly), http.StatusForbidden)
	expect(t, "anonymous GET", e.get(repoPkgs, "/simple/", ""), http.StatusUnauthorized)

	if got := e.projects(tokReader); !slices.Equal(got, []string{"acme-tool", "other"}) {
		t.Errorf("reader projects = %v", got)
	}
	if got := e.projects(tokScoped); !slices.Equal(got, []string{"acme-tool"}) {
		t.Errorf("scoped projects = %v", got)
	}
	expect(t, "scoped page outside its paths", e.get(repoPkgs, "/simple/other/", tokScoped), http.StatusForbidden)
	expect(t, "scoped file outside its paths", e.get(repoPkgs, "/files/other/1.0/"+other.file, tokScoped), http.StatusForbidden)
	e.page(repoPkgs, "acme-tool", tokScoped)

	// Deleting needs the delete scope, on the project.
	path := "/files/other/1.0/" + other.file
	expect(t, "writer DELETE", e.do(http.MethodDelete, repoPkgs, path, tokWriter, nil), http.StatusForbidden)
	expect(t, "scoped DELETE outside its paths", e.do(http.MethodDelete, repoPkgs, path, tokScoped, nil), http.StatusForbidden)
	expect(t, "DELETE", e.do(http.MethodDelete, repoPkgs, path, tokDeleter, nil), http.StatusNoContent)
	expect(t, "DELETE again", e.do(http.MethodDelete, repoPkgs, path, tokDeleter, nil), http.StatusNotFound)
	expect(t, "GET deleted", e.get(repoPkgs, path, tokReader), http.StatusNotFound)
	// The version left with its last file, so the project left the list.
	if _, err := e.store.GetHostedVersion(t.Context(), repoPkgs, "other", "1"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("version after its last file was deleted: %v", err)
	}
	if got := e.projects(tokReader); !slices.Equal(got, []string{"acme-tool"}) {
		t.Errorf("projects after delete = %v", got)
	}
	expect(t, "page of deleted project", e.get(repoPkgs, "/simple/other/", tokReader), http.StatusNotFound)
	expect(t, "re-upload after delete", e.upload(repoPkgs, tokWriter, other.form()), http.StatusOK)

	// A version with files left stays.
	sd := sdist("acme-tool", "1.0")
	expect(t, "sdist", e.upload(repoPkgs, tokScoped, sd.form()), http.StatusOK)
	expect(t, "scoped DELETE", e.do(http.MethodDelete, repoPkgs, "/files/acme-tool/1.0/"+sd.file, tokScoped, nil), http.StatusNoContent)
	if _, err := e.store.GetHostedVersion(t.Context(), repoPkgs, "acme-tool", "1"); err != nil {
		t.Errorf("version with a file left: %v", err)
	}

	got := strings.Join(e.auditActions(repoPkgs), "\n")
	// The reader's uploads are refused by the guard before the body is
	// read; the scoped token's upload outside its paths by the handler.
	for _, w := range []string{"hosted_refuse pypi:other@1.0", "hosted_delete pypi:other@1.0", "hosted_delete pypi:acme-tool@1.0"} {
		if !strings.Contains(got, w) {
			t.Errorf("audit lacks %s:\n%s", w, got)
		}
	}
	if m := e.metrics(); !strings.Contains(m, `stowhouse_hosted_uploads_total{repo="pkgs",format="pypi",result="denied"} 1`) {
		t.Errorf("metrics lack denied uploads:\n%s", m)
	}
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// An upload from a token that may not write the repository is refused
// before its body is read, whatever order its parts come in: nothing is
// read, let alone spooled or stored.
func TestHostedUploadRefusedUnread(t *testing.T) {
	e := newHostedEnv(t)
	whl := wheel("acme", "1.0")
	whl.content = bytes.Repeat([]byte("x"), 1<<20)
	for _, parts := range [][]formPart{whl.form(), append([]formPart{whl.contentPart()}, whl.fields()...)} {
		body, ct := encodeForm(t, parts)
		cr := &countingReader{r: body}
		expect(t, "reader upload", e.do(http.MethodPost, repoPkgs, "/legacy/", tokReader, cr, "Content-Type", ct), http.StatusForbidden)
		if cr.n != 0 {
			t.Errorf("a refused upload read %d bytes of its body", cr.n)
		}
	}
}

func TestHostedPolicy(t *testing.T) {
	e := newHostedEnv(t)
	// Every upload is younger than the aged repository's minimum age.
	young := wheel("young", "1.0")
	expect(t, "upload young", e.upload(repoAged, tokWriter, young.form()), http.StatusOK)
	rec := e.get(repoAged, "/simple/young/", tokReader)
	expect(t, "page of a young project", rec, http.StatusForbidden)
	if !strings.Contains(rec.Body.String(), "every version of young is refused") {
		t.Errorf("403 body: %s", rec.Body.String())
	}
	rec = e.get(repoAged, "/files/young/1.0/"+young.file, tokReader)
	expect(t, "young file", rec, http.StatusForbidden)
	if !strings.Contains(rec.Body.String(), "min-age") {
		t.Errorf("403 body: %s", rec.Body.String())
	}

	// A malicious version leaves the page; the others stay.
	evil, good := wheel("evil", "1.0"), wheel("evil", "2.0")
	expect(t, "upload evil", e.upload(repoGuarded, tokWriter, evil.form()), http.StatusOK)
	expect(t, "upload good", e.upload(repoGuarded, tokWriter, good.form()), http.StatusOK)
	page := e.page(repoGuarded, "evil", tokReader)
	if got := page.filenames(); !slices.Equal(got, []string{good.file}) || !slices.Equal(page.Versions, []string{"2.0"}) {
		t.Errorf("guarded page files %v, versions %v", got, page.Versions)
	}
	expect(t, "evil file", e.get(repoGuarded, "/files/evil/1.0/"+evil.file, tokReader), http.StatusForbidden)
	expect(t, "good file", e.get(repoGuarded, "/files/evil/2.0/"+good.file, tokReader), http.StatusOK)

	// Dry-run reports without refusing.
	expect(t, "upload dry", e.upload(repoDry, tokWriter, young.form()), http.StatusOK)
	rec = e.get(repoDry, "/simple/young/", tokReader)
	expect(t, "dry page", rec, http.StatusOK)
	if h := rec.Header().Get(format.PolicyHeader); h != "dry-run would-refuse 1" {
		t.Errorf("dry page %s = %q", format.PolicyHeader, h)
	}
	rec = e.get(repoDry, "/files/young/1.0/"+young.file, tokReader)
	expect(t, "dry file", rec, http.StatusOK)
	if h := rec.Header().Get(format.PolicyHeader); h != "dry-run would-refuse min-age" {
		t.Errorf("dry file %s = %q", format.PolicyHeader, h)
	}
}

func TestHostedRoutes(t *testing.T) {
	e := newHostedEnv(t)
	whl := wheel("tool", "1.0")
	expect(t, "upload to /", func() *httptest.ResponseRecorder {
		body, ct := encodeForm(t, whl.form())
		return e.do(http.MethodPost, repoPkgs, "/", tokWriter, body, "Content-Type", ct)
	}(), http.StatusOK)
	tests := []struct {
		method, path string
		code         int
		allow        string
	}{
		{http.MethodGet, "/", http.StatusMethodNotAllowed, "POST"},
		{http.MethodGet, "/legacy", http.StatusMethodNotAllowed, "POST"},
		{http.MethodPut, "/simple/tool/", http.StatusMethodNotAllowed, "GET, HEAD"},
		{http.MethodPost, "/simple/", http.StatusMethodNotAllowed, "GET, HEAD"},
		{http.MethodPut, "/files/tool/1.0/" + whl.file, http.StatusMethodNotAllowed, "GET, HEAD, DELETE"},
		{http.MethodDelete, "/files/tool/1.0/" + whl.file + ".metadata", http.StatusMethodNotAllowed, "GET, HEAD"},
		{http.MethodDelete, "/simple/tool/", http.StatusMethodNotAllowed, "GET, HEAD"},
		{http.MethodGet, "/nothing", http.StatusNotFound, ""},
		{http.MethodGet, "/files/tool/1.1/" + whl.file, http.StatusNotFound, ""},
		{http.MethodDelete, "/files/../x", http.StatusNotFound, ""},
	}
	for _, tc := range tests {
		rec := e.do(tc.method, repoPkgs, tc.path, tokAdmin, nil)
		expect(t, tc.method+" "+tc.path, rec, tc.code)
		if rec.Header().Get("Allow") != tc.allow {
			t.Errorf("%s %s: Allow %q, want %q", tc.method, tc.path, rec.Header().Get("Allow"), tc.allow)
		}
	}
	for _, p := range []string{"/simple/", "/simple/tool/"} {
		expect(t, "406 "+p, e.get(repoPkgs, p, tokReader, "Accept", "image/png"), http.StatusNotAcceptable)
	}

	// The handler answers 404 outside its mount.
	h, err := NewHosted(config.Repository{Name: "x", Format: config.FormatPyPI, Type: config.TypeHosted, Hosted: &config.Hosted{}},
		format.Deps{Hosted: e.store, Blobs: e.blobs, Policy: mustPolicy(t, "x"), Audit: mustAudit(t)})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/y/simple/", nil))
	expect(t, "outside the mount", rec, http.StatusNotFound)
}

func mustPolicy(t *testing.T, repo string) *policy.Engine {
	t.Helper()
	eng, err := policy.New(policy.Options{Repo: repo, Store: testutil.NewStore()})
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

func mustAudit(t *testing.T) *audit.Recorder {
	t.Helper()
	rec, err := audit.New(audit.Options{Output: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestNewHostedErrors(t *testing.T) {
	repo := config.Repository{Name: "x", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &config.Hosted{}}
	if _, err := NewHosted(repo, format.Deps{}); err == nil || !strings.Contains(err.Error(), "not pypi") {
		t.Errorf("npm repository: %v", err)
	}
	repo.Format = config.FormatPyPI
	if _, err := NewHosted(repo, format.Deps{}); err == nil {
		t.Error("no deps: no error")
	}
}

func TestHostedListPagination(t *testing.T) {
	e := newHostedEnv(t)
	setLimit(t, &listPage, 1)
	for _, d := range []dist{wheel("a", "1.0"), sdist("a", "1.0"), wheel("a", "2.0"), wheel("b", "1.0"), wheel("c", "1.0")} {
		expect(t, "upload "+d.file, e.upload(repoPkgs, tokWriter, d.form()), http.StatusOK)
	}
	if got := e.projects(tokReader); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Errorf("projects = %v", got)
	}
	if got := e.page(repoPkgs, "a", tokReader).filenames(); len(got) != 3 {
		t.Errorf("files of a = %v", got)
	}
	// Deleting one of a version's files pages through the rest.
	expect(t, "DELETE", e.do(http.MethodDelete, repoPkgs, "/files/a/2.0/a-2.0-py3-none-any.whl", tokDeleter, nil), http.StatusNoContent)
	expect(t, "DELETE", e.do(http.MethodDelete, repoPkgs, "/files/a/1.0/a-1.0.tar.gz", tokDeleter, nil), http.StatusNoContent)
	if _, err := e.store.GetHostedVersion(t.Context(), repoPkgs, "a", "1"); err != nil {
		t.Errorf("a 1.0 with a file left: %v", err)
	}
	setLimit(t, &maxListScan, 2)
	if got := e.projects(tokReader); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("projects, scan capped = %v", got)
	}
}

func TestHostedStoreErrors(t *testing.T) {
	e := newHostedEnv(t)
	whl := wheel("tool", "1.0")
	expect(t, "upload", e.upload(repoPkgs, tokWriter, whl.form()), http.StatusOK)
	file := "/files/tool/1.0/" + whl.file
	boom := errors.New("boom")
	for _, tc := range []struct {
		method, path, failFor string
	}{
		{http.MethodGet, "/simple/", "ListHostedNames"},
		{http.MethodGet, "/simple/tool/", "ListHostedFiles"},
		{http.MethodGet, "/simple/tool/", "ListHostedVersions"},
		{http.MethodGet, file, "GetHostedFile"},
		{http.MethodGet, file, "GetHostedVersion"},
		{http.MethodDelete, file, "DeleteHostedFile"},
	} {
		e.store.err, e.store.failFor = boom, tc.failFor
		expect(t, tc.method+" "+tc.path+" with "+tc.failFor+" failing", e.do(tc.method, repoPkgs, tc.path, tokAdmin, nil), http.StatusInternalServerError)
	}
	for _, failFor := range []string{"GetHostedFile", "ListHostedFiles"} {
		e.store.failFor = failFor
		expect(t, "upload with the existence check failing in "+failFor, e.upload(repoPkgs, tokWriter, wheel("new", "1.0").form()), http.StatusInternalServerError)
	}
	e.store.err = nil

	// A file whose blob is gone is a 500, for GET and HEAD.
	f, err := e.store.GetHostedFile(t.Context(), repoPkgs, "tool/1.0/"+whl.file)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.blobs.Delete(t.Context(), f.Digest); err != nil {
		t.Fatal(err)
	}
	expect(t, "GET without blob", e.get(repoPkgs, file, tokReader), http.StatusInternalServerError)
	expect(t, "HEAD without blob", e.do(http.MethodHead, repoPkgs, file, tokReader, nil), http.StatusInternalServerError)
}

// A file whose version row is missing is judged as published when it was
// uploaded.
func TestHostedFileWithoutVersion(t *testing.T) {
	e := newHostedEnv(t)
	whl := wheel("tool", "1.0")
	expect(t, "upload", e.upload(repoPkgs, tokWriter, whl.form()), http.StatusOK)
	if _, err := e.store.Store.DeleteHostedVersion(t.Context(), repoPkgs, "tool", "1"); err != nil {
		t.Fatal(err)
	}
	// The store dropped the version's files with it; put one back alone.
	stored, err := e.blobs.Put(t.Context(), bytes.NewReader(whl.content), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: repoPkgs, Name: "tool", Actor: "t", Time: time.Now(),
		Files: []meta.HostedFile{{Path: "tool/1.0/" + whl.file, Version: "1", Digest: stored.Digest, Size: stored.Size, SHA1: make([]byte, 20), Pin: stored.Pin}}})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "GET", e.get(repoPkgs, "/files/tool/1.0/"+whl.file, tokReader), http.StatusOK)
	// Without a version, deleting the file has no version to drop.
	expect(t, "DELETE", e.do(http.MethodDelete, repoPkgs, "/files/tool/1.0/"+whl.file, tokAdmin, nil), http.StatusNoContent)
}

// readForm hands the content part over with the fields read before it.
func TestReadFormOrder(t *testing.T) {
	whl := wheel("tool", "1.0")
	body, ct := encodeForm(t, whl.form(formPart{name: "requires_dist", value: "a"}, formPart{name: "requires_dist", value: "b"}))
	_, params, _ := strings.Cut(ct, "boundary=")
	form := newUploadForm()
	var content []byte
	err := readForm(multipart.NewReader(body, params), form, func(p io.Reader, filename string) error {
		if form.missing() != "" || filename != whl.file {
			t.Errorf("content %q handed over before the fields", filename)
		}
		var err error
		content, err = io.ReadAll(p)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != string(whl.content) {
		t.Errorf("content = %q", content)
	}
	var md map[string]any
	if err := json.Unmarshal(form.metadata(), &md); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(md["requires_dist"]) != "[a b]" || md["version"] != "1.0" || md["pyversion"] != nil {
		t.Errorf("metadata = %v", md)
	}
	// A content handler's error stops the read.
	body, ct = encodeForm(t, whl.form())
	_, params, _ = strings.Cut(ct, "boundary=")
	boom := errors.New("boom")
	err = readForm(multipart.NewReader(body, params), newUploadForm(), func(io.Reader, string) error { return boom })
	if !errors.Is(err, boom) {
		t.Errorf("content error: %v", err)
	}
}

// formError maps body errors to their answers.
func TestFormError(t *testing.T) {
	var he *hosted.Error
	if err := formError(&http.MaxBytesError{Limit: 5}); !errors.As(err, &he) || he.Status != http.StatusRequestEntityTooLarge {
		t.Errorf("MaxBytesError: %v", err)
	}
	if err := formError(hosted.Invalid("x")); !errors.As(err, &he) || he.Status != http.StatusBadRequest || he.Msg != "x" {
		t.Errorf("Error: %v", err)
	}
	if err := formError(errors.New("eof")); !errors.As(err, &he) || !strings.Contains(he.Msg, "malformed") {
		t.Errorf("other: %v", err)
	}
}

// A part's own headers are what the form reads, whatever their order.
func TestReadFormRawPart(t *testing.T) {
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", `form-data; name="content"; filename="dir/tool-1.0.tar.gz"`)
	w, err := mw.CreatePart(h)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("x"))
	_ = mw.Close()
	var got string
	err = readForm(multipart.NewReader(&b, mw.Boundary()), newUploadForm(), func(_ io.Reader, filename string) error {
		got = filename
		return nil
	})
	if err != nil || got != "tool-1.0.tar.gz" {
		t.Errorf("file name %q, err %v", got, err)
	}
}
