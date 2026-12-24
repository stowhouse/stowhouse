package sbom

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const (
	tokenWrite  = "stw_sbom_test_write"  //nolint:gosec // Test token.
	tokenRead   = "stw_sbom_test_read"   //nolint:gosec // Test token.
	tokenScoped = "stw_sbom_test_scoped" //nolint:gosec // Test token.
	tokenPyDemo = "stw_sbom_test_pydemo" //nolint:gosec // Test token.
)

type uploadEnv struct {
	mux      *http.ServeMux
	store    *testutil.Store
	audit    *testutil.SyncBuffer
	log      *bytes.Buffer
	manifest blob.Digest
}

func newUploadEnv(t *testing.T) *uploadEnv {
	t.Helper()
	ctx := t.Context()
	cfg, err := config.Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: npm-int, format: npm, type: hosted}
  - {name: py, format: pypi, type: hosted}
  - {name: img, format: oci, type: hosted}
  - {name: npm, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org/"}}
auth:
  tokens:
    - {name: ci, sha256: ` + auth.Hash(tokenWrite) + `, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: ` + auth.Hash(tokenRead) + `, repositories: ["*"], scopes: [read]}
    - {name: scoped, sha256: ` + auth.Hash(tokenScoped) + `, repositories: ["*"], scopes: [read, write], paths: ["@acme/*"]}
    - {name: py-demo, sha256: ` + auth.Hash(tokenPyDemo) + `, repositories: [py], scopes: [read, write], paths: ["demo"]}
`))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	blobs, err := blob.NewFS(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &uploadEnv{mux: http.NewServeMux(), store: testutil.NewStore(), audit: &testutil.SyncBuffer{}, log: &bytes.Buffer{}}
	testutil.Pin(blobs, e.store)
	rec, err := audit.New(audit.Options{Output: e.audit})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	ing := NewIngester(e.store, blobs, nil)
	now := time.Now()
	for _, p := range []meta.HostedPublish{
		{Repo: "npm-int", Name: "@acme/app", Version: &meta.HostedVersion{Version: "1.0.0"},
			Files: []meta.HostedFile{hostedFile("@acme/app/-/app-1.0.0.tgz", "tarball")}},
		{Repo: "py", Name: "demo", Version: &meta.HostedVersion{Version: "1.0"},
			Files: []meta.HostedFile{hostedFile("demo/1.0/demo-1.0.tar.gz", "sdist"), hostedFile("demo/1.0/demo-1.0-py3-none-any.whl", "wheel")}},
	} {
		p.Actor, p.Time = "ci", now
		pinFiles(t, e.store, p.Files)
		if _, err := e.store.PutHosted(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	e.manifest = putManifest(t, e.store, "img", "acme/app")
	e.mux.Handle(UploadPattern, &Upload{
		Ingester: ing, Content: e.store, Auth: authn, Audit: rec, Log: slog.New(slog.NewTextHandler(e.log, nil)),
		Repository: func(name string) (config.Repository, bool) { return cfg.Repository(name) },
	})
	return e
}

// pinFiles pins each file's digest, as the Put of its upload would.
func pinFiles(t *testing.T, s *testutil.Store, files []meta.HostedFile) {
	t.Helper()
	for i := range files {
		files[i].Pin = testutil.PinBlob(t, s, files[i].Digest)
	}
}

func hostedFile(path, content string) meta.HostedFile {
	return meta.HostedFile{Path: path, Digest: blob.Sum([]byte(content)), Size: int64(len(content)), SHA1: make([]byte, 20)}
}

// putManifest stores an empty-layered image manifest under name in repo
// and returns its digest.
func putManifest(t *testing.T, s *testutil.Store, repo, name string) blob.Digest {
	t.Helper()
	ctx := t.Context()
	cfgBlob := blob.Sum([]byte("{}"))
	if err := s.LinkOCIBlob(ctx, meta.OCIBlobLink{Repo: repo, Name: name, Digest: cfgBlob, CreatedAt: time.Now(), CreatedBy: "ci",
		Pin: testutil.PinBlob(t, s, cfgBlob)}); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"schemaVersion":2}`)
	d := blob.Sum(body)
	if _, err := s.PutOCIManifest(ctx, meta.OCIManifestPut{
		Manifest: meta.OCIManifest{Repo: repo, Name: name, Digest: d, MediaType: "application/vnd.oci.image.manifest.v1+json", Size: int64(len(body))},
		Refs:     []meta.OCIRef{{Digest: cfgBlob, Kind: meta.OCIRefBlob}},
		Actor:    "ci", Time: time.Now(), Pin: testutil.PinBlob(t, s, d),
	}); err != nil {
		t.Fatal(err)
	}
	return d
}

func (e *uploadEnv) put(t *testing.T, path, token, contentType string, body io.Reader) (*httptest.ResponseRecorder, SummaryJSON) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, path, body)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	var s SummaryJSON
	if rec.Code < 300 {
		if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil {
			t.Fatalf("body %s: %v", rec.Body, err)
		}
	}
	return rec, s
}

func TestUpload(t *testing.T) {
	e := newUploadEnv(t)
	doc := readFixture(t, "syft-cyclonedx.json")
	const path = "/api/v1/hosted/npm-int/sboms/%40acme%2Fapp/1.0.0"
	rec, s := e.put(t, path, tokenScoped, MediaTypeCycloneDX+"; version=1.7", bytes.NewReader(doc))
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body)
	}
	if s.Package != "@acme/app" || s.Version != "1.0.0" || s.File != "@acme/app/-/app-1.0.0.tgz" || s.ArtifactDigest != blob.Sum([]byte("tarball")).String() ||
		s.Components != 4 || s.CreatedBy != "scoped" || s.Source != meta.SBOMSourceUpload || s.DocumentDigest != blob.Sum(doc).String() ||
		rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("summary = %+v", s)
	}
	if !strings.Contains(e.audit.String(), meta.ActionSBOMUpload) || !strings.Contains(e.audit.String(), `"principal":"scoped"`) {
		t.Errorf("audit = %s", e.audit.String())
	}
	// Again: 200, the same row, not audited twice.
	rec, again := e.put(t, path, tokenWrite, MediaTypeCycloneDX, bytes.NewReader(doc))
	if rec.Code != http.StatusOK || again.ID != s.ID || strings.Count(e.audit.String(), meta.ActionSBOMUpload) != 1 {
		t.Errorf("repeat = %d %+v", rec.Code, again)
	}

	// A version with two files needs ?file=.
	spdx := readFixture(t, "syft-spdx.json")
	rec, _ = e.put(t, "/api/v1/hosted/py/sboms/demo/1.0", tokenWrite, MediaTypeSPDX, bytes.NewReader(spdx))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "?file=") {
		t.Errorf("ambiguous = %d %s", rec.Code, rec.Body)
	}
	rec, s = e.put(t, "/api/v1/hosted/py/sboms/demo/1.0?file=demo/1.0/demo-1.0-py3-none-any.whl", tokenWrite, MediaTypeSPDX, bytes.NewReader(spdx))
	if rec.Code != http.StatusCreated || s.ArtifactDigest != blob.Sum([]byte("wheel")).String() || s.Format != "spdx" {
		t.Errorf("named file = %d %+v", rec.Code, s)
	}

	// An oci version is a manifest digest the image holds.
	rec, s = e.put(t, "/api/v1/hosted/img/sboms/acme%2Fapp/"+e.manifest.String(), tokenWrite, MediaTypeSPDX, bytes.NewReader(spdx))
	if rec.Code != http.StatusCreated || s.ArtifactDigest != e.manifest.String() || s.File != "" {
		t.Errorf("oci = %d %+v %s", rec.Code, s, rec.Body)
	}
}

func TestUploadRefused(t *testing.T) {
	e := newUploadEnv(t)
	doc := readFixture(t, "syft-cyclonedx.json")
	const path = "/api/v1/hosted/npm-int/sboms/%40acme%2Fapp/1.0.0"
	for name, tt := range map[string]struct {
		path, token, contentType string
		body                     io.Reader
		status                   int
		message                  string
	}{
		"unknown repository":  {"/api/v1/hosted/nope/sboms/a/1", tokenWrite, MediaTypeSPDX, nil, http.StatusNotFound, "no hosted repository"},
		"proxy repository":    {"/api/v1/hosted/npm/sboms/a/1", tokenWrite, MediaTypeSPDX, nil, http.StatusNotFound, "no hosted repository"},
		"anonymous":           {path, "", MediaTypeCycloneDX, bytes.NewReader(doc), http.StatusUnauthorized, ""},
		"read token":          {path, tokenRead, MediaTypeCycloneDX, bytes.NewReader(doc), http.StatusForbidden, ""},
		"path not granted":    {"/api/v1/hosted/py/sboms/demo/1.0", tokenScoped, MediaTypeCycloneDX, bytes.NewReader(doc), http.StatusForbidden, ""},
		"no content type":     {path, tokenWrite, "", bytes.NewReader(doc), http.StatusUnsupportedMediaType, "Content-Type"},
		"json":                {path, tokenWrite, "application/json", bytes.NewReader(doc), http.StatusUnsupportedMediaType, "Content-Type"},
		"bad coordinates":     {"/api/v1/hosted/npm-int/sboms/a%40b/1", tokenWrite, MediaTypeSPDX, nil, http.StatusBadRequest, "'@'"},
		"missing version":     {"/api/v1/hosted/npm-int/sboms/%40acme%2Fapp/9.9.9", tokenWrite, MediaTypeCycloneDX, bytes.NewReader(doc), http.StatusNotFound, "no version"},
		"missing file":        {path + "?file=nope.tgz", tokenWrite, MediaTypeCycloneDX, bytes.NewReader(doc), http.StatusNotFound, "no file"},
		"oci not a digest":    {"/api/v1/hosted/img/sboms/acme%2Fapp/latest", tokenWrite, MediaTypeCycloneDX, bytes.NewReader(doc), http.StatusBadRequest, "manifest digest"},
		"oci missing":         {"/api/v1/hosted/img/sboms/acme%2Fapp/" + blob.Sum([]byte("x")).String(), tokenWrite, MediaTypeCycloneDX, bytes.NewReader(doc), http.StatusNotFound, "no manifest"},
		"invalid document":    {path, tokenWrite, MediaTypeCycloneDX, strings.NewReader(`{"bomFormat":"CycloneDX"}`), http.StatusUnsupportedMediaType, "specVersion"},
		"malformed document":  {path, tokenWrite, MediaTypeCycloneDX, strings.NewReader(`{"bomFormat":`), http.StatusBadRequest, "invalid document"},
		"wrong format":        {path, tokenWrite, MediaTypeSPDX, bytes.NewReader(doc), http.StatusUnsupportedMediaType, "spdxVersion"},
		"too large":           {path, tokenWrite, MediaTypeCycloneDX, io.MultiReader(strings.NewReader(`{"x":"`), io.LimitReader(repeatReader('a'), maxDocumentBytes)), http.StatusRequestEntityTooLarge, "too large"},
		"spdx 3 is not read":  {path, tokenWrite, MediaTypeSPDX, strings.NewReader(`{"spdxVersion":"SPDX-3.0"}`), http.StatusUnsupportedMediaType, "SPDX-3.0"},
		"html stays escaped":  {"/api/v1/hosted/npm-int/sboms/%3Cb%3E/1", tokenWrite, MediaTypeSPDX, nil, http.StatusNotFound, "\\u003cb\\u003e"},
		"nameless components": {path, tokenWrite, MediaTypeCycloneDX, strings.NewReader(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{}]}`), http.StatusBadRequest, "no name"},
	} {
		t.Run(name, func(t *testing.T) {
			body := tt.body
			if body == nil {
				body = strings.NewReader("{}")
			}
			rec, _ := e.put(t, tt.path, tt.token, tt.contentType, body)
			if rec.Code != tt.status || !strings.Contains(rec.Body.String(), tt.message) {
				t.Errorf("= %d %s; want %d containing %q", rec.Code, rec.Body, tt.status, tt.message)
			}
		})
	}
	if l, _ := e.store.ListSBOMsByDigest(t.Context(), blob.Sum([]byte("tarball"))); len(l) != 0 {
		t.Errorf("a refused upload stored %+v", l)
	}
}

// faultContent is the store with its content reads failing.
type faultContent struct{ *testutil.Store }

func (faultContent) ListHostedFiles(context.Context, meta.HostedFileFilter) ([]meta.HostedFile, error) {
	return nil, errors.New("store down")
}

func (faultContent) GetOCIManifest(context.Context, string, string, blob.Digest) (meta.OCIManifest, error) {
	return meta.OCIManifest{}, errors.New("store down")
}

func (faultContent) ListPackageArtifacts(context.Context, string, string, int) ([]meta.Artifact, error) {
	return nil, errors.New("store down")
}

func TestUploadStoreFailure(t *testing.T) {
	e := newUploadEnv(t)
	up := e.mux
	e.mux = http.NewServeMux()
	h, _ := up.Handler(httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/api/v1/hosted/npm-int/sboms/a/1", nil))
	u := h.(*Upload)
	u.Content = faultContent{e.store}
	e.mux.Handle(UploadPattern, u)
	for _, path := range []string{"/api/v1/hosted/npm-int/sboms/%40acme%2Fapp/1.0.0", "/api/v1/hosted/img/sboms/acme%2Fapp/" + e.manifest.String()} {
		rec, _ := e.put(t, path, tokenWrite, MediaTypeCycloneDX, bytes.NewReader(readFixture(t, "syft-cyclonedx.json")))
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "store down") || !strings.Contains(e.log.String(), "store down") {
			t.Errorf("%s = %d %s; log %s", path, rec.Code, rec.Body, e.log)
		}
	}
	// Without a logger the failure is still a 500.
	u.Log = nil
	rec, _ := e.put(t, "/api/v1/hosted/npm-int/sboms/%40acme%2Fapp/1.0.0", tokenWrite, MediaTypeCycloneDX, bytes.NewReader(readFixture(t, "syft-cyclonedx.json")))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("no logger = %d", rec.Code)
	}
}

// uploadHandler returns the env's *Upload, to adjust it.
func (e *uploadEnv) uploadHandler(t *testing.T) *Upload {
	t.Helper()
	h, _ := e.mux.Handler(httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/api/v1/hosted/npm-int/sboms/a/1", nil))
	return h.(*Upload)
}

// A PyPI name is authorized and looked up in its PEP 503 form, as a
// publish is: a token scoped to "demo" may upload for "Demo", and the
// SBOM is recorded under "demo".
func TestUploadNormalizesName(t *testing.T) {
	e := newUploadEnv(t)
	spdx := readFixture(t, "syft-spdx.json")
	rec, s := e.put(t, "/api/v1/hosted/py/sboms/DEMO/1.0?file=demo/1.0/demo-1.0.tar.gz", tokenPyDemo, MediaTypeSPDX, bytes.NewReader(spdx))
	if rec.Code != http.StatusCreated || s.Package != "demo" || s.ArtifactDigest != blob.Sum([]byte("sdist")).String() {
		t.Errorf("non-normalized name = %d %+v %s", rec.Code, s, rec.Body)
	}
	if rec, _ := e.put(t, "/api/v1/hosted/py/sboms/other/1.0", tokenPyDemo, MediaTypeSPDX, bytes.NewReader(spdx)); rec.Code != http.StatusForbidden {
		t.Errorf("name outside the token's paths = %d", rec.Code)
	}
}

// Beyond MaxInFlight uploads in progress, one more is refused with 503
// and Retry-After, before its body is read; a freed slot takes the next.
func TestUploadInFlightBound(t *testing.T) {
	e := newUploadEnv(t)
	u := e.uploadHandler(t)
	u.MaxInFlight = 1
	release, ok := u.acquire()
	if !ok {
		t.Fatal("no first slot")
	}
	const path = "/api/v1/hosted/npm-int/sboms/%40acme%2Fapp/1.0.0"
	doc := readFixture(t, "syft-cyclonedx.json")
	rec, _ := e.put(t, path, tokenWrite, MediaTypeCycloneDX, bytes.NewReader(doc))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" {
		t.Errorf("over the bound = %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	release()
	if rec, _ := e.put(t, path, tokenWrite, MediaTypeCycloneDX, bytes.NewReader(doc)); rec.Code != http.StatusCreated {
		t.Errorf("after release = %d %s", rec.Code, rec.Body)
	}
	if _, ok := u.acquire(); !ok {
		t.Error("the upload did not give its slot back")
	}
}

func TestArtifactsAndHeld(t *testing.T) {
	ctx := t.Context()
	s := testutil.NewStore()
	proxy := config.Repository{Name: "npm", Format: config.FormatNPM, Type: config.TypeProxy}
	c := subject(t, "npm:lp@1.0.0").Coordinates
	if err := s.PutArtifact(ctx, meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "npm", Coordinates: c, Filename: "lp-1.0.0.tgz"},
		Digest: blob.Sum([]byte("lp")), Size: 2, Pin: testutil.PinBlob(t, s, blob.Sum([]byte("lp")))}); err != nil {
		t.Fatal(err)
	}
	arts, err := Artifacts(ctx, s, proxy, "lp")
	if err != nil || len(arts["1.0.0"]) != 1 || arts["1.0.0"][0].Path != "lp-1.0.0.tgz" {
		t.Fatalf("Artifacts(proxy) = %+v, %v", arts, err)
	}
	rows := []meta.SBOM{
		{ID: 1, Coordinates: c, ArtifactDigest: blob.Sum([]byte("lp"))},
		{ID: 2, Coordinates: c, ArtifactDigest: blob.Sum([]byte("other"))},
		{ID: 3, Coordinates: subject(t, "npm:lp@2.0.0").Coordinates, ArtifactDigest: blob.Sum([]byte("lp"))},
	}
	if held, err := Held(ctx, s, proxy, arts, rows); err != nil || len(held) != 1 || held[0].ID != 1 || held[0].Path != "lp-1.0.0.tgz" {
		t.Errorf("Held(proxy) = %+v, %v", held, err)
	}

	// Two oci repositories: only b holds the image, so only b shows the
	// SBOM of its manifest, though the digest and coordinates are the same.
	a := config.Repository{Name: "a", Format: config.FormatOCI, Type: config.TypeHosted}
	b := config.Repository{Name: "b", Format: config.FormatOCI, Type: config.TypeHosted}
	if arts, err := Artifacts(ctx, s, a, "acme/app"); err != nil || len(arts) != 0 {
		t.Errorf("Artifacts(oci) = %+v, %v", arts, err)
	}
	d := putManifest(t, s, "b", "acme/app")
	ociRows := []meta.SBOM{
		{ID: 4, Coordinates: subject(t, "oci:acme/app@"+d.String()).Coordinates, ArtifactDigest: d},
		{ID: 5, Coordinates: subject(t, "oci:acme/app@"+d.String()).Coordinates, ArtifactDigest: blob.Sum([]byte("platform"))},
	}
	if held, err := Held(ctx, s, b, nil, ociRows); err != nil || len(held) != 1 || held[0].ID != 4 {
		t.Errorf("Held(oci, holder) = %+v, %v", held, err)
	}
	if held, err := Held(ctx, s, a, nil, ociRows); err != nil || len(held) != 0 {
		t.Errorf("Held(oci, other repository) = %+v, %v; want none", held, err)
	}
	if _, err := Held(ctx, faultContent{s}, b, nil, ociRows); err == nil {
		t.Error("Held(oci) with a failing store: no error")
	}

	group := config.Repository{Name: "all", Format: config.FormatNPM, Type: config.TypeGroup}
	if _, err := Artifacts(ctx, s, group, "lp"); !errors.Is(err, ErrNoContent) {
		t.Errorf("Artifacts(group): err = %v", err)
	}
	if _, err := Artifacts(ctx, faultContent{s}, proxy, "lp"); err == nil {
		t.Error("Artifacts with a failing store: no error")
	}

	// A hosted package with more files than a page.
	files := make([]meta.HostedFile, meta.DefaultArtifactLimit+1)
	for i := range files {
		files[i] = hostedFile("big/-/big-1.0.0-"+string(rune('a'+i%26))+strings.Repeat("x", i/26)+".tgz", string(rune(i)))
	}
	pinFiles(t, s, files)
	if _, err := s.PutHosted(ctx, meta.HostedPublish{Repo: "h", Name: "big", Version: &meta.HostedVersion{Version: "1.0.0"}, Files: files,
		Actor: "ci", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	readme := []meta.HostedFile{hostedFile("big/README", "r")}
	pinFiles(t, s, readme)
	if _, err := s.PutHosted(ctx, meta.HostedPublish{Repo: "h", Name: "big", Files: readme,
		Actor: "ci", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	hosted := config.Repository{Name: "h", Format: config.FormatNPM, Type: config.TypeHosted}
	if arts, err := Artifacts(ctx, s, hosted, "big"); err != nil || len(arts) != 1 || len(arts["1.0.0"]) != len(files) {
		t.Errorf("Artifacts(hosted, paged) = %d versions, %d files, %v", len(arts), len(arts["1.0.0"]), err)
	}
}

// collectingSBOMs refuses every SBOM as the blob guard does while garbage
// collection deletes the document's blob.
type collectingSBOMs struct{ meta.SBOMs }

func (collectingSBOMs) PutSBOM(context.Context, meta.SBOM, []meta.SBOMComponent) (meta.SBOM, bool, error) {
	return meta.SBOM{}, false, fmt.Errorf("sbom: %w: being deleted", meta.ErrBlobUnpinned)
}

// An upload GC refuses is a 503 with Retry-After, which the client
// retries; it is not a 500.
func TestUploadDuringGC(t *testing.T) {
	e := newUploadEnv(t)
	u := e.uploadHandler(t)
	blobs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	u.Ingester = NewIngester(collectingSBOMs{e.store}, blobs, nil)
	rec, _ := e.put(t, "/api/v1/hosted/npm-int/sboms/%40acme%2Fapp/1.0.0", tokenWrite, MediaTypeCycloneDX,
		bytes.NewReader(readFixture(t, "syft-cyclonedx.json")))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != format.RetryAfterUnpinned {
		t.Fatalf("upload during GC = %d, Retry-After %q: %s", rec.Code, rec.Header().Get("Retry-After"), rec.Body)
	}
}

// TestHeldOCIProxy lists an SBOM under an oci proxy that cached the
// manifest it describes, read by the manifest's own key, and not under a
// proxy that cached only a blob of that digest or another image's
// manifest.
func TestHeldOCIProxy(t *testing.T) {
	ctx := t.Context()
	s := testutil.NewStore()
	proxy := config.Repository{Name: "hub", Format: config.FormatOCI, Type: config.TypeProxy}
	d, blobOnly := blob.Sum([]byte("manifest")), blob.Sum([]byte("layer"))
	c := subject(t, "oci:library/app@"+d.String()).Coordinates
	layer := subject(t, "oci:library/app@"+blobOnly.String()).Coordinates
	for _, a := range []meta.Artifact{
		{ArtifactKey: meta.ArtifactKey{Repo: "hub", Coordinates: c, Filename: meta.OCICachedManifestFilename}, Digest: d},
		{ArtifactKey: meta.ArtifactKey{Repo: "hub", Coordinates: layer, Filename: "blob"}, Digest: blobOnly},
	} {
		a.Size, a.Pin = 1, testutil.PinBlob(t, s, a.Digest)
		if err := s.PutArtifact(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	arts, err := Artifacts(ctx, s, proxy, "library/app")
	if err != nil {
		t.Fatal(err)
	}
	other := c
	other.Name = "library/other"
	rows := []meta.SBOM{
		{ID: 1, Coordinates: c, ArtifactDigest: d},
		{ID: 2, Coordinates: layer, ArtifactDigest: blobOnly},
		{ID: 3, Coordinates: other, ArtifactDigest: d},
	}
	if held, err := Held(ctx, s, proxy, arts, rows); err != nil || len(held) != 1 || held[0].ID != 1 || held[0].Path != "" {
		t.Errorf("Held(oci proxy) = %+v, %v", held, err)
	}
	elsewhere := proxy
	elsewhere.Name = "quay"
	if held, err := Held(ctx, s, elsewhere, arts, rows); err != nil || len(held) != 0 {
		t.Errorf("Held(another proxy) = %+v, %v", held, err)
	}
}
