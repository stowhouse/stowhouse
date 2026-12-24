package goproxy

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/module"
	modzip "golang.org/x/mod/zip"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// Tokens of the hosted test configuration.
const (
	tokWriter  = "stw_go_writer"  // read, write on every repository
	tokReader  = "stw_go_reader"  // read
	tokDeleter = "stw_go_deleter" // read, delete
	tokScoped  = "stw_go_scoped"  // read, write on example.com/team/*
)

const hostedMod = "example.com/team/Lib"

// hostedEnv is a set of go hosted repositories behind the server's
// authentication middleware: modules (disable_redeploy, the default),
// redeploy (allow_redeploy), frozen (read_only), quota (max_bytes 10),
// young (min-age 7d), trial (min-age 7d in dry-run) and small
// (max_upload_bytes 64).
type hostedEnv struct {
	t     *testing.T
	store *testutil.Store
	audit *testutil.SyncBuffer
	h     map[string]http.Handler
}

func newHostedEnv(t *testing.T) *hostedEnv {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: modules, format: go, type: hosted}
  - {name: redeploy, format: go, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: frozen, format: go, type: hosted, hosted: {deployment: read_only}}
  - {name: quota, format: go, type: hosted, quota: {max_bytes: 10}}
  - {name: young, format: go, type: hosted, policy: [min-age]}
  - {name: trial, format: go, type: hosted, policy: [min-age], dry_run: true}
  - {name: small, format: go, type: hosted, hosted: {max_upload_bytes: 64}}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 7d}
auth:
  tokens:
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %s, repositories: ["*"], scopes: [read, delete]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write], paths: ["example.com/team/*"]}
`, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokScoped))))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	e := &hostedEnv{t: t, store: testutil.NewStore(), audit: &testutil.SyncBuffer{}, h: map[string]http.Handler{}}
	fs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(fs, e.store)
	rec, err := audit.New(audit.Options{Output: e.audit, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	m := metrics.New(metrics.NewRegistry())
	for _, repo := range cfg.Repositories {
		eng, err := policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), Store: e.store, DryRun: cfg.DryRunFor(repo)})
		if err != nil {
			t.Fatal(err)
		}
		h, err := Format{}.NewHostedHandler(repo, format.Deps{Hosted: e.store, Blobs: fs, Policy: eng, Audit: rec,
			Metrics: m, Auth: authn, Usage: e.store, Search: e.store})
		if err != nil {
			t.Fatal(err)
		}
		e.h[repo.Name] = authn.WritableMiddleware(repo.Name, h)
	}
	return e
}

// do sends method for p below repo with token as the go command sends it
// (HTTP Basic from .netrc).
func (e *hostedEnv) do(method, repo, p, token string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, format.MountPath(repo)+strings.TrimPrefix(p, "/"), bytes.NewReader(body))
	if body == nil {
		req.ContentLength = 0
	}
	if token != "" {
		req.SetBasicAuth("token", token)
	}
	rec := httptest.NewRecorder()
	e.h[repo].ServeHTTP(rec, req)
	return rec
}

// moduleZip returns the module zip of mod at ver holding files (name to
// content); a go.mod declaring mod is added unless files has one.
func moduleZip(t *testing.T, mod, ver string, files map[string]string) []byte {
	t.Helper()
	if _, ok := files["go.mod"]; !ok {
		files = mapsWith(files, "go.mod", "module "+mod+"\n\ngo 1.22\n")
	}
	var zf []modzip.File
	for _, name := range slices.Sorted(maps.Keys(files)) {
		zf = append(zf, memFile{name: name, data: []byte(files[name])})
	}
	var b bytes.Buffer
	if err := modzip.Create(&b, module.Version{Path: mod, Version: ver}, zf); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func mapsWith(m map[string]string, k, v string) map[string]string {
	out := map[string]string{k: v}
	for a, b := range m {
		out[a] = b
	}
	return out
}

// zipPath is the request path of mod at ver with ext.
func zipPath(t *testing.T, mod, ver, ext string) string {
	t.Helper()
	em, err := module.EscapePath(mod)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := module.EscapeVersion(ver)
	if err != nil {
		t.Fatal(err)
	}
	return em + "/@v/" + ev + ext
}

// publish PUTs the zip of mod at ver as the writer and checks the status.
func (e *hostedEnv) publish(repo, mod, ver string, want int) *httptest.ResponseRecorder {
	e.t.Helper()
	z := moduleZip(e.t, mod, ver, map[string]string{"lib.go": "package lib // " + ver + "\n"})
	rec := e.do(http.MethodPut, repo, zipPath(e.t, mod, ver, ".zip"), tokWriter, z)
	if rec.Code != want {
		e.t.Fatalf("PUT %s %s@%s = %d, want %d: %s", repo, mod, ver, rec.Code, want, rec.Body.String())
	}
	return rec
}

func (e *hostedEnv) get(repo, p string, want int) string {
	e.t.Helper()
	rec := e.do(http.MethodGet, repo, p, tokReader, nil)
	if rec.Code != want {
		e.t.Fatalf("GET %s %s = %d, want %d: %s", repo, p, rec.Code, want, rec.Body.String())
	}
	return rec.Body.String()
}

func TestHostedPublishAndRead(t *testing.T) {
	e := newHostedEnv(t)
	esc := "example.com/team/!lib"
	for _, v := range []string{"v1.10.0", "v1.9.0", "v1.11.0-rc.1", "v0.0.0-20240903120638-7835f813f4da"} {
		rec := e.publish("modules", hostedMod, v, http.StatusCreated)
		var out map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		z := moduleZip(t, hostedMod, v, map[string]string{"lib.go": "package lib // " + v + "\n"})
		want, err := hashZip(t.Context(), bytes.NewReader(z), int64(len(z)))
		if err != nil {
			t.Fatal(err)
		}
		if out["h1"] != want || !strings.HasPrefix(out["gomod_h1"], "h1:") || out["module"] != hostedMod || out["version"] != v {
			t.Errorf("publish %s answered %v, want h1 %s", v, out, want)
		}
		if loc := rec.Header().Get("Location"); loc != "/repository/modules/"+zipPath(t, hostedMod, v, ".zip") {
			t.Errorf("Location = %q", loc)
		}
	}
	// The list is in semver order and names no pseudo-version.
	if got := e.get("modules", esc+"/@v/list", http.StatusOK); got != "v1.9.0\nv1.10.0\nv1.11.0-rc.1\n" {
		t.Errorf("list = %q", got)
	}
	// @latest prefers a release to a pre-release.
	var latest info
	if err := json.Unmarshal([]byte(e.get("modules", esc+"/@latest", http.StatusOK)), &latest); err != nil {
		t.Fatal(err)
	}
	if latest.Version != "v1.10.0" || latest.Time.IsZero() {
		t.Errorf("latest = %+v", latest)
	}
	var inf info
	if err := json.Unmarshal([]byte(e.get("modules", esc+"/@v/v1.9.0.info", http.StatusOK)), &inf); err != nil {
		t.Fatal(err)
	}
	if inf.Version != "v1.9.0" || inf.Time.IsZero() {
		t.Errorf("info = %+v", inf)
	}
	if got := e.get("modules", esc+"/@v/v1.9.0.mod", http.StatusOK); got != "module "+hostedMod+"\n\ngo 1.22\n" {
		t.Errorf("mod = %q", got)
	}
	z := moduleZip(t, hostedMod, "v1.9.0", map[string]string{"lib.go": "package lib // v1.9.0\n"})
	rec := e.do(http.MethodGet, "modules", esc+"/@v/v1.9.0.zip", tokReader, nil)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), z) || rec.Header().Get("Content-Type") != zipContentType {
		t.Errorf("zip = %d, %d bytes, %q", rec.Code, rec.Body.Len(), rec.Header().Get("Content-Type"))
	}
	// A conditional request for what the client holds sends no bytes.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/modules/"+esc+"/@v/v1.9.0.zip", nil)
	req.SetBasicAuth("token", tokReader)
	req.Header.Set("If-None-Match", rec.Header().Get("ETag"))
	cond := httptest.NewRecorder()
	e.h["modules"].ServeHTTP(cond, req)
	if cond.Code != http.StatusNotModified {
		t.Errorf("conditional zip = %d", cond.Code)
	}
	if rec := e.do(http.MethodHead, "modules", esc+"/@v/v1.9.0.zip", tokReader, nil); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD zip = %d, %d bytes", rec.Code, rec.Body.Len())
	}
	// The pseudo-version is served by name though the list leaves it out.
	e.get("modules", esc+"/@v/v0.0.0-20240903120638-7835f813f4da.info", http.StatusOK)

	for p, want := range map[string]int{
		esc + "/@v/v9.9.9.info":          http.StatusNotFound, // not stored
		esc + "/@v/main.info":            http.StatusNotFound, // a query
		"example.com/other/@v/list":      http.StatusNotFound,
		"example.com/other/@latest":      http.StatusNotFound,
		"sumdb/sum.golang.org/supported": http.StatusNotFound,
		"example.com/team/Lib/@v/list":   http.StatusNotFound, // not case-encoded
		esc + "/@v/v1.9.0.zip/../../x":   http.StatusNotFound,
	} {
		if rec := e.do(http.MethodGet, "modules", p, tokReader, nil); rec.Code != want {
			t.Errorf("GET %s = %d, want %d", p, rec.Code, want)
		}
	}
	if !strings.Contains(e.get("modules", "sumdb/sum.golang.org/supported", http.StatusNotFound), "GONOSUMDB") {
		t.Error("the sumdb 404 does not name GONOSUMDB")
	}
	// The publish is audited and the name claimed.
	if !strings.Contains(e.audit.String(), `"action":"hosted_publish"`) {
		t.Errorf("no publish audit event in %s", e.audit.String())
	}
	if _, err := e.store.GetHostedClaim(t.Context(), "modules", hostedMod); err != nil {
		t.Errorf("claim: %v", err)
	}
}

func TestHostedPublishRefusals(t *testing.T) {
	e := newHostedEnv(t)
	good := moduleZip(t, hostedMod, "v1.0.0", map[string]string{"lib.go": "package lib\n"})
	p := zipPath(t, hostedMod, "v1.0.0", ".zip")
	put := func(repo, path, token string, body []byte) *httptest.ResponseRecorder {
		return e.do(http.MethodPut, repo, path, token, body)
	}
	cases := []struct {
		name        string
		repo, path  string
		token       string
		body        []byte
		want        int
		wantMessage string
	}{
		{"no credentials", "modules", p, "", good, http.StatusUnauthorized, ""},
		{"read-only token", "modules", p, tokReader, good, http.StatusForbidden, ""},
		{"token scoped elsewhere", "modules", zipPath(t, "example.com/other/lib", "v1.0.0", ".zip"), tokScoped,
			moduleZip(t, "example.com/other/lib", "v1.0.0", nil), http.StatusForbidden, ""},
		{"read_only repository", "frozen", p, tokWriter, good, http.StatusMethodNotAllowed, ""},
		{"over the quota", "quota", p, tokWriter, good, http.StatusForbidden, "quota"},
		{"over max_upload_bytes", "small", p, tokWriter, good, http.StatusRequestEntityTooLarge, ""},
		{"not a zip", "modules", p, tokWriter, []byte("not a zip"), http.StatusBadRequest, "not the module zip"},
		{"another version's zip", "modules", p, tokWriter, moduleZip(t, hostedMod, "v1.0.1", nil), http.StatusBadRequest, "not the module zip"},
		{"another module's zip", "modules", p, tokWriter, moduleZip(t, "example.com/team/other", "v1.0.0", nil), http.StatusBadRequest, "not the module zip"},
		{"go.mod of another module", "modules", p, tokWriter,
			moduleZip(t, hostedMod, "v1.0.0", map[string]string{"go.mod": "module example.com/evil\n"}), http.StatusBadRequest, "go.mod declares module"},
		{"a zip with directory entries", "modules", p, tokWriter, zipWithDir(t, hostedMod, "v1.0.0"), http.StatusBadRequest, "directory entry"},
		{"version not valid for the path", "modules", zipPath(t, hostedMod, "v2.0.0", ".zip"), tokWriter, good, http.StatusNotFound, ""},
		{"+incompatible", "modules", zipPath(t, hostedMod, "v2.0.0+incompatible", ".zip"), tokWriter,
			moduleZip(t, hostedMod, "v2.0.0+incompatible", nil), http.StatusBadRequest, "+incompatible"},
		{"not canonical", "modules", "example.com/team/!lib/@v/v1.0.zip", tokWriter, good, http.StatusNotFound, ""},
		{"PUT of a go.mod", "modules", zipPath(t, hostedMod, "v1.0.0", ".mod"), tokWriter, []byte("module x\n"), http.StatusMethodNotAllowed, "module zip"},
		{"PUT of the list", "modules", "example.com/team/!lib/@v/list", tokWriter, nil, http.StatusMethodNotAllowed, ""},
	}
	for _, tc := range cases {
		rec := put(tc.repo, tc.path, tc.token, tc.body)
		if rec.Code != tc.want || !strings.Contains(rec.Body.String(), tc.wantMessage) {
			t.Errorf("%s: PUT = %d %q, want %d containing %q", tc.name, rec.Code, rec.Body.String(), tc.want, tc.wantMessage)
		}
	}
	if rec := e.do(http.MethodPost, "modules", p, tokWriter, good); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD, PUT, DELETE" {
		t.Errorf("POST = %d, Allow %q", rec.Code, rec.Header().Get("Allow"))
	}
	// Nothing was published by any of them.
	if rec := e.do(http.MethodGet, "modules", "example.com/team/!lib/@v/list", tokReader, nil); rec.Code != http.StatusNotFound {
		t.Errorf("list after refused publishes = %d: %s", rec.Code, rec.Body.String())
	}
	// A scoped token publishes inside its paths.
	if rec := put("modules", p, tokScoped, good); rec.Code != http.StatusCreated {
		t.Errorf("scoped publish = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestHostedZipWithoutGoMod(t *testing.T) {
	e := newHostedEnv(t)
	var b bytes.Buffer
	mv := module.Version{Path: "example.com/legacy", Version: "v0.1.0"}
	if err := modzip.Create(&b, mv, []modzip.File{memFile{name: "a.go", data: []byte("package a\n")}}); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(http.MethodPut, "modules", "example.com/legacy/@v/v0.1.0.zip", tokWriter, b.Bytes()); rec.Code != http.StatusCreated {
		t.Fatalf("PUT = %d: %s", rec.Code, rec.Body.String())
	}
	if got := e.get("modules", "example.com/legacy/@v/v0.1.0.mod", http.StatusOK); got != "module example.com/legacy\n" {
		t.Errorf("synthesized go.mod = %q", got)
	}
}

func TestHostedRedeployAndDelete(t *testing.T) {
	e := newHostedEnv(t)
	list := "example.com/team/!lib/@v/list"
	e.publish("modules", hostedMod, "v1.0.0", http.StatusCreated)
	// A version is published once under disable_redeploy.
	rec := e.publish("modules", hostedMod, "v1.0.0", http.StatusConflict)
	if !strings.Contains(rec.Body.String(), "exists") {
		t.Errorf("conflict body = %q", rec.Body.String())
	}
	e.publish("redeploy", hostedMod, "v1.0.0", http.StatusCreated)
	other := moduleZip(t, hostedMod, "v1.0.0", map[string]string{"lib.go": "package lib // again\n"})
	p := zipPath(t, hostedMod, "v1.0.0", ".zip")
	if rec := e.do(http.MethodPut, "redeploy", p, tokWriter, other); rec.Code != http.StatusOK {
		t.Fatalf("redeploy = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := e.do(http.MethodGet, "redeploy", p, tokReader, nil); !bytes.Equal(rec.Body.Bytes(), other) {
		t.Error("the redeployed zip is not served")
	}

	// Deleting needs the delete scope, and removes the whole version.
	if rec := e.do(http.MethodDelete, "modules", p, tokWriter, nil); rec.Code != http.StatusForbidden {
		t.Errorf("DELETE as the writer = %d", rec.Code)
	}
	if rec := e.do(http.MethodDelete, "modules", zipPath(t, hostedMod, "v1.0.0", ".mod"), tokDeleter, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("DELETE of a go.mod = %d", rec.Code)
	}
	if rec := e.do(http.MethodDelete, "frozen", p, tokDeleter, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("DELETE in a read_only repository = %d", rec.Code)
	}
	if rec := e.do(http.MethodDelete, "modules", p, tokDeleter, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := e.do(http.MethodDelete, "modules", p, tokDeleter, nil); rec.Code != http.StatusNotFound {
		t.Errorf("second DELETE = %d", rec.Code)
	}
	for _, q := range []string{p, zipPath(t, hostedMod, "v1.0.0", ".mod"), zipPath(t, hostedMod, "v1.0.0", ".info"), list} {
		if rec := e.do(http.MethodGet, "modules", q, tokReader, nil); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s after the delete = %d", q, rec.Code)
		}
	}
	files, err := e.store.ListHostedFiles(t.Context(), metaFilter("modules"))
	if err != nil || len(files) != 0 {
		t.Errorf("files left after the delete: %v, %v", files, err)
	}
	// The name stays claimed, and the version can be published again.
	e.publish("modules", hostedMod, "v1.0.0", http.StatusCreated)
}

func TestHostedPolicy(t *testing.T) {
	e := newHostedEnv(t)
	esc := "example.com/team/!lib"
	// A publish is not refused for its age: it is as young as can be.
	e.publish("young", hostedMod, "v1.0.0", http.StatusCreated)
	// The list drops what the rules refuse, and @latest has nothing left.
	if got := e.get("young", esc+"/@v/list", http.StatusOK); got != "" {
		t.Errorf("list = %q, want it empty", got)
	}
	e.get("young", esc+"/@latest", http.StatusNotFound)
	for _, ext := range []string{".info", ".mod", ".zip"} {
		body := e.get("young", esc+"/@v/v1.0.0"+ext, http.StatusForbidden)
		if !strings.Contains(body, hostedMod+"@v1.0.0 is refused by stowhouse policy rule min-age") {
			t.Errorf("%s refusal = %q", ext, body)
		}
	}
	if !strings.Contains(e.audit.String(), `"rule":"min-age"`) {
		t.Errorf("no refusal audit event in %s", e.audit.String())
	}
	// In dry-run the same version is served, with the finding reported.
	e.publish("trial", hostedMod, "v1.0.0", http.StatusCreated)
	rec := e.do(http.MethodGet, "trial", esc+"/@v/list", tokReader, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "v1.0.0\n" || rec.Header().Get(format.PolicyHeader) == "" {
		t.Errorf("dry-run list = %d %q, %s %q", rec.Code, rec.Body.String(), format.PolicyHeader, rec.Header().Get(format.PolicyHeader))
	}
	if rec := e.do(http.MethodGet, "trial", esc+"/@v/v1.0.0.zip", tokReader, nil); rec.Code != http.StatusOK || rec.Header().Get(format.PolicyHeader) == "" {
		t.Errorf("dry-run zip = %d, %s %q", rec.Code, format.PolicyHeader, rec.Header().Get(format.PolicyHeader))
	}
}

func TestHostedReadsNeedTheReadScopeOnThePath(t *testing.T) {
	e := newHostedEnv(t)
	e.publish("modules", "example.com/other/lib", "v1.0.0", http.StatusCreated)
	for _, p := range []string{"example.com/other/lib/@v/list", "example.com/other/lib/@latest",
		"example.com/other/lib/@v/v1.0.0.info", "example.com/other/lib/@v/v1.0.0.zip"} {
		if rec := e.do(http.MethodGet, "modules", p, tokScoped, nil); rec.Code != http.StatusForbidden {
			t.Errorf("GET %s with a token scoped elsewhere = %d", p, rec.Code)
		}
		if rec := e.do(http.MethodGet, "modules", p, "", nil); rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without credentials = %d", p, rec.Code)
		}
	}
}

func TestNewHostedRefusesAnotherFormat(t *testing.T) {
	if _, err := NewHosted(config.Repository{Name: "x", Format: config.FormatCargo, Type: config.TypeHosted}, format.Deps{}); err == nil {
		t.Error("NewHosted accepted a cargo repository")
	}
}

// memFile is a modzip.File held in memory.
type memFile struct {
	name string
	data []byte
}

func (f memFile) Path() string                 { return f.name }
func (f memFile) Lstat() (os.FileInfo, error)  { return memInfo{f}, nil }
func (f memFile) Open() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(f.data)), nil }

type memInfo struct{ f memFile }

func (i memInfo) Name() string       { return path.Base(i.f.name) }
func (i memInfo) Size() int64        { return int64(len(i.f.data)) }
func (i memInfo) Mode() os.FileMode  { return 0o644 }
func (i memInfo) ModTime() time.Time { return time.Time{} }
func (i memInfo) IsDir() bool        { return false }
func (i memInfo) Sys() any           { return nil }

func metaFilter(repo string) meta.HostedFileFilter { return meta.HostedFileFilter{Repo: repo} }

// zipWithDir is a module zip as a zip tool writes it, with an entry for
// its directory.
func zipWithDir(t *testing.T, mod, ver string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, name := range []string{"pkg/", "go.mod", "pkg/a.go"} {
		w, err := zw.Create(mod + "@" + ver + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if name == "go.mod" {
			_, _ = w.Write([]byte("module " + mod + "\n"))
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
