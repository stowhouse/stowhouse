package generic

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // The handler's SHA-1 checksum header is under test.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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

// Tokens of the test configuration, each granted every repository.
const (
	tokWriter    = "stw_generic_writer"    // read, write
	tokReader    = "stw_generic_reader"    // read
	tokDeleter   = "stw_generic_deleter"   // read, delete
	tokWriteOnly = "stw_generic_writeonly" // write
	tokScoped    = "stw_generic_scoped"    // read, write, delete on releases/**
	tokAdmin     = "stw_generic_admin"     // admin
)

// Test repositories, all generic and hosted.
const (
	repoFiles    = "files"    // disable_redeploy (the default)
	repoRedeploy = "redeploy" // allow_redeploy
	repoFrozen   = "frozen"   // read_only
	repoSmall    = "small"    // max_upload_bytes: smallLimit
)

const smallLimit = 16

// failingStore is testutil.Store whose hosted methods fail on demand.
type failingStore struct {
	*testutil.Store
	err error
}

func (s *failingStore) GetHostedFile(ctx context.Context, repo, path string) (meta.HostedFile, error) {
	if s.err != nil {
		return meta.HostedFile{}, s.err
	}
	return s.Store.GetHostedFile(ctx, repo, path)
}

func (s *failingStore) ListHostedFiles(ctx context.Context, f meta.HostedFileFilter) ([]meta.HostedFile, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.Store.ListHostedFiles(ctx, f)
}

func (s *failingStore) DeleteHostedFile(ctx context.Context, repo, path string) (meta.HostedFile, error) {
	if s.err != nil {
		return meta.HostedFile{}, s.err
	}
	return s.Store.DeleteHostedFile(ctx, repo, path)
}

// env is a set of generic hosted repositories behind the authentication
// middleware the server mounts them with.
type env struct {
	t        *testing.T
	cfg      *config.Config
	store    *failingStore
	blobs    blob.Store
	audit    *testutil.SyncBuffer
	registry *metrics.Registry
	authn    *auth.Authenticator
	deps     format.Deps // The last repository's.
	handlers map[string]http.Handler
}

func newEnv(t *testing.T, anonymous bool) *env {
	t.Helper()
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: files, format: generic, type: hosted}
  - {name: redeploy, format: generic, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: frozen, format: generic, type: hosted, hosted: {deployment: read_only}}
  - {name: small, format: generic, type: hosted, hosted: {max_upload_bytes: %d}, policy: [min-age]}
  - {name: quota, format: generic, type: hosted, quota: {max_bytes: 10}}
  - {name: quota-redeploy, format: generic, type: hosted, hosted: {deployment: allow_redeploy}, quota: {max_bytes: 10}}
  - {name: nsquota, format: generic, type: hosted, quota: {namespaces: {releases: 10}}}
  - {name: nsquota-redeploy, format: generic, type: hosted, hosted: {deployment: allow_redeploy}, quota: {max_bytes: 100, namespaces: {releases: 10}}}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 7d}
auth:
  anonymous_read: %t
  tokens:
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %s, repositories: ["*"], scopes: [read, delete]}
    - {name: writeonly, sha256: %s, repositories: ["*"], scopes: [write]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write, delete], paths: ["releases/**"]}
    - {name: admin, sha256: %s, repositories: ["*"], scopes: [admin]}
`, smallLimit, anonymous, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokWriteOnly),
		auth.Hash(tokScoped), auth.Hash(tokAdmin))
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, cfg: cfg, store: &failingStore{Store: testutil.NewStore()}, audit: &testutil.SyncBuffer{},
		registry: metrics.NewRegistry(), handlers: map[string]http.Handler{}}
	if e.blobs, err = blob.NewFS(t.Context(), t.TempDir()); err != nil {
		t.Fatal(err)
	}
	testutil.Pin(e.blobs.(blob.PinnerSetter), e.store)
	m := metrics.New(e.registry)
	rec, err := audit.New(audit.Options{Output: e.audit, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	if e.authn, err = auth.New(auth.Options{Config: cfg}); err != nil {
		t.Fatal(err)
	}
	for _, repo := range cfg.Repositories {
		eng, err := policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), Store: e.store})
		if err != nil {
			t.Fatal(err)
		}
		hf, ok := formats()[repo.Format].(format.HostedFormat)
		if !ok {
			t.Fatal("generic is not a hosted format")
		}
		e.deps = format.Deps{
			Hosted: e.store, Blobs: e.blobs, Policy: eng, Audit: rec, Metrics: m, Auth: e.authn, Usage: e.store,
		}
		h, err := hf.NewHostedHandler(repo, e.deps)
		if err != nil {
			t.Fatal(err)
		}
		e.handlers[repo.Name] = e.authn.WritableMiddleware(repo.Name, h)
	}
	return e
}

func formats() map[string]format.Format {
	return map[string]format.Format{config.FormatGeneric: Format{}}
}

// do sends method to /repository/<repo>/<path> (path escaped as given)
// with token (none if "") and hdr pairs.
func (e *env) do(method, repo, path, token string, body io.Reader, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, format.MountPath(repo)+path, body)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	e.handlers[repo].ServeHTTP(rec, req)
	return rec
}

func (e *env) put(repo, path, token, body string, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do(http.MethodPut, repo, path, token, strings.NewReader(body), hdr...)
}

func (e *env) get(repo, path, token string, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do(http.MethodGet, repo, path, token, nil, hdr...)
}

// want fails unless rec has status code.
func want(t *testing.T, what string, rec *httptest.ResponseRecorder, code int) {
	t.Helper()
	if rec.Code != code {
		t.Fatalf("%s = %d, want %d: %s", what, rec.Code, code, rec.Body.String())
	}
}

// auditActions returns "action path-or-name" for every audit line of
// repo.
func (e *env) auditActions(repo string) []string {
	var out []string
	for _, l := range e.audit.Lines(e.t) {
		if l["repo"] == repo && l["action"] != meta.ActionServe {
			out = append(out, fmt.Sprintf("%v %v", l["action"], l["name"]))
		}
	}
	return out
}

func (e *env) metrics() string {
	var b bytes.Buffer
	e.registry.WriteTo(&b)
	return b.String()
}

func TestPutGetDelete(t *testing.T) {
	e := newEnv(t, false)
	const path, body = "releases/v1/tool.tar.gz", "tool contents"
	sum := sha256.Sum256([]byte(body))
	sha1Sum := sha1.Sum([]byte(body)) //nolint:gosec // Checked header.
	sha512Sum := sha512.Sum512([]byte(body))

	rec := e.put(repoFiles, path, tokWriter, body, "Content-Type", "application/gzip")
	want(t, "PUT new", rec, http.StatusCreated)
	if got := rec.Header().Get("Location"); got != "/repository/files/"+path {
		t.Errorf("Location = %q", got)
	}
	var created entry
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Path != path || created.Name != "tool.tar.gz" || *created.Size != int64(len(body)) || created.SHA256 != hex.EncodeToString(sum[:]) || created.Created != nil {
		t.Errorf("PUT body = %+v", created)
	}

	rec = e.get(repoFiles, path, tokReader)
	want(t, "GET", rec, http.StatusOK)
	h := rec.Header()
	for k, v := range map[string]string{
		"Content-Type":            "application/gzip",
		"Content-Length":          fmt.Sprint(len(body)),
		"ETag":                    `"` + hex.EncodeToString(sum[:]) + `"`,
		"X-Checksum-Sha256":       hex.EncodeToString(sum[:]),
		"X-Checksum-Sha1":         hex.EncodeToString(sha1Sum[:]),
		"X-Checksum-Sha512":       hex.EncodeToString(sha512Sum[:]),
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "sandbox; default-src 'none'",
	} {
		if h.Get(k) != v {
			t.Errorf("GET %s = %q, want %q", k, h.Get(k), v)
		}
	}
	if rec.Body.String() != body {
		t.Errorf("GET body = %q", rec.Body.String())
	}
	if h.Get("Last-Modified") == "" {
		t.Error("no Last-Modified")
	}

	rec = e.do(http.MethodHead, repoFiles, path, tokReader, nil)
	want(t, "HEAD", rec, http.StatusOK)
	if rec.Body.Len() != 0 || rec.Header().Get("Content-Length") != fmt.Sprint(len(body)) {
		t.Errorf("HEAD body %q, length %q", rec.Body.String(), rec.Header().Get("Content-Length"))
	}
	want(t, "GET If-None-Match", e.get(repoFiles, path, tokReader, "If-None-Match", `W/"x", "`+hex.EncodeToString(sum[:])+`"`), http.StatusNotModified)
	want(t, "GET If-None-Match other", e.get(repoFiles, path, tokReader, "If-None-Match", `"other"`), http.StatusOK)

	rec = e.put(repoFiles, path, tokWriter, "other contents")
	want(t, "PUT existing, redeploy disabled", rec, http.StatusConflict)
	if !strings.Contains(rec.Body.String(), "disable_redeploy") {
		t.Errorf("conflict body: %s", rec.Body.String())
	}
	if got := e.get(repoFiles, path, tokReader).Body.String(); got != body {
		t.Errorf("content after a refused redeploy = %q", got)
	}

	want(t, "DELETE with write scope", e.do(http.MethodDelete, repoFiles, path, tokWriter, nil), http.StatusForbidden)
	want(t, "DELETE", e.do(http.MethodDelete, repoFiles, path, tokDeleter, nil), http.StatusNoContent)
	want(t, "GET after delete", e.get(repoFiles, path, tokReader), http.StatusNotFound)
	want(t, "DELETE missing", e.do(http.MethodDelete, repoFiles, path, tokDeleter, nil), http.StatusNotFound)
	want(t, "PUT after delete", e.put(repoFiles, path, tokWriter, "again"), http.StatusCreated)

	// An admin token may do everything.
	want(t, "admin PUT", e.put(repoFiles, "admin.txt", tokAdmin, "x"), http.StatusCreated)
	want(t, "admin DELETE", e.do(http.MethodDelete, repoFiles, "admin.txt", tokAdmin, nil), http.StatusNoContent)

	got := e.auditActions(repoFiles)
	wantEvents := []string{
		"hosted_publish " + path,
		"hosted_refuse " + path,
		"hosted_refuse " + path,
		"hosted_delete " + path,
		"hosted_publish " + path,
		"hosted_publish admin.txt",
		"hosted_delete admin.txt",
	}
	if strings.Join(got, "\n") != strings.Join(wantEvents, "\n") {
		t.Errorf("audit events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(wantEvents, "\n"))
	}
	var publish map[string]any
	for _, l := range e.audit.Lines(t) {
		if l["action"] == meta.ActionHostedPublish {
			publish = l
			break
		}
	}
	if publish["principal"] != "writer" || publish["digest"] != blob.Digest(sum).String() || publish["path"] != path || publish["ecosystem"] != "generic" {
		t.Errorf("publish event = %v", publish)
	}
	if !strings.Contains(e.audit.String(), `"action":"serve"`) {
		t.Error("no serve event for the GET")
	}

	m := e.metrics()
	for _, w := range []string{
		`stowhouse_hosted_uploads_total{repo="files",format="generic",result="created"} 3`,
		`stowhouse_hosted_uploads_total{repo="files",format="generic",result="conflict"} 1`,
		fmt.Sprintf(`stowhouse_hosted_upload_bytes_total{repo="files"} %d`, len(body)+len("again")+1),
		`stowhouse_blob_bytes_served_total{repo="files"}`,
	} {
		if !strings.Contains(m, w) {
			t.Errorf("metrics lack %s\n%s", w, m)
		}
	}
}

func TestRedeploy(t *testing.T) {
	e := newEnv(t, false)
	want(t, "first PUT", e.put(repoRedeploy, "a.txt", tokWriter, "one"), http.StatusCreated)
	rec := e.put(repoRedeploy, "a.txt", tokWriter, "two")
	want(t, "second PUT", rec, http.StatusOK)
	if rec.Header().Get("Location") != "" {
		t.Error("a replacement has a Location")
	}
	if got := e.get(repoRedeploy, "a.txt", tokReader).Body.String(); got != "two" {
		t.Errorf("after redeploy = %q", got)
	}
	if got := e.get(repoRedeploy, "a.txt", tokReader).Header().Get("Content-Type"); got != DefaultContentType {
		t.Errorf("default Content-Type = %q", got)
	}
	if got := strings.Join(e.auditActions(repoRedeploy), ","); got != "hosted_publish a.txt,hosted_overwrite a.txt" {
		t.Errorf("audit = %s", got)
	}
	if m := e.metrics(); !strings.Contains(m, `stowhouse_hosted_uploads_total{repo="redeploy",format="generic",result="replaced"} 1`) {
		t.Errorf("metrics lack the replaced upload:\n%s", m)
	}
}

func TestReadOnly(t *testing.T) {
	e := newEnv(t, false)
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		rec := e.do(method, repoFrozen, "a.txt", tokAdmin, strings.NewReader("x"))
		want(t, method+" read-only", rec, http.StatusMethodNotAllowed)
		if rec.Header().Get("Allow") != "GET, HEAD" || !strings.Contains(rec.Body.String(), "read_only") {
			t.Errorf("%s: Allow %q, body %s", method, rec.Header().Get("Allow"), rec.Body.String())
		}
	}
	want(t, "GET read-only", e.get(repoFrozen, "a.txt", tokReader), http.StatusNotFound)
	if m := e.metrics(); !strings.Contains(m, `stowhouse_hosted_uploads_total{repo="frozen",format="generic",result="read_only"} 1`) {
		t.Errorf("metrics lack the read-only refusal:\n%s", m)
	}
}

// chunked hides its length from the request, so the limit is checked
// while the body streams.
type chunked struct{ io.Reader }

func TestUploadLimit(t *testing.T) {
	e := newEnv(t, false)
	big := strings.Repeat("x", smallLimit+1)
	want(t, "declared too large", e.put(repoSmall, "big", tokWriter, big), http.StatusRequestEntityTooLarge)
	rec := e.do(http.MethodPut, repoSmall, "big", tokWriter, chunked{strings.NewReader(big)})
	want(t, "streamed too large", rec, http.StatusRequestEntityTooLarge)
	if !strings.Contains(rec.Body.String(), fmt.Sprint(smallLimit)) {
		t.Errorf("413 body: %s", rec.Body.String())
	}
	want(t, "at the limit", e.do(http.MethodPut, repoSmall, "fits", tokWriter, chunked{strings.NewReader(big[1:])}), http.StatusCreated)
	want(t, "GET too large", e.get(repoSmall, "big", tokReader), http.StatusNotFound)
	// A rule the repository names (min-age) has nothing to judge: the
	// file is served.
	want(t, "GET under min-age", e.get(repoSmall, "fits", tokReader), http.StatusOK)
	if m := e.metrics(); !strings.Contains(m, `stowhouse_hosted_uploads_total{repo="small",format="generic",result="too_large"} 2`) {
		t.Errorf("metrics lack too_large:\n%s", m)
	}
}

func TestChecksums(t *testing.T) {
	e := newEnv(t, false)
	const body = "checked"
	sum := sha256.Sum256([]byte(body))
	sha1Sum := sha1.Sum([]byte(body)) //nolint:gosec // Checked header.
	sha512Sum := sha512.Sum512([]byte(body))
	other := sha256.Sum256([]byte("other"))
	for _, tc := range []struct {
		name string
		hdr  []string
		code int
	}{
		{"sha256 mismatch", []string{"X-Checksum-Sha256", hex.EncodeToString(other[:])}, http.StatusBadRequest},
		{"sha256 malformed", []string{"X-Checksum-Sha256", "abc"}, http.StatusBadRequest},
		{"sha1 mismatch", []string{"X-Checksum-Sha1", strings.Repeat("00", 20)}, http.StatusBadRequest},
		{"sha1 malformed", []string{"X-Checksum-Sha1", "zz"}, http.StatusBadRequest},
		{"sha512 wrong length", []string{"X-Checksum-Sha512", "00"}, http.StatusBadRequest},
		{"sha512 mismatch", []string{"X-Checksum-Sha512", strings.Repeat("00", 64)}, http.StatusBadRequest},
		{"bad content type", []string{"Content-Type", "not a type;;"}, http.StatusBadRequest},
		{"long content type", []string{"Content-Type", "text/" + strings.Repeat("x", 300)}, http.StatusBadRequest},
		{"all match, upper case", []string{
			"X-Checksum-Sha256", strings.ToUpper(hex.EncodeToString(sum[:])),
			"X-Checksum-Sha1", hex.EncodeToString(sha1Sum[:]),
			"X-Checksum-Sha512", hex.EncodeToString(sha512Sum[:]),
			"Content-Type", "text/plain; charset=utf-8",
		}, http.StatusCreated},
	} {
		want(t, tc.name, e.put(repoFiles, "c.txt", tokWriter, body, tc.hdr...), tc.code)
	}
	if got := e.get(repoFiles, "c.txt", tokReader).Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
		t.Errorf("stored Content-Type = %q", got)
	}
	// Nothing was stored for the refused uploads but the one that matched.
	if ok, _ := e.blobs.Exists(t.Context(), blob.Sum([]byte(body))); !ok {
		t.Error("blob of the accepted upload missing")
	}
	if m := e.metrics(); !strings.Contains(m, `stowhouse_hosted_uploads_total{repo="files",format="generic",result="invalid"} 8`) {
		t.Errorf("metrics lack invalid:\n%s", m)
	}
}

func TestBadRequests(t *testing.T) {
	e := newEnv(t, true)
	for _, tc := range []struct {
		method, path string
		code         int
	}{
		{http.MethodGet, "a//b", http.StatusBadRequest},
		{http.MethodGet, "%2e%2e/x", http.StatusBadRequest},
		{http.MethodGet, "a%2Fb", http.StatusBadRequest},
		{http.MethodGet, "a%20b", http.StatusBadRequest},
		{http.MethodPut, "dir/", http.StatusBadRequest},
		{http.MethodDelete, "dir/", http.StatusBadRequest},
		{http.MethodPost, "a", http.StatusMethodNotAllowed},
	} {
		rec := e.do(tc.method, repoFiles, tc.path, tokAdmin, strings.NewReader("x"))
		want(t, tc.method+" "+tc.path, rec, tc.code)
	}
	// A request outside the mount (the server never routes one here).
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/elsewhere", nil)
	rec := httptest.NewRecorder()
	h, err := New(e.cfg.Repositories[0], format.Deps{Hosted: e.store, Blobs: e.blobs, Policy: &policy.Engine{}, Audit: &audit.Recorder{}})
	if err != nil {
		t.Fatal(err)
	}
	h.ServeHTTP(rec, req)
	want(t, "outside the mount", rec, http.StatusNotFound)
}

func TestAuthorization(t *testing.T) {
	for _, anonymous := range []bool{false, true} {
		t.Run(fmt.Sprintf("anonymous_read=%t", anonymous), func(t *testing.T) {
			e := newEnv(t, anonymous)
			want(t, "seed", e.put(repoFiles, "releases/a.txt", tokWriter, "a"), http.StatusCreated)
			want(t, "anonymous PUT", e.put(repoFiles, "x.txt", "", "x"), http.StatusUnauthorized)
			want(t, "anonymous DELETE", e.do(http.MethodDelete, repoFiles, "releases/a.txt", "", nil), http.StatusUnauthorized)
			anonGet := http.StatusUnauthorized
			if anonymous {
				anonGet = http.StatusOK
			}
			want(t, "anonymous GET", e.get(repoFiles, "releases/a.txt", ""), anonGet)
			want(t, "reader PUT", e.put(repoFiles, "x.txt", tokReader, "x"), http.StatusForbidden)
			want(t, "bad token PUT", e.put(repoFiles, "x.txt", "stw_nope", "x"), http.StatusUnauthorized)
			// Write does not imply read (unless anyone may read).
			wantRead := http.StatusForbidden
			if anonymous {
				wantRead = http.StatusOK
			}
			want(t, "write-only GET", e.get(repoFiles, "releases/a.txt", tokWriteOnly), wantRead)
			want(t, "write-only PUT", e.put(repoFiles, "w.txt", tokWriteOnly, "w"), http.StatusCreated)

			// A path-scoped token writes, reads and deletes only under
			// its pattern.
			want(t, "scoped PUT inside", e.put(repoFiles, "releases/b.txt", tokScoped, "b"), http.StatusCreated)
			want(t, "scoped PUT outside", e.put(repoFiles, "other/b.txt", tokScoped, "b"), http.StatusForbidden)
			want(t, "scoped DELETE outside", e.do(http.MethodDelete, repoFiles, "w.txt", tokScoped, nil), http.StatusForbidden)
			want(t, "scoped GET outside", e.get(repoFiles, "w.txt", tokScoped), wantRead)
			want(t, "scoped DELETE inside", e.do(http.MethodDelete, repoFiles, "releases/b.txt", tokScoped, nil), http.StatusNoContent)

			refusals := 0
			for _, l := range e.audit.Lines(t) {
				if l["action"] == meta.ActionHostedRefuse {
					refusals++
				}
			}
			// Scoped PUT and DELETE outside, and without anonymous read
			// the scoped GET outside. (The reader PUT is refused by the
			// guard before the body is read, as the token may not write
			// here at all, and the write-only GET too, as the token has
			// no read scope to check a path against: both are logged and
			// counted as auth failures, as for a proxy.)
			if want := map[bool]int{false: 3, true: 2}[anonymous]; refusals != want {
				t.Errorf("refusal events = %d, want %d:\n%s", refusals, want, e.audit.String())
			}
			if m := e.metrics(); !strings.Contains(m, `stowhouse_hosted_uploads_total{repo="files",format="generic",result="denied"} 1`) {
				t.Errorf("metrics lack the denied uploads:\n%s", m)
			}
		})
	}
}

// listed decodes a listing and returns its entries' paths.
func listed(t *testing.T, rec *httptest.ResponseRecorder) (paths []string, l listing) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), &l); err != nil {
		t.Fatalf("listing %q: %v", rec.Body.String(), err)
	}
	for _, en := range l.Entries {
		paths = append(paths, en.Path)
	}
	return paths, l
}

func TestListing(t *testing.T) {
	e := newEnv(t, false)
	for _, p := range []string{"a.txt", "releases/v1/x.tgz", "releases/v1/y.tgz", "releases/v2/z.tgz", "releases/notes.md", "other/secret.txt", "z.txt"} {
		want(t, "seed "+p, e.put(repoFiles, p, tokWriter, p), http.StatusCreated)
	}
	for _, tc := range []struct {
		name, path, token string
		code              int
		want              string
	}{
		{"root", "", tokReader, 200, "a.txt other/ releases/ z.txt"},
		{"subdir", "releases/", tokReader, 200, "releases/notes.md releases/v1/ releases/v2/"},
		{"leaf dir", "releases/v1/", tokReader, 200, "releases/v1/x.tgz releases/v1/y.tgz"},
		{"scoped root", "", tokScoped, 200, "releases/"},
		{"scoped subdir", "releases/", tokScoped, 200, "releases/notes.md releases/v1/ releases/v2/"},
		{"scoped elsewhere", "other/", tokScoped, 404, ""},
		{"empty dir", "nothing/", tokReader, 404, ""},
		{"file as dir", "a.txt/", tokReader, 404, ""},
		{"write-only", "", tokWriteOnly, 403, ""},
		{"anonymous", "", "", 401, ""},
	} {
		rec := e.get(repoFiles, tc.path, tc.token)
		want(t, tc.name, rec, tc.code)
		if tc.code != http.StatusOK {
			continue
		}
		paths, l := listed(t, rec)
		if got := strings.Join(paths, " "); got != tc.want {
			t.Errorf("%s: listing = %q, want %q", tc.name, got, tc.want)
		}
		if l.Path != tc.path || l.Truncated {
			t.Errorf("%s: path %q truncated %v", tc.name, l.Path, l.Truncated)
		}
	}
	rec := e.get(repoFiles, "releases/v1/", tokReader)
	_, l := listed(t, rec)
	if en := l.Entries[0]; en.Name != "x.tgz" || en.Size == nil || *en.Size != int64(len("releases/v1/x.tgz")) || en.SHA256 == "" || en.Created == nil || en.Dir {
		t.Errorf("file entry = %+v", en)
	}

	// Small pages: the listing reads on across pages and stops, marked
	// truncated, past the scan limit.
	defer func(p, m int) { listPage, maxListScan = p, m }(listPage, maxListScan)
	listPage = 2
	paths, _ := listed(t, e.get(repoFiles, "", tokReader))
	if got := strings.Join(paths, " "); got != "a.txt other/ releases/ z.txt" {
		t.Errorf("paged listing = %q", got)
	}
	maxListScan = 3
	paths, l = listed(t, e.get(repoFiles, "", tokScoped))
	if !l.Truncated || len(paths) != 1 {
		t.Errorf("truncated listing = %v, %+v", paths, l)
	}
}

func TestStoreFailures(t *testing.T) {
	e := newEnv(t, false)
	want(t, "seed", e.put(repoFiles, "a.txt", tokWriter, "a"), http.StatusCreated)
	want(t, "seed redeploy", e.put(repoRedeploy, "a.txt", tokWriter, "a"), http.StatusCreated)

	// A file whose blob is gone answers 500, GET and HEAD alike.
	if err := e.blobs.Delete(t.Context(), blob.Sum([]byte("a"))); err != nil {
		t.Fatal(err)
	}
	want(t, "GET without blob", e.get(repoFiles, "a.txt", tokReader), http.StatusInternalServerError)
	want(t, "HEAD without blob", e.do(http.MethodHead, repoFiles, "a.txt", tokReader, nil), http.StatusInternalServerError)

	e.store.err = errors.New("database down")
	for _, tc := range []struct{ method, repo, path, token string }{
		{http.MethodGet, repoFiles, "a.txt", tokReader},
		{http.MethodGet, repoFiles, "", tokReader},
		{http.MethodDelete, repoFiles, "a.txt", tokDeleter},
		{http.MethodPut, repoFiles, "b.txt", tokWriter},
	} {
		rec := e.do(tc.method, tc.repo, tc.path, tc.token, strings.NewReader("b"))
		want(t, tc.method+" "+tc.path+" with the store down", rec, http.StatusInternalServerError)
		if strings.Contains(rec.Body.String(), "database down") {
			t.Error("a store error reached the client")
		}
	}
	if m := e.metrics(); !strings.Contains(m, `stowhouse_hosted_uploads_total{repo="files",format="generic",result="error"} 1`) {
		t.Errorf("metrics lack the failed upload:\n%s", m)
	}
}

func TestNew(t *testing.T) {
	e := newEnv(t, false)
	repo := e.cfg.Repositories[0]
	deps := format.Deps{Hosted: e.store, Blobs: e.blobs, Policy: &policy.Engine{}, Audit: &audit.Recorder{}}
	if Format.Name(Format{}) != config.FormatGeneric {
		t.Error("Name")
	}
	if _, err := (Format{}).NewHandler(repo, deps); err == nil {
		t.Error("NewHandler accepted deps without an upstream")
	}
	npm := repo
	npm.Format = config.FormatNPM
	if _, err := New(npm, deps); err == nil {
		t.Error("New accepted an npm repository")
	}
	if _, err := New(repo, format.Deps{}); err == nil {
		t.Error("New accepted empty deps")
	}
	if p := (Path{Name: "a", Dir: true}).String(); p != "a/" {
		t.Errorf("Path.String = %q", p)
	}
}
