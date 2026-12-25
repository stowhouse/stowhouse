package pypi

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// Tokens of the group test configuration.
const (
	tokGroupReader = "stw_pypi_group_reader" // read on the groups only
	tokGroupWriter = "stw_pypi_group_writer" //nolint:gosec // Test token: read, write on "all" only.
	tokPublisher   = "stw_pypi_publisher"    // read, write, delete on "all" and "internal"
	tokGroupScoped = "stw_pypi_group_scoped" // read on "all", paths acme-*
)

// groupEnv is PyPI group "all" over hosted "internal" (osv-malicious,
// writable), hosted "internal2" and the fixture proxy "pypi-proxy", and
// group "ro" over the proxy alone.
type groupEnv struct {
	t       *testing.T
	proxy   *env
	store   *failingHosted
	members groupMembers
	reg     *metrics.Registry
	h       map[string]http.Handler
}

type groupMembers map[string]format.Member

func (m groupMembers) Member(name string) (format.Member, bool) {
	r, ok := m[name]
	return r, ok
}

func newGroupEnv(t *testing.T) *groupEnv {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: internal, format: pypi, type: hosted, policy: [osv]}
  - {name: internal2, format: pypi, type: hosted}
  - {name: pypi-proxy, format: pypi, type: proxy, upstream: {url: "https://pypi.example"}}
  - {name: all, format: pypi, type: group, group: {members: [internal, internal2, pypi-proxy], writable_member: internal}}
  - {name: ro, format: pypi, type: group, group: {members: [pypi-proxy]}}
  - {name: excl, format: pypi, type: group, group: {members: [internal, pypi-proxy], exclusive: [six, "acme-*"]}}
policy:
  rules:
    - {name: osv, type: osv-malicious}
auth:
  tokens:
    - {name: reader, sha256: ` + auth.Hash(tokGroupReader) + `, repositories: [all, ro, excl], scopes: [read]}
    - {name: groupwriter, sha256: ` + auth.Hash(tokGroupWriter) + `, repositories: [all], scopes: [read, write]}
    - {name: publisher, sha256: ` + auth.Hash(tokPublisher) + `, repositories: [all, internal], scopes: [read, write, delete]}
    - {name: scoped, sha256: ` + auth.Hash(tokGroupScoped) + `, repositories: [all], scopes: [read], paths: ["acme-*"]}
    - {name: admin, sha256: ` + auth.Hash(tokAdmin) + `, repositories: ["*"], scopes: [admin]}
`))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	e := &groupEnv{t: t, proxy: newEnv(t, envOptions{}), store: &failingHosted{Store: testutil.NewStore()},
		members: groupMembers{}, reg: metrics.NewRegistry(), h: map[string]http.Handler{}}
	err = e.store.ReplaceMalicious(t.Context(), "PyPI", []meta.MaliciousRecord{malVersions("evil", "MAL-0001", "1.0")}, meta.FeedState{
		Ecosystem: "PyPI", ETag: `"feed-1"`, LastSuccess: time.Now(), LastAttempt: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	blobs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, e.store)
	rec, err := audit.New(audit.Options{Output: io.Discard, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	_, root := testSigstore(t)
	recorder := &provenance.Recorder{Store: e.store, Blobs: blobs, Roots: root}
	for _, repo := range cfg.Repositories {
		switch repo.Type {
		case config.TypeHosted:
			eng, err := policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), Store: e.store})
			if err != nil {
				t.Fatal(err)
			}
			h, err := NewHosted(repo, format.Deps{Hosted: e.store, Blobs: blobs, Policy: eng, Audit: rec, Auth: authn, Provenance: recorder})
			if err != nil {
				t.Fatal(err)
			}
			e.members[repo.Name] = format.Member{Name: repo.Name, Type: repo.Type, Format: repo.Format, Handler: authn.WritableMiddleware(repo.Name, h)}
		case config.TypeProxy:
			e.members[repo.Name] = format.Member{Name: repo.Name, Type: repo.Type, Format: repo.Format, Handler: authn.Middleware(repo.Name, e.proxy.handler)}
		}
	}
	m := metrics.New(e.reg)
	for _, repo := range cfg.Repositories {
		if repo.Type != config.TypeGroup {
			continue
		}
		h, err := Format{}.NewGroupHandler(repo, format.Deps{Members: e.members, Auth: authn, Metrics: m})
		if err != nil {
			t.Fatal(err)
		}
		e.h[repo.Name] = authn.GroupMiddleware(repo.Name, h)
	}
	for name, m := range e.members {
		e.h[name] = m.Handler
	}
	return e
}

func (e *groupEnv) do(method, repo, path, token string, body io.Reader, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, "/repository/"+repo+path, body)
	if token != "" {
		req.SetBasicAuth("__token__", token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	e.h[repo].ServeHTTP(rec, req)
	e.proxy.inflight.Wait()
	return rec
}

func (e *groupEnv) upload(repo, token string, d dist) *httptest.ResponseRecorder {
	e.t.Helper()
	body, ct := encodeForm(e.t, d.form())
	return e.do(http.MethodPost, repo, "/legacy/", token, body, "Content-Type", ct)
}

func (e *groupEnv) page(repo, project string) pageDoc {
	e.t.Helper()
	rec := e.do(http.MethodGet, repo, "/simple/"+project+"/", tokGroupReader, nil, "Accept", mediaJSON)
	expect(e.t, "GET page "+project+" of "+repo, rec, http.StatusOK)
	return decodePage(e.t, rec.Body.Bytes())
}

func (e *groupEnv) metrics() string {
	var b bytes.Buffer
	e.reg.WriteTo(&b)
	return b.String()
}

// TestGroupPages merges two hosted members' files of a project, an earlier
// member's file winning, and serves every file from the group's URLs.
func TestGroupPages(t *testing.T) {
	e := newGroupEnv(t)
	first := wheel("acme-tool", "1.0")
	second := wheel("acme-tool", "1.0")
	second.content = []byte("a different build")
	expect(t, "upload to internal", e.upload("internal", tokAdmin, first), http.StatusOK)
	expect(t, "upload to internal2", e.upload("internal2", tokAdmin, second), http.StatusOK)
	expect(t, "upload 2.0 to internal2", e.upload("internal2", tokAdmin, sdist("acme-tool", "2.0")), http.StatusOK)

	p := e.page("all", "acme-tool")
	if got := p.filenames(); !slices.Equal(got, []string{first.file, "acme_tool-2.0.tar.gz"}) {
		t.Errorf("files %v", got)
	}
	if !slices.Equal(p.Versions, []string{"1.0", "2.0"}) {
		t.Errorf("versions %v", p.Versions)
	}
	for _, f := range p.Files {
		if u, _ := f["url"].(string); !strings.HasPrefix(u, "http://example.com/repository/all/files/acme-tool/") {
			t.Errorf("file URL %s", u)
		}
		hashes, _ := f["hashes"].(map[string]any)
		if f["filename"] == first.file && hashes["sha256"] != first.sha256() {
			t.Errorf("the later member's %s won", first.file)
		}
	}
	rec := e.do(http.MethodGet, "all", "/files/acme-tool/1.0/"+first.file, tokGroupReader, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != string(first.content) {
		t.Errorf("file = %d %q", rec.Code, rec.Body.String())
	}
	// HTML, ETag, HEAD and the redirect to the canonical page.
	rec = e.do(http.MethodGet, "all", "/simple/acme-tool/", tokGroupReader, nil, "Accept", mediaHTML)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `href="http://example.com/repository/all/files/acme-tool/1.0/`+first.file+"#sha256="+first.sha256()) {
		t.Errorf("HTML page = %d %s", rec.Code, rec.Body.String())
	}
	etag := rec.Header().Get("ETag")
	if rec = e.do(http.MethodGet, "all", "/simple/acme-tool/", tokGroupReader, nil, "Accept", mediaHTML, "If-None-Match", etag); rec.Code != http.StatusNotModified {
		t.Errorf("If-None-Match = %d", rec.Code)
	}
	if rec = e.do(http.MethodHead, "all", "/simple/acme-tool/", tokGroupReader, nil, "Accept", mediaJSON); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD = %d", rec.Code)
	}
	if rec = e.do(http.MethodGet, "all", "/simple/Acme_Tool", tokGroupReader, nil); rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "http://example.com/repository/all/simple/acme-tool/" {
		t.Errorf("redirect = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec = e.do(http.MethodGet, "all", "/simple/acme-tool/", tokGroupReader, nil, "Accept", "image/png"); rec.Code != http.StatusNotAcceptable {
		t.Errorf("unacceptable = %d", rec.Code)
	}
	// The project list is the union of the hosted members' lists.
	expect(t, "upload other", e.upload("internal2", tokAdmin, wheel("other", "1.0")), http.StatusOK)
	rec = e.do(http.MethodGet, "all", "/simple/", tokGroupReader, nil, "Accept", mediaJSON)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"projects":[{"name":"acme-tool"},{"name":"other"}]`) {
		t.Errorf("project list = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, "all", "/simple/", tokGroupScoped, nil, "Accept", mediaHTML)
	if !strings.Contains(rec.Body.String(), "acme-tool") || strings.Contains(rec.Body.String(), "other") {
		t.Errorf("scoped project list: %s", rec.Body.String())
	}
	if rec = e.do(http.MethodGet, "ro", "/simple/", tokGroupReader, nil, "Accept", mediaJSON); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"projects":[]`) {
		t.Errorf("proxy-only project list = %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(e.metrics(), `stowhouse_group_member_requests_total{group="all",member="internal2",result="hit"}`) {
		t.Error("member hits not counted")
	}
}

// TestGroupDependencyConfusion uploads an internal project whose name a
// public project also has, at a higher version: the group never lists or
// serves the public files, and never asks the public index.
func TestGroupDependencyConfusion(t *testing.T) {
	e := newGroupEnv(t)
	expect(t, "upload internal six", e.upload("internal", tokAdmin, wheel("six", "0.1")), http.StatusOK)
	p := e.page("all", "six")
	if got := p.filenames(); !slices.Equal(got, []string{"six-0.1-py3-none-any.whl"}) || !slices.Equal(p.Versions, []string{"0.1"}) {
		t.Errorf("group page of an internal name: files %v versions %v", got, p.Versions)
	}
	if rec := e.do(http.MethodGet, "all", "/files/six/1.17.0/six-1.17.0-py2.py3-none-any.whl", tokGroupReader, nil); rec.Code != http.StatusNotFound {
		t.Errorf("public file of an internal name = %d, want 404", rec.Code)
	}
	if got := e.proxy.idx.requested(); len(got) != 0 {
		t.Errorf("the public index was asked %v", got)
	}
	// Without the internal project the public one is served.
	if p := e.page("all", "iniconfig"); !slices.Contains(p.filenames(), "iniconfig-2.0.0-py3-none-any.whl") {
		t.Errorf("public project: %v", p.filenames())
	}
	rec := e.do(http.MethodGet, "all", "/files/iniconfig/2.0.0/iniconfig-2.0.0-py3-none-any.whl", tokGroupReader, nil)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), readFixture(t, "files/iniconfig-2.0.0-py3-none-any.whl")) {
		t.Errorf("public file = %d, %d bytes", rec.Code, rec.Body.Len())
	}
	if p := e.page("ro", "six"); !slices.Contains(p.filenames(), "six-1.17.0-py2.py3-none-any.whl") {
		t.Error("proxy-only group lacks the public files")
	}
}

// TestGroupRefusalAndFailures: a refusal is final, a failing hosted member
// stops the proxies, a missing project is 404.
func TestGroupRefusalAndFailures(t *testing.T) {
	e := newGroupEnv(t)
	expect(t, "upload evil", e.upload("internal", tokAdmin, wheel("evil", "1.0")), http.StatusOK)
	expect(t, "upload evil to internal2", e.upload("internal2", tokAdmin, wheel("evil", "1.0")), http.StatusOK)
	if rec := e.do(http.MethodGet, "all", "/simple/evil/", tokGroupReader, nil); rec.Code != http.StatusForbidden {
		t.Errorf("refused project = %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.do(http.MethodGet, "all", "/files/evil/1.0/evil-1.0-py3-none-any.whl", tokGroupReader, nil); rec.Code != http.StatusForbidden {
		t.Errorf("refused file = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "all", "/simple/nothing-here/", tokGroupReader, nil); rec.Code != http.StatusNotFound {
		t.Errorf("missing project = %d", rec.Code)
	}
	asked := len(e.proxy.idx.requested())
	e.store.err = errors.New("database down")
	for _, p := range []string{"/simple/six/", "/simple/", "/files/six/1.17.0/six-1.17.0-py2.py3-none-any.whl"} {
		if rec := e.do(http.MethodGet, "all", p, tokGroupReader, nil); rec.Code != http.StatusInternalServerError {
			t.Errorf("%s with the hosted store down = %d", p, rec.Code)
		}
	}
	if got := e.proxy.idx.requested(); len(got) != asked {
		t.Errorf("the public index was asked while the hosted store was down: %v", got[asked:])
	}
	e.store.err = nil
	e.proxy.idx.setStatus(http.StatusInternalServerError)
	if rec := e.do(http.MethodGet, "all", "/simple/six/", tokGroupReader, nil); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("public project with the index down = %d", rec.Code)
	}
}

// TestGroupUploads routes uploads and deletes to the writable member,
// authorized against it.
func TestGroupUploads(t *testing.T) {
	e := newGroupEnv(t)
	d := wheel("acme-lib", "1.0")
	if rec := e.upload("all", tokGroupWriter, d); rec.Code != http.StatusForbidden {
		t.Errorf("upload with write on the group only = %d, want 403", rec.Code)
	}
	expect(t, "upload through the group", e.upload("all", tokPublisher, d), http.StatusOK)
	if rec := e.do(http.MethodGet, "internal", "/files/acme-lib/1.0/"+d.file, tokAdmin, nil); rec.Code != http.StatusOK {
		t.Errorf("the writable member lacks the upload: %d", rec.Code)
	}
	body, ct := encodeForm(t, d.form())
	if rec := e.do(http.MethodPost, "all", "/", tokPublisher, body, "Content-Type", ct); rec.Code != http.StatusConflict {
		t.Errorf("second upload to / = %d, want 409", rec.Code)
	}
	if rec := e.upload("ro", tokAdmin, d); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("upload to a group without a writable member = %d", rec.Code)
	}
	// A yank through the group goes to the writable member, authorized
	// against it, and shows on the group's page.
	if rec := e.do(http.MethodPost, "all", "/yank/acme-lib/1.0", tokGroupWriter, nil); rec.Code != http.StatusForbidden {
		t.Errorf("yank with rights on the group only = %d, want 403", rec.Code)
	}
	if rec := e.do(http.MethodPost, "all", "/yank/acme-lib/1.0?reason=broken", tokPublisher, nil); rec.Code != http.StatusOK {
		t.Errorf("yank through the group = %d %s", rec.Code, rec.Body.String())
	}
	if p := e.page("all", "acme-lib"); len(p.Files) != 1 || p.Files[0]["yanked"] != "broken" {
		t.Errorf("group page after the yank = %v", p.Files)
	}
	if rec := e.do(http.MethodDelete, "all", "/yank/acme-lib/1.0", tokPublisher, nil); rec.Code != http.StatusOK {
		t.Errorf("unyank through the group = %d %s", rec.Code, rec.Body.String())
	}
	if p := e.page("all", "acme-lib"); len(p.Files) != 1 || p.Files[0]["yanked"] != false {
		t.Errorf("group page after the unyank = %v", p.Files)
	}
	if rec := e.do(http.MethodDelete, "all", "/files/acme-lib/1.0/"+d.file, tokPublisher, nil); rec.Code != http.StatusNoContent {
		t.Errorf("delete through the group = %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.do(http.MethodGet, "all", "/legacy/", tokPublisher, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /legacy/ = %d", rec.Code)
	}
}

// TestGroupReadScope: the group's path patterns apply to every member's
// content; the reader needs no grant on the members.
func TestGroupReadScope(t *testing.T) {
	e := newGroupEnv(t)
	expect(t, "upload", e.upload("internal", tokAdmin, wheel("acme-a", "1.0")), http.StatusOK)
	for _, tc := range []struct {
		path, token string
		code        int
	}{
		{"/simple/acme-a/", tokGroupScoped, http.StatusOK},
		{"/files/acme-a/1.0/acme_a-1.0-py3-none-any.whl", tokGroupScoped, http.StatusOK},
		{"/simple/six/", tokGroupScoped, http.StatusForbidden},
		{"/files/six/1.17.0/six-1.17.0-py2.py3-none-any.whl", tokGroupScoped, http.StatusForbidden},
		{"/simple/acme-a/", "", http.StatusUnauthorized},
		{"/simple/acme-a/", tokGroupReader, http.StatusOK},
		{"/nothing", tokGroupReader, http.StatusNotFound},
	} {
		if rec := e.do(http.MethodGet, "all", tc.path, tc.token, nil, "Accept", mediaJSON); rec.Code != tc.code {
			t.Errorf("GET %s as %q = %d, want %d", tc.path, tc.token, rec.Code, tc.code)
		}
	}
	if rec := e.do(http.MethodGet, "internal", "/simple/acme-a/", tokGroupReader, nil); rec.Code != http.StatusForbidden {
		t.Errorf("reader on the member directly = %d", rec.Code)
	}
}

func TestGroupMalformedMembers(t *testing.T) {
	e := newGroupEnv(t)
	bad := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repository/internal/simple/" {
			_, _ = io.WriteString(w, "not json")
			return
		}
		_, _ = io.WriteString(w, `{"files": "not a list"}`)
	})
	e.members["internal"] = format.Member{Name: "internal", Type: config.TypeHosted, Format: config.FormatPyPI, Handler: bad}
	expect(t, "upload", e.upload("internal2", tokAdmin, wheel("acme-b", "1.0")), http.StatusOK)
	p := e.page("all", "acme-b")
	if !slices.Equal(p.filenames(), []string{"acme_b-1.0-py3-none-any.whl"}) {
		t.Errorf("files %v", p.filenames())
	}
	rec := e.do(http.MethodGet, "all", "/simple/", tokGroupReader, nil, "Accept", mediaJSON)
	if !strings.Contains(rec.Body.String(), `"acme-b"`) {
		t.Errorf("project list %s", rec.Body.String())
	}
	// A page whose files do not decode does not render.
	e.members["internal"] = format.Member{Name: "internal", Type: config.TypeHosted, Format: config.FormatPyPI,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"files": [{"filename": "acme_b-1.0.tar.gz", "url": 5}]}`)
		})}
	if rec := e.do(http.MethodGet, "all", "/simple/acme-b/", tokGroupReader, nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("unrenderable merge = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "all", "/simple/acme-b/", tokGroupReader, nil, "Accept", mediaJSON); rec.Code != http.StatusInternalServerError {
		t.Errorf("unrenderable JSON merge = %d", rec.Code)
	}
}

func TestNewGroup(t *testing.T) {
	g := config.Repository{Name: "g", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"a"}}}
	if _, err := NewGroup(g, format.Deps{Members: groupMembers{}}); err == nil || !strings.Contains(err.Error(), "not pypi") {
		t.Errorf("npm group: %v", err)
	}
	g.Format = config.FormatPyPI
	if _, err := NewGroup(g, format.Deps{}); err == nil {
		t.Error("NewGroup accepted Deps without Members")
	}
	h, err := NewGroup(g, format.Deps{Members: groupMembers{}})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/other/simple/", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("outside the mount = %d", rec.Code)
	}
}

// TestGroupDeletedNameStaysInternal deletes every file of an internal
// project: its name stays claimed, so the group never serves the public
// project of that name, until an admin releases the claim.
func TestGroupDeletedNameStaysInternal(t *testing.T) {
	e := newGroupEnv(t)
	expect(t, "upload internal six", e.upload("internal", tokAdmin, wheel("six", "0.1")), http.StatusOK)
	expect(t, "delete it", e.do(http.MethodDelete, "internal", "/files/six/0.1/six-0.1-py3-none-any.whl", tokAdmin, nil), http.StatusNoContent)
	for _, p := range []string{"/simple/six/", "/files/six/1.17.0/six-1.17.0-py2.py3-none-any.whl"} {
		rec := e.do(http.MethodGet, "all", p, tokGroupReader, nil, "Accept", mediaJSON)
		if rec.Code != http.StatusNotFound || rec.Header().Get(format.HeaderHostedClaim) != "" {
			t.Errorf("%s after the internal delete = %d %v, want a plain 404", p, rec.Code, rec.Header())
		}
	}
	if got := e.proxy.idx.requested(); len(got) != 0 {
		t.Errorf("the public index was asked %v", got)
	}
	if rec := e.do(http.MethodGet, "internal", "/simple/six/", tokAdmin, nil); rec.Code != http.StatusNotFound || rec.Header().Get(format.HeaderHostedClaim) != "" {
		t.Errorf("hosted page = %d %v", rec.Code, rec.Header())
	}
	e.store.err, e.store.failFor = errors.New("database down"), "GetHostedClaim"
	if rec := e.do(http.MethodGet, "all", "/simple/six/", tokGroupReader, nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("claim read failing = %d", rec.Code)
	}
	e.store.err, e.store.failFor = nil, ""
	if _, err := e.store.DeleteHostedClaim(t.Context(), "internal", "six"); err != nil {
		t.Fatal(err)
	}
	if p := e.page("all", "six"); !slices.Contains(p.filenames(), "six-1.17.0-py2.py3-none-any.whl") {
		t.Errorf("public project after the release: %v", p.filenames())
	}
}

// TestGroupExclusive never asks the index about projects matching the
// group's exclusive patterns.
func TestGroupExclusive(t *testing.T) {
	e := newGroupEnv(t)
	for _, p := range []string{"/simple/six/", "/files/six/1.17.0/six-1.17.0-py2.py3-none-any.whl", "/simple/acme-lib/"} {
		if rec := e.do(http.MethodGet, "excl", p, tokGroupReader, nil, "Accept", mediaJSON); rec.Code != http.StatusNotFound {
			t.Errorf("exclusive %s = %d", p, rec.Code)
		}
	}
	if got := e.proxy.idx.requested(); len(got) != 0 {
		t.Errorf("the public index was asked %v", got)
	}
	expect(t, "upload acme-lib", e.upload("internal", tokAdmin, wheel("acme-lib", "1.0")), http.StatusOK)
	if p := e.page("excl", "acme-lib"); !slices.Equal(p.filenames(), []string{"acme_lib-1.0-py3-none-any.whl"}) {
		t.Errorf("hosted exclusive project: %v", p.filenames())
	}
	if p := e.page("excl", "iniconfig"); len(p.filenames()) == 0 {
		t.Error("non-exclusive public project not served")
	}
}

// TestGroupHostedErrorFailsMerge: a failing hosted member fails the page
// even when a later hosted member has the project.
func TestGroupHostedErrorFailsMerge(t *testing.T) {
	e := newGroupEnv(t)
	expect(t, "upload to internal2", e.upload("internal2", tokAdmin, wheel("acme-x", "1.0")), http.StatusOK)
	e.members["internal"] = format.Member{Name: "internal", Type: config.TypeHosted, Format: config.FormatPyPI,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "db down", http.StatusInternalServerError) })}
	for _, p := range []string{"/simple/acme-x/", "/simple/", "/files/acme-x/1.0/acme_x-1.0-py3-none-any.whl"} {
		rec := e.do(http.MethodGet, "all", p, tokGroupReader, nil, "Accept", mediaJSON)
		if rec.Code != http.StatusInternalServerError || rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s with the first hosted member failing = %d %v", p, rec.Code, rec.Header())
		}
	}
}

// TestGroupPolicyUnion: a version an earlier member's policy refuses is
// left out of a later member's files.
func TestGroupPolicyUnion(t *testing.T) {
	e := newGroupEnv(t)
	expect(t, "upload evil 0.5", e.upload("internal", tokAdmin, wheel("evil", "0.5")), http.StatusOK)
	expect(t, "upload evil 1.0", e.upload("internal", tokAdmin, wheel("evil", "1.0")), http.StatusOK)
	expect(t, "upload evil 1.0 sdist to internal2", e.upload("internal2", tokAdmin, sdist("evil", "1.0")), http.StatusOK)
	expect(t, "upload evil 0.4 to internal2", e.upload("internal2", tokAdmin, sdist("evil", "0.4")), http.StatusOK)
	rec := e.do(http.MethodGet, "all", "/simple/evil/", tokGroupReader, nil, "Accept", mediaJSON)
	expect(t, "page", rec, http.StatusOK)
	if rec.Header().Get(format.HeaderRefusedVersions) != "" {
		t.Error("the refused-versions header reached the client")
	}
	p := decodePage(t, rec.Body.Bytes())
	if got := p.filenames(); !slices.Equal(got, []string{"evil-0.5-py3-none-any.whl", "evil-0.4.tar.gz"}) || slices.Contains(p.Versions, "1.0") {
		t.Errorf("files %v versions %v; want 1.0 left out", got, p.Versions)
	}
}

func TestMergePagesRefusedFiles(t *testing.T) {
	g, err := NewGroup(config.Repository{Name: "g", Format: config.FormatPyPI, Type: config.TypeGroup, Group: &config.Group{Members: []string{"a"}}},
		format.Deps{Members: groupMembers{}})
	if err != nil {
		t.Fatal(err)
	}
	page := func(files ...string) []byte {
		var b strings.Builder
		b.WriteString(`{"meta":{"api-version":"1.1"},"name":"p","versions":["1.0","2.0"],"files":[`)
		for i, f := range files {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString(`{"filename":"` + f + `","url":"x","hashes":{}}`)
		}
		b.WriteString("]}")
		return []byte(b.String())
	}
	first := &group.Response{Status: http.StatusOK, Header: http.Header{},
		Body: []byte(strings.Replace(string(page("p-1.0-py3-none-any.whl")), `"1.0","2.0"`, `"1.0"`, 1))}
	format.SetList(first.Header, format.HeaderRefusedFiles, []string{"p-1.0.tar.gz"})
	format.SetList(first.Header, format.HeaderRefusedVersions, []string{"2.0"})
	second := &group.Response{Status: http.StatusOK, Header: http.Header{}, Body: page("p-1.0.tar.gz", "p-2.0.tar.gz", "p-1.0-py2-none-any.whl")}
	doc := g.mergePages(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil), "p", []*group.Response{first, second})
	got := decodePage(t, doc.doc)
	if !slices.Equal(got.filenames(), []string{"p-1.0-py3-none-any.whl", "p-1.0-py2-none-any.whl"}) || !slices.Equal(got.Versions, []string{"1.0"}) {
		t.Errorf("files %v versions %v", got.filenames(), got.Versions)
	}
}
