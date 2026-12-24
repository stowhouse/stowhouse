package conan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// Tokens of the test configuration.
const (
	tokWriter  = "stw_cpp_writer"  // read, write on every repository
	tokReader  = "stw_cpp_reader"  // read
	tokDeleter = "stw_cpp_deleter" // read, delete
	tokScoped  = "stw_cpp_scoped"  // read, write on corp/**
)

// testRepos are the repositories of most tests: proxies of two upstreams,
// hosted repositories and groups.
const testRepos = `
  - {name: one, format: conan, type: proxy, upstream: {url: "%[1]s"}, policy: [no-old]}
  - {name: two, format: conan, type: proxy, upstream: {url: "%[2]s", exclude: ["evil*", "*/*/evil*"]}}
  - {name: aged, format: conan, type: proxy, upstream: {url: "%[1]s"}, policy: [age]}
  - {name: mit, format: conan, type: proxy, upstream: {url: "%[1]s"}, policy: [free]}
  - {name: young, format: conan, type: hosted, policy: [age]}
  - {name: int, format: conan, type: hosted, policy: [no-old]}
  - {name: free, format: conan, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: all, format: conan, type: group, group: {members: [one, int, two], writable_member: int, exclusive: ["corp*"]}}
`

// env is a set of repositories behind the server's authentication
// middleware, with two fake remotes.
type env struct {
	t        *testing.T
	up, up2  *fakeupstream.Conan
	store    *testutil.Store
	blobs    blob.Store
	audit    *testutil.SyncBuffer
	registry *metrics.Registry
	h        map[string]http.Handler
	raw      map[string]http.Handler
}

// Member implements format.Members.
func (e *env) Member(name string) (format.Member, bool) {
	h, ok := e.h[name]
	if !ok {
		return format.Member{}, false
	}
	typ := config.TypeHosted
	if _, proxy := e.raw[name].(*Handler); proxy {
		typ = config.TypeProxy
	}
	return format.Member{Name: name, Type: typ, Format: config.FormatConan, Handler: h}, true
}

// newEnv builds testRepos.
func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, up: fakeupstream.NewConan(t), up2: fakeupstream.NewConan(t), store: testutil.NewStore(),
		audit: &testutil.SyncBuffer{}, registry: metrics.NewRegistry(), h: map[string]http.Handler{}, raw: map[string]http.Handler{}}
	repos := fmt.Sprintf(testRepos, e.up.URL, e.up2.URL)
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {base_url: "https://stow.example/base"}
osv: {enabled: false}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
%s
policy:
  rules:
    - {name: age, type: min-age, min_age: 72h}
    - {name: free, type: licence, licence: {allow: [MIT]}}
    - name: no-old
      type: package-list
      package_list: {deny: [{ecosystem: conan, packages: ["**"], versions: ["<1.0"], reason: too old}]}
auth:
  tokens:
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %s, repositories: ["*"], scopes: [read, delete]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write], paths: ["corp*"]}
`, repos, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokScoped))
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatalf("%v\n%s", err, src)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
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
	m := metrics.New(e.registry)
	e.blobs = fs
	for _, repo := range cfg.Repositories {
		deps := format.Deps{Hosted: e.store, Members: e, Blobs: fs, Audit: rec, Metrics: m, Auth: authn, Usage: e.store,
			Search: e.store, HostedIndexes: e.store, BaseURL: cfg.Server.BaseURL}
		if repo.Type != config.TypeGroup {
			if deps.Policy, err = policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), Store: e.store, Claims: &claims{store: e.store}, DryRun: cfg.DryRunFor(repo)}); err != nil {
				t.Fatal(err)
			}
		}
		var h http.Handler
		switch repo.Type {
		case config.TypeProxy:
			repo.Upstream.MetadataTTL = config.Duration(time.Nanosecond)
			if deps.Upstream, err = upstream.New(upstream.Options{Repo: repo.Name, Config: repo.Upstream, Blobs: fs, Meta: e.store}); err != nil {
				t.Fatal(err)
			}
			h, err = Format{}.NewHandler(repo, deps)
			e.h[repo.Name] = authn.Middleware(repo.Name, h)
		case config.TypeHosted:
			h, err = Format{}.NewHostedHandler(repo, deps)
			e.h[repo.Name] = authn.WritableMiddleware(repo.Name, h)
		default:
			h, err = Format{}.NewGroupHandler(repo, deps)
			e.h[repo.Name] = authn.GroupMiddleware(repo.Name, h)
		}
		if err != nil {
			t.Fatal(err)
		}
		e.raw[repo.Name] = h
	}
	return e
}

// do sends method for p below repo with token, as a client sends it: as a
// bearer token.
func (e *env) do(method, repo, p, token string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, format.MountPath(repo)+p, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	func() {
		defer func() {
			if p := recover(); p != nil && !errors.Is(p.(error), http.ErrAbortHandler) {
				panic(p)
			}
		}()
		e.h[repo].ServeHTTP(rec, req)
	}()
	return rec
}

// want sends the request and fails the test unless it is answered status
// with a body containing sub.
func (e *env) want(status int, sub, method, repo, p, token string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	rec := e.do(method, repo, p, token, body)
	if rec.Code != status || !strings.Contains(rec.Body.String(), sub) {
		e.t.Fatalf("%s %s/%s = %d %.400q, want %d containing %q", method, repo, p, rec.Code, rec.Body, status, sub)
	}
	return rec
}

// get reads p and decodes it into v.
func (e *env) get(repo, p string, v any) {
	e.t.Helper()
	rec := e.want(http.StatusOK, "", http.MethodGet, repo, p, tokReader, nil)
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		e.t.Fatalf("%s: Content-Type %q, not JSON", p, ct)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		e.t.Fatalf("%s: %v", p, err)
	}
}

// claims are those of the hosted repositories, read anew each time.
type claims struct {
	store *testutil.Store
	n     atomic.Uint64
}

func (c *claims) ClaimGeneration() uint64 { return c.n.Add(1) }

func (c *claims) HostedClaims(ctx context.Context, _ string) ([]meta.HostedClaim, error) {
	return c.store.ListHostedClaimsIn(ctx, []string{"int", "free", "young"})
}

// revs reads the revisions at p, a path below repo, as "id id".
func (e *env) revs(repo, p string) string {
	e.t.Helper()
	var d struct {
		Revisions []jsonRevision `json:"revisions"`
	}
	e.get(repo, p+"/revisions", &d)
	out := make([]string, len(d.Revisions))
	for i, r := range d.Revisions {
		if parseTime(r.Time).IsZero() {
			e.t.Errorf("%s: revision %s has the time %q", p, r.Revision, r.Time)
		}
		out[i] = r.Revision
	}
	return strings.Join(out, " ")
}

// latest reads the newest revision at p.
func (e *env) latest(repo, p string) string {
	e.t.Helper()
	var d jsonRevision
	e.get(repo, p+"/latest", &d)
	return d.Revision
}

// search returns what repo finds for a pattern.
func (e *env) search(repo, pattern string) string {
	e.t.Helper()
	var d struct {
		Results []string `json:"results"`
	}
	e.get(repo, "v2/conans/search?q="+url.QueryEscape(pattern), &d)
	return strings.Join(d.Results, " ")
}

// files returns the names of the files at p, a revision.
func (e *env) files(repo, p string) string {
	e.t.Helper()
	var d struct {
		Files map[string]struct{} `json:"files"`
	}
	e.get(repo, p+"/files", &d)
	return strings.Join(slices.Sorted(maps.Keys(d.Files)), " ")
}

// push uploads the files of a revision at dir as the client does: sorted,
// so that the manifest comes last.
func (e *env) push(repo, dir string, f fakeupstream.ConanFiles) string {
	e.t.Helper()
	for _, n := range slices.Sorted(maps.Keys(f.Files)) {
		e.want(http.StatusCreated, "", http.MethodPut, repo, dir+"/files/"+n, tokWriter, f.Files[n])
	}
	return dir
}

// pushRecipe uploads a recipe and returns its path.
func (e *env) pushRecipe(repo, ref string, f fakeupstream.ConanFiles) string {
	e.t.Helper()
	return e.push(repo, fakeupstream.ConanDir(ref)+"/revisions/"+f.Revision, f)
}

// pushBinary uploads a binary of the recipe revision at dir.
func (e *env) pushBinary(repo, dir, id string, f fakeupstream.ConanFiles) string {
	e.t.Helper()
	return e.push(repo, dir+"/packages/"+id+"/revisions/"+f.Revision, f)
}

const (
	pkgA = "0123456789abcdef0123456789abcdef01234567"
	pkgB = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
)

// py is a conanfile.py with a licence and a comment that makes it another.
func py(licence, comment string) string {
	return "from conan import ConanFile\n\nclass Pkg(ConanFile):\n    license = \"" + licence + "\"\n    description = \"A library\"\n    topics = (\"cpp\", \"lib\")\n    # " + comment + "\n"
}

func (e *env) recipe(comment string) fakeupstream.ConanFiles {
	return fakeupstream.ConanRecipe(e.t, py("MIT", comment), map[string]string{"conandata.yml": "sources: {}\n"}, map[string]string{"src/a.c": "int a;\n"})
}

func (e *env) binary(content string) fakeupstream.ConanFiles {
	return fakeupstream.ConanBinary(e.t, "[settings]\nos=Linux\n", map[string]string{"include/a.h": content, "lib/liba.a": "!<arch>\n"})
}

// audited counts the audit events with action and coords, and rule when it
// is not "".
func (e *env) audited(action, coords, rule string) int {
	n := 0
	for _, l := range e.audit.Lines(e.t) {
		if l["action"] == action && l["coords"] == coords && (rule == "" || l["rule"] == rule) {
			n++
		}
	}
	return n
}
