package composer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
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
	tokWriter  = "stw_php_writer"  // read, write on every repository
	tokReader  = "stw_php_reader"  // read
	tokDeleter = "stw_php_deleter" // read, delete
	tokScoped  = "stw_php_scoped"  // read, write on corp/**
)

// testRepos are the repositories of most tests: proxies of two upstreams,
// hosted repositories and groups.
const testRepos = `
  - {name: one, format: composer, type: proxy, upstream: {url: "%[1]s", artifact_hosts: [codeload.github.com]}, policy: [no-old]}
  - {name: two, format: composer, type: proxy, upstream: {url: "%[2]s", exclude: ["evil/*"]}}
  - {name: aged, format: composer, type: proxy, upstream: {url: "%[1]s"}, policy: [age]}
  - {name: int, format: composer, type: hosted, policy: [no-old]}
  - {name: free, format: composer, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: all, format: composer, type: group, group: {members: [one, int, two], writable_member: int, exclusive: ["corp/**"]}}
`

// env is a set of repositories behind the server's authentication
// middleware, with two fake registries.
type env struct {
	t        *testing.T
	up, up2  *fakeupstream.Composer
	store    *testutil.Store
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
	return format.Member{Name: name, Type: typ, Format: config.FormatComposer, Handler: h}, true
}

// newEnv builds testRepos.
func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, up: fakeupstream.NewComposer(t), up2: fakeupstream.NewComposer(t), store: testutil.NewStore(),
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
    - name: no-old
      type: package-list
      package_list: {deny: [{ecosystem: composer, packages: ["**"], versions: ["<1.0.0"], reason: too old}]}
auth:
  tokens:
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %s, repositories: ["*"], scopes: [read, delete]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write], paths: ["corp/**"]}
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
	for _, repo := range cfg.Repositories {
		deps := format.Deps{Hosted: e.store, Members: e, Blobs: fs, Audit: rec, Metrics: m, Auth: authn, Usage: e.store,
			Search: e.store, BaseURL: cfg.Server.BaseURL}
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
	return c.store.ListHostedClaimsIn(ctx, []string{"int", "free"})
}

const base = "https://stow.example/base/repository/"

// listed reads a package's metadata as Composer does, and returns its
// versions, in order, and the document's warning.
func (e *env) listed(repo, name string, dev bool) (vs []members, warning string) {
	e.t.Helper()
	var d struct {
		document
		Warning string `json:"warning"`
	}
	e.get(repo, metadataPath(name, dev), &d)
	vs, ok := d.Packages[name]
	if !ok || len(d.Packages) != 1 || d.Minified != minifiedForm {
		e.t.Fatalf("%s: the metadata of %s is %+v", repo, name, d)
	}
	vs, err := expand(vs)
	if err != nil {
		e.t.Fatal(err)
	}
	return vs, d.Warning
}

// versions are the versions listed of a package's releases or branches.
func (e *env) versions(repo, name string, dev bool) string {
	e.t.Helper()
	vs, _ := e.listed(repo, name, dev)
	out := make([]string, len(vs))
	for i, m := range vs {
		out[i] = m.str("version")
	}
	return strings.Join(out, " ")
}

// dist returns the path below repo of the zip that the metadata has for a
// version, and its dist.
func (e *env) dist(repo, name, vers string) (string, dist) {
	e.t.Helper()
	vs, _ := e.listed(repo, name, strings.HasPrefix(vers, "dev-") || strings.HasSuffix(vers, "-dev"))
	for _, m := range vs {
		if m.str("version") != vers {
			continue
		}
		var d dist
		if err := json.Unmarshal(m["dist"], &d); err != nil {
			e.t.Fatal(err)
		}
		p, ok := strings.CutPrefix(d.URL, base+repo+"/")
		if !ok || d.Type != "zip" {
			e.t.Fatalf("%s %s %s: dist %+v is not in the repository", repo, name, vers, d)
		}
		return p, d
	}
	e.t.Fatalf("%s does not list %s %s", repo, name, vers)
	return "", dist{}
}

// install fetches the zip of a version as Composer does.
func (e *env) install(repo, name, vers string) []byte {
	e.t.Helper()
	p, _ := e.dist(repo, name, vers)
	return e.want(http.StatusOK, "", http.MethodGet, repo, p, tokReader, nil).Body.Bytes()
}

// push uploads a package with a composer.json of this name and version, and
// returns its zip.
func (e *env) push(repo, name, vers string, manifest map[string]any) []byte {
	e.t.Helper()
	m := map[string]any{"name": name}
	for k, v := range manifest {
		m[k] = v
	}
	b := fakeupstream.ComposerZip(e.t, "", m)
	e.want(http.StatusCreated, "", http.MethodPut, repo, distPath(name, vers, ""), tokWriter, b)
	return b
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
