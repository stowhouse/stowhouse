package pub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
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

// versionPath is where a repository serves version vers of name.
func versionPath(name, vers string) string {
	return "api/packages/" + name + "/versions/" + vers
}

// Tokens of the test configuration.
const (
	tokWriter  = "stw_dart_writer"  // read, write on every repository
	tokReader  = "stw_dart_reader"  // read
	tokDeleter = "stw_dart_deleter" // read, delete
	tokScoped  = "stw_dart_scoped"  // read, write on corp_*
)

// testRepos are the repositories of most tests: proxies of two upstreams,
// hosted repositories and a group.
const testRepos = `
  - {name: one, format: pub, type: proxy, upstream: {url: "%[1]s"}, policy: [no-old]}
  - {name: two, format: pub, type: proxy, upstream: {url: "%[2]s", exclude: ["evil*"]}}
  - {name: aged, format: pub, type: proxy, upstream: {url: "%[1]s"}, policy: [age]}
  - {name: int, format: pub, type: hosted, policy: [no-old]}
  - {name: free, format: pub, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: all, format: pub, type: group, group: {members: [one, int, two], writable_member: int, exclusive: ["corp_*"]}}
`

// env is a set of repositories behind the server's authentication
// middleware, with two fake upstreams.
type env struct {
	t        *testing.T
	up, up2  *fakeupstream.Pub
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
	return format.Member{Name: name, Type: typ, Format: config.FormatPub, Handler: h}, true
}

// newEnv builds testRepos.
func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, up: fakeupstream.NewPub(t), up2: fakeupstream.NewPub(t), store: testutil.NewStore(),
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
      package_list: {deny: [{ecosystem: pub, packages: ["**"], versions: ["<1.0.0"], reason: too old}]}
auth:
  tokens:
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %s, repositories: ["*"], scopes: [read, delete]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write], paths: ["corp_*"]}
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
			e.h[repo.Name] = Challenge(authn.Middleware(repo.Name, h))
		case config.TypeHosted:
			h, err = Format{}.NewHostedHandler(repo, deps)
			e.h[repo.Name] = Challenge(authn.WritableMiddleware(repo.Name, h))
		default:
			h, err = Format{}.NewGroupHandler(repo, deps)
			e.h[repo.Name] = Challenge(authn.GroupMiddleware(repo.Name, h))
		}
		if err != nil {
			t.Fatal(err)
		}
		e.raw[repo.Name] = h
	}
	return e
}

// send sends a request for p below repo with token, as the client sends it:
// as a bearer token.
func (e *env) send(method, repo, p, token, contentType string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, format.MountPath(repo)+p, bytes.NewReader(body))
	req.Header.Set("Accept", ContentType)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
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

func (e *env) do(method, repo, p, token string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.send(method, repo, p, token, "", body)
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
	if ct := rec.Header().Get("Content-Type"); ct != ContentType {
		e.t.Fatalf("%s: Content-Type %q", p, ct)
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

// listed reads the document of a package as the client does.
func (e *env) listed(repo, name string) listingDoc {
	e.t.Helper()
	var d listingDoc
	e.get(repo, listingPath(name), &d)
	if d.Name != name || d.Latest == nil {
		e.t.Fatalf("%s: the document of %s is %+v", repo, name, d)
	}
	return d
}

// versions are the versions listed of a package, in order, and the latest
// after them.
func (e *env) versions(repo, name string) string {
	e.t.Helper()
	d := e.listed(repo, name)
	out := make([]string, len(d.Versions))
	for i, v := range d.Versions {
		out[i] = v.Version
		if want := base + repo + "/" + archivePath(name, v.Version); v.ArchiveURL != want {
			e.t.Errorf("%s %s %s: archive_url %s, want %s", repo, name, v.Version, v.ArchiveURL, want)
		}
	}
	return strings.Join(out, " ") + "; " + d.Latest.Version
}

// install fetches the archive of a version as the client does.
func (e *env) install(repo, name, vers string) []byte {
	e.t.Helper()
	return e.want(http.StatusOK, "", http.MethodGet, repo, archivePath(name, vers), tokReader, nil).Body.Bytes()
}

// form is the body of the second step of a publish, and its content type.
func form(t *testing.T, field string, archive []byte) (body []byte, contentType string) {
	t.Helper()
	var out bytes.Buffer
	mw := multipart.NewWriter(&out)
	_ = mw.WriteField("key", "value")
	w, err := mw.CreateFormFile(field, "package.tar.gz")
	if err == nil {
		_, err = w.Write(archive)
	}
	if err != nil {
		t.Fatal(err)
	}
	_ = mw.Close()
	return out.Bytes(), mw.FormDataContentType()
}

// publish publishes an archive as `dart pub publish` does, and returns the
// answer to the step that failed, or to the last.
func (e *env) publish(repo, token string, archive []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	rec := e.do(http.MethodGet, repo, newPath, token, nil)
	if rec.Code != http.StatusOK {
		return rec
	}
	var d newDoc
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		e.t.Fatal(err)
	}
	p, ok := strings.CutPrefix(d.URL, base+repo+"/")
	if !ok {
		e.t.Fatalf("the upload goes to %s, which is not in %s", d.URL, repo)
	}
	body, ct := form(e.t, "file", archive)
	if rec = e.send(http.MethodPost, repo, p, token, ct, body); rec.Code != http.StatusNoContent {
		return rec
	}
	p, ok = strings.CutPrefix(rec.Header().Get("Location"), base+repo+"/")
	if !ok {
		e.t.Fatalf("the last step is at %s, which is not in %s", rec.Header().Get("Location"), repo)
	}
	return e.do(http.MethodGet, repo, p, token, nil)
}

// push publishes a version of corp_web to free, and returns its archive.
func (e *env) push(vers string) []byte {
	e.t.Helper()
	const repo, name = "free", "corp_web"
	b, _ := fakeupstream.PubPackage(e.t, name, vers, nil)
	if rec := e.publish(repo, tokWriter, b); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"success"`) {
		e.t.Fatalf("publish %s %s to %s = %d %s", name, vers, repo, rec.Code, rec.Body)
	}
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
