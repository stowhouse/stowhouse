package nuget

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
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
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// Tokens of the test configuration.
const (
	tokWriter  = "stw_nuget_writer"  // read, write on every repository
	tokReader  = "stw_nuget_reader"  // read
	tokDeleter = "stw_nuget_deleter" // read, delete
	tokScoped  = "stw_nuget_scoped"  // read, write on acme.*
)

// env is a set of nuget repositories behind the server's authentication
// middleware, with two fake upstreams.
type env struct {
	t        *testing.T
	up, up2  *fakeupstream.NuGet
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
	return format.Member{Name: name, Type: typ, Format: config.FormatNuGet, Handler: h}, true
}

// testRules are the rules a test repository may name.
const testRules = `
    {name: week, type: min-age, min_age: 7d},
    {name: no-old, type: package-list, package_list: {deny: [{ecosystem: nuget, packages: [fake.lib], versions: ["<1.1"], reason: too old}]}},
    {name: no-gpl, type: licence, licence: {deny: [GPL-3.0-only]}}`

const testRepos = `
  - {name: up, format: nuget, type: proxy, upstream: {url: "%[1]s"}}
  - {name: strict, format: nuget, type: proxy, upstream: {url: "%[1]s"}, policy: [week, no-old, no-gpl]}
  - {name: up2, format: nuget, type: proxy, upstream: {url: "%[2]s"}}
  - {name: int, format: nuget, type: hosted}
  - {name: again, format: nuget, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: gated, format: nuget, type: hosted, policy: [no-gpl]}
  - name: all
    format: nuget
    type: group
    group: {members: [strict, up2, int], writable_member: int, exclusive: ["corp.*"]}`

// newEnv builds testRepos, in which %[1]s and %[2]s are the fakes' service
// indexes.
func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, up: fakeupstream.NewNuGet(t), up2: fakeupstream.NewNuGet(t), store: testutil.NewStore(),
		audit: &testutil.SyncBuffer{}, registry: metrics.NewRegistry(), h: map[string]http.Handler{}, raw: map[string]http.Handler{}}
	repos := strings.NewReplacer("%[1]s", e.up.URL, "%[2]s", e.up2.URL).Replace(testRepos)
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {base_url: "https://stow.example/base"}
osv: {enabled: false}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
%s
policy:
  rules: [%s]
auth:
  tokens:
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %s, repositories: ["*"], scopes: [read, delete]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write], paths: ["acme.*"]}
`, repos, testRules, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokScoped))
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
			if deps.Policy, err = policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), Store: e.store, DryRun: cfg.DryRunFor(repo)}); err != nil {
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
			e.h[repo.Name] = APIKey(authn.WritableMiddleware(repo.Name, h))
		default:
			h, err = Format{}.NewGroupHandler(repo, deps)
			e.h[repo.Name] = APIKey(authn.WritableMiddleware(repo.Name, h))
		}
		if err != nil {
			t.Fatal(err)
		}
		e.raw[repo.Name] = h
	}
	return e
}

// do sends method for p below repo with token.
func (e *env) do(method, repo, p, token string, body []byte, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, format.MountPath(repo)+p, bytes.NewReader(body))
	if token != "" {
		req.SetBasicAuth("token", token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	func() {
		defer func() {
			if p := recover(); p != nil {
				if err, ok := p.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
					panic(p)
				}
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
		e.t.Fatalf("%s %s/%s = %d %.300q, want %d containing %q", method, repo, p, rec.Code, rec.Body, status, sub)
	}
	return rec
}

// get reads p as the reader does and fails the test unless it is served.
func (e *env) get(repo, p string) []byte {
	e.t.Helper()
	return e.want(http.StatusOK, "", http.MethodGet, repo, p, tokReader, nil).Body.Bytes()
}

// form is body as `dotnet nuget push` sends it.
func form(t *testing.T, body []byte) (contentType string, b []byte) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	w, err := mw.CreateFormFile("package", "package.nupkg")
	if err == nil {
		_, err = w.Write(body)
	}
	if err == nil {
		err = mw.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	return mw.FormDataContentType(), buf.Bytes()
}

// put pushes a .nupkg with token as an API key and returns the answer.
func (e *env) put(repo, token string, nupkg []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	ct, b := form(e.t, nupkg)
	return e.do(http.MethodPut, repo, publishPath+"/", "", b, "Content-Type", ct, APIKeyHeader, token)
}

// push publishes p to repo and returns the package.
func (e *env) push(repo string, p fakeupstream.NuGetPackage) []byte {
	e.t.Helper()
	b := p.Nupkg(e.t)
	if rec := e.put(repo, tokWriter, b); rec.Code != http.StatusCreated {
		e.t.Fatalf("push of %s %s to %s = %d %s", p.ID, p.Version, repo, rec.Code, rec.Body)
	}
	return b
}

// versions is the version list of id in repo, or the status that is not 200.
func (e *env) versions(repo, id string) string {
	e.t.Helper()
	rec := e.do(http.MethodGet, repo, flatDir+id+"/index.json", tokReader, nil)
	if rec.Code != http.StatusOK {
		return fmt.Sprint(rec.Code)
	}
	var doc struct{ Versions []string }
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		e.t.Fatal(err)
	}
	// The registration index must tell the same.
	var keys []string
	for _, it := range e.registration(repo, id) {
		keys = append(keys, strings.ToLower(normalized(e.t, it.CatalogEntry.Version)))
	}
	if !slices.Equal(keys, doc.Versions) {
		e.t.Fatalf("%s: the registration of %s lists %q, the flat container %q", repo, id, keys, doc.Versions)
	}
	return strings.Join(doc.Versions, " ")
}

func (e *env) wantVersions(repo, id, want string) {
	e.t.Helper()
	if got := e.versions(repo, id); got != want {
		e.t.Fatalf("%s lists %q of %s, want %q", repo, got, id, want)
	}
}

func normalized(t *testing.T, s string) string {
	t.Helper()
	v, ok := parseVersion(s)
	if !ok {
		t.Fatalf("version %q", s)
	}
	return v.Normalized()
}

// registration is the versions of id's registration index in repo.
func (e *env) registration(repo, id string) []servedItem {
	e.t.Helper()
	var idx servedIndex
	if err := json.Unmarshal(e.get(repo, registrationDir+id+"/index.json"), &idx); err != nil {
		e.t.Fatal(err)
	}
	var out []servedItem
	for _, p := range idx.Items {
		if len(p.Items) != p.Count || p.Count > pageSize {
			e.t.Fatalf("a page of %d versions with count %d", len(p.Items), p.Count)
		}
		out = append(out, p.Items...)
	}
	return out
}

func pkgPath(id, vers string) string { return HostedPackagePath(NormalizeID(id), vers) }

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

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
