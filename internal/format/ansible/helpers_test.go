package ansible

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// Tokens of the test configuration.
const (
	tokWriter  = "stw_ans_writer"  // read, write on every repository
	tokReader  = "stw_ans_reader"  // read
	tokDeleter = "stw_ans_deleter" // read, delete
	tokScoped  = "stw_ans_scoped"  // read, write on corp/**
)

// testRepos are the repositories of most tests: proxies of two upstreams,
// hosted repositories and groups.
const testRepos = `
  - {name: one, format: ansible, type: proxy, upstream: {url: "%[1]s"}, policy: [no-old]}
  - {name: two, format: ansible, type: proxy, upstream: {url: "%[2]s", exclude: ["evil.*"]}}
  - {name: aged, format: ansible, type: proxy, upstream: {url: "%[1]s"}, policy: [age]}
  - {name: lic, format: ansible, type: proxy, upstream: {url: "%[1]s"}, policy: [mit-only]}
  - {name: int, format: ansible, type: hosted, policy: [no-old]}
  - {name: free, format: ansible, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: all, format: ansible, type: group, group: {members: [one, int, two], writable_member: int, exclusive: ["corp.*"]}}
`

// env is a set of repositories behind the server's authentication
// middleware, with two fake registries.
type env struct {
	t        *testing.T
	up, up2  *fakeupstream.Galaxy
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
	return format.Member{Name: name, Type: typ, Format: config.FormatAnsible, Handler: h}, true
}

// newEnv builds testRepos.
func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, up: fakeupstream.NewGalaxy(t), up2: fakeupstream.NewGalaxy(t), store: testutil.NewStore(),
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
      package_list: {deny: [{ecosystem: ansible, packages: ["**"], versions: ["<1.0.0"], reason: too old}]}
    - {name: mit-only, type: licence, licence: {allow: [MIT], on_unknown: deny}}
auth:
  tokens:
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %s, repositories: ["*"], scopes: [read, delete]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write], paths: ["corp.*"]}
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
			e.h[repo.Name] = TokenAuth(authn.Middleware(repo.Name, h))
		case config.TypeHosted:
			h, err = Format{}.NewHostedHandler(repo, deps)
			e.h[repo.Name] = TokenAuth(authn.WritableMiddleware(repo.Name, h))
		default:
			h, err = Format{}.NewGroupHandler(repo, deps)
			e.h[repo.Name] = TokenAuth(authn.GroupMiddleware(repo.Name, h))
		}
		if err != nil {
			t.Fatal(err)
		}
		e.raw[repo.Name] = h
	}
	return e
}

// do sends method for p below repo with token, as ansible-galaxy sends it:
// with the scheme Token.
func (e *env) do(method, repo, p, token string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, format.MountPath(repo)+p, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Token "+token)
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

// versions are the versions a repository lists of a collection, in order,
// read page by page as ansible-galaxy does.
func (e *env) versions(repo, ns, name string) string {
	e.t.Helper()
	var out []string
	p := versionsPath(ns, name) + "?limit=2"
	for range 50 {
		var d versionsDoc
		e.get(repo, p, &d)
		for _, v := range d.Data {
			out = append(out, v.Version)
			if !strings.HasPrefix(v.Href, base+repo+"/") {
				e.t.Fatalf("%s: href %q is not in the repository", repo, v.Href)
			}
		}
		if d.Links.Next == nil {
			if d.Meta.Count != len(out) {
				e.t.Fatalf("%s: count %d, listed %d", repo, d.Meta.Count, len(out))
			}
			return strings.Join(out, " ")
		}
		var ok bool
		if p, ok = strings.CutPrefix(*d.Links.Next, base+repo+"/"); !ok {
			e.t.Fatalf("%s: next %q is not in the repository", repo, *d.Links.Next)
		}
	}
	e.t.Fatal("pages without end")
	return ""
}

// detail reads a version's document.
func (e *env) detail(repo, ns, name, vers string) versionDoc {
	e.t.Helper()
	var d versionDoc
	e.get(repo, versionPath(ns, name, vers), &d)
	return d
}

// install fetches the tarball of a version as ansible-galaxy does, and
// checks it against the SHA-256 of the version's document.
func (e *env) install(repo, ns, name, vers string) []byte {
	e.t.Helper()
	d := e.detail(repo, ns, name, vers)
	p, ok := strings.CutPrefix(d.DownloadURL, base+repo+"/")
	if !ok {
		e.t.Fatalf("%s: download_url %q is not in the repository", repo, d.DownloadURL)
	}
	b := e.want(http.StatusOK, "", http.MethodGet, repo, p, tokReader, nil).Body.Bytes()
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != d.Artifact.SHA256 || int64(len(b)) != d.Artifact.Size {
		e.t.Fatalf("%s %s.%s %s: the tarball is not what the document says", repo, ns, name, vers)
	}
	return b
}

// form is the multipart body of ansible-galaxy collection publish.
func form(t *testing.T, file string, tarball []byte, sum string) (contentType string, body []byte) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if sum != "" {
		if err := mw.WriteField("sha256", sum); err != nil {
			t.Fatal(err)
		}
	}
	fw, err := mw.CreateFormFile("file", file)
	if err == nil {
		_, err = fw.Write(tarball)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return mw.FormDataContentType(), buf.Bytes()
}

// publish sends the publish form of a tarball with token.
func (e *env) publish(repo, token, file string, tarball []byte, sum string) *httptest.ResponseRecorder {
	e.t.Helper()
	ct, body := form(e.t, file, tarball, sum)
	req := httptest.NewRequestWithContext(e.t.Context(), http.MethodPost, format.MountPath(repo)+publishPath, bytes.NewReader(body))
	req.Header.Set("Content-Type", ct)
	if token != "" {
		req.Header.Set("Authorization", "Token "+token)
	}
	rec := httptest.NewRecorder()
	e.h[repo].ServeHTTP(rec, req)
	return rec
}

// push publishes a version as ansible-galaxy does and returns its tarball.
func (e *env) push(repo, ns, name, vers string, info map[string]any) []byte {
	e.t.Helper()
	b := fakeupstream.AnsibleCollection(e.t, ns, name, vers, info)
	sum := sha256.Sum256(b)
	rec := e.publish(repo, tokWriter, tarName(ns, name, vers), b, hex.EncodeToString(sum[:]))
	if rec.Code != http.StatusAccepted {
		e.t.Fatalf("publish %s.%s %s to %s = %d %s", ns, name, vers, repo, rec.Code, rec.Body)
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
