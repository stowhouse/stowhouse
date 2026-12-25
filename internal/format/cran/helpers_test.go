package cran

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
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
	tokWriter  = "stw_cran_writer"  // read, write on every repository
	tokReader  = "stw_cran_reader"  // read
	tokDeleter = "stw_cran_deleter" // read, delete
	tokScoped  = "stw_cran_scoped"  // read, write on corp*
)

const (
	src = "src/contrib"
	win = "bin/windows/contrib/4.4"
	mac = "bin/macosx/big-sur-arm64/contrib/4.4"
)

const testRepos = `
  - {name: one, format: cran, type: proxy, upstream: {url: "%[1]s"}, policy: [no-old]}
  - {name: two, format: cran, type: proxy, upstream: {url: "%[2]s", exclude: ["evil*"]}}
  - {name: aged, format: cran, type: proxy, upstream: {url: "%[1]s"}, policy: [age]}
  - {name: lic, format: cran, type: proxy, upstream: {url: "%[1]s"}, policy: [mit-only]}
  - {name: int, format: cran, type: hosted, policy: [no-old]}
  - {name: free, format: cran, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: all, format: cran, type: group, group: {members: [one, int, two], writable_member: int, exclusive: ["corp*"]}}
`

type env struct {
	t        *testing.T
	up, up2  *fakeupstream.CRAN
	store    *testutil.Store
	audit    *testutil.SyncBuffer
	registry *metrics.Registry
	h        map[string]http.Handler
	raw      map[string]http.Handler
	// ahead is how far the clocks of policy and of the handlers are ahead.
	ahead atomic.Int64
}

func (e *env) now() time.Time { return time.Now().Add(time.Duration(e.ahead.Load())) }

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
	return format.Member{Name: name, Type: typ, Format: config.FormatCRAN, Handler: h}, true
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, up: fakeupstream.NewCRAN(t), up2: fakeupstream.NewCRAN(t), store: testutil.NewStore(),
		audit: &testutil.SyncBuffer{}, registry: metrics.NewRegistry(), h: map[string]http.Handler{}, raw: map[string]http.Handler{}}
	repos := fmt.Sprintf(testRepos, e.up.URL, e.up2.URL)
	cfgText := fmt.Sprintf(`version: 1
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
      package_list: {deny: [{ecosystem: cran, packages: ["**"], versions: ["<1.0"], reason: too old}]}
    - {name: mit-only, type: licence, licence: {allow: [MIT], on_unknown: deny}}
auth:
  tokens:
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %s, repositories: ["*"], scopes: [read, delete]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write], paths: ["corp*"]}
`, repos, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokScoped))
	cfg, err := config.Parse(strings.NewReader(cfgText))
	if err != nil {
		t.Fatalf("%v\n%s", err, cfgText)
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
			if deps.Policy, err = policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), Store: e.store, Claims: &claims{store: e.store}, DryRun: cfg.DryRunFor(repo), Now: e.now}); err != nil {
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
		switch h := h.(type) {
		case *Handler:
			h.judge.now = e.now
		case *HostedHandler:
			h.judge.now, h.now = e.now, e.now
		}
	}
	return e
}

// do sends method for p below repo with token as R sends it: the password
// of basic authentication in the repository's URL.
func (e *env) do(method, repo, p, token string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, format.MountPath(repo)+p, bytes.NewReader(body))
	if token != "" {
		req.SetBasicAuth("r", token)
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

// doHeader sends a GET with headers of its own.
func (e *env) doHeader(repo, p string, hdr http.Header) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), http.MethodGet, format.MountPath(repo)+p, nil)
	req.Header = hdr
	req.SetBasicAuth("r", tokReader)
	rec := httptest.NewRecorder()
	e.h[repo].ServeHTTP(rec, req)
	return rec
}

func (e *env) want(status int, sub, method, repo, p, token string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	rec := e.do(method, repo, p, token, body)
	if rec.Code != status || !strings.Contains(rec.Body.String(), sub) {
		e.t.Fatalf("%s %s/%s = %d %.400q, want %d containing %q", method, repo, p, rec.Code, rec.Body, status, sub)
	}
	return rec
}

func (e *env) get(repo, p string) []byte {
	e.t.Helper()
	return e.want(http.StatusOK, "", http.MethodGet, repo, p, tokReader, nil).Body.Bytes()
}

// available reads the index of dir as R's available.packages does, the
// compressed one, checks that the plain one is the same, and returns
// "name version" of each entry, joined by ", ".
func (e *env) available(repo, dir string) string {
	e.t.Helper()
	return e.availableAs(repo, dir, tokReader)
}

func (e *env) availableAs(repo, dir, token string) string {
	e.t.Helper()
	plain := e.want(http.StatusOK, "", http.MethodGet, repo, dir+"/PACKAGES", token, nil).Body.Bytes()
	zr, err := gzip.NewReader(bytes.NewReader(e.want(http.StatusOK, "", http.MethodGet, repo, dir+"/PACKAGES.gz", token, nil).Body.Bytes()))
	if err != nil {
		e.t.Fatal(err)
	}
	unzipped, err := io.ReadAll(zr)
	if err != nil || !bytes.Equal(unzipped, plain) {
		e.t.Fatalf("%s %s: PACKAGES.gz is not PACKAGES (%v)", repo, dir, err)
	}
	x, err := readIndex(plain)
	if err != nil || x.dropped != 0 {
		e.t.Fatalf("%s %s: the served index cannot be read back: %v, %d dropped\n%s", repo, dir, err, x.dropped, plain)
	}
	out := make([]string, len(x.records))
	for i, r := range x.records {
		out[i] = r.name + " " + r.version
	}
	return strings.Join(out, ", ")
}

// install downloads the version the index of dir lists of name, as
// install.packages does, and checks it against the index's MD5sum.
func (e *env) install(repo, dir, name string) []byte {
	e.t.Helper()
	x, err := readIndex(e.get(repo, dir+"/PACKAGES"))
	if err != nil {
		e.t.Fatal(err)
	}
	rec := x.find(name)
	if rec == nil {
		e.t.Fatalf("%s %s: the index does not list %s", repo, dir, name)
	}
	d, _, _ := parseDir(strings.Split(dir, "/"))
	b := e.get(repo, dir+"/"+name+"_"+rec.version+d.ext)
	if got := fakeupstream.CRANMD5(b); got != rec.md5 {
		e.t.Fatalf("%s %s: %s has MD5 %s, the index says %q", repo, dir, name, got, rec.md5)
	}
	return b
}

// put uploads a package file and fails the test unless it is stored.
func (e *env) put(repo, p string, b []byte) {
	e.t.Helper()
	if rec := e.do(http.MethodPut, repo, p, tokWriter, b); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		e.t.Fatalf("PUT %s/%s = %d %s", repo, p, rec.Code, rec.Body)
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
