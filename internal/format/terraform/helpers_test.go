package terraform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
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
	tokWriter  = "stw_tf_writer"  // read, write on every repository
	tokReader  = "stw_tf_reader"  // read
	tokDeleter = "stw_tf_deleter" // read, delete
	tokScoped  = "stw_tf_scoped"  // read, write on corp/**
)

const signingKeyEnv = "STOWHOUSE_TEST_TF_KEY"

// testRepos are the repositories of most tests: proxies of two registries,
// hosted repositories with and without a key, and groups.
const testRepos = `
  - {name: one, format: terraform, type: proxy, upstream: {url: "%[1]s"}, terraform: {hostname: registry.one.example}, policy: [no-old]}
  - {name: two, format: terraform, type: proxy, upstream: {url: "%[2]s", exclude: ["evil/*"]}, terraform: {hostname: registry.two.example}}
  - {name: aged, format: terraform, type: proxy, upstream: {url: "%[1]s"}, terraform: {hostname: registry.one.example}, policy: [age]}
  - {name: int, format: terraform, type: hosted, terraform: {signing_key_env: STOWHOUSE_TEST_TF_KEY}, policy: [no-old]}
  - {name: unsigned, format: terraform, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: all, format: terraform, type: group, group: {members: [one, int, two], writable_member: int, exclusive: ["corp/**"]}}
`

// env is a set of repositories behind the server's authentication
// middleware, with two fake registries.
type env struct {
	t        *testing.T
	up, up2  *fakeupstream.Terraform
	store    *testutil.Store
	audit    *testutil.SyncBuffer
	registry *metrics.Registry
	h        map[string]http.Handler
	raw      map[string]http.Handler
	key      *testutil.PGPKey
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
	return format.Member{Name: name, Type: typ, Format: config.FormatTerraform, Handler: h}, true
}

// newEnv builds testRepos.
func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, up: fakeupstream.NewTerraform(t), up2: fakeupstream.NewTerraform(t), store: testutil.NewStore(), key: testutil.NewPGPKey(t),
		audit: &testutil.SyncBuffer{}, registry: metrics.NewRegistry(), h: map[string]http.Handler{}, raw: map[string]http.Handler{}}
	t.Setenv(signingKeyEnv, string(e.key.SecretKey(t)))
	links := filepath.Join(t.TempDir(), "links.key")
	if err := os.WriteFile(links, bytes.Repeat([]byte("k"), 48), 0o600); err != nil {
		t.Fatal(err)
	}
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
      package_list: {deny: [{ecosystem: terraform, packages: ["**"], versions: ["<1.0.0"], reason: too old}]}
auth:
  download_links: {key_file: %q}
  tokens:
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %s, repositories: ["*"], scopes: [read, delete]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write], paths: ["corp/**"]}
`, repos, links, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokScoped))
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
func (e *env) get(repo, p string, v any) http.Header {
	e.t.Helper()
	rec := e.want(http.StatusOK, "", http.MethodGet, repo, p, tokReader, nil)
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		e.t.Fatalf("%s: Content-Type %q, which clients refuse", p, ct)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		e.t.Fatalf("%s: %v", p, err)
	}
	return rec.Header()
}

// follow fetches link, found in the answer at from, as a client does:
// without credentials.
func (e *env) follow(status int, repo, from, link string) []byte {
	e.t.Helper()
	base, err := url.Parse(format.MountPath(repo) + from)
	if err != nil {
		e.t.Fatal(err)
	}
	u, err := base.Parse(link)
	if err != nil {
		e.t.Fatal(err)
	}
	p, ok := strings.CutPrefix(u.String(), format.MountPath(repo))
	if !ok {
		e.t.Fatalf("link %s of %s leaves the repository", link, from)
	}
	return e.want(status, "", http.MethodGet, repo, p, "", nil).Body.Bytes()
}

// mirrored are the versions of the network mirror's index, sorted.
func (e *env) mirrored(repo, provider string) string {
	e.t.Helper()
	var idx mirrorIndex
	e.get(repo, provider+"/index.json", &idx)
	return strings.Join(slices.Sorted(maps.Keys(idx.Versions)), " ")
}

// listed are the versions of the registry protocol, in order.
func (e *env) listed(repo, provider string) string {
	e.t.Helper()
	var doc providerVersions
	e.get(repo, providersDir+provider+"/versions", &doc)
	var out []string
	for _, v := range doc.Versions {
		out = append(out, v.Version)
	}
	return strings.Join(out, " ")
}

// viaMirror installs a zip as a network mirror's client does.
func (e *env) viaMirror(repo, provider, version, platform string) []byte {
	e.t.Helper()
	from := provider + "/" + version + ".json"
	var doc mirrorVersion
	e.get(repo, from, &doc)
	a := doc.Archives[platform]
	b := e.follow(http.StatusOK, repo, from, a.URL)
	if want := []string{"zh:" + hexSum(b)}; !slices.Equal(a.Hashes, want) {
		e.t.Fatalf("%s: hashes %q, want %q", from, a.Hashes, want)
	}
	return b
}

// viaRegistry installs a zip as a registry's client does, and checks what
// it checks.
func (e *env) viaRegistry(repo, provider, version, platform string) []byte {
	e.t.Helper()
	from := providersDir + provider + "/" + version + "/download/" + strings.Replace(platform, "_", "/", 1)
	var d providerDownload
	e.get(repo, from, &d)
	b := e.follow(http.StatusOK, repo, from, d.URL)
	list := e.follow(http.StatusOK, repo, from, d.SumsURL)
	sig := e.follow(http.StatusOK, repo, from, d.SignatureURL)
	if err := verifySums(list, sig, d.SigningKeys.GPG, time.Now()); err != nil {
		e.t.Fatal(err)
	}
	sums, err := parseSums(list)
	if err != nil {
		e.t.Fatal(err)
	}
	if got := hexSum(b); d.SHASum != got || sums[d.Filename] != got {
		e.t.Fatalf("%s: the zip has %s, not %s and %s", from, got, d.SHASum, sums[d.Filename])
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

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
