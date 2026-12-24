package apk

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/apksign"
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
	tokWriter  = "stw_apk_writer"  // read, write on every repository
	tokReader  = "stw_apk_reader"  // read
	tokDeleter = "stw_apk_deleter" // read, delete
	tokScoped  = "stw_apk_scoped"  // read, write on acme-*
)

// mainDir is the directory of the fakes that most tests use.
const mainDir = "v3.22/main/x86_64"

// apkRules are the policy rules of every test configuration.
const apkRules = `{name: min-age, type: min-age, min_age: 7d}, {name: licences, type: licence, licence: {allow: [MIT], on_unknown: deny}},
    {name: deny-old, type: package-list, package_list: {deny: [{ecosystem: apk, packages: [web], versions: ["<2.0"], reason: too old}]}},
    {name: internal, type: dependency-confusion, dependency_confusion: {internal_names: ["corp-*"]}}`

// env is a set of apk repositories behind the server's authentication
// middleware, with two fake upstreams.
type env struct {
	t       *testing.T
	up, up2 *fakeupstream.APK
	store   *testutil.Store
	audit   *testutil.SyncBuffer
	h       map[string]http.Handler
	raw     map[string]http.Handler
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
	return format.Member{Name: name, Type: typ, Format: config.FormatAPK, Handler: h}, true
}

// newEnv builds the repositories of the YAML list repos, in which %[1]s
// and %[2]s are the fakes' URLs, %[K] the public key of their indexes, and
// APK_KEY names the environment variable of a signing key, and APK_KEY_2
// that of another.
func newEnv(t *testing.T, repos string) *env {
	t.Helper()
	t.Setenv("APK_KEY", fakeupstream.NewAPKKey(t, 1).PrivateKey(t))
	t.Setenv("APK_KEY_2", fakeupstream.NewAPKKey(t, 2).PrivateKey(t))
	e := &env{t: t, up: fakeupstream.NewAPK(t), up2: fakeupstream.NewAPK(t), store: testutil.NewStore(),
		audit: &testutil.SyncBuffer{}, h: map[string]http.Handler{}, raw: map[string]http.Handler{}}
	key := fmt.Sprintf("%q", fakeupstream.NewAPKKey(t, 0).PublicKey(t))
	repos = strings.NewReplacer("%[1]s", e.up.URL, "%[2]s", e.up2.URL, "%[K]", key).Replace(repos)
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
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write], paths: ["acme-*"]}
`, repos, apkRules, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokScoped))
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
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
	m := metrics.New(metrics.NewRegistry())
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
			e.h[repo.Name] = authn.WritableMiddleware(repo.Name, h)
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

// get is want of a GET by the reader, answered 200.
func (e *env) get(repo, p string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.want(http.StatusOK, "", http.MethodGet, repo, p, tokReader, nil)
}

// pkg is a package for x86_64 named "<name>-<version>".
func pkg(stem string) fakeupstream.APKPackage {
	name, vers, ok := parseFile(stem + ext)
	if !ok {
		panic(stem)
	}
	return fakeupstream.APKPackage{Name: name, Version: vers, Arch: "x86_64"}
}

// push uploads p to dir of repo and returns the file.
func (e *env) push(repo, dir string, p fakeupstream.APKPackage) []byte {
	e.t.Helper()
	b := fakeupstream.APKFile(e.t, p)
	e.want(http.StatusCreated, "", http.MethodPut, repo, dir+"/"+p.File(), tokWriter, b)
	return b
}

// keyring returns the keys that repo serves below keys/.
func (e *env) keyring(repo string) *apksign.Keyring {
	e.t.Helper()
	var rings []*apksign.Keyring
	for name := range strings.FieldsSeq(e.get(repo, "keys/").Body.String()) {
		k, err := apksign.ParsePublicKeys(e.get(repo, "keys/"+name).Body.Bytes())
		if err != nil {
			e.t.Fatal(err)
		}
		rings = append(rings, k)
	}
	k, err := apksign.Merge(rings...)
	if err != nil {
		e.t.Fatal(err)
	}
	return k
}

// index reads the index at dir, which must be signed by a key that the
// repository serves.
func (e *env) index(repo, dir, token string) *index {
	e.t.Helper()
	doc := e.want(http.StatusOK, "", http.MethodGet, repo, dir+"/"+indexFile, token, nil).Body.Bytes()
	x, err := openIndex(doc, e.keyring(repo), dir[strings.LastIndexByte(dir, '/')+1:])
	if err != nil {
		e.t.Fatal(err)
	}
	if x.dropped > 0 {
		e.t.Errorf("%s of %s has unusable records: %q", dir, repo, x.examples)
	}
	return x
}

func (x *index) list() string {
	var out []string
	for _, r := range x.records {
		out = append(out, r.name+"-"+r.version)
	}
	return strings.Join(out, " ")
}

func (e *env) wantList(repo, dir, token, want string) {
	e.t.Helper()
	if got := e.index(repo, dir, token).list(); got != want {
		e.t.Fatalf("%s of %s lists %q, want %q", dir, repo, got, want)
	}
}

// audited returns how many audit events have action and coords, and rule
// when it is not "".
func (e *env) audited(action, coords, rule string) int {
	n := 0
	for _, l := range e.audit.Lines(e.t) {
		if l["action"] == action && l["coords"] == coords && (rule == "" || l["rule"] == rule) {
			n++
		}
	}
	return n
}

func count(all []string, s string) (n int) {
	for _, x := range all {
		if x == s {
			n++
		}
	}
	return n
}
