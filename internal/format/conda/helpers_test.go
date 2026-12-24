package conda

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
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
	"github.com/stowhouse/stowhouse/internal/decompress"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// Tokens of the test configuration.
const (
	tokWriter  = "stw_conda_writer"  // read, write on every repository
	tokReader  = "stw_conda_reader"  // read
	tokDeleter = "stw_conda_deleter" // read, delete
	tokScoped  = "stw_conda_scoped"  // read, write on acme-*
)

// env is a set of conda repositories behind the server's authentication
// middleware, with two fake upstreams.
type env struct {
	t        *testing.T
	up, up2  *fakeupstream.Conda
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
	return format.Member{Name: name, Type: typ, Format: config.FormatConda, Handler: h}, true
}

// newEnv builds the repositories of the YAML list repos, in which %[1]s
// and %[2]s are the fakes' URLs, with the policy rules condaRules.
func newEnv(t *testing.T, repos string) *env {
	t.Helper()
	e := &env{t: t, up: fakeupstream.NewConda(t), up2: fakeupstream.NewConda(t), store: testutil.NewStore(),
		audit: &testutil.SyncBuffer{}, registry: metrics.NewRegistry(), h: map[string]http.Handler{}, raw: map[string]http.Handler{}}
	repos = strings.NewReplacer("%[1]s", e.up.URL, "%[2]s", e.up2.URL).Replace(repos)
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
`, repos, condaRules, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokScoped))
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
		e.t.Fatalf("%s %s/%s = %d %.300q, want %d containing %q", method, repo, p, rec.Code, rec.Body, status, sub)
	}
	return rec
}

// push uploads p as a .conda file to repo and returns it.
func (e *env) push(repo string, p fakeupstream.CondaPackage) []byte {
	e.t.Helper()
	b := fakeupstream.CondaFile(e.t, p)
	e.want(http.StatusCreated, "", http.MethodPut, repo, p.Subdir+"/"+p.Stem()+".conda", tokWriter, b)
	return b
}

// pkg is a package for linux-64, "<name>-<version>-<build>".
func pkg(stem string) fakeupstream.CondaPackage { return pkgFor(stem, "linux-64") }

func pkgFor(stem, subdir string) fakeupstream.CondaPackage {
	b, ok := parseStem(stem)
	if !ok {
		panic(stem)
	}
	return fakeupstream.CondaPackage{Name: b.name, Version: b.version, Build: b.build, Subdir: subdir}
}

// document is a repodata.json as a client reads it.
type document struct {
	Info struct {
		Subdir string `json:"subdir"`
	} `json:"info"`
	Packages map[string]map[string]any `json:"packages"`
	Conda    map[string]map[string]any `json:"packages.conda"`
	Removed  []string                  `json:"removed"`
	Version  int                       `json:"repodata_version"`
}

func unzst(t testing.TB, b []byte) []byte {
	t.Helper()
	r, err := decompress.NewZstdReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// repodata reads the index of subdir in both forms, which must agree.
func (e *env) repodata(repo, subdir, token string) document {
	e.t.Helper()
	zst := unzst(e.t, e.want(http.StatusOK, "", http.MethodGet, repo, subdir+"/repodata.json.zst", token, nil).Body.Bytes())
	plain := e.want(http.StatusOK, "", http.MethodGet, repo, subdir+"/repodata.json", token, nil)
	if !bytes.Equal(zst, plain.Body.Bytes()) || plain.Header().Get("Content-Length") != fmt.Sprint(len(zst)) {
		e.t.Fatalf("the two forms of the index differ:\n%.1000s\n%.1000s", zst, plain.Body)
	}
	var d document
	if err := json.Unmarshal(zst, &d); err != nil {
		e.t.Fatalf("%v\n%.2000s", err, zst)
	}
	if _, name, _ := cutLast(subdir, '/'); d.Info.Subdir != name && d.Info.Subdir != subdir || d.Version != 1 || d.Packages == nil || d.Conda == nil {
		e.t.Fatalf("not a repodata.json of %s: %.500s", subdir, zst)
	}
	return d
}

// files are the files d lists, sorted.
func (d document) files() string {
	return strings.Join(append(slices.Sorted(maps.Keys(d.Packages)), slices.Sorted(maps.Keys(d.Conda))...), " ")
}

func (e *env) wantFiles(repo, subdir, token, want string) {
	e.t.Helper()
	if got := e.repodata(repo, subdir, token).files(); got != want {
		e.t.Fatalf("%s of %s lists %q, want %q", subdir, repo, got, want)
	}
}

// audited reports whether an audit event has action and coords, and rule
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

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
