package helm

import (
	"bytes"
	"compress/gzip"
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

	"go.yaml.in/yaml/v3"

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
	tokWriter  = "stw_helm_writer"  // read, write on every repository
	tokReader  = "stw_helm_reader"  // read
	tokDeleter = "stw_helm_deleter" // read, delete
	tokScoped  = "stw_helm_scoped"  // read, write on acme-*
)

// env is a set of helm repositories behind the server's authentication
// middleware, with two fake upstreams.
type env struct {
	t        *testing.T
	up, up2  *fakeupstream.Helm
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
	return format.Member{Name: name, Type: typ, Format: config.FormatHelm, Handler: h}, true
}

// newEnv builds the repositories of the YAML list repos, in which %[1]s
// and %[2]s are the fakes' URLs, with the policy rules helmRules.
func newEnv(t *testing.T, repos string) *env {
	t.Helper()
	e := &env{t: t, up: fakeupstream.NewHelm(t), up2: fakeupstream.NewHelm(t), store: testutil.NewStore(),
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
`, repos, helmRules, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokScoped))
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

func (e *env) push(repo string, name, vers, extra string) []byte {
	e.t.Helper()
	b := fakeupstream.HelmChart(e.t, name, vers, extra)
	e.want(http.StatusCreated, "", http.MethodPut, repo, chartPath(name, vers), tokWriter, b)
	return b
}

// servedIndex is an index as a client reads it.
type servedIndex struct {
	APIVersion string                  `yaml:"apiVersion"`
	Entries    map[string][]indexEntry `yaml:"entries"`
	Generated  string                  `yaml:"generated"`
	ServerInfo struct {
		ContextPath string `yaml:"contextPath"`
	} `yaml:"serverInfo"`
}

// parseServed reads b as YAML and as JSON, which must agree on the charts.
func parseServed(t testing.TB, b []byte) servedIndex {
	t.Helper()
	var x servedIndex
	if err := yaml.Unmarshal(b, &x); err != nil {
		t.Fatalf("the index is not YAML: %v\n%.2000s", err, b)
	}
	var j struct {
		Entries map[string]json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(b, &j); err != nil || len(j.Entries) != len(x.Entries) {
		t.Fatalf("the index is not the same as JSON: %v\n%.2000s", err, b)
	}
	return x
}

func (e *env) index(repo, token string) servedIndex {
	e.t.Helper()
	return parseServed(e.t, e.want(http.StatusOK, "", http.MethodGet, repo, indexFile, token, nil).Body.Bytes())
}

// list is x as "name@version ..." in the order served, charts by name.
func (x servedIndex) list() string {
	var out []string
	for _, n := range slices.Sorted(maps.Keys(x.Entries)) {
		for _, v := range x.Entries[n] {
			out = append(out, n+"@"+v.Version)
		}
	}
	return strings.Join(out, " ")
}

func (e *env) wantIndex(repo, token, want string) {
	e.t.Helper()
	if got := e.index(repo, token).list(); got != want {
		e.t.Fatalf("index of %s lists %q, want %q", repo, got, want)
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

// unpack is the document body holds.
func unpack(t testing.TB, body *rendered) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(body.gz))
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil || int64(len(b)) != body.size || sha256.Sum256(b) != body.sum {
		t.Fatalf("the rendered index is not what it says it is: %v", err)
	}
	return b
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
