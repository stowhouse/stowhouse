package goproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

const (
	groupPub  = "example.org/pub/lib"
	groupTeam = "example.com/team/lib"
)

// groupEnv is a go group (all) of two proxies (pub, pub2) around a hosted
// repository (int), behind the server's authentication middleware.
type groupEnv struct {
	t       *testing.T
	up, up2 *fakeupstream.Go
	h       map[string]http.Handler
	types   map[string]string
}

// Member implements format.Members.
func (e *groupEnv) Member(name string) (format.Member, bool) {
	h, ok := e.h[name]
	if !ok {
		return format.Member{}, false
	}
	return format.Member{Name: name, Type: e.types[name], Format: config.FormatGo, Handler: h}, true
}

func newGroupEnv(t *testing.T, anonymous bool) *groupEnv {
	t.Helper()
	e := &groupEnv{t: t, up: fakeupstream.NewGo(t), up2: fakeupstream.NewGo(t), h: map[string]http.Handler{}, types: map[string]string{}}
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
osv: {enabled: false}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: pub, format: go, type: proxy, upstream: {url: %q}, go: {sumdb: {name: %s, url: %q, public_key: %q}}, policy: [no-new]}
  - {name: int, format: go, type: hosted}
  - {name: pub2, format: go, type: proxy, upstream: {url: %q}, go: {sumdb: {name: %s, url: %q, public_key: %q}}}
  - {name: all, format: go, type: group, group: {members: [pub, int, pub2], writable_member: int, exclusive: ["corp.example/**"]}}
policy:
  rules:
    - name: no-new
      type: package-list
      package_list: {deny: [{ecosystem: go, packages: [%q], versions: [">=1.3.0"], reason: too new}]}
auth:
  anonymous_read: %t
  tokens:
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %s, repositories: ["*"], scopes: [read, delete]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write], paths: ["example.com/team/*"]}
`, e.up.URL, e.up.SumDBName, e.up.SumDBURL, e.up.SumDBKey, e.up2.URL, e.up2.SumDBName, e.up2.SumDBURL, e.up2.SumDBKey, groupPub,
		anonymous, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokScoped))
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatalf("%v\n%s", err, src)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	store := testutil.NewStore()
	fs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(fs, store)
	rec, err := audit.New(audit.Options{Output: &testutil.SyncBuffer{}, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	m := metrics.New(metrics.NewRegistry())
	for _, repo := range cfg.Repositories {
		deps := format.Deps{Hosted: store, Members: e, Blobs: fs, Audit: rec, Metrics: m, Auth: authn, Usage: store, Search: store}
		if repo.Type != config.TypeGroup {
			if deps.Policy, err = policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), Store: store}); err != nil {
				t.Fatal(err)
			}
		}
		var h http.Handler
		switch repo.Type {
		case config.TypeProxy:
			repo.Upstream.MetadataTTL = config.Duration(time.Nanosecond)
			repo.Upstream.Timeout = config.Duration(time.Minute)
			if deps.Upstream, err = upstream.New(upstream.Options{Repo: repo.Name, Config: repo.Upstream, Blobs: fs, Meta: store}); err != nil {
				t.Fatal(err)
			}
			sum := repo.Upstream
			sum.URL = repo.Go.SumDB.URL
			if deps.SumDB, err = upstream.New(upstream.Options{Repo: repo.Name + "/sumdb", Config: sum, Blobs: fs, Meta: store}); err != nil {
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
		e.types[repo.Name] = repo.Type
	}
	return e
}

func (e *groupEnv) do(method, repo, p, token string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, format.MountPath(repo)+p, bytes.NewReader(body))
	if body == nil {
		req.ContentLength = 0
	}
	if token != "" {
		req.SetBasicAuth("token", token)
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

func (e *groupEnv) want(status int, sub, method, p, token string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	rec := e.do(method, "all", p, token, body)
	if rec.Code != status || !strings.Contains(rec.Body.String(), sub) {
		e.t.Fatalf("%s all/%s = %d %.300q, want %d containing %q", method, p, rec.Code, rec.Body, status, sub)
	}
	return rec
}

func (e *groupEnv) list(mod string) string {
	e.t.Helper()
	return e.want(http.StatusOK, "", http.MethodGet, mod+"/@v/list", tokReader, nil).Body.String()
}

// TestGroup: one GOPROXY URL lists the members' versions merged, serves a
// version from the first member that has it, and keeps the proxies away
// from a module path that is or was hosted, or is exclusive.
func TestGroup(t *testing.T) {
	e := newGroupEnv(t, false)
	old := time.Now().Add(-30 * 24 * time.Hour)
	lib := map[string]string{"lib.go": "package lib\n"}
	e.up.Add(t, groupPub, "v1.1.0", lib, old)
	e.up.Add(t, groupPub, "v1.0.0", lib, old)
	e.up.Add(t, groupPub, "v1.3.0", lib, old)
	e.up2.Add(t, groupPub, "v1.2.0", lib, old)
	e.up2.Add(t, groupPub, "v1.3.0", lib, old)

	// Merged and sorted; v1.3.0, which the first proxy's policy refuses,
	// is not taken from the second.
	if got := e.list(groupPub); got != "v1.0.0\nv1.1.0\nv1.2.0\n" {
		t.Errorf("merged list = %q", got)
	}
	e.want(http.StatusOK, `"Version":"v1.2.0"`, http.MethodGet, groupPub+"/@latest", tokReader, nil)
	for _, v := range []string{"v1.1.0", "v1.2.0"} {
		for _, ext := range []string{".info", ".mod", ".zip"} {
			e.want(http.StatusOK, "", http.MethodGet, groupPub+"/@v/"+v+ext, tokReader, nil)
		}
	}
	e.want(http.StatusForbidden, "too new", http.MethodGet, groupPub+"/@v/v1.3.0.zip", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, groupPub+"/@v/v7.0.0.zip", tokReader, nil)
	rec := e.want(http.StatusOK, "", http.MethodGet, groupPub+"/@v/list", tokReader, nil)
	for _, k := range []string{format.HeaderRefusedVersions, format.HeaderHostedClaim} {
		if rec.Header().Get(k) != "" {
			t.Errorf("the group's answer carries the internal header %s", k)
		}
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, format.MountPath("all")+groupPub+"/@v/list", nil)
	req.SetBasicAuth("token", tokReader)
	req.Header.Set("If-None-Match", rec.Header().Get("ETag"))
	cond := httptest.NewRecorder()
	e.h["all"].ServeHTTP(cond, req)
	if cond.Code != http.StatusNotModified {
		t.Errorf("revalidation = %d", cond.Code)
	}

	// The checksum database of a proxy member, through the group.
	e.want(http.StatusOK, "", http.MethodGet, "sumdb/"+e.up.SumDBName+"/supported", tokReader, nil)
	e.want(http.StatusOK, e.up.SumDBName, http.MethodGet, "sumdb/"+e.up.SumDBName+"/latest", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "sumdb/sum.other.example/supported", tokReader, nil)

	// A hosted module path: published through the group, and nothing of
	// it comes from a proxy, whatever the version.
	e.up.Add(t, groupTeam, "v1.9.9", lib, old)
	e.up2.Add(t, groupTeam, "v1.9.9", lib, old)
	z := moduleZip(t, groupTeam, "v1.0.0", map[string]string{"lib.go": "package lib // mine\n"})
	e.want(http.StatusForbidden, "", http.MethodPut, zipPath(t, groupTeam, "v1.0.0", ".zip"), tokReader, z)
	e.want(http.StatusCreated, "", http.MethodPut, zipPath(t, groupTeam, "v1.0.0", ".zip"), tokScoped, z)
	if rec := e.do(http.MethodGet, "int", groupTeam+"/@v/list", tokReader, nil); rec.Body.String() != "v1.0.0\n" {
		t.Errorf("the writable member's list = %d %q", rec.Code, rec.Body)
	}
	if got := e.list(groupTeam); got != "v1.0.0\n" {
		t.Errorf("a hosted module's list = %q", got)
	}
	e.want(http.StatusOK, `"Version":"v1.0.0"`, http.MethodGet, groupTeam+"/@latest", tokReader, nil)
	if got := e.want(http.StatusOK, "", http.MethodGet, groupTeam+"/@v/v1.0.0.zip", tokReader, nil); !bytes.Equal(got.Body.Bytes(), z) {
		t.Error("another zip of the hosted version")
	}
	for _, ext := range []string{".info", ".mod", ".zip"} {
		e.want(http.StatusNotFound, "", http.MethodGet, groupTeam+"/@v/v1.9.9"+ext, tokReader, nil)
	}
	// Claimed: also when nothing of it is left.
	e.want(http.StatusForbidden, "", http.MethodDelete, zipPath(t, groupTeam, "v1.0.0", ".zip"), tokWriter, nil)
	e.want(http.StatusNoContent, "", http.MethodDelete, zipPath(t, groupTeam, "v1.0.0", ".zip"), tokDeleter, nil)
	for _, p := range []string{"/@v/list", "/@latest", "/@v/v1.9.9.zip"} {
		e.want(http.StatusNotFound, "", http.MethodGet, groupTeam+p, tokReader, nil)
	}
	for _, p := range append(e.up.Requests(), e.up2.Requests()...) {
		if strings.Contains(p, groupTeam) {
			t.Errorf("an upstream was asked for the hosted module: %s", p)
		}
	}

	// Exclusive.
	e.up.Add(t, "corp.example/x", "v1.0.0", lib, old)
	if rec := e.do(http.MethodGet, "pub", "corp.example/x/@v/list", tokReader, nil); rec.Code != http.StatusOK {
		t.Fatalf("the proxy itself = %d", rec.Code)
	}
	for _, p := range []string{"/@v/list", "/@latest", "/@v/v1.0.0.zip"} {
		e.want(http.StatusNotFound, "", http.MethodGet, "corp.example/x"+p, tokReader, nil)
	}

	// A module without a tagged version: @latest is a member's.
	e.up2.Add(t, "example.org/untagged", pseudo, lib, old)
	if got := e.list("example.org/untagged"); got != "" {
		t.Errorf("list of a module without tags = %q", got)
	}
	e.want(http.StatusOK, pseudo, http.MethodGet, "example.org/untagged/@latest", tokReader, nil)

	// Authorization is the group's: a token held to paths reads no other.
	e.want(http.StatusForbidden, "", http.MethodGet, groupPub+"/@v/list", tokScoped, nil)
	e.want(http.StatusUnauthorized, "", http.MethodGet, groupPub+"/@v/list", "", nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "nothing", tokReader, nil)
}

// TestGroupProxyDown: a proxy that does not answer is no reason to hide
// what another has, and its failure is the answer for what none has.
func TestGroupProxyDown(t *testing.T) {
	e := newGroupEnv(t, false)
	old := time.Now().Add(-30 * 24 * time.Hour)
	e.up2.Add(t, groupPub, "v1.2.0", map[string]string{"lib.go": "package lib\n"}, old)
	e.up.SetDown(true)
	if got := e.list(groupPub); got != "v1.2.0\n" {
		t.Errorf("list = %q", got)
	}
	e.want(http.StatusOK, "", http.MethodGet, groupPub+"/@v/v1.2.0.zip", tokReader, nil)
	if rec := e.do(http.MethodGet, "all", "example.org/none/@v/list", tokReader, nil); rec.Code < 500 {
		t.Errorf("a module only the failing proxy may have = %d", rec.Code)
	}
}

// TestGroupGoClient runs the real go command against a group: a public
// module verified through the group's checksum database pass-through, a
// hosted module named in GONOSUMDB, and a build that needs both.
func TestGroupGoClient(t *testing.T) {
	e := newGroupEnv(t, true)
	e.up.SetList(toml, "v0.1.0", "v0.2.0")
	e.up2.SetList(toml, "v0.1.0")
	z := moduleZip(t, groupTeam, "v1.4.0", map[string]string{"lib.go": "package lib\n\n// Answer is 42.\nconst Answer = 42\n"})
	e.want(http.StatusCreated, "", http.MethodPut, zipPath(t, groupTeam, "v1.4.0", ".zip"), tokWriter, z)
	paths := &pathLog{}
	mux := http.NewServeMux()
	mux.Handle(format.MountPath("all"), paths.wrap(e.h["all"]))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := newGoClient(t, srv.URL+"/repository/all", e.up.SumDBKey, "GONOSUMDB=example.com/team")

	dir := t.TempDir()
	if out, err := c.run(t, dir, "mod", "init", "example.com/app"); err != nil {
		t.Fatalf("go mod init: %v\n%s", err, out)
	}
	main := "package main\n\nimport (\n\t\"fmt\"\n\n\t\"" + toml + "\"\n\t\"" + groupTeam + "\"\n)\n\n" +
		"func main() {\n\tvar v struct{}\n\t_, _ = toml.Decode(\"\", &v)\n\tfmt.Println(lib.Answer)\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(main), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := c.run(t, dir, "get", toml, groupTeam); err != nil {
		t.Fatalf("go get: %v\n%s", err, out)
	}
	gomod, err := os.ReadFile(filepath.Join(dir, "go.mod")) //nolint:gosec // Test temp dir.
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{toml + " v0.2.0", groupTeam + " v1.4.0"} {
		if !strings.Contains(string(gomod), want) {
			t.Errorf("go.mod does not require %s:\n%s", want, gomod)
		}
	}
	if out, err := c.run(t, dir, "run", "."); err != nil || strings.TrimSpace(out) != "42" {
		t.Fatalf("go run: %v\n%s", err, out)
	}
	var sumdb, hostedLookup bool
	for _, p := range paths.list() {
		if strings.Contains(p, "/sumdb/"+e.up.SumDBName+"/lookup/") {
			sumdb = true
			hostedLookup = hostedLookup || strings.Contains(p, groupTeam)
		}
	}
	if !sumdb || hostedLookup {
		t.Errorf("checksum database through the group: read %t, asked for the hosted module %t: %v", sumdb, hostedLookup, paths.list())
	}
	// Without GONOSUMDB the hosted module fails closed: no database has it.
	strict := newGoClient(t, srv.URL+"/repository/all", e.up.SumDBKey)
	if out, err := strict.run(t, t.TempDir(), "mod", "download", groupTeam+"@v1.4.0"); err == nil {
		t.Errorf("a hosted module verified against a checksum database that does not have it\n%s", out)
	}
}
