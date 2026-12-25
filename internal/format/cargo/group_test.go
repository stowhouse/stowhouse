package cargo

import (
	"bytes"
	"context"
	"encoding/json"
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

// groupEnv is a cargo group (all) of two proxies (pub, pub2) around a
// hosted repository (int), behind the server's authentication middleware.
type groupEnv struct {
	t       *testing.T
	up, up2 *fakeupstream.Cargo
	h       map[string]http.Handler
	types   map[string]string
}

// Member implements format.Members.
func (e *groupEnv) Member(name string) (format.Member, bool) {
	h, ok := e.h[name]
	if !ok {
		return format.Member{}, false
	}
	return format.Member{Name: name, Type: e.types[name], Format: config.FormatCargo, Handler: h}, true
}

func newGroupEnv(t *testing.T, anonymous bool) *groupEnv {
	t.Helper()
	e := &groupEnv{t: t, up: fakeupstream.NewCargo(t), up2: fakeupstream.NewCargo(t), h: map[string]http.Handler{}, types: map[string]string{}}
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
osv: {enabled: false}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: pub, format: cargo, type: proxy, upstream: {url: %q}, policy: [no-new]}
  - {name: int, format: cargo, type: hosted}
  - {name: pub2, format: cargo, type: proxy, upstream: {url: %q}}
  - {name: all, format: cargo, type: group, group: {members: [pub, int, pub2], writable_member: int, exclusive: ["corp-*"]}}
policy:
  rules:
    - name: no-new
      type: package-list
      package_list: {deny: [{ecosystem: cargo, packages: ["stw-lib"], versions: [">=1.3.0"], reason: too new}]}
auth:
  anonymous_read: %t
  tokens:
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %s, repositories: ["*"], scopes: [read, delete]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write], paths: ["acme-*"]}
`, e.up.URL, e.up2.URL, anonymous, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokScoped))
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
		req.Header.Set("Authorization", token)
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

// listed is the versions of crate's index file in the group, in order.
func (e *groupEnv) listed(crate string) string {
	e.t.Helper()
	body := e.want(http.StatusOK, "", http.MethodGet, indexPath(crate), tokReader, nil).Body.String()
	var out []string
	for _, l := range lines(e.t, body) {
		out = append(out, l.Vers)
	}
	return strings.Join(out, " ")
}

func download(crate, vers string) string { return "api/v1/crates/" + crate + "/" + vers + "/download" }

// TestGroup: one sparse index lists the members' versions, each from the
// first member that has it, routes a download to that member, and keeps
// the proxies away from a crate that is or was hosted, or is exclusive.
func TestGroup(t *testing.T) {
	e := newGroupEnv(t, false)
	old := time.Now().Add(-30 * 24 * time.Hour)
	e.up.Add(t, "stw-lib", "1.0.0", nil, old)
	e.up.Add(t, "stw-lib", "1.3.0", nil, old)
	e.up2.Add(t, "stw-lib", "1.0.0", nil, old.Add(time.Hour))
	e.up2.Add(t, "stw-lib", "1.2.0", nil, old)
	e.up2.Add(t, "stw-lib", "1.3.0", nil, old)

	var cfg hostedConfig
	rec := e.want(http.StatusOK, "", http.MethodGet, "config.json", tokReader, nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil || !strings.HasSuffix(cfg.DL, "/repository/all/"+dlTemplate) || !strings.HasSuffix(cfg.API, "/repository/all") || !cfg.AuthRequired {
		t.Errorf("config.json = %s (%v)", rec.Body, err)
	}

	// 1.3.0, which the first proxy's policy refuses, is not taken from
	// the second; 1.0.0 is the first proxy's.
	if got := e.listed("stw-lib"); got != "1.0.0 1.2.0" {
		t.Errorf("merged index = %q", got)
	}
	first := e.do(http.MethodGet, "pub", download("stw-lib", "1.0.0"), tokReader, nil).Body.Bytes()
	if got := e.want(http.StatusOK, "", http.MethodGet, download("stw-lib", "1.0.0"), tokReader, nil); len(first) == 0 || !bytes.Equal(got.Body.Bytes(), first) {
		t.Error("1.0.0 is not the first proxy's file")
	}
	e.want(http.StatusOK, "", http.MethodGet, download("stw-lib", "1.2.0"), tokReader, nil)
	e.want(http.StatusForbidden, "too new", http.MethodGet, download("stw-lib", "1.3.0"), tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, download("stw-lib", "7.0.0"), tokReader, nil)
	rec = e.want(http.StatusOK, "", http.MethodGet, indexPath("stw-lib"), tokReader, nil)
	if rec.Header().Get(format.HeaderRefusedVersions) != "" {
		t.Error("the group's answer carries an internal header")
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, format.MountPath("all")+indexPath("stw-lib"), nil)
	req.Header.Set("Authorization", tokReader)
	req.Header.Set("If-None-Match", rec.Header().Get("ETag"))
	cond := httptest.NewRecorder()
	e.h["all"].ServeHTTP(cond, req)
	if cond.Code != http.StatusNotModified {
		t.Errorf("revalidation = %d", cond.Code)
	}

	// A hosted crate: published through the group, and nothing of it
	// comes from a proxy, whatever the version.
	e.up.Add(t, "acme-lib", "9.9.9", nil, old)
	e.up2.Add(t, "acme-lib", "9.9.9", nil, old)
	body := publishBody(metadataOf("acme-lib", "0.1.0"), crateOf(t, "acme-lib", "0.1.0", "MIT"))
	e.want(http.StatusForbidden, "", http.MethodPut, "api/v1/crates/new", tokReader, body)
	e.want(http.StatusOK, "", http.MethodPut, "api/v1/crates/new", tokScoped, body)
	if got := e.listed("acme-lib"); got != "0.1.0" {
		t.Errorf("a hosted crate's index = %q", got)
	}
	e.want(http.StatusOK, "", http.MethodGet, download("acme-lib", "0.1.0"), tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, download("acme-lib", "9.9.9"), tokReader, nil)
	// Search is the hosted member's.
	e.want(http.StatusOK, "acme-lib", http.MethodGet, "api/v1/crates?q=acme", tokReader, nil)
	// Yank through the group.
	e.want(http.StatusOK, "", http.MethodDelete, "api/v1/crates/acme-lib/0.1.0/yank", tokWriter, nil)
	if l := lines(t, e.want(http.StatusOK, "", http.MethodGet, indexPath("acme-lib"), tokReader, nil).Body.String()); len(l) != 1 || !l[0].Yanked {
		t.Errorf("the yank did not reach the index: %+v", l)
	}
	// Claimed: also when nothing of it is left.
	e.want(http.StatusOK, "", http.MethodDelete, "api/v1/crates/acme-lib/0.1.0", tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, indexPath("acme-lib"), tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, download("acme-lib", "9.9.9"), tokReader, nil)
	for _, p := range append(e.up.Requests(), e.up2.Requests()...) {
		if strings.Contains(p, "acme-lib") {
			t.Errorf("an upstream was asked for the hosted crate: %s", p)
		}
	}

	// Exclusive.
	e.up.Add(t, "corp-x", "1.0.0", nil, old)
	if rec := e.do(http.MethodGet, "pub", indexPath("corp-x"), tokReader, nil); rec.Code != http.StatusOK {
		t.Fatalf("the proxy itself = %d", rec.Code)
	}
	e.want(http.StatusNotFound, "", http.MethodGet, indexPath("corp-x"), tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, download("corp-x", "1.0.0"), tokReader, nil)

	// Authorization is the group's.
	e.want(http.StatusForbidden, "", http.MethodGet, indexPath("stw-lib"), tokScoped, nil)
	e.want(http.StatusUnauthorized, "", http.MethodGet, indexPath("stw-lib"), "", nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "nothing", tokReader, nil)
}

// TestGroupCargoClient runs the real cargo against a group: `cargo
// publish` through it, then a build that takes one crate from the hosted
// member and one from a proxy, and never a public crate under the
// internal name.
func TestGroupCargoClient(t *testing.T) {
	e := newGroupEnv(t, true)
	old := time.Now().Add(-30 * 24 * time.Hour)
	e.up.Add(t, "stw-dep", "0.1.0", nil, old)
	e.up.Add(t, "stw-top", "1.0.0", []fakeupstream.CargoDep{{Name: "stw-dep", Req: "^0.1"}}, old)
	e.up.Add(t, "acme-lib", "0.9.0", nil, old)
	mux := http.NewServeMux()
	mux.Handle(format.MountPath("all"), e.h["all"])
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := newCargoClient(t, srv.URL+"/repository/all", "CARGO_REGISTRIES_STOWHOUSE_TOKEN="+tokWriter)

	lib := t.TempDir()
	manifest := "[package]\nname = \"acme-lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\ndescription = \"a test crate\"\nlicense = \"MIT\"\n"
	if err := os.WriteFile(filepath.Join(lib, "Cargo.toml"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(lib, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lib, "src", "lib.rs"), []byte("pub const ANSWER: u32 = 42;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := c.run(t, lib, "publish", "--registry", "stowhouse", "--no-verify", "--allow-dirty"); err != nil {
		t.Fatalf("cargo publish through the group: %v\n%s", err, out)
	}
	if rec := e.do(http.MethodGet, "int", indexPath("acme-lib"), tokReader, nil); rec.Code != http.StatusOK {
		t.Fatalf("the publish did not reach the writable member: %d %s", rec.Code, rec.Body)
	}

	dir := project(t, `stw-top = "1"`, `acme-lib = "*"`)
	if out, err := c.run(t, dir, "generate-lockfile"); err != nil {
		t.Fatalf("cargo generate-lockfile: %v\n%s", err, out)
	}
	lock, err := os.ReadFile(filepath.Join(dir, "Cargo.lock")) //nolint:gosec // Test temp dir.
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"name = \"acme-lib\"\nversion = \"0.1.0\"", "name = \"stw-dep\"\nversion = \"0.1.0\"", "name = \"stw-top\"\nversion = \"1.0.0\""} {
		if !strings.Contains(string(lock), want) {
			t.Errorf("Cargo.lock lacks %q:\n%s", want, lock)
		}
	}
	if strings.Contains(string(lock), "0.9.0") {
		t.Errorf("Cargo.lock has the public crate under the internal name:\n%s", lock)
	}
	if out, err := c.run(t, dir, "fetch"); err != nil {
		t.Fatalf("cargo fetch: %v\n%s", err, out)
	}
}
