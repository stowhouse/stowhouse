package npm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// Tokens of the group test configuration.
const (
	tokGroupReader = "stw_npm_group_reader" // read on the groups only
	tokGroupWriter = "stw_npm_group_writer" //nolint:gosec // Test token: read, write on "all" only.
	tokPublisher   = "stw_npm_publisher"    // read, write on "all" and "internal"
	tokGroupScoped = "stw_npm_group_scoped" // read on "all", paths @acme/*
	tokMaintainer  = "stw_npm_maintainer"   // read, write, delete on "all" and "internal"
	tokGroupAdmin  = "stw_npm_group_admin"  // admin
)

// groupEnv is npm group "all" over hosted "internal" (osv-malicious,
// writable), hosted "internal2" and the fixture proxy "npm-proxy", and
// group "ro" over the proxy alone, without a writable member.
type groupEnv struct {
	t       *testing.T
	proxy   *env
	store   *hostedStore
	members map[string]format.Member
	reg     *metrics.Registry
	h       map[string]http.Handler
}

// groupMembers resolves members from a map.
type groupMembers map[string]format.Member

func (m groupMembers) Member(name string) (format.Member, bool) {
	r, ok := m[name]
	return r, ok
}

func newGroupEnv(t *testing.T) *groupEnv {
	t.Helper()
	src := `version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: internal, format: npm, type: hosted, policy: [mal]}
  - {name: internal2, format: npm, type: hosted}
  - {name: npm-proxy, format: npm, type: proxy, upstream: {url: "https://registry.example"}}
  - {name: all, format: npm, type: group, group: {members: [internal, internal2, npm-proxy], writable_member: internal}}
  - {name: ro, format: npm, type: group, group: {members: [npm-proxy]}}
  - {name: excl, format: npm, type: group, group: {members: [internal, npm-proxy], exclusive: ["@acme/*", "is-*"]}}
policy:
  rules:
    - {name: mal, type: osv-malicious, on_error: fail-closed}
auth:
  tokens:
    - {name: reader, sha256: ` + auth.Hash(tokGroupReader) + `, repositories: [all, ro, excl], scopes: [read]}
    - {name: groupwriter, sha256: ` + auth.Hash(tokGroupWriter) + `, repositories: [all], scopes: [read, write]}
    - {name: publisher, sha256: ` + auth.Hash(tokPublisher) + `, repositories: [all, internal], scopes: [read, write]}
    - {name: scoped, sha256: ` + auth.Hash(tokGroupScoped) + `, repositories: [all], scopes: [read], paths: ["@acme/*"]}
    - {name: maintainer, sha256: ` + auth.Hash(tokMaintainer) + `, repositories: [all, internal], scopes: [read, write, delete]}
    - {name: admin, sha256: ` + auth.Hash(tokGroupAdmin) + `, repositories: ["*"], scopes: [admin]}
`
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	store := &hostedStore{Store: testutil.NewStore(), fail: map[string]error{}}
	e := &groupEnv{t: t, proxy: newEnv(t, envOptions{claims: storeClaims{store}, search: store}), store: store,
		members: map[string]format.Member{}, reg: metrics.NewRegistry(), h: map[string]http.Handler{}}
	err = e.store.ReplaceMalicious(t.Context(), "npm", []meta.MaliciousRecord{{Ecosystem: "npm", Name: "evil", ID: "MAL-1", Versions: []string{"1.0.1"}}},
		meta.FeedState{Ecosystem: "npm", ETag: `"feed-1"`, LastSuccess: time.Now(), LastAttempt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	blobs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, e.store)
	rec, err := audit.New(audit.Options{Output: io.Discard, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	m := metrics.New(e.reg)
	for _, repo := range cfg.Repositories {
		switch repo.Type {
		case config.TypeHosted:
			eng, err := policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), Store: e.store})
			if err != nil {
				t.Fatal(err)
			}
			h, err := NewHosted(repo, format.Deps{Hosted: e.store, Blobs: blobs, Policy: eng, Audit: rec, Auth: authn, Search: e.store,
				Provenance: testRecorder(t, e.store, blobs)})
			if err != nil {
				t.Fatal(err)
			}
			e.members[repo.Name] = format.Member{Name: repo.Name, Type: repo.Type, Format: repo.Format, Handler: authn.WritableMiddleware(repo.Name, h)}
		case config.TypeProxy:
			e.members[repo.Name] = format.Member{Name: repo.Name, Type: repo.Type, Format: repo.Format, Handler: authn.Middleware(repo.Name, e.proxy.handler)}
		}
	}
	for _, repo := range cfg.Repositories {
		if repo.Type != config.TypeGroup {
			continue
		}
		var f format.Format = Format{}
		h, err := f.(format.GroupFormat).NewGroupHandler(repo, format.Deps{Members: groupMembers(e.members), Auth: authn, Metrics: m, Search: e.store, Hosted: e.store})
		if err != nil {
			t.Fatal(err)
		}
		e.h[repo.Name] = authn.GroupMiddleware(repo.Name, h)
	}
	for name, mem := range e.members {
		e.h[name] = mem.Handler
	}
	return e
}

// do sends method to /repository/<repo><path> with token and hdr pairs.
func (e *groupEnv) do(method, repo, path, token string, body io.Reader, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, "/repository/"+repo+path, body)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	e.h[repo].ServeHTTP(rec, req)
	e.proxy.inflight.Wait()
	return rec
}

// publish publishes name@ver with tarball tgz to repo through path
// "/<name>" as token.
func (e *groupEnv) publish(repo, token, name, ver, tgz string) *httptest.ResponseRecorder {
	e.t.Helper()
	b, err := json.Marshal(publishDoc(name, ver, tgz))
	if err != nil {
		e.t.Fatal(err)
	}
	return e.do(http.MethodPut, repo, "/"+escapedName(name), token, bytes.NewReader(b), "Content-Type", "application/json")
}

// packument GETs name's packument from repo as the reader and decodes it.
func (e *groupEnv) packument(repo, name string) map[string]any {
	e.t.Helper()
	rec := e.do(http.MethodGet, repo, "/"+escapedName(name), tokGroupReader, nil)
	wantCode(e.t, "GET packument "+name, rec, http.StatusOK)
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		e.t.Fatal(err)
	}
	return doc
}

func (e *groupEnv) metrics() string {
	var b bytes.Buffer
	e.reg.WriteTo(&b)
	return b.String()
}

func tarballURL(t *testing.T, doc map[string]any, ver string) string {
	t.Helper()
	dist, _ := manifestOf(t, doc, ver)["dist"].(map[string]any)
	s, _ := dist["tarball"].(string)
	return s
}

// TestGroupMerge merges two hosted members' versions of one package: an
// earlier member wins a version and a dist-tag both have, tarball URLs
// point at the group and tarballs come from the member the version came
// from.
func TestGroupMerge(t *testing.T) {
	e := newGroupEnv(t)
	const name = "@acme/tool"
	wantCode(t, "publish 1.0.0 to internal", e.publish("internal", tokGroupAdmin, name, "1.0.0", "first"), http.StatusCreated)
	wantCode(t, "publish 1.0.0 to internal2", e.publish("internal2", tokGroupAdmin, name, "1.0.0", "second"), http.StatusCreated)
	wantCode(t, "publish 2.0.0 to internal2", e.publish("internal2", tokGroupAdmin, name, "2.0.0", "newer"), http.StatusCreated)

	doc := e.packument("all", name)
	if !hasVersion(doc, "1.0.0") || !hasVersion(doc, "2.0.0") {
		t.Fatalf("merged versions: %v", doc["versions"])
	}
	if got := distTags(doc)["latest"]; got != "1.0.0" {
		t.Errorf("latest = %v, want internal's 1.0.0 (the earlier member's tag wins)", got)
	}
	if got := tarballURL(t, doc, "2.0.0"); got != "http://example.com/repository/all/@acme/tool/-/tool-2.0.0.tgz" {
		t.Errorf("tarball URL %s", got)
	}
	times, _ := doc["time"].(map[string]any)
	if times["1.0.0"] == nil || times["2.0.0"] == nil || times["created"] == nil || times["modified"] == nil {
		t.Errorf("time: %v", times)
	}
	if doc["_rev"] != nil || doc["name"] != name {
		t.Errorf("merged packument has _rev %v, name %v", doc["_rev"], doc["name"])
	}
	for ver, want := range map[string]string{"1.0.0": "first", "2.0.0": "newer"} {
		rec := e.do(http.MethodGet, "all", "/@acme/tool/-/tool-"+ver+".tgz", tokGroupReader, nil)
		if rec.Code != http.StatusOK || rec.Body.String() != want {
			t.Errorf("tarball %s = %d %q, want %q", ver, rec.Code, rec.Body.String(), want)
		}
	}
	// Abbreviated: asked of the members, no time map.
	rec := e.do(http.MethodGet, "all", "/@acme%2ftool", tokGroupReader, nil, "Accept", contentTypeAbbreviated)
	wantCode(t, "abbreviated", rec, http.StatusOK)
	var corgi map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &corgi); err != nil {
		t.Fatal(err)
	}
	if rec.Header().Get("Content-Type") != contentTypeAbbreviated || corgi["time"] != nil || corgi["modified"] == nil || !hasVersion(corgi, "2.0.0") {
		t.Errorf("abbreviated: %s %v", rec.Header().Get("Content-Type"), corgi)
	}
	// ETag and HEAD.
	rec = e.do(http.MethodGet, "all", "/@acme%2ftool", tokGroupReader, nil)
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("no ETag")
	}
	if rec = e.do(http.MethodGet, "all", "/@acme%2ftool", tokGroupReader, nil, "If-None-Match", etag); rec.Code != http.StatusNotModified {
		t.Errorf("If-None-Match: %d", rec.Code)
	}
	if rec = e.do(http.MethodHead, "all", "/@acme%2ftool", tokGroupReader, nil); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD: %d %d bytes", rec.Code, rec.Body.Len())
	}
	// Dist-tags.
	rec = e.do(http.MethodGet, "all", "/-/package/@acme%2ftool/dist-tags", tokGroupReader, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"latest":"1.0.0"`) {
		t.Errorf("dist-tags: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(e.metrics(), `stowhouse_group_member_requests_total{group="all",member="internal2",result="hit"}`) {
		t.Error("member hits not counted")
	}
}

// TestGroupDependencyConfusion publishes an internal package whose name a
// public package also has, at a higher version: the group never shows or
// serves the public one, and never even asks the public registry.
func TestGroupDependencyConfusion(t *testing.T) {
	e := newGroupEnv(t)
	wantCode(t, "publish internal is-number", e.publish("internal", tokGroupAdmin, "is-number", "1.0.0", "internal"), http.StatusCreated)

	doc := e.packument("all", "is-number")
	vs, _ := doc["versions"].(map[string]any)
	if len(vs) != 1 || !hasVersion(doc, "1.0.0") || distTags(doc)["latest"] != "1.0.0" {
		t.Errorf("group packument of an internal name: versions %v, dist-tags %v", vs, distTags(doc))
	}
	if rec := e.do(http.MethodGet, "all", "/is-number/-/is-number-7.0.0.tgz", tokGroupReader, nil); rec.Code != http.StatusNotFound {
		t.Errorf("public tarball of an internal name = %d %s, want 404", rec.Code, rec.Body.String())
	}
	if rec := e.do(http.MethodGet, "all", "/is-number/-/is-number-1.0.0.tgz", tokGroupReader, nil); rec.Body.String() != "internal" {
		t.Errorf("internal tarball = %d %q", rec.Code, rec.Body.String())
	}
	for _, p := range e.proxy.reg.requested() {
		if strings.Contains(p, "is-number") {
			t.Errorf("the public registry was asked %s", p)
		}
	}
	// The proxy-only group still serves the public package.
	if doc := e.packument("ro", "is-number"); !hasVersion(doc, "7.0.0") {
		t.Error("proxy-only group lacks the public versions")
	}
}

// TestGroupProxied serves a public package through the group: tarball URLs
// at the group, the tarball streamed from the proxy.
func TestGroupProxied(t *testing.T) {
	e := newGroupEnv(t)
	doc := e.packument("all", "is-number")
	if got := tarballURL(t, doc, "7.0.0"); got != "http://example.com/repository/all/is-number/-/is-number-7.0.0.tgz" {
		t.Errorf("tarball URL %s", got)
	}
	rec := e.do(http.MethodGet, "all", "/is-number/-/is-number-7.0.0.tgz", tokGroupReader, nil)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), readFixture(t, "tarballs/is-number-7.0.0.tgz")) {
		t.Errorf("proxied tarball = %d, %d bytes", rec.Code, rec.Body.Len())
	}
	if rec := e.do(http.MethodGet, "all", "/no-such-package-anywhere", tokGroupReader, nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown package = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "all", "/no-such-package-anywhere/-/no-such-package-anywhere-1.0.0.tgz", tokGroupReader, nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown tarball = %d", rec.Code)
	}
}

// TestGroupPolicyRefusalFinal: a hosted member's refusal is the group's
// answer, never a fall-through.
func TestGroupPolicyRefusalFinal(t *testing.T) {
	e := newGroupEnv(t)
	wantCode(t, "publish evil 1.0.1", e.publish("internal", tokGroupAdmin, "evil", "1.0.1", "bad"), http.StatusCreated)
	wantCode(t, "publish evil 1.0.1 to internal2", e.publish("internal2", tokGroupAdmin, "evil", "1.0.1", "also"), http.StatusCreated)
	if rec := e.do(http.MethodGet, "all", "/evil", tokGroupReader, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "MAL-1") {
		t.Errorf("packument = %d %s, want internal's 403", rec.Code, rec.Body.String())
	}
	if rec := e.do(http.MethodGet, "all", "/evil/-/evil-1.0.1.tgz", tokGroupReader, nil); rec.Code != http.StatusForbidden {
		t.Errorf("tarball = %d %s, want 403", rec.Code, rec.Body.String())
	}
	if !strings.Contains(e.metrics(), `member="internal",result="refused"`) {
		t.Error("refusal not counted")
	}
}

// TestGroupFailures: a failing hosted member fails the request rather
// than letting a proxy answer; a failing proxy is the answer only when
// nothing else has the package.
func TestGroupFailures(t *testing.T) {
	e := newGroupEnv(t)
	e.store.fail["ListHostedVersions"] = errors.New("database down")
	if rec := e.do(http.MethodGet, "all", "/is-number", tokGroupReader, nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("hosted failure = %d %s, want 500", rec.Code, rec.Body.String())
	}
	if rec := e.do(http.MethodGet, "all", "/is-number/-/is-number-7.0.0.tgz", tokGroupReader, nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("hosted failure on the tarball probe = %d", rec.Code)
	}
	delete(e.store.fail, "ListHostedVersions")
	wantCode(t, "publish", e.publish("internal", tokGroupAdmin, "@acme/x", "1.0.0", "x"), http.StatusCreated)
	e.proxy.reg.setStatus(http.StatusInternalServerError)
	if rec := e.do(http.MethodGet, "all", "/@acme%2fx", tokGroupReader, nil); rec.Code != http.StatusOK {
		t.Errorf("internal package with the upstream down = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "all", "/left-pad", tokGroupReader, nil); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("public package with the upstream down = %d %s, want 503", rec.Code, rec.Body.String())
	}
	if !strings.Contains(e.metrics(), `member="npm-proxy",result="error"`) {
		t.Error("error not counted")
	}
	// A member that is not served answers 503.
	delete(e.members, "internal")
	if rec := e.do(http.MethodGet, "all", "/@acme%2fx", tokGroupReader, nil); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("missing member = %d", rec.Code)
	}
	if rec := e.publish("all", tokPublisher, "@acme/x", "2.0.0", "y"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("publish with the writable member missing = %d", rec.Code)
	}
}

// TestGroupMalformedMember leaves out a member answer that is not a
// packument the group can merge.
func TestGroupMalformedMember(t *testing.T) {
	e := newGroupEnv(t)
	bad := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentTypeJSON)
		switch {
		case strings.HasSuffix(r.URL.Path, "/notjson"):
			_, _ = io.WriteString(w, "{")
		case strings.HasSuffix(r.URL.Path, "/badtime"):
			_, _ = io.WriteString(w, `{"name":"badtime","versions":{},"time":[]}`)
		case strings.HasSuffix(r.URL.Path, "/foreign"):
			_, _ = io.WriteString(w, `{"name":"foreign","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"dist":{"tarball":"https://elsewhere.example/x.tgz"}}},"time":{"modified":"bad"}}`)
		case strings.HasSuffix(r.URL.Path, "/nodist"):
			_, _ = io.WriteString(w, `{"name":"nodist","versions":{"1.0.0":{"version":"1.0.0"}}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	e.members["internal"] = format.Member{Name: "internal", Type: config.TypeHosted, Format: config.FormatNPM, Handler: bad}
	for _, name := range []string{"notjson", "badtime", "nodist"} {
		if rec := e.do(http.MethodGet, "all", "/"+name, tokGroupReader, nil); rec.Code != http.StatusBadGateway {
			t.Errorf("%s: %d %s, want 502", name, rec.Code, rec.Body.String())
		}
	}
	// A version whose tarball is not the member's is left out.
	doc := e.packument("all", "foreign")
	if hasVersion(doc, "1.0.0") {
		t.Error("a version with a foreign tarball URL was merged")
	}
	// ?write=true answers the writable member's own packument.
	if rec := e.do(http.MethodGet, "all", "/notjson?write=true", tokGroupReader, nil); rec.Code != http.StatusBadGateway {
		t.Errorf("write=true of a malformed packument = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "all", "/missing?write=true", tokGroupReader, nil); rec.Code != http.StatusNotFound {
		t.Errorf("write=true of a missing packument = %d", rec.Code)
	}
}

// TestGroupWrites routes writes to the writable member, authorized
// against it, and drives npm's deprecate and unpublish through the group.
func TestGroupWrites(t *testing.T) {
	e := newGroupEnv(t)
	const name = "@acme/lib"
	if rec := e.publish("all", "", name, "1.0.0", "x"); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous publish = %d", rec.Code)
	}
	if rec := e.publish("all", tokGroupWriter, name, "1.0.0", "x"); rec.Code != http.StatusForbidden {
		t.Errorf("publish with write on the group only = %d, want 403 (write is checked against the member)", rec.Code)
	}
	wantCode(t, "publish through the group", e.publish("all", tokPublisher, name, "1.0.0", "one"), http.StatusCreated)
	wantCode(t, "publish 1.1.0 through the group", e.publish("all", tokPublisher, name, "1.1.0", "two"), http.StatusCreated)
	if rec := e.do(http.MethodGet, "internal", "/@acme/lib/-/lib-1.0.0.tgz", tokGroupAdmin, nil); rec.Body.String() != "one" {
		t.Errorf("the writable member lacks the publish: %d", rec.Code)
	}
	if rec := e.publish("ro", tokGroupAdmin, name, "1.0.0", "x"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("publish to a group without a writable member = %d", rec.Code)
	}

	// Dist-tag API.
	if rec := e.do(http.MethodPut, "all", "/-/package/@acme%2flib/dist-tags/stable", tokPublisher, strings.NewReader(`"1.0.0"`), "Content-Type", "application/json"); rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("dist-tag add = %d %s", rec.Code, rec.Body.String())
	}
	rec := e.do(http.MethodGet, "all", "/-/package/@acme%2flib/dist-tags", tokGroupReader, nil)
	if !strings.Contains(rec.Body.String(), `"stable":"1.0.0"`) {
		t.Errorf("dist-tags: %s", rec.Body.String())
	}

	// npm publish reads the writable member's packument: a public name
	// does not stop a first internal publish.
	rec = e.do(http.MethodGet, "all", "/is-number", tokPublisher, nil, "Npm-Command", "publish")
	if rec.Code != http.StatusNotFound {
		t.Errorf("publish's read of a name only the proxy has = %d, want the writable member's 404", rec.Code)
	}
	// npm deprecate and unpublish read with ?write=true and send _rev back.
	rec = e.do(http.MethodGet, "all", "/@acme%2flib?write=true", tokMaintainer, nil)
	wantCode(t, "GET ?write=true", rec, http.StatusOK)
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	rev, _ := doc["_rev"].(string)
	if rev == "" || tarballURL(t, doc, "1.1.0") != "http://example.com/repository/all/@acme/lib/-/lib-1.1.0.tgz" {
		t.Fatalf("write packument: _rev %q, tarball %s", rev, tarballURL(t, doc, "1.1.0"))
	}
	vs, _ := doc["versions"].(map[string]any)
	delete(vs, "1.1.0")
	doc["dist-tags"] = map[string]any{"latest": "1.0.0", "stable": "1.0.0"}
	b, _ := json.Marshal(doc)
	rec = e.do(http.MethodPut, "all", "/@acme%2flib/-rev/"+rev, tokMaintainer, bytes.NewReader(b), "Content-Type", "application/json")
	wantCode(t, "unpublish PUT through the group", rec, http.StatusOK)
	merged := e.packument("all", name)
	if hasVersion(merged, "1.1.0") {
		t.Error("1.1.0 still listed after unpublish")
	}
	if rec := e.do(http.MethodDelete, "all", "/@acme/lib/-/lib-1.1.0.tgz/-rev/"+rev, tokGroupWriter, nil); rec.Code != http.StatusForbidden {
		t.Errorf("delete without delete on the member = %d", rec.Code)
	}
}

// TestGroupAuthorization: the group's read grants every member's content
// with the group's path patterns; whoami and ping.
func TestGroupAuthorization(t *testing.T) {
	e := newGroupEnv(t)
	wantCode(t, "publish", e.publish("internal", tokGroupAdmin, "@acme/a", "1.0.0", "a"), http.StatusCreated)
	wantCode(t, "publish", e.publish("internal", tokGroupAdmin, "other", "1.0.0", "o"), http.StatusCreated)
	for _, tc := range []struct {
		path, token string
		code        int
	}{
		{"/@acme%2fa", tokGroupScoped, http.StatusOK},
		{"/@acme/a/-/a-1.0.0.tgz", tokGroupScoped, http.StatusOK},
		{"/other", tokGroupScoped, http.StatusForbidden},
		{"/other/-/other-1.0.0.tgz", tokGroupScoped, http.StatusForbidden},
		{"/-/package/other/dist-tags", tokGroupScoped, http.StatusForbidden},
		{"/is-number", tokGroupScoped, http.StatusForbidden},
		{"/other", "", http.StatusUnauthorized},
		{"/other", tokGroupReader, http.StatusOK},
	} {
		if rec := e.do(http.MethodGet, "all", tc.path, tc.token, nil); rec.Code != tc.code {
			t.Errorf("GET %s as %q = %d, want %d: %s", tc.path, tc.token, rec.Code, tc.code, rec.Body.String())
		}
	}
	// The reader has no grant on the member itself.
	if rec := e.do(http.MethodGet, "internal", "/other", tokGroupReader, nil); rec.Code != http.StatusForbidden {
		t.Errorf("reader on the member directly = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "all", "/-/whoami", tokGroupReader, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"username":"reader"`) {
		t.Errorf("whoami = %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.do(http.MethodGet, "all", "/-/ping", tokGroupReader, nil); rec.Code != http.StatusOK {
		t.Errorf("ping = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "all", "/-/not-a-route", tokGroupReader, nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown route = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "all", "/@acme%2fa?write=true", tokGroupScoped, nil); rec.Code != http.StatusOK {
		t.Errorf("write packument for a scoped reader = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "all", "/other?write=true", tokGroupScoped, nil); rec.Code != http.StatusForbidden {
		t.Errorf("write packument outside the scope = %d", rec.Code)
	}
	// A path outside the mount.
	h, err := NewGroup(config.Repository{Name: "g", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"internal"}}},
		format.Deps{Members: groupMembers(e.members)})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/other/x", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("outside the mount = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/g/-/whoami", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), auth.Anonymous) {
		t.Errorf("whoami without authentication = %d %s", rec.Code, rec.Body.String())
	}
}

func TestNewGroup(t *testing.T) {
	g := config.Repository{Name: "g", Format: config.FormatPyPI, Type: config.TypeGroup, Group: &config.Group{Members: []string{"a"}}}
	if _, err := NewGroup(g, format.Deps{Members: groupMembers{}}); err == nil {
		t.Error("NewGroup accepted a pypi group")
	}
	g.Format = config.FormatNPM
	if _, err := NewGroup(g, format.Deps{}); err == nil {
		t.Error("NewGroup accepted Deps without Members")
	}
}

func TestMergeHelpers(t *testing.T) {
	if !before("2024-01-01T00:00:00Z", "2024-01-02T00:00:00Z") || before("b", "a") {
		t.Error("before")
	}
	m := newMerge("p", "https://g/")
	if err := m.add([]byte(`{"name":"p","versions":null,"modified":"2024-01-01T00:00:00Z","dist-tags":{"latest":"1.0.0"}}`), "https://m/", false, nil); err != nil {
		t.Fatal(err)
	}
	if err := m.add([]byte(`{"name":"p","modified":"2025-01-01T00:00:00Z","time":{"created":"2020-01-01T00:00:00Z"}}`), "https://m/", false, nil); err != nil {
		t.Fatal(err)
	}
	b, err := m.document(true)
	if err != nil || !strings.Contains(string(b), `"modified":"2025-01-01T00:00:00Z"`) {
		t.Errorf("abbreviated document %s %v", b, err)
	}
	b, err = m.document(false)
	if err != nil || !strings.Contains(string(b), `"created":"2020-01-01T00:00:00Z"`) {
		t.Errorf("full document %s %v", b, err)
	}
	if _, err := moveTarball([]byte(`{"dist":{"tarball":1}}`), "a", "b"); err == nil {
		t.Error("a non-string tarball moved")
	}
	if _, err := moveTarball([]byte(`[]`), "a", "b"); err == nil {
		t.Error("a non-object manifest moved")
	}
	if got, _ := marshal(map[string]string{"x": "<b>"}); !slices.Equal(got, []byte(`{"x":"<b>"}`)) {
		t.Errorf("marshal escapes HTML: %s", got)
	}
}

// unpublish removes every version of name from repo as npm unpublish
// --force does.
func (e *groupEnv) unpublish(repo, name string) {
	e.t.Helper()
	rec := e.do(http.MethodGet, repo, "/"+escapedName(name)+"?write=true", tokGroupAdmin, nil)
	wantCode(e.t, "GET for unpublish", rec, http.StatusOK)
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		e.t.Fatal(err)
	}
	rev, _ := doc["_rev"].(string)
	wantCode(e.t, "unpublish", e.do(http.MethodDelete, repo, "/"+escapedName(name)+"/-rev/"+rev, tokGroupAdmin, nil), http.StatusOK)
}

// TestGroupUnpublishedNameStaysInternal unpublishes an internal package
// entirely: its name stays claimed, so the group never serves the public
// package of that name, until an admin releases the claim.
func TestGroupUnpublishedNameStaysInternal(t *testing.T) {
	e := newGroupEnv(t)
	wantCode(t, "publish internal is-number", e.publish("internal", tokGroupAdmin, "is-number", "1.0.0", "internal"), http.StatusCreated)
	e.unpublish("internal", "is-number")

	for _, p := range []string{"/is-number", "/is-number/-/is-number-7.0.0.tgz", "/-/package/is-number/dist-tags"} {
		rec := e.do(http.MethodGet, "all", p, tokGroupReader, nil)
		if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "7.0.0\"") || rec.Header().Get(format.HeaderHostedClaim) != "" {
			t.Errorf("%s after the internal unpublish = %d %v %s, want a plain 404", p, rec.Code, rec.Header(), rec.Body.String())
		}
	}
	for _, p := range e.proxy.reg.requested() {
		if strings.Contains(p, "is-number") {
			t.Errorf("the public registry was asked %s", p)
		}
	}
	// The hosted repository itself answers a plain 404: the claim is only
	// for groups.
	if rec := e.do(http.MethodGet, "internal", "/is-number", tokGroupAdmin, nil); rec.Code != http.StatusNotFound || rec.Header().Get(format.HeaderHostedClaim) != "" {
		t.Errorf("hosted packument = %d %v", rec.Code, rec.Header())
	}
	// Unpublishing the last version alone keeps the name too.
	wantCode(t, "publish @acme/solo", e.publish("internal", tokGroupAdmin, "@acme/solo", "1.0.0", "solo"), http.StatusCreated)
	rec := e.do(http.MethodGet, "internal", "/@acme%2fsolo?write=true", tokGroupAdmin, nil)
	var doc map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &doc)
	rev, _ := doc["_rev"].(string)
	wantCode(t, "delete the last tarball", e.do(http.MethodDelete, "internal", "/@acme%2fsolo/-/solo-1.0.0.tgz/-rev/"+rev, tokGroupAdmin, nil), http.StatusOK)
	if rec := e.do(http.MethodGet, "all", "/@acme%2fsolo", tokGroupReader, nil); rec.Code != http.StatusNotFound {
		t.Errorf("after deleting the last version = %d", rec.Code)
	}

	// A failure to read the claim fails the request rather than let the
	// proxies answer.
	e.store.fail["GetHostedClaim"] = errors.New("database down")
	if rec := e.do(http.MethodGet, "all", "/is-number", tokGroupReader, nil); rec.Code != http.StatusInternalServerError || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("claim read failing = %d %v", rec.Code, rec.Header())
	}
	delete(e.store.fail, "GetHostedClaim")

	// Once an admin releases the name, the public package is served.
	if _, err := e.store.DeleteHostedClaim(t.Context(), "internal", "is-number"); err != nil {
		t.Fatal(err)
	}
	if doc := e.packument("all", "is-number"); !hasVersion(doc, "7.0.0") {
		t.Error("public package not served after the claim was released")
	}
}

// TestGroupExclusive never asks the proxy about names matching the
// group's exclusive patterns.
func TestGroupExclusive(t *testing.T) {
	e := newGroupEnv(t)
	for _, p := range []string{"/is-number", "/is-number/-/is-number-7.0.0.tgz", "/@acme%2fwidget"} {
		if rec := e.do(http.MethodGet, "excl", p, tokGroupReader, nil); rec.Code != http.StatusNotFound {
			t.Errorf("exclusive %s = %d %s", p, rec.Code, rec.Body.String())
		}
	}
	if got := e.proxy.reg.requested(); len(got) != 0 {
		t.Errorf("the public registry was asked %v", got)
	}
	wantCode(t, "publish @acme/widget", e.publish("internal", tokGroupAdmin, "@acme/widget", "1.0.0", "w"), http.StatusCreated)
	if doc := e.packument("excl", "@acme/widget"); !hasVersion(doc, "1.0.0") {
		t.Error("hosted exclusive package not served")
	}
	if rec := e.do(http.MethodGet, "excl", "/@acme%2fwidget/-/widget-1.0.0.tgz", tokGroupReader, nil); rec.Code != http.StatusOK || rec.Body.String() != "w" {
		t.Errorf("hosted exclusive tarball = %d %q", rec.Code, rec.Body.String())
	}
	// Other names still come from the proxy.
	if doc := e.packument("excl", "left-pad"); len(doc) == 0 {
		t.Error("non-exclusive public package not served")
	}
}

// TestGroupHostedErrorFailsMerge: a hosted member failing fails the whole
// merge, even when a later hosted member has the package.
func TestGroupHostedErrorFailsMerge(t *testing.T) {
	e := newGroupEnv(t)
	wantCode(t, "publish to internal2", e.publish("internal2", tokGroupAdmin, "@acme/p", "1.0.0", "old"), http.StatusCreated)
	e.members["internal"] = format.Member{Name: "internal", Type: config.TypeHosted, Format: config.FormatNPM,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "db down", http.StatusInternalServerError) })}
	for _, p := range []string{"/@acme%2fp", "/@acme%2fp/-/p-1.0.0.tgz", "/-/package/@acme%2fp/dist-tags"} {
		rec := e.do(http.MethodGet, "all", p, tokGroupReader, nil)
		if rec.Code != http.StatusInternalServerError || rec.Header().Get("Cache-Control") != "no-store" || strings.Contains(rec.Body.String(), "old") {
			t.Errorf("%s with the first hosted member failing = %d %v %q", p, rec.Code, rec.Header(), rec.Body.String())
		}
	}
}

// TestGroupPolicyUnion: a version an earlier member's policy refuses is
// not advertised from a later member, and "latest" moves off it.
func TestGroupPolicyUnion(t *testing.T) {
	e := newGroupEnv(t)
	wantCode(t, "publish evil 1.0.0", e.publish("internal", tokGroupAdmin, "evil", "1.0.0", "ok"), http.StatusCreated)
	wantCode(t, "publish evil 1.0.1", e.publish("internal", tokGroupAdmin, "evil", "1.0.1", "bad"), http.StatusCreated)
	wantCode(t, "publish evil 1.0.1 to internal2", e.publish("internal2", tokGroupAdmin, "evil", "1.0.1", "bad2"), http.StatusCreated)
	wantCode(t, "publish evil 0.9.0 to internal2", e.publish("internal2", tokGroupAdmin, "evil", "0.9.0", "older"), http.StatusCreated)
	rec := e.do(http.MethodGet, "all", "/evil", tokGroupReader, nil)
	wantCode(t, "packument", rec, http.StatusOK)
	if rec.Header().Get(format.HeaderRefusedVersions) != "" {
		t.Error("the refused-versions header reached the client")
	}
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if hasVersion(doc, "1.0.1") || !hasVersion(doc, "1.0.0") || !hasVersion(doc, "0.9.0") || distTags(doc)["latest"] != "1.0.0" {
		t.Errorf("merged versions %v, dist-tags %v; want 1.0.1 left out", doc["versions"], distTags(doc))
	}
	rec = e.do(http.MethodGet, "all", "/-/package/evil/dist-tags", tokGroupReader, nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "1.0.1") {
		t.Errorf("dist-tags = %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.do(http.MethodGet, "all", "/evil/-/evil-1.0.1.tgz", tokGroupReader, nil); rec.Code != http.StatusForbidden {
		t.Errorf("refused tarball = %d %q", rec.Code, rec.Body.String())
	}
}

func TestMergeRefused(t *testing.T) {
	m := newMerge("p", "https://g/")
	first := `{"name":"p","versions":{"1.0.0":{"dist":{"tarball":"https://a/p/-/p-1.0.0.tgz"}}},"dist-tags":{"latest":"1.0.0"}}`
	second := `{"name":"p","versions":{"2.0.0":{"dist":{"tarball":"https://b/p/-/p-2.0.0.tgz"}},"1.5.0":{"dist":{"tarball":"https://b/p/-/p-1.5.0.tgz"}}},"dist-tags":{"latest":"2.0.0","next":"2.0.0","beta":"1.5.0"}}`
	// The first member refused 2.0.0 and 1.0.0 (which it has anyway: an
	// allowed copy from an earlier member is never refused by a later).
	if err := m.add([]byte(first), "https://a/", false, map[string]bool{"2.0.0": true}); err != nil {
		t.Fatal(err)
	}
	if err := m.add([]byte(second), "https://b/", false, map[string]bool{"1.0.0": true}); err != nil {
		t.Fatal(err)
	}
	m.repointLatest()
	if _, ok := m.versions["2.0.0"]; ok || m.versions["1.5.0"] == nil || m.versions["1.0.0"] == nil {
		t.Errorf("versions %v", slices.Collect(maps.Keys(m.versions)))
	}
	if m.tags["latest"] != "1.0.0" || m.tags["next"] != "" || m.tags["beta"] != "1.5.0" {
		t.Errorf("tags %v", m.tags)
	}
	// "latest" refused everywhere: repointed to the highest merged.
	m = newMerge("p", "https://g/")
	if err := m.add([]byte(second), "https://b/", false, nil); err != nil {
		t.Fatal(err)
	}
	m.refused["2.0.0"] = true
	m.tags = map[string]string{}
	m.repointLatest()
	if m.tags["latest"] != "2.0.0" {
		t.Errorf("repointed latest %q", m.tags["latest"])
	}
}
