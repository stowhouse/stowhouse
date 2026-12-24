package maven

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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

// Tokens of the hosted test configuration.
const (
	tokWriter  = "stw_maven_writer"  // read, write on every repository
	tokReader  = "stw_maven_reader"  // read
	tokDeleter = "stw_maven_deleter" // read, delete
	tokScoped  = "stw_maven_scoped"  // read, write on com.acme:*
)

// hostedStore is testutil.Store whose hosted reads fail on demand.
type hostedStore struct {
	*testutil.Store
	err error
	// listErr fails ListHostedFiles alone.
	listErr error
}

func (s *hostedStore) ListHostedVersions(ctx context.Context, repo, name string) ([]meta.HostedVersion, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.Store.ListHostedVersions(ctx, repo, name)
}

func (s *hostedStore) GetHostedVersion(ctx context.Context, repo, name, version string) (meta.HostedVersion, error) {
	if s.err != nil {
		return meta.HostedVersion{}, s.err
	}
	return s.Store.GetHostedVersion(ctx, repo, name, version)
}

func (s *hostedStore) ListHostedFiles(ctx context.Context, f meta.HostedFileFilter) ([]meta.HostedFile, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.Store.ListHostedFiles(ctx, f)
}

func (s *hostedStore) DeleteHostedFile(ctx context.Context, repo, path string) (meta.HostedFile, error) {
	if s.err != nil {
		return meta.HostedFile{}, s.err
	}
	return s.Store.DeleteHostedFile(ctx, repo, path)
}

func (s *hostedStore) GetHostedFile(ctx context.Context, repo, path string) (meta.HostedFile, error) {
	if s.err != nil {
		return meta.HostedFile{}, s.err
	}
	return s.Store.GetHostedFile(ctx, repo, path)
}

// hostedEnv is a set of maven hosted repositories, a proxy of a fake
// upstream, and groups over them, behind the server's authentication
// middleware:
//
//   - releases: disable_redeploy (the default); redeploy: allow_redeploy;
//     frozen: read_only; quota: quota.max_bytes 10; nsquota and
//     nsquota-redeploy: quota.namespaces org.example 10; young: min-age 7d;
//   - only-releases and only-snapshots: maven.version_policy release and
//     snapshot; split: a group of both and releases; split-releases: a
//     group with version_policy release;
//   - public: group of releases and the proxy, writable releases;
//   - strict: group of young, releases and the proxy, exclusive "com.internal*".
type hostedEnv struct {
	t     *testing.T
	store *hostedStore
	blobs blob.Store
	audit *testutil.SyncBuffer
	proxy *env
	h     map[string]http.Handler
	// raw are the hosted handlers themselves, for tests that reach in.
	raw map[string]*HostedHandler
	// repos are the repositories' configurations.
	repos map[string]config.Repository
}

func newHostedEnv(t *testing.T) *hostedEnv {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: releases, format: maven, type: hosted}
  - {name: redeploy, format: maven, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: frozen, format: maven, type: hosted, hosted: {deployment: read_only}}
  - {name: quota, format: maven, type: hosted, quota: {max_bytes: 10}}
  - {name: nsquota, format: maven, type: hosted, quota: {namespaces: {org.example: 10}}}
  - {name: nsquota-redeploy, format: maven, type: hosted, hosted: {deployment: allow_redeploy}, quota: {max_bytes: 100, namespaces: {org.example: 10}}}
  - {name: young, format: maven, type: hosted, policy: [min-age]}
  - {name: only-releases, format: maven, type: hosted, maven: {version_policy: release}}
  - {name: only-snapshots, format: maven, type: hosted, maven: {version_policy: snapshot}}
  - {name: split, format: maven, type: group, group: {members: [only-releases, only-snapshots, releases], writable_member: only-snapshots}}
  - {name: split-releases, format: maven, type: group, maven: {version_policy: release}, group: {members: [only-snapshots, releases, %[1]s], writable_member: releases}}
  - {name: split-readonly, format: maven, type: group, maven: {version_policy: release}, group: {members: [releases]}}
  - {name: trial, format: maven, type: hosted, policy: [min-age], dry_run: true}
  - {name: %[1]s, format: maven, type: proxy}
  - {name: public, format: maven, type: group, group: {members: [releases, %[1]s], writable_member: releases}}
  - {name: strict, format: maven, type: group, group: {members: [young, releases, %[1]s], exclusive: ["com.internal*"]}}
  - {name: trying, format: maven, type: group, group: {members: [trial, %[1]s]}}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 7d}
auth:
  tokens:
    - {name: writer, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %[3]s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %[4]s, repositories: ["*"], scopes: [read, delete]}
    - {name: scoped, sha256: %[5]s, repositories: ["*"], scopes: [read, write], paths: ["com.acme:*"]}
`, testRepo, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokScoped))))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	e := &hostedEnv{t: t, store: &hostedStore{Store: testutil.NewStore()}, audit: &testutil.SyncBuffer{},
		proxy: newEnv(t, envOptions{rules: []config.Rule{minAge(7 * 24 * time.Hour)}}), h: map[string]http.Handler{}, raw: map[string]*HostedHandler{}, repos: map[string]config.Repository{}}
	fs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(fs, e.store)
	e.blobs = fs
	rec, err := audit.New(audit.Options{Output: e.audit, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	members := groupMembers{testRepo: {Name: testRepo, Type: config.TypeProxy, Format: config.FormatMaven, Handler: e.proxy.handler}}
	m := metrics.New(metrics.NewRegistry())
	for _, repo := range cfg.Repositories {
		if repo.Type != config.TypeHosted {
			continue
		}
		eng, err := policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), Store: e.store, DryRun: cfg.DryRunFor(repo)})
		if err != nil {
			t.Fatal(err)
		}
		h, err := Format{}.NewHostedHandler(repo, format.Deps{Hosted: e.store, Blobs: e.blobs, Policy: eng, Audit: rec,
			Metrics: m, Auth: authn, Usage: e.store})
		if err != nil {
			t.Fatal(err)
		}
		e.raw[repo.Name], _ = h.(*HostedHandler)
		e.repos[repo.Name] = repo
		e.h[repo.Name] = authn.WritableMiddleware(repo.Name, h)
		members[repo.Name] = format.Member{Name: repo.Name, Type: repo.Type, Format: repo.Format, Handler: e.h[repo.Name]}
	}
	for _, repo := range cfg.Repositories {
		if repo.Type == config.TypeGroup {
			h, err := Format{}.NewGroupHandler(repo, format.Deps{Members: members, Auth: authn, Metrics: m})
			if err != nil {
				t.Fatal(err)
			}
			e.h[repo.Name] = authn.GroupMiddleware(repo.Name, h)
		}
	}
	return e
}

type groupMembers map[string]format.Member

func (m groupMembers) Member(name string) (format.Member, bool) {
	r, ok := m[name]
	return r, ok
}

// do sends method for p below repo with token as Maven sends it (HTTP
// Basic, the token as the password).
func (e *hostedEnv) do(method, repo, p, token string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, format.MountPath(repo)+strings.TrimPrefix(p, "/"), bytes.NewReader(body))
	if body == nil {
		req.ContentLength = 0
	}
	if token != "" {
		req.SetBasicAuth("token", token)
	}
	rec := httptest.NewRecorder()
	e.h[repo].ServeHTTP(rec, req)
	e.proxy.inflight.Wait()
	return rec
}

// put PUTs body to p in repo as the writer and checks the status.
func (e *hostedEnv) put(repo, p, body string, want int) {
	e.t.Helper()
	if rec := e.do(http.MethodPut, repo, p, tokWriter, []byte(body)); rec.Code != want {
		e.t.Fatalf("PUT %s %s = %d, want %d: %s", repo, p, rec.Code, want, rec.Body.String())
	}
}

// get GETs p from repo as the reader and checks the status.
func (e *hostedEnv) get(repo, p string, want int) string {
	e.t.Helper()
	rec := e.do(http.MethodGet, repo, p, tokReader, nil)
	if rec.Code != want {
		e.t.Fatalf("GET %s %s = %d, want %d: %s", repo, p, rec.Code, want, rec.Body.String())
	}
	return rec.Body.String()
}

// deploy uploads a version's files as mvn deploy does: each file, then its
// .sha1 and .md5, then the client's own maven-metadata.xml, which is
// discarded.
func (e *hostedEnv) deploy(repo, v string, files map[string]string) {
	e.t.Helper()
	dir := strings.ReplaceAll(group, ".", "/") + "/" + artifact
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for k := range files {
			if !yield(k) {
				return
			}
		}
	}) {
		p := dir + "/" + v + "/" + name
		e.put(repo, p, files[name], http.StatusCreated)
		e.put(repo, p+".sha1", hexSum("sha1", []byte(files[name])), http.StatusCreated)
		e.put(repo, p+".md5", hexSum("md5", []byte(files[name])), http.StatusCreated)
	}
	e.put(repo, dir+"/maven-metadata.xml", "<metadata>client view, ignored</metadata>", http.StatusCreated)
	e.put(repo, dir+"/maven-metadata.xml.sha1", "0000", http.StatusCreated)
}

func release(v string) map[string]string {
	return map[string]string{artifact + "-" + v + ".pom": "<project>" + v + "</project>", artifact + "-" + v + ".jar": "jar " + artifact + " " + v}
}

func TestHostedDeployRelease(t *testing.T) {
	e := newHostedEnv(t)
	for _, v := range []string{"1.9", "1.10", "1.0-beta"} {
		e.deploy("releases", v, release(v))
	}
	body := e.get("releases", metaPath, http.StatusOK)
	m := versionsOf(t, []byte(body))
	if !slices.Equal(m.versions, []string{"1.0-beta", "1.9", "1.10"}) || m.latest != "1.10" || m.release != "1.10" ||
		len(m.lastUpdated) != len(lastUpdatedLayout) || m.groupID != group || m.artifactID != artifact {
		t.Errorf("metadata = %+v\n%s", m, body)
	}
	for _, algo := range checksums {
		if got := e.get("releases", metaPath+"."+algo, http.StatusOK); got != hexSum(algo, []byte(body)) {
			t.Errorf("metadata .%s = %q", algo, got)
		}
	}
	if again := e.get("releases", metaPath, http.StatusOK); again != body {
		t.Error("metadata is not deterministic")
	}

	jar := "jar lib 1.10"
	rec := e.do(http.MethodGet, "releases", jarPath("1.10"), tokReader, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != jar || rec.Header().Get("Content-Type") != "application/java-archive" ||
		rec.Header().Get("ETag") != `"`+hexSum("sha256", []byte(jar))+`"` {
		t.Fatalf("GET jar = %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
	if rec := e.do(http.MethodGet, "releases", jarPath("1.10"), tokReader, nil); rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/releases"+jarPath("1.10"), nil)
	req.SetBasicAuth("token", tokReader)
	req.Header.Set("If-None-Match", rec.Header().Get("ETag"))
	nm := httptest.NewRecorder()
	e.h["releases"].ServeHTTP(nm, req)
	if nm.Code != http.StatusNotModified {
		t.Errorf("revalidation = %d", nm.Code)
	}
	for _, algo := range checksums {
		if got := e.get("releases", jarPath("1.10")+"."+algo, http.StatusOK); got != hexSum(algo, []byte(jar)) {
			t.Errorf("jar .%s = %q", algo, got)
		}
	}
	if rec := e.do(http.MethodHead, "releases", jarPath("1.10"), tokReader, nil); rec.Code != http.StatusOK ||
		rec.Header().Get("Content-Length") != fmt.Sprint(len(jar)) || rec.Body.Len() != 0 {
		t.Errorf("HEAD jar = %d %v", rec.Code, rec.Header())
	}
	e.get("releases", jarPath("2.0"), http.StatusNotFound)
	e.get("releases", "/org/example/other/maven-metadata.xml", http.StatusNotFound)
	if n := strings.Count(e.audit.String(), `"action":"`+meta.ActionHostedPublish+`"`); n != 6 {
		t.Errorf("%d publish events, want 6 (two files of three versions)", n)
	}
	if !strings.Contains(e.audit.String(), `"action":"serve"`) {
		t.Error("download not audited")
	}
}

func TestHostedRedeploy(t *testing.T) {
	e := newHostedEnv(t)
	p := jarPath("1.0")
	e.put("releases", p, "one", http.StatusCreated)
	e.put("releases", p, "two", http.StatusConflict)
	if got := e.get("releases", p, http.StatusOK); got != "one" {
		t.Errorf("a refused redeploy changed the release: %q", got)
	}
	e.put("redeploy", p, "one", http.StatusCreated)
	e.put("redeploy", p, "two", http.StatusOK)
	if got := e.get("redeploy", p, http.StatusOK); got != "two" {
		t.Errorf("redeployed release = %q", got)
	}
	e.put("frozen", p, "one", http.StatusMethodNotAllowed)
	e.put("frozen", metaPath, "x", http.StatusMethodNotAllowed)
	e.put("frozen", p+".sha1", hexSum("sha1", []byte("one")), http.StatusMethodNotAllowed)
	// A SNAPSHOT file is replaceable in a repository that does not
	// redeploy releases.
	snap := "/org/example/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar"
	e.put("releases", snap, "one", http.StatusCreated)
	e.put("releases", snap, "two", http.StatusOK)
	if got := e.get("releases", snap, http.StatusOK); got != "two" {
		t.Errorf("redeployed snapshot = %q", got)
	}
	e.put("quota", p, strings.Repeat("x", 11), http.StatusForbidden)
	e.put("quota", snap, strings.Repeat("x", 11), http.StatusForbidden)
}

func TestHostedChecksumUploads(t *testing.T) {
	e := newHostedEnv(t)
	p := jarPath("1.0")
	e.put("releases", p+".sha1", hexSum("sha1", []byte("jar")), http.StatusConflict)
	e.put("releases", p, "jar", http.StatusCreated)
	for _, algo := range checksums {
		e.put("releases", p+"."+algo, hexSum(algo, []byte("jar"))+"  lib-1.0.jar\n", http.StatusCreated)
		e.put("releases", p+"."+algo, hexSum(algo, []byte("other")), http.StatusBadRequest)
	}
	// A mismatch does not disclose the stored digest.
	if rec := e.do(http.MethodPut, "releases", p+".sha1", tokWriter, []byte(hexSum("sha1", []byte("other")))); strings.Contains(rec.Body.String(), hexSum("sha1", []byte("jar"))) {
		t.Errorf("checksum mismatch discloses the stored digest: %s", rec.Body.String())
	}
	e.put("releases", p+".sha1", "not a checksum", http.StatusBadRequest)
	e.put("releases", p+".sha1", strings.Repeat("a", maxChecksumBytes+1), http.StatusBadRequest)
	e.put("releases", metaPath, strings.Repeat("x", maxMetadataBytes+1), http.StatusRequestEntityTooLarge)
	if got := e.get("releases", p, http.StatusOK); got != "jar" {
		t.Errorf("checksum uploads changed the file: %q", got)
	}
}

func TestHostedSnapshot(t *testing.T) {
	e := newHostedEnv(t)
	const dir = "org/example/lib/1.0-SNAPSHOT/"
	snapMeta := "/" + dir + "maven-metadata.xml"
	e.get("releases", snapMeta, http.StatusNotFound)
	e.deploy("releases", "1.0-SNAPSHOT", map[string]string{
		"lib-1.0-20261127.100000-1.pom":         "pom 1",
		"lib-1.0-20261127.100000-1.jar":         "jar 1",
		"lib-1.0-20261127.100000-1-sources.jar": "sources 1",
	})
	e.deploy("releases", "1.0-SNAPSHOT", map[string]string{
		"lib-1.0-20261127.110000-2.pom": "pom 2",
		"lib-1.0-20261127.110000-2.jar": "jar 2",
	})
	body := e.get("releases", snapMeta, http.StatusOK)
	m := versionsOf(t, []byte(body))
	if m.version != "1.0-SNAPSHOT" || !m.hasSnapshot || m.snapshotTimestamp != "20261127.110000" || m.snapshotBuild != "2" || len(m.versions) != 0 {
		t.Errorf("snapshot metadata = %+v\n%s", m, body)
	}
	var got []string
	for _, sv := range m.snapshotVersions {
		got = append(got, sv.classifier+"/"+sv.extension+"="+sv.value)
		if len(sv.updated) != len(lastUpdatedLayout) {
			t.Errorf("updated %q", sv.updated)
		}
	}
	if want := []string{"/jar=1.0-20261127.110000-2", "sources/jar=1.0-20261127.100000-1", "/pom=1.0-20261127.110000-2"}; !slices.Equal(got, want) {
		t.Errorf("snapshotVersions = %v, want %v", got, want)
	}
	if sum := e.get("releases", snapMeta+".sha1", http.StatusOK); sum != hexSum("sha1", []byte(body)) {
		t.Errorf("snapshot metadata .sha1 = %q", sum)
	}
	if got := e.get("releases", "/"+dir+"lib-1.0-20261127.100000-1-sources.jar", http.StatusOK); got != "sources 1" {
		t.Errorf("timestamped sources = %q", got)
	}
	art := versionsOf(t, []byte(e.get("releases", metaPath, http.StatusOK)))
	if !slices.Equal(art.versions, []string{"1.0-SNAPSHOT"}) || art.latest != "1.0-SNAPSHOT" || art.release != "" {
		t.Errorf("artifact metadata with only a snapshot = %+v", art)
	}
	e.deploy("releases", "0.9", release("0.9"))
	art = versionsOf(t, []byte(e.get("releases", metaPath, http.StatusOK)))
	if !slices.Equal(art.versions, []string{"0.9", "1.0-SNAPSHOT"}) || art.latest != "1.0-SNAPSHOT" || art.release != "0.9" {
		t.Errorf("artifact metadata = %+v", art)
	}
	// The proxy serves no SNAPSHOT.
	if r, _ := e.proxy.get(t, snapMeta); r.StatusCode != http.StatusNotFound {
		t.Errorf("proxy snapshot metadata = %d", r.StatusCode)
	}
}

func TestHostedAuthorization(t *testing.T) {
	e := newHostedEnv(t)
	p := jarPath("1.0")
	if rec := e.do(http.MethodPut, "releases", p, tokReader, []byte("x")); rec.Code != http.StatusForbidden {
		t.Errorf("reader PUT = %d", rec.Code)
	}
	if rec := e.do(http.MethodPut, "releases", p, tokScoped, []byte("x")); rec.Code != http.StatusForbidden {
		t.Errorf("scoped PUT outside its paths = %d", rec.Code)
	}
	if rec := e.do(http.MethodPut, "releases", "/com/acme/app/1.0/app-1.0.jar", tokScoped, []byte("x")); rec.Code != http.StatusCreated {
		t.Errorf("scoped PUT inside its paths = %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.do(http.MethodPut, "releases", metaPath, tokReader, []byte("x")); rec.Code != http.StatusForbidden {
		t.Errorf("reader metadata PUT = %d", rec.Code)
	}
	if rec := e.do(http.MethodPut, "releases", p+".sha1", tokReader, []byte("x")); rec.Code != http.StatusForbidden {
		t.Errorf("reader checksum PUT = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "releases", metaPath, "", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous GET = %d", rec.Code)
	}
	for _, sub := range []string{metaPath, "/org/example/lib/1.0-SNAPSHOT/maven-metadata.xml", p} {
		if rec := e.do(http.MethodGet, "releases", sub, tokScoped, nil); rec.Code != http.StatusForbidden {
			t.Errorf("scoped GET %s = %d", sub, rec.Code)
		}
	}

	e.put("releases", p, "jar", http.StatusCreated)
	if rec := e.do(http.MethodDelete, "releases", p, tokWriter, nil); rec.Code != http.StatusForbidden {
		t.Errorf("writer DELETE = %d", rec.Code)
	}
	if rec := e.do(http.MethodDelete, "redeploy", p, tokDeleter, nil); rec.Code != http.StatusNotFound {
		t.Errorf("DELETE of a missing file = %d", rec.Code)
	}
	if rec := e.do(http.MethodDelete, "frozen", p, tokDeleter, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("DELETE in a read_only repository = %d", rec.Code)
	}
	if rec := e.do(http.MethodDelete, "releases", p, tokDeleter, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE = %d %s", rec.Code, rec.Body.String())
	}
	e.get("releases", metaPath, http.StatusNotFound)
	if !strings.Contains(e.audit.String(), `"action":"`+meta.ActionHostedDelete+`"`) {
		t.Error("delete not audited")
	}
}

func TestHostedPolicy(t *testing.T) {
	e := newHostedEnv(t)
	e.deploy("young", "1.0", release("1.0"))
	e.put("young", "/org/example/lib/1.1-SNAPSHOT/lib-1.1-SNAPSHOT.pom", "pom", http.StatusCreated)
	if body := e.get("young", metaPath, http.StatusForbidden); !strings.Contains(body, "min-age") {
		t.Errorf("all-refused metadata = %q", body)
	}
	if body := e.get("young", jarPath("1.0"), http.StatusForbidden); !strings.Contains(body, "min-age") {
		t.Errorf("refused jar = %q", body)
	}
	e.get("young", "/org/example/lib/1.1-SNAPSHOT/maven-metadata.xml", http.StatusForbidden)
	if !strings.Contains(e.audit.String(), `"decision":"deny"`) {
		t.Error("refusal not audited")
	}
}

func TestHostedRouting(t *testing.T) {
	e := newHostedEnv(t)
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodPost, jarPath("1.0"), http.StatusMethodNotAllowed},
		{http.MethodDelete, metaPath, http.StatusMethodNotAllowed},
		{http.MethodDelete, jarPath("1.0") + ".sha1", http.StatusMethodNotAllowed},
		{http.MethodGet, "/org/../lib/1.0/lib-1.0.jar", http.StatusNotFound},
		{http.MethodPut, "/org/example/lib/1.0/other-1.0.jar", http.StatusNotFound},
	} {
		if rec := e.do(tc.method, "releases", tc.path, tokWriter, nil); rec.Code != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
	}
	h, err := NewHosted(config.Repository{Name: "x", Format: config.FormatMaven, Type: config.TypeHosted, Hosted: &config.Hosted{}}, format.Deps{})
	if err == nil || h != nil {
		t.Error("NewHosted without deps succeeded")
	}
	if _, err := NewHosted(config.Repository{Name: "x", Format: config.FormatNPM}, format.Deps{}); err == nil {
		t.Error("NewHosted of an npm repository succeeded")
	}
}

func TestHostedStoreFailures(t *testing.T) {
	e := newHostedEnv(t)
	e.deploy("releases", "1.0", release("1.0"))
	e.store.err = errors.New("store down")
	e.get("releases", metaPath, http.StatusInternalServerError)
	e.get("releases", jarPath("1.0"), http.StatusInternalServerError)
	e.put("releases", jarPath("1.0")+".sha1", hexSum("sha1", []byte("jar lib 1.0")), http.StatusInternalServerError)
	e.get("releases", "/org/example/lib/1.0-SNAPSHOT/maven-metadata.xml", http.StatusInternalServerError)
	if rec := e.do(http.MethodDelete, "releases", jarPath("1.0"), tokDeleter, nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("DELETE with the store down = %d", rec.Code)
	}
	e.store.err = nil
	e.store.listErr = errors.New("listing down")
	e.get("releases", metaPath, http.StatusInternalServerError)
	e.put("releases", "/org/example/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.pom", "pom", http.StatusCreated)
	e.get("releases", "/org/example/lib/1.0-SNAPSHOT/maven-metadata.xml", http.StatusInternalServerError)
	// A file whose blob is gone.
	e.store.listErr = nil
	if err := e.blobs.Delete(t.Context(), blob.Sum([]byte("jar lib 1.0"))); err != nil {
		t.Fatal(err)
	}
	e.get("releases", jarPath("1.0"), http.StatusInternalServerError)
	if rec := e.do(http.MethodHead, "releases", jarPath("1.0"), tokReader, nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("HEAD of a file without its blob = %d", rec.Code)
	}
	e.get("releases", jarPath("1.0")+".md5", http.StatusInternalServerError)
}

// TestHostedPagination reads metadata over several store pages.
func TestHostedPagination(t *testing.T) {
	defer func(p int) { listPage = p }(listPage)
	listPage = 1
	e := newHostedEnv(t)
	e.deploy("releases", "1.0", release("1.0"))
	e.deploy("releases", "1.0-SNAPSHOT", map[string]string{"lib-1.0-20261127.100000-1.jar": "a", "lib-1.0-20261127.100000-1.pom": "b"})
	if m := versionsOf(t, []byte(e.get("releases", metaPath, http.StatusOK))); len(m.versions) != 2 {
		t.Errorf("paged metadata = %+v", m)
	}
	if m := versionsOf(t, []byte(e.get("releases", "/org/example/lib/1.0-SNAPSHOT/maven-metadata.xml", http.StatusOK))); len(m.snapshotVersions) != 2 {
		t.Errorf("paged snapshot metadata = %+v", m)
	}
}

// TestHostedDryRun serves what a dry-run rule would refuse, flagged.
func TestHostedDryRun(t *testing.T) {
	e := newHostedEnv(t)
	e.deploy("trial", "1.0-SNAPSHOT", map[string]string{"lib-1.0-20261127.100000-1.jar": "a"})
	rec := e.do(http.MethodGet, "trial", "/org/example/lib/1.0-SNAPSHOT/lib-1.0-20261127.100000-1.jar", tokReader, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get(format.PolicyHeader), "min-age") {
		t.Errorf("dry-run file = %d %v", rec.Code, rec.Header())
	}
	for _, p := range []string{"/org/example/lib/1.0-SNAPSHOT/maven-metadata.xml", metaPath} {
		if rec := e.do(http.MethodGet, "trial", p, tokReader, nil); rec.Code != http.StatusOK || rec.Header().Get(format.PolicyHeader) != "dry-run would-refuse 1" {
			t.Errorf("dry-run %s = %d %v", p, rec.Code, rec.Header())
		}
	}
	if contentType("lib-1.0.zip") != "application/octet-stream" || contentType("lib-1.0.pom") != "text/xml" {
		t.Error("content types")
	}
}

func TestFileChecksumComputed(t *testing.T) {
	e := newHostedEnv(t)
	e.put("releases", jarPath("1.0"), "jar", http.StatusCreated)
	f, err := e.store.Store.GetHostedFile(t.Context(), "releases", strings.TrimPrefix(jarPath("1.0"), "/"))
	if err != nil {
		t.Fatal(err)
	}
	h := &HostedHandler{repo: "releases", deps: format.Deps{Blobs: e.blobs}}
	f.SHA512 = nil
	sum, err := h.fileChecksum(t.Context(), f, "sha512")
	if err != nil || fmt.Sprintf("%x", sum) != hexSum("sha512", []byte("jar")) {
		t.Errorf("computed sha512 = %x, %v", sum, err)
	}
	f.Digest = blob.Sum([]byte("not stored"))
	if _, err := h.fileChecksum(t.Context(), f, "md5"); err == nil {
		t.Error("checksum of a missing blob succeeded")
	}
}
