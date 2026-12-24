package npm

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // npm's dist.shasum is under test.
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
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
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// Tokens of the hosted test configuration, each granted every repository.
const (
	tokWriter    = "stw_npm_writer"    // read, write
	tokReader    = "stw_npm_reader"    // read
	tokDeleter   = "stw_npm_deleter"   // read, delete
	tokWriteOnly = "stw_npm_writeonly" // write
	tokScoped    = "stw_npm_scoped"    // read, write, delete on @acme/*
	tokAll       = "stw_npm_all"       // read, write, delete
)

// Hosted test repositories.
const (
	repoHosted   = "hosted"   // disable_redeploy, osv-malicious
	repoRedeploy = "redeploy" // allow_redeploy
	repoFrozen   = "frozen"   // read_only
	repoSmall    = "small"    // max_upload_bytes: smallLimit
	repoDry      = "dry"      // osv-malicious in dry-run
	repoAged     = "aged"     // min-age 7d: refuses every new upload
)

const smallLimit = 64

// hostedStore is testutil.Store whose hosted methods fail on demand.
type hostedStore struct {
	*testutil.Store
	fail map[string]error
	// hook runs at the start of a method named in it.
	hook map[string]func()
}

func (s *hostedStore) err(method string) error { return s.fail[method] }

func (s *hostedStore) ListHostedVersions(ctx context.Context, repo, name string) ([]meta.HostedVersion, error) {
	if err := s.err("ListHostedVersions"); err != nil {
		return nil, err
	}
	return s.Store.ListHostedVersions(ctx, repo, name)
}

func (s *hostedStore) GetHostedClaim(ctx context.Context, repo, name string) (meta.HostedClaim, error) {
	if err := s.err("GetHostedClaim"); err != nil {
		return meta.HostedClaim{}, err
	}
	return s.Store.GetHostedClaim(ctx, repo, name)
}

func (s *hostedStore) GetHostedDistTags(ctx context.Context, repo, name string) (map[string]string, error) {
	if err := s.err("GetHostedDistTags"); err != nil {
		return nil, err
	}
	return s.Store.GetHostedDistTags(ctx, repo, name)
}

func (s *hostedStore) GetHostedFile(ctx context.Context, repo, path string) (meta.HostedFile, error) {
	if err := s.err("GetHostedFile"); err != nil {
		return meta.HostedFile{}, err
	}
	return s.Store.GetHostedFile(ctx, repo, path)
}

func (s *hostedStore) GetHostedVersion(ctx context.Context, repo, name, version string) (meta.HostedVersion, error) {
	if err := s.err("GetHostedVersion"); err != nil {
		return meta.HostedVersion{}, err
	}
	return s.Store.GetHostedVersion(ctx, repo, name, version)
}

func (s *hostedStore) DeleteHostedVersion(ctx context.Context, repo, name, version string) ([]meta.HostedFile, error) {
	if err := s.err("DeleteHostedVersion"); err != nil {
		return nil, err
	}
	return s.Store.DeleteHostedVersion(ctx, repo, name, version)
}

func (s *hostedStore) DeleteHostedPackage(ctx context.Context, repo, name string) ([]meta.HostedFile, error) {
	if err := s.err("DeleteHostedPackage"); err != nil {
		return nil, err
	}
	return s.Store.DeleteHostedPackage(ctx, repo, name)
}

func (s *hostedStore) SetHostedDeprecated(ctx context.Context, repo, name, version, message string) error {
	if err := s.err("SetHostedDeprecated"); err != nil {
		return err
	}
	return s.Store.SetHostedDeprecated(ctx, repo, name, version, message)
}

func (s *hostedStore) SetHostedDistTag(ctx context.Context, repo, name, tag, version string) error {
	if err := s.err("SetHostedDistTag"); err != nil {
		return err
	}
	return s.Store.SetHostedDistTag(ctx, repo, name, tag, version)
}

func (s *hostedStore) DeleteHostedDistTag(ctx context.Context, repo, name, tag string) error {
	if err := s.err("DeleteHostedDistTag"); err != nil {
		return err
	}
	return s.Store.DeleteHostedDistTag(ctx, repo, name, tag)
}

func (s *hostedStore) DeleteHostedFile(ctx context.Context, repo, path string) (meta.HostedFile, error) {
	if err := s.err("DeleteHostedFile"); err != nil {
		return meta.HostedFile{}, err
	}
	return s.Store.DeleteHostedFile(ctx, repo, path)
}

// hostedEnv is a set of npm hosted repositories behind the middleware the
// server mounts them with.
type hostedEnv struct {
	t        *testing.T
	store    *hostedStore
	blobDir  string
	audit    *testutil.SyncBuffer
	registry *metrics.Registry
	handlers map[string]http.Handler
	cfg      *config.Config
	authn    *auth.Authenticator
	recorder *provenance.Recorder
}

func newHostedEnv(t *testing.T, anonymous bool) *hostedEnv {
	t.Helper()
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: hosted, format: npm, type: hosted, policy: [mal]}
  - {name: redeploy, format: npm, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: frozen, format: npm, type: hosted, hosted: {deployment: read_only}}
  - {name: small, format: npm, type: hosted, hosted: {max_upload_bytes: %d}}
  - {name: dry, format: npm, type: hosted, policy: [mal], dry_run: true}
  - {name: aged, format: npm, type: hosted, policy: [age]}
  - {name: quota, format: npm, type: hosted, quota: {max_bytes: 40}}
  - {name: nsquota, format: npm, type: hosted, quota: {namespaces: {"@acme": 40}}}
  - {name: prov, format: npm, type: hosted, policy: [release-provenance]}
policy:
  rules:
    - {name: mal, type: osv-malicious, on_error: fail-closed}
    - {name: age, type: min-age, min_age: 7d}
    - name: release-provenance
      type: provenance
      on_error: fail-closed
      provenance: {identities: [{issuer: %q, subject: %q}]}
auth:
  anonymous_read: %t
  tokens:
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %s, repositories: ["*"], scopes: [read, delete]}
    - {name: writeonly, sha256: %s, repositories: ["*"], scopes: [write]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write, delete], paths: ["@acme/*"]}
    - {name: all, sha256: %s, repositories: ["*"], scopes: [read, write, delete]}
`, smallLimit, releaseID.Issuer, releaseID.Subject, anonymous, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokWriteOnly),
		auth.Hash(tokScoped), auth.Hash(tokAll))
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	e := &hostedEnv{t: t, store: &hostedStore{Store: testutil.NewStore(), fail: map[string]error{}}, audit: &testutil.SyncBuffer{},
		registry: metrics.NewRegistry(), handlers: map[string]http.Handler{}, blobDir: t.TempDir()}
	err = e.store.ReplaceMalicious(t.Context(), "npm", []meta.MaliciousRecord{{Ecosystem: "npm", Name: "evil", ID: "MAL-1", Versions: []string{"1.0.1", "2.0.0"}}},
		meta.FeedState{Ecosystem: "npm", ETag: `"feed-1"`, LastSuccess: time.Now(), LastAttempt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	blobs, err := blob.NewFS(t.Context(), e.blobDir)
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, e.store)
	e.recorder = testRecorder(t, e.store, blobs)
	m := metrics.New(e.registry)
	rec, err := audit.New(audit.Options{Output: e.audit, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	e.cfg, e.authn = cfg, authn
	for _, repo := range cfg.Repositories {
		eng, err := policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), Store: e.store, DryRun: cfg.DryRunFor(repo),
			Facts: provenance.NewFacts(e.store, blobs, e.recorder.Roots)})
		if err != nil {
			t.Fatal(err)
		}
		var f format.Format = Format{}
		h, err := f.(format.HostedFormat).NewHostedHandler(repo, format.Deps{
			Hosted: e.store, Blobs: blobs, Policy: eng, Audit: rec, Metrics: m, Auth: authn, Search: e.store, Provenance: e.recorder,
			Usage: e.store,
		})
		if err != nil {
			t.Fatal(err)
		}
		e.handlers[repo.Name] = authn.WritableMiddleware(repo.Name, h)
	}
	return e
}

// do sends method to /repository/<repo><path> (path escaped as given) with
// token (none if "") and hdr pairs.
func (e *hostedEnv) do(method, repo, path, token string, body io.Reader, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, strings.TrimSuffix(format.MountPath(repo), "/")+path, body)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	e.handlers[repo].ServeHTTP(rec, req)
	return rec
}

func (e *hostedEnv) get(repo, path, token string, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do(http.MethodGet, repo, path, token, nil, hdr...)
}

func (e *hostedEnv) putJSON(repo, path, token string, body any) *httptest.ResponseRecorder {
	e.t.Helper()
	b, ok := body.([]byte)
	if !ok {
		var err error
		if b, err = json.Marshal(body); err != nil {
			e.t.Fatal(err)
		}
	}
	return e.do(http.MethodPut, repo, path, token, bytes.NewReader(b), "Content-Type", "application/json")
}

// publish publishes name@ver with tarball contents tgz and tags (none:
// npm's default {"latest": ver}).
func (e *hostedEnv) publish(repo, token, name, ver, tgz string, tags ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	doc := publishDoc(name, ver, tgz)
	if len(tags) > 0 {
		dt := map[string]any{}
		for _, tag := range tags {
			dt[tag] = ver
		}
		doc["dist-tags"] = dt
	}
	return e.putJSON(repo, "/"+escapedName(name), token, doc)
}

// packument GETs name's full packument (?write=true) and decodes it.
func (e *hostedEnv) packument(name, token string) map[string]any {
	e.t.Helper()
	rec := e.get(repoHosted, "/"+escapedName(name)+"?write=true", token)
	wantCode(e.t, "GET packument "+name, rec, http.StatusOK)
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		e.t.Fatal(err)
	}
	return doc
}

// auditActions returns "action coords" for every audit line of repo that
// is not a serve or decision.
func (e *hostedEnv) auditActions(repo string) []string {
	var out []string
	for _, l := range e.audit.Lines(e.t) {
		if l["repo"] == repo && l["action"] != meta.ActionServe && l["action"] != meta.ActionDecision {
			out = append(out, fmt.Sprintf("%v %v", l["action"], l["coords"]))
		}
	}
	return out
}

func (e *hostedEnv) metrics() string {
	var b bytes.Buffer
	e.registry.WriteTo(&b)
	return b.String()
}

// publishDoc is the body npm publish sends for name@ver with tarball tgz.
func publishDoc(name, ver, tgz string) map[string]any {
	sha1Sum := sha1.Sum([]byte(tgz)) //nolint:gosec // npm's digest.
	sha512Sum := sha512.Sum512([]byte(tgz))
	file := name + "-" + ver + ".tgz"
	return map[string]any{
		"_id":         name,
		"name":        name,
		"description": "a test package",
		"readme":      "# " + name,
		"access":      nil,
		"dist-tags":   map[string]any{"latest": ver},
		"versions": map[string]any{ver: map[string]any{
			"name": name, "version": ver, "main": "index.js", "_id": name + "@" + ver,
			"dependencies": map[string]any{},
			"dist": map[string]any{
				"shasum":    hex.EncodeToString(sha1Sum[:]),
				"integrity": "sha512-" + base64.StdEncoding.EncodeToString(sha512Sum[:]),
				"tarball":   "http://registry.example/" + name + "/-/" + file,
			},
		}},
		"_attachments": map[string]any{file: map[string]any{
			"content_type": "application/octet-stream",
			"data":         base64.StdEncoding.EncodeToString([]byte(tgz)),
			"length":       len(tgz),
		}},
	}
}

// manifestOf returns the manifest of ver in doc's versions.
func manifestOf(t *testing.T, doc map[string]any, ver string) map[string]any {
	t.Helper()
	vs, _ := doc["versions"].(map[string]any)
	m, ok := vs[ver].(map[string]any)
	if !ok {
		t.Fatalf("packument has no version %s: %v", ver, vs)
	}
	return m
}

func hasVersion(doc map[string]any, ver string) bool {
	vs, _ := doc["versions"].(map[string]any)
	_, ok := vs[ver]
	return ok
}

func distTags(doc map[string]any) map[string]any {
	m, _ := doc["dist-tags"].(map[string]any)
	return m
}

// wantCode fails unless rec has status code.
func wantCode(t *testing.T, what string, rec *httptest.ResponseRecorder, code int) {
	t.Helper()
	if rec.Code != code {
		t.Fatalf("%s = %d, want %d: %s", what, rec.Code, code, rec.Body.String())
	}
}

// wantError fails unless rec has status code and a JSON error containing
// msg.
func wantError(t *testing.T, what string, rec *httptest.ResponseRecorder, code int, msg string) {
	t.Helper()
	wantCode(t, what, rec, code)
	if !strings.Contains(rec.Body.String(), msg) {
		t.Errorf("%s: body %q does not contain %q", what, rec.Body.String(), msg)
	}
}

func TestHostedPublishAndInstall(t *testing.T) {
	e := newHostedEnv(t, false)
	const name, tgz = "@acme/lib", "tarball of 1.0.0"
	rec := e.publish(repoHosted, tokWriter, name, "1.0.0", tgz)
	wantCode(t, "publish", rec, http.StatusCreated)
	if !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Errorf("publish body %q", rec.Body.String())
	}

	for _, path := range []string{"/@acme%2flib", "/@acme%2Flib", "/@acme/lib"} {
		wantCode(t, "GET "+path, e.get(repoHosted, path, tokReader), http.StatusOK)
	}
	rec = e.get(repoHosted, "/@acme%2flib", tokReader)
	if ct := rec.Header().Get("Content-Type"); ct != contentTypeJSON {
		t.Errorf("Content-Type = %q", ct)
	}
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	m := manifestOf(t, doc, "1.0.0")
	dist, _ := m["dist"].(map[string]any)
	sha1Sum := sha1.Sum([]byte(tgz)) //nolint:gosec // npm's digest.
	sha512Sum := sha512.Sum512([]byte(tgz))
	for k, want := range map[string]string{
		"tarball":   "http://example.com/repository/hosted/@acme/lib/-/lib-1.0.0.tgz",
		"shasum":    hex.EncodeToString(sha1Sum[:]),
		"integrity": "sha512-" + base64.StdEncoding.EncodeToString(sha512Sum[:]),
	} {
		if dist[k] != want {
			t.Errorf("dist.%s = %v, want %s", k, dist[k], want)
		}
	}
	if m["main"] != "index.js" || m["name"] != name {
		t.Errorf("manifest = %v", m)
	}
	if doc["_id"] != name || doc["name"] != name || !strings.HasPrefix(fmt.Sprint(doc["_rev"]), "1-") {
		t.Errorf("packument head: _id %v name %v _rev %v", doc["_id"], doc["name"], doc["_rev"])
	}
	tm, _ := doc["time"].(map[string]any)
	if tm["created"] == nil || tm["modified"] == nil || tm["1.0.0"] == nil {
		t.Errorf("time = %v", tm)
	}
	if got := distTags(doc)["latest"]; got != "1.0.0" {
		t.Errorf("latest = %v", got)
	}

	// The abbreviated form, and ?write=true forcing the full one.
	rec = e.get(repoHosted, "/@acme%2flib", tokReader, "Accept", contentTypeAbbreviated)
	wantCode(t, "GET abbreviated", rec, http.StatusOK)
	if ct := rec.Header().Get("Content-Type"); ct != contentTypeAbbreviated || strings.Contains(rec.Body.String(), `"time"`) || strings.Contains(rec.Body.String(), `"_rev"`) {
		t.Errorf("abbreviated: %q %s", ct, rec.Body.String())
	}
	rec = e.get(repoHosted, "/@acme%2flib?write=true", tokReader, "Accept", contentTypeAbbreviated)
	if !strings.Contains(rec.Body.String(), `"_rev"`) {
		t.Errorf("?write=true is not the full packument: %s", rec.Body.String())
	}

	// ETag revalidation and HEAD.
	etag := e.get(repoHosted, "/@acme%2flib", tokReader).Header().Get("ETag")
	wantCode(t, "If-None-Match", e.get(repoHosted, "/@acme%2flib", tokReader, "If-None-Match", etag), http.StatusNotModified)
	rec = e.do(http.MethodHead, repoHosted, "/@acme%2flib", tokReader, nil)
	wantCode(t, "HEAD packument", rec, http.StatusOK)
	if rec.Body.Len() != 0 || rec.Header().Get("Content-Length") == "" {
		t.Errorf("HEAD packument: body %q", rec.Body.String())
	}

	// The tarball.
	rec = e.get(repoHosted, "/@acme/lib/-/lib-1.0.0.tgz", tokReader)
	wantCode(t, "GET tarball", rec, http.StatusOK)
	if rec.Body.String() != tgz || rec.Header().Get("Content-Type") != tarballContentType || rec.Header().Get("ETag") == "" ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("tarball %q, headers %v", rec.Body.String(), rec.Header())
	}
	rec = e.do(http.MethodHead, repoHosted, "/@acme%2flib/-/lib-1.0.0.tgz", tokReader, nil)
	wantCode(t, "HEAD tarball", rec, http.StatusOK)
	if rec.Body.Len() != 0 || rec.Header().Get("Content-Length") != fmt.Sprint(len(tgz)) {
		t.Errorf("HEAD tarball: %q %v", rec.Body.String(), rec.Header())
	}
	wantCode(t, "GET missing tarball", e.get(repoHosted, "/@acme/lib/-/lib-9.9.9.tgz", tokReader), http.StatusNotFound)
	wantCode(t, "GET other name's tarball", e.get(repoHosted, "/@acme/lib/-/other-1.0.0.tgz", tokReader), http.StatusNotFound)
	wantCode(t, "GET missing packument", e.get(repoHosted, "/nothing", tokReader), http.StatusNotFound)

	// A second version under a tag keeps latest; the first publish with
	// only a tag still gets latest.
	wantCode(t, "publish beta", e.publish(repoHosted, tokWriter, name, "1.1.0-beta.1", "beta", "beta"), http.StatusCreated)
	doc = e.packument(name, tokReader)
	if tags := distTags(doc); tags["latest"] != "1.0.0" || tags["beta"] != "1.1.0-beta.1" {
		t.Errorf("dist-tags = %v", tags)
	}
	wantCode(t, "publish next only", e.publish(repoHosted, tokWriter, "fresh", "0.1.0", "x", "next"), http.StatusCreated)
	if tags := distTags(e.packument("fresh", tokReader)); tags["latest"] != "0.1.0" || tags["next"] != "0.1.0" {
		t.Errorf("first publish tags = %v", tags)
	}

	// Publishing over an existing version is npm's 403.
	wantError(t, "republish", e.publish(repoHosted, tokWriter, name, "1.0.0", "other bytes"), http.StatusForbidden,
		"cannot publish over the previously published versions: 1.0.0")

	got := strings.Join(e.auditActions(repoHosted), "\n")
	for _, want := range []string{
		"hosted_publish npm:@acme/lib@1.0.0",
		"hosted_publish npm:@acme/lib@1.1.0-beta.1",
		"hosted_refuse npm:@acme/lib@1.0.0",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("audit lacks %q:\n%s", want, got)
		}
	}
	for _, want := range []string{
		`stowhouse_hosted_uploads_total{repo="hosted",format="npm",result="created"} 3`,
		`stowhouse_hosted_uploads_total{repo="hosted",format="npm",result="conflict"} 1`,
	} {
		if !strings.Contains(e.metrics(), want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}

// TestHostedPublishRace checks a version that appears between the
// pre-check and the publish transaction is still refused the npm way.
func TestHostedPublishRace(t *testing.T) {
	e := newHostedEnv(t, false)
	e.store.fail["GetHostedVersion"] = meta.ErrNotFound
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, "raced", "1.0.0", "a"), http.StatusCreated)
	wantError(t, "republish", e.publish(repoHosted, tokWriter, "raced", "1.0.0", "b"), http.StatusForbidden, "cannot publish over")
	e.store.fail["GetHostedVersion"] = errors.New("store down")
	wantCode(t, "pre-check failure", e.publish(repoHosted, tokWriter, "raced", "2.0.0", "b"), http.StatusInternalServerError)
}

func TestHostedRedeploy(t *testing.T) {
	e := newHostedEnv(t, false)
	wantCode(t, "publish", e.publish(repoRedeploy, tokWriter, "pkg", "1.0.0", "one"), http.StatusCreated)
	wantCode(t, "redeploy", e.publish(repoRedeploy, tokWriter, "pkg", "1.0.0", "two"), http.StatusOK)
	if body := e.get(repoRedeploy, "/pkg/-/pkg-1.0.0.tgz", tokReader).Body.String(); body != "two" {
		t.Errorf("tarball after redeploy = %q", body)
	}
	if got := strings.Join(e.auditActions(repoRedeploy), "\n"); !strings.Contains(got, "hosted_overwrite npm:pkg@1.0.0") {
		t.Errorf("audit:\n%s", got)
	}
}

func TestHostedPublishInvalid(t *testing.T) {
	e := newHostedEnv(t, false)
	set := func(f func(d map[string]any)) map[string]any {
		d := publishDoc("pkg", "1.0.0", "contents")
		f(d)
		return d
	}
	manifest := func(d map[string]any) map[string]any { return d["versions"].(map[string]any)["1.0.0"].(map[string]any) }
	dist := func(d map[string]any) map[string]any { return manifest(d)["dist"].(map[string]any) }
	att := func(d map[string]any) map[string]any {
		return d["_attachments"].(map[string]any)["pkg-1.0.0.tgz"].(map[string]any)
	}
	for _, tc := range []struct {
		name string
		path string
		body any
		code int
		msg  string
	}{
		{"not JSON", "/pkg", []byte("{"), 400, "malformed"},
		{"trailing data", "/pkg", []byte(`{"name":"pkg"} {}`), 400, "after the top-level"},
		{"duplicate member", "/pkg", []byte(`{"name":"pkg","name":"pkg"}`), 400, "malformed"},
		{"not an object", "/pkg", []byte(`[]`), 400, "malformed"},
		{"name not a string", "/pkg", []byte(`{"name":1}`), 400, "name is not a string"},
		{"versions not objects", "/pkg", []byte(`{"versions":{"1.0.0":1}}`), 400, "is not an object"},
		{"dist-tags not strings", "/pkg", []byte(`{"dist-tags":{"latest":1}}`), 400, "is not a string"},
		{"data not a string", "/pkg", []byte(`{"_attachments":{"a.tgz":{"data":1}}}`), 400, "data is not a string"},
		{"length not a number", "/pkg", []byte(`{"_attachments":{"a.tgz":{"data":"","length":"1"}}}`), 400, "length is not a number"},
		{"length negative", "/pkg", []byte(`{"_attachments":{"a.tgz":{"data":"","length":-1}}}`), 400, "not a byte count"},
		{"length fractional", "/pkg", []byte(`{"_attachments":{"a.tgz":{"data":"","length":1.5}}}`), 400, "not a byte count"},
		{"attachment without data", "/pkg", []byte(`{"_attachments":{"a.tgz":{"length":1}}}`), 400, "has no data"},
		{"body names another package", "/other", publishDoc("pkg", "1.0.0", "x"), 400, "body names package"},
		{"manifest names another package", "/pkg", set(func(d map[string]any) { manifest(d)["name"] = "other" }), 400, ".name is"},
		{"manifest version differs", "/pkg", set(func(d map[string]any) { manifest(d)["version"] = "1.0.1" }), 400, ".version is"},
		{"two versions", "/pkg", set(func(d map[string]any) { d["versions"].(map[string]any)["2.0.0"] = map[string]any{} }), 400, "exactly one version"},
		{"two attachments", "/pkg", set(func(d map[string]any) { d["_attachments"].(map[string]any)["b.tgz"] = map[string]any{"data": ""} }), 400, "exactly one version"},
		{"not semver", "/pkg", []byte(`{"versions":{"v1":{"name":"pkg","version":"v1"}},"_attachments":{"a":{"data":"eA=="}}}`), 400, "not a SemVer version"},
		{"version too long", "/pkg", func() []byte {
			v := "1.0.0-" + strings.Repeat("a", maxVersionLength)
			return fmt.Appendf(nil, `{"versions":{%q:{"name":"pkg","version":%q}},"_attachments":{"a":{"data":"eA=="}}}`, v, v)
		}(), 400, "not a SemVer version"},
		{"bad shasum", "/pkg", set(func(d map[string]any) { dist(d)["shasum"] = "xyz" }), 400, "not a hex SHA-1"},
		{"wrong shasum", "/pkg", set(func(d map[string]any) { dist(d)["shasum"] = strings.Repeat("0", 40) }), 400, "declared SHA-1"},
		{"wrong integrity", "/pkg", set(func(d map[string]any) {
			dist(d)["integrity"] = "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64))
		}), 400, "declared SHA-512"},
		{"unusable integrity", "/pkg", set(func(d map[string]any) { dist(d)["integrity"] = "md5-abc" }), 400, "no sha512 or sha1"},
		{"wrong sha1 integrity", "/pkg", set(func(d map[string]any) {
			delete(dist(d), "shasum")
			dist(d)["integrity"] = "sha1-" + base64.StdEncoding.EncodeToString(make([]byte, 20))
		}), 400, "declared SHA-1"},
		{"length differs", "/pkg", set(func(d map[string]any) { att(d)["length"] = 3 }), 400, "declares 3 bytes"},
		{"not base64", "/pkg", set(func(d map[string]any) {
			att(d)["data"] = "!!!!"
			delete(dist(d), "shasum")
			delete(dist(d), "integrity")
		}), 400, "not base64"},
		{"tag names another version", "/pkg", set(func(d map[string]any) { d["dist-tags"] = map[string]any{"latest": "2.0.0"} }), 400, "not the version published"},
		{"tag is a version", "/pkg", set(func(d map[string]any) { d["dist-tags"] = map[string]any{"1.0.0": "1.0.0"} }), 400, "not a valid tag"},
		{"tag with a slash", "/pkg", set(func(d map[string]any) { d["dist-tags"] = map[string]any{"a/b": "1.0.0"} }), 400, "not a valid tag"},
		{"NUL in manifest", "/pkg", set(func(d map[string]any) { manifest(d)["description"] = "a\x00b" }), 400, "NUL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantError(t, tc.name, e.putJSON(repoHosted, tc.path, tokWriter, tc.body), tc.code, tc.msg)
		})
	}
	if !strings.Contains(e.metrics(), `stowhouse_hosted_uploads_total{repo="hosted",format="npm",result="invalid"}`) {
		t.Error("invalid publishes are not counted")
	}
	// Nothing was published.
	wantCode(t, "GET", e.get(repoHosted, "/pkg", tokReader), http.StatusNotFound)

	// A manifest without dist digests is stored with both.
	d := publishDoc("plain", "1.0.0", "plain")
	delete(d["versions"].(map[string]any)["1.0.0"].(map[string]any), "dist")
	delete(d["_attachments"].(map[string]any)["plain-1.0.0.tgz"].(map[string]any), "length")
	wantCode(t, "publish without dist", e.putJSON(repoHosted, "/plain", tokWriter, d), http.StatusCreated)
	m := manifestOf(t, e.packument("plain", tokReader), "1.0.0")
	if dist, _ := m["dist"].(map[string]any); dist["shasum"] == nil || dist["integrity"] == nil || dist["tarball"] == nil {
		t.Errorf("dist = %v", m["dist"])
	}
}

func TestHostedPublishSize(t *testing.T) {
	e := newHostedEnv(t, false)
	// Over the limit by the base64 length: refused before decoding.
	wantCode(t, "large tarball", e.publish(repoSmall, tokWriter, "pkg", "1.0.0", strings.Repeat("x", 2*smallLimit)), http.StatusRequestEntityTooLarge)
	// One byte over: the base64 length cannot tell, the upload does.
	d := publishDoc("pkg", "1.0.0", strings.Repeat("x", smallLimit+1))
	wantCode(t, "tarball one byte over", e.putJSON(repoSmall, "/pkg", tokWriter, d), http.StatusRequestEntityTooLarge)
	wantCode(t, "tarball at the limit", e.publish(repoSmall, tokWriter, "pkg", "1.0.0", strings.Repeat("x", smallLimit)), http.StatusCreated)

	old := maxMetadataBytes
	maxMetadataBytes = 16
	t.Cleanup(func() { maxMetadataBytes = old })
	b, _ := json.Marshal(publishDoc("pkg", "2.0.0", "x"))
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/repository/small/pkg", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+tokWriter)
	rec := httptest.NewRecorder()
	e.handlers[repoSmall].ServeHTTP(rec, req)
	wantCode(t, "Content-Length over", rec, http.StatusRequestEntityTooLarge)
	req = httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/repository/small/pkg", io.MultiReader(bytes.NewReader(b)))
	req.ContentLength = -1
	req.Header.Set("Authorization", "Bearer "+tokWriter)
	rec = httptest.NewRecorder()
	e.handlers[repoSmall].ServeHTTP(rec, req)
	wantCode(t, "streamed body over", rec, http.StatusRequestEntityTooLarge)
	if !strings.Contains(e.metrics(), `stowhouse_hosted_uploads_total{repo="small",format="npm",result="too_large"} 4`) {
		t.Errorf("metrics:\n%s", e.metrics())
	}
}

// failingReader fails after its data.
type failingReader struct{ r io.Reader }

func (f *failingReader) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if errors.Is(err, io.EOF) {
		return n, errors.New("connection reset")
	}
	return n, err
}

func TestHostedPublishBodyReadError(t *testing.T) {
	e := newHostedEnv(t, false)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/repository/hosted/pkg", &failingReader{strings.NewReader(`{"name":`)})
	req.Header.Set("Authorization", "Bearer "+tokWriter)
	rec := httptest.NewRecorder()
	e.handlers[repoHosted].ServeHTTP(rec, req)
	wantCode(t, "body read error", rec, http.StatusInternalServerError)
}

func TestHostedAuthorization(t *testing.T) {
	e := newHostedEnv(t, false)
	wantCode(t, "anonymous publish", e.publish(repoHosted, "", "pkg", "1.0.0", "x"), http.StatusUnauthorized)
	wantCode(t, "reader publish", e.publish(repoHosted, tokReader, "pkg", "1.0.0", "x"), http.StatusForbidden)
	wantCode(t, "deleter publish", e.publish(repoHosted, tokDeleter, "pkg", "1.0.0", "unstored"), http.StatusForbidden)
	// A principal that may not write has its tarball read and dropped,
	// never stored.
	var stored []string
	_ = filepath.WalkDir(e.blobDir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			stored = append(stored, path)
		}
		return nil
	})
	if len(stored) != 0 {
		t.Errorf("a refused publish stored blobs: %v", stored)
	}
	// Write does not imply read.
	wantCode(t, "write-only publish", e.publish(repoHosted, tokWriteOnly, "pkg", "1.0.0", "x"), http.StatusCreated)
	wantCode(t, "write-only GET", e.get(repoHosted, "/pkg", tokWriteOnly), http.StatusForbidden)
	wantCode(t, "anonymous GET", e.get(repoHosted, "/pkg", ""), http.StatusUnauthorized)

	// Path patterns match the name with its scope, for reads too.
	wantCode(t, "scoped publish in scope", e.publish(repoHosted, tokScoped, "@acme/tool", "1.0.0", "x"), http.StatusCreated)
	wantCode(t, "scoped publish outside", e.publish(repoHosted, tokScoped, "@other/tool", "1.0.0", "x"), http.StatusForbidden)
	wantCode(t, "scoped read in scope", e.get(repoHosted, "/@acme%2ftool", tokScoped), http.StatusOK)
	wantCode(t, "scoped read outside", e.get(repoHosted, "/pkg", tokScoped), http.StatusForbidden)
	wantCode(t, "scoped tarball outside", e.get(repoHosted, "/pkg/-/pkg-1.0.0.tgz", tokScoped), http.StatusForbidden)
	wantCode(t, "scoped dist-tags outside", e.get(repoHosted, "/-/package/pkg/dist-tags", tokScoped), http.StatusForbidden)
	wantCode(t, "scoped delete outside", e.do(http.MethodDelete, repoHosted, "/pkg/-rev/x", tokScoped, nil), http.StatusForbidden)

	got := strings.Join(e.auditActions(repoHosted), "\n")
	if !strings.Contains(got, "hosted_refuse npm:@other/tool") || !strings.Contains(got, "hosted_refuse npm:pkg") {
		t.Errorf("refusals not audited:\n%s", got)
	}
	// The reader's publish is refused by the guard, before the body is
	// read; the deleter's passes it (a PUT may unpublish) and is refused
	// by the handler.
	if !strings.Contains(e.metrics(), `stowhouse_hosted_uploads_total{repo="hosted",format="npm",result="denied"} 2`) {
		t.Errorf("metrics:\n%s", e.metrics())
	}
}

func TestHostedReadOnly(t *testing.T) {
	e := newHostedEnv(t, false)
	rec := e.publish(repoFrozen, tokAll, "pkg", "1.0.0", "x")
	wantCode(t, "publish", rec, http.StatusMethodNotAllowed)
	if rec.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("Allow = %q", rec.Header().Get("Allow"))
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodDelete, "/pkg/-rev/1-x"},
		{http.MethodDelete, "/pkg/-/pkg-1.0.0.tgz/-rev/1-x"},
		{http.MethodPut, "/-/package/pkg/dist-tags/next"},
		{http.MethodDelete, "/-/package/pkg/dist-tags/next"},
	} {
		wantCode(t, tc.method+" "+tc.path, e.do(tc.method, repoFrozen, tc.path, tokAll, strings.NewReader(`"1.0.0"`)), http.StatusMethodNotAllowed)
	}
	wantCode(t, "GET", e.get(repoFrozen, "/pkg", tokReader), http.StatusNotFound)
}

func TestHostedPolicy(t *testing.T) {
	e := newHostedEnv(t, false)
	wantCode(t, "publish 1.0.0", e.publish(repoHosted, tokWriter, "evil", "1.0.0", "good"), http.StatusCreated)
	wantCode(t, "publish 1.0.1", e.publish(repoHosted, tokWriter, "evil", "1.0.1", "bad"), http.StatusCreated)
	doc := e.packument("evil", tokReader)
	if hasVersion(doc, "1.0.1") || !hasVersion(doc, "1.0.0") {
		t.Errorf("versions = %v", doc["versions"])
	}
	if got := distTags(doc)["latest"]; got != "1.0.0" {
		t.Errorf("latest = %v, want the repointed 1.0.0", got)
	}
	if tm, _ := doc["time"].(map[string]any); tm["1.0.1"] != nil {
		t.Errorf("time keeps the refused version: %v", tm)
	}
	wantError(t, "refused tarball", e.get(repoHosted, "/evil/-/evil-1.0.1.tgz", tokReader), http.StatusForbidden, "refused by stowhouse policy rule mal")
	rec := e.get(repoHosted, "/-/package/evil/dist-tags", tokReader)
	wantCode(t, "dist-tags", rec, http.StatusOK)
	if strings.TrimSpace(rec.Body.String()) != `{"latest":"1.0.0"}` {
		t.Errorf("dist-tags = %s", rec.Body.String())
	}

	// Every version refused.
	wantCode(t, "publish 2.0.0", e.publish(repoHosted, tokWriter, "evil", "2.0.0", "bad", "next"), http.StatusCreated)
	wantCode(t, "remove 1.0.0", e.do(http.MethodDelete, repoHosted, "/evil/-/evil-1.0.0.tgz", tokDeleter, nil), http.StatusOK)
	wantError(t, "all refused", e.get(repoHosted, "/evil", tokReader), http.StatusForbidden, "every version of evil is refused")
	wantCode(t, "all refused dist-tags", e.get(repoHosted, "/-/package/evil/dist-tags", tokReader), http.StatusForbidden)

	// min-age refuses what was just uploaded.
	wantCode(t, "publish aged", e.publish(repoAged, tokWriter, "young", "1.0.0", "x"), http.StatusCreated)
	wantCode(t, "young packument", e.get(repoAged, "/young", tokReader), http.StatusForbidden)
	wantCode(t, "young tarball", e.get(repoAged, "/young/-/young-1.0.0.tgz", tokReader), http.StatusForbidden)

	// Dry-run serves and marks.
	wantCode(t, "publish dry", e.publish(repoDry, tokWriter, "evil", "1.0.1", "bad"), http.StatusCreated)
	rec = e.get(repoDry, "/evil", tokReader)
	wantCode(t, "dry packument", rec, http.StatusOK)
	if rec.Header().Get(format.PolicyHeader) == "" || !strings.Contains(rec.Body.String(), "1.0.1") {
		t.Errorf("dry-run packument: %v %s", rec.Header(), rec.Body.String())
	}
	rec = e.get(repoDry, "/evil/-/evil-1.0.1.tgz", tokReader)
	wantCode(t, "dry tarball", rec, http.StatusOK)
	if rec.Header().Get(format.PolicyHeader) != "dry-run would-refuse mal" {
		t.Errorf("dry-run tarball header %q", rec.Header().Get(format.PolicyHeader))
	}
}

func TestHostedDeprecate(t *testing.T) {
	e := newHostedEnv(t, false)
	const name = "@acme/lib"
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, name, "1.0.0", "a"), http.StatusCreated)
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, name, "1.1.0", "b"), http.StatusCreated)

	// npm deprecate: GET ?write=true, set the message, PUT it back.
	doc := e.packument(name, tokWriter)
	manifestOf(t, doc, "1.0.0")["deprecated"] = "use 1.1.0"
	wantCode(t, "reader deprecate", e.putJSON(repoHosted, "/@acme%2flib", tokReader, doc), http.StatusForbidden)
	wantCode(t, "deleter deprecate", e.putJSON(repoHosted, "/@acme%2flib", tokDeleter, doc), http.StatusForbidden)
	wantCode(t, "deprecate", e.putJSON(repoHosted, "/@acme%2flib", tokWriter, doc), http.StatusOK)
	doc = e.packument(name, tokReader)
	if manifestOf(t, doc, "1.0.0")["deprecated"] != "use 1.1.0" || manifestOf(t, doc, "1.1.0")["deprecated"] != nil {
		t.Errorf("versions = %v", doc["versions"])
	}
	rec := e.get(repoHosted, "/@acme%2flib", tokReader, "Accept", contentTypeAbbreviated)
	if !strings.Contains(rec.Body.String(), `"deprecated":"use 1.1.0"`) {
		t.Errorf("abbreviated packument lacks the deprecation: %s", rec.Body.String())
	}
	// The same body again changes nothing and needs no more than the
	// pre-check.
	wantCode(t, "no-op", e.putJSON(repoHosted, "/@acme%2flib", tokWriter, doc), http.StatusOK)

	// Undeprecate with "".
	manifestOf(t, doc, "1.0.0")["deprecated"] = ""
	wantCode(t, "undeprecate", e.putJSON(repoHosted, "/@acme%2flib", tokWriter, doc), http.StatusOK)
	if manifestOf(t, e.packument(name, tokReader), "1.0.0")["deprecated"] != nil {
		t.Error("still deprecated")
	}

	// A message with NUL, a version not published, and a malformed
	// manifest.
	manifestOf(t, doc, "1.0.0")["deprecated"] = "a\x00b"
	wantError(t, "NUL", e.putJSON(repoHosted, "/@acme%2flib", tokWriter, doc), http.StatusBadRequest, "NUL")
	manifestOf(t, doc, "1.0.0")["deprecated"] = ""
	doc["versions"].(map[string]any)["9.0.0"] = map[string]any{"name": name, "version": "9.0.0"}
	wantError(t, "unknown version", e.putJSON(repoHosted, "/@acme%2flib", tokWriter, doc), http.StatusBadRequest, "not published here")
	wantCode(t, "missing package", e.putJSON(repoHosted, "/nothing", tokWriter, map[string]any{"versions": map[string]any{}}), http.StatusNotFound)
	wantCode(t, "write-only deprecate without a read", e.putJSON(repoHosted, "/@acme%2flib", tokWriteOnly,
		map[string]any{"versions": map[string]any{"1.0.0": map[string]any{"deprecated": "x"}, "1.1.0": map[string]any{}}}), http.StatusOK)

	e.store.fail["SetHostedDeprecated"] = errors.New("store down")
	wantCode(t, "store failure", e.putJSON(repoHosted, "/@acme%2flib", tokWriter,
		map[string]any{"versions": map[string]any{"1.0.0": map[string]any{"deprecated": "y"}, "1.1.0": map[string]any{}}}), http.StatusInternalServerError)

	got := strings.Join(e.auditActions(repoHosted), "\n")
	if strings.Count(got, "hosted_deprecate npm:@acme/lib@1.0.0") != 3 {
		t.Errorf("audit:\n%s", got)
	}
}

func TestHostedUnpublishVersion(t *testing.T) {
	e := newHostedEnv(t, false)
	const name = "pkg"
	for _, v := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		wantCode(t, "publish "+v, e.publish(repoHosted, tokWriter, name, v, "tgz "+v), http.StatusCreated)
	}
	wantCode(t, "tag", e.putJSON(repoHosted, "/-/package/pkg/dist-tags/old", tokWriter, "1.1.0"), http.StatusCreated)

	// npm unpublish pkg@2.0.0, the latest: drop it, repoint latest as npm
	// does, PUT with the revision.
	doc := e.packument(name, tokDeleter)
	rev := doc["_rev"].(string)
	delete(doc["versions"].(map[string]any), "2.0.0")
	distTags(doc)["latest"] = "1.1.0"

	wantCode(t, "writer unpublish", e.putJSON(repoHosted, "/pkg/-rev/"+rev, tokWriter, doc), http.StatusForbidden)
	wantError(t, "stale revision", e.putJSON(repoHosted, "/pkg/-rev/1-stale", tokDeleter, doc), http.StatusConflict, "not the current one")
	// Repointing latest away from the removed version is part of the
	// delete.
	wantCode(t, "unpublish", e.putJSON(repoHosted, "/pkg/-rev/"+rev, tokDeleter, doc), http.StatusOK)
	doc = e.packument(name, tokReader)
	if hasVersion(doc, "2.0.0") || distTags(doc)["latest"] != "1.1.0" || distTags(doc)["old"] != "1.1.0" {
		t.Errorf("after unpublish: versions %v tags %v", doc["versions"], distTags(doc))
	}
	// npm then deletes the tarball with the new revision: already gone.
	wantCode(t, "tarball DELETE", e.do(http.MethodDelete, repoHosted, "/pkg/-/pkg-2.0.0.tgz/-rev/"+doc["_rev"].(string), tokDeleter, nil), http.StatusNotFound)
	wantCode(t, "tarball GET", e.get(repoHosted, "/pkg/-/pkg-2.0.0.tgz", tokReader), http.StatusNotFound)

	// A tag change that does not follow from the removal needs write.
	doc = e.packument(name, tokReader)
	delete(doc["versions"].(map[string]any), "1.1.0")
	delete(distTags(doc), "old")
	distTags(doc)["latest"] = "1.0.0"
	distTags(doc)["extra"] = "1.0.0"
	wantCode(t, "unpublish with a new tag", e.putJSON(repoHosted, "/pkg", tokDeleter, doc), http.StatusForbidden)
	wantCode(t, "unpublish with a new tag, all scopes", e.putJSON(repoHosted, "/pkg", tokAll, doc), http.StatusOK)
	doc = e.packument(name, tokReader)
	if hasVersion(doc, "1.1.0") || distTags(doc)["extra"] != "1.0.0" || distTags(doc)["old"] != nil {
		t.Errorf("versions %v tags %v", doc["versions"], distTags(doc))
	}

	got := strings.Join(e.auditActions(repoHosted), "\n")
	for _, want := range []string{"hosted_delete npm:pkg@2.0.0", "hosted_delete npm:pkg@1.1.0", "hosted_dist_tag npm:pkg@1.1.0", "hosted_dist_tag npm:pkg@1.0.0"} {
		if !strings.Contains(got, want) {
			t.Errorf("audit lacks %q:\n%s", want, got)
		}
	}
}

func TestHostedModifyTags(t *testing.T) {
	e := newHostedEnv(t, false)
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, "pkg", "1.0.0", "a"), http.StatusCreated)
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, "pkg", "1.1.0", "b", "next"), http.StatusCreated)
	// A body without "versions" changes only tags; one leaving a stored
	// tag out removes it.
	body := map[string]any{"dist-tags": map[string]any{"latest": "1.1.0"}}
	wantCode(t, "deleter tag change", e.putJSON(repoHosted, "/pkg", tokDeleter, body), http.StatusForbidden)
	wantCode(t, "tag change", e.putJSON(repoHosted, "/pkg", tokWriter, body), http.StatusOK)
	doc := e.packument("pkg", tokReader)
	if tags := distTags(doc); len(tags) != 1 || tags["latest"] != "1.1.0" || !hasVersion(doc, "1.0.0") {
		t.Errorf("tags %v versions %v", tags, doc["versions"])
	}
	for _, tc := range []struct {
		name string
		tags map[string]any
		msg  string
	}{
		{"missing version", map[string]any{"latest": "9.9.9"}, "not published here"},
		{"bad tag", map[string]any{"latest": "1.1.0", "1.0.0": "1.0.0"}, "not a valid tag"},
	} {
		wantError(t, tc.name, e.putJSON(repoHosted, "/pkg", tokWriter, map[string]any{"dist-tags": tc.tags}), http.StatusBadRequest, tc.msg)
	}
	// A version policy refuses is invisible, so leaving it out keeps it.
	wantCode(t, "publish evil", e.publish(repoHosted, tokWriter, "evil", "1.0.0", "a"), http.StatusCreated)
	wantCode(t, "publish evil", e.publish(repoHosted, tokWriter, "evil", "1.0.1", "b", "next"), http.StatusCreated)
	doc = e.packument("evil", tokReader)
	wantCode(t, "echo", e.putJSON(repoHosted, "/evil", tokAll, doc), http.StatusOK)
	if _, err := e.store.GetHostedVersion(t.Context(), repoHosted, "evil", "1.0.1"); err != nil {
		t.Errorf("refused version removed: %v", err)
	}

	e.store.fail["SetHostedDistTag"] = errors.New("store down")
	wantCode(t, "store failure", e.putJSON(repoHosted, "/pkg", tokWriter, map[string]any{"dist-tags": map[string]any{"latest": "1.0.0"}}), http.StatusInternalServerError)
	delete(e.store.fail, "SetHostedDistTag")
	e.store.fail["DeleteHostedDistTag"] = errors.New("store down")
	wantCode(t, "store failure", e.putJSON(repoHosted, "/pkg", tokWriter, map[string]any{"dist-tags": map[string]any{}}), http.StatusInternalServerError)
	e.store.fail["DeleteHostedDistTag"] = meta.ErrNotFound
	wantCode(t, "tag gone meanwhile", e.putJSON(repoHosted, "/pkg", tokWriter, map[string]any{"dist-tags": map[string]any{}}), http.StatusOK)
}

func TestHostedDeletePackage(t *testing.T) {
	e := newHostedEnv(t, false)
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, "@acme/lib", "1.0.0", "a"), http.StatusCreated)
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, "@acme/lib", "1.1.0", "b"), http.StatusCreated)
	rev := e.packument("@acme/lib", tokReader)["_rev"].(string)
	wantCode(t, "writer delete", e.do(http.MethodDelete, repoHosted, "/@acme%2flib/-rev/"+rev, tokWriter, nil), http.StatusForbidden)
	wantCode(t, "stale revision", e.do(http.MethodDelete, repoHosted, "/@acme%2flib/-rev/1-x", tokDeleter, nil), http.StatusConflict)
	wantCode(t, "delete", e.do(http.MethodDelete, repoHosted, "/@acme%2flib/-rev/"+rev, tokDeleter, nil), http.StatusOK)
	wantCode(t, "GET", e.get(repoHosted, "/@acme%2flib", tokReader), http.StatusNotFound)
	wantCode(t, "tarball", e.get(repoHosted, "/@acme/lib/-/lib-1.0.0.tgz", tokReader), http.StatusNotFound)
	wantCode(t, "delete again", e.do(http.MethodDelete, repoHosted, "/@acme/lib/-rev/"+rev, tokDeleter, nil), http.StatusNotFound)
	if got := strings.Join(e.auditActions(repoHosted), "\n"); strings.Count(got, "hosted_delete npm:@acme/lib") != 2 {
		t.Errorf("audit:\n%s", got)
	}

	// Store failures.
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, "pkg", "1.0.0", "a"), http.StatusCreated)
	e.store.fail["DeleteHostedPackage"] = errors.New("store down")
	wantCode(t, "delete failure", e.do(http.MethodDelete, repoHosted, "/pkg", tokDeleter, nil), http.StatusInternalServerError)
	e.store.fail["ListHostedVersions"] = errors.New("store down")
	wantCode(t, "rev failure", e.do(http.MethodDelete, repoHosted, "/pkg/-rev/1-x", tokDeleter, nil), http.StatusInternalServerError)
}

func TestHostedDeleteTarball(t *testing.T) {
	e := newHostedEnv(t, false)
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, "pkg", "1.0.0", "a"), http.StatusCreated)
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, "pkg", "1.1.0", "b"), http.StatusCreated)
	wantCode(t, "writer", e.do(http.MethodDelete, repoHosted, "/pkg/-/pkg-1.1.0.tgz", tokWriter, nil), http.StatusForbidden)
	wantCode(t, "delete", e.do(http.MethodDelete, repoHosted, "/pkg/-/pkg-1.1.0.tgz", tokDeleter, nil), http.StatusOK)
	doc := e.packument("pkg", tokReader)
	if hasVersion(doc, "1.1.0") || distTags(doc)["latest"] != "1.0.0" {
		t.Errorf("versions %v tags %v", doc["versions"], distTags(doc))
	}
	wantCode(t, "odd file name", e.do(http.MethodDelete, repoHosted, "/pkg/-/other.tgz", tokDeleter, nil), http.StatusNotFound)

	// A file without a version (not one npm makes) goes on its own.
	f, err := e.store.GetHostedFile(t.Context(), repoHosted, "pkg/-/pkg-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	f.Path, f.Version = "pkg/-/loose.tgz", ""
	if _, err := e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: repoHosted, Name: "pkg", Files: []meta.HostedFile{f}, Actor: "t", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	wantCode(t, "loose file", e.do(http.MethodDelete, repoHosted, "/pkg/-/loose.tgz", tokDeleter, nil), http.StatusOK)

	e.store.fail["DeleteHostedVersion"] = errors.New("store down")
	wantCode(t, "store failure", e.do(http.MethodDelete, repoHosted, "/pkg/-/pkg-1.0.0.tgz", tokDeleter, nil), http.StatusInternalServerError)
}

func TestHostedDistTagAPI(t *testing.T) {
	e := newHostedEnv(t, false)
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, "@acme/lib", "1.0.0", "a"), http.StatusCreated)
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, "@acme/lib", "2.0.0-rc.1", "b", "next"), http.StatusCreated)
	for _, path := range []string{"/-/package/@acme%2flib/dist-tags", "/-/package/@acme/lib/dist-tags"} {
		rec := e.get(repoHosted, path, tokReader)
		wantCode(t, path, rec, http.StatusOK)
		if strings.TrimSpace(rec.Body.String()) != `{"latest":"1.0.0","next":"2.0.0-rc.1"}` {
			t.Errorf("%s = %s", path, rec.Body.String())
		}
	}
	wantCode(t, "missing package", e.get(repoHosted, "/-/package/nothing/dist-tags", tokReader), http.StatusNotFound)

	wantCode(t, "reader add", e.putJSON(repoHosted, "/-/package/@acme%2flib/dist-tags/beta", tokReader, "1.0.0"), http.StatusForbidden)
	wantCode(t, "add", e.putJSON(repoHosted, "/-/package/@acme%2flib/dist-tags/beta", tokWriter, "1.0.0"), http.StatusCreated)
	wantCode(t, "move latest", e.putJSON(repoHosted, "/-/package/@acme/lib/dist-tags/latest", tokWriter, "2.0.0-rc.1"), http.StatusCreated)
	tags := distTags(e.packument("@acme/lib", tokReader))
	if tags["beta"] != "1.0.0" || tags["latest"] != "2.0.0-rc.1" {
		t.Errorf("tags = %v", tags)
	}
	wantError(t, "missing version", e.putJSON(repoHosted, "/-/package/@acme%2flib/dist-tags/x", tokWriter, "9.9.9"), http.StatusNotFound, "not published here")
	wantError(t, "version tag", e.putJSON(repoHosted, "/-/package/@acme%2flib/dist-tags/v1.2.3", tokWriter, "1.0.0"), http.StatusBadRequest, "is a version")
	wantError(t, "bad body", e.putJSON(repoHosted, "/-/package/@acme%2flib/dist-tags/x", tokWriter, []byte(`{}`)), http.StatusBadRequest, "JSON string")
	wantError(t, "long body", e.putJSON(repoHosted, "/-/package/@acme%2flib/dist-tags/x", tokWriter, []byte(`"`+strings.Repeat("1", maxTagBody)+`"`)), http.StatusBadRequest, "dist-tag body")
	wantError(t, "NUL version", e.putJSON(repoHosted, "/-/package/@acme%2flib/dist-tags/x", tokWriter, "a\x00"), http.StatusBadRequest, "NUL")

	wantCode(t, "remove", e.do(http.MethodDelete, repoHosted, "/-/package/@acme%2flib/dist-tags/beta", tokWriter, nil), http.StatusOK)
	wantCode(t, "remove again", e.do(http.MethodDelete, repoHosted, "/-/package/@acme%2flib/dist-tags/beta", tokWriter, nil), http.StatusNotFound)
	// Removing latest leaves the highest version as latest.
	wantCode(t, "remove latest", e.do(http.MethodDelete, repoHosted, "/-/package/@acme%2flib/dist-tags/latest", tokWriter, nil), http.StatusOK)
	if tags := distTags(e.packument("@acme/lib", tokReader)); tags["latest"] != "1.0.0" {
		t.Errorf("synthesized latest = %v", tags["latest"])
	}

	e.store.fail["SetHostedDistTag"] = errors.New("store down")
	wantCode(t, "set failure", e.putJSON(repoHosted, "/-/package/@acme%2flib/dist-tags/x", tokWriter, "1.0.0"), http.StatusInternalServerError)
	e.store.fail["DeleteHostedDistTag"] = errors.New("store down")
	wantCode(t, "delete failure", e.do(http.MethodDelete, repoHosted, "/-/package/@acme%2flib/dist-tags/next", tokWriter, nil), http.StatusInternalServerError)

	got := strings.Join(e.auditActions(repoHosted), "\n")
	if !strings.Contains(got, "hosted_dist_tag npm:@acme/lib@1.0.0") || !strings.Contains(got, "hosted_dist_tag npm:@acme/lib\n") {
		t.Errorf("audit:\n%s", got)
	}
}

func TestHostedSynthesizedLatestPrerelease(t *testing.T) {
	e := newHostedEnv(t, false)
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, "pre", "1.0.0-rc.1", "a"), http.StatusCreated)
	wantCode(t, "remove latest", e.do(http.MethodDelete, repoHosted, "/-/package/pre/dist-tags/latest", tokWriter, nil), http.StatusOK)
	if tags := distTags(e.packument("pre", tokReader)); tags["latest"] != "1.0.0-rc.1" {
		t.Errorf("latest = %v", tags["latest"])
	}
	// A stored tag naming a version that is gone is not shown.
	p := &pkg{name: "x", versions: []meta.HostedVersion{{Version: "1.0.0"}}, tags: map[string]string{"old": "0.1.0"}}
	if tags := p.effectiveTags(); len(tags) != 1 || tags["latest"] != "1.0.0" {
		t.Errorf("effectiveTags = %v", tags)
	}
	// Versions that are not SemVer (not publishable, but stored by other
	// means) still get a latest.
	p = &pkg{name: "x", versions: []meta.HostedVersion{{Version: "a"}, {Version: "b"}}}
	if tags := p.effectiveTags(); tags["latest"] != "b" {
		t.Errorf("effectiveTags = %v", tags)
	}
}

func TestHostedWhoamiPingAndRoutes(t *testing.T) {
	e := newHostedEnv(t, true)
	rec := e.get(repoHosted, "/-/whoami", tokReader)
	wantCode(t, "whoami", rec, http.StatusOK)
	if strings.TrimSpace(rec.Body.String()) != `{"username":"reader"}` {
		t.Errorf("whoami = %s", rec.Body.String())
	}
	wantCode(t, "anonymous whoami", e.get(repoHosted, "/-/whoami", ""), http.StatusUnauthorized)
	rec = e.get(repoHosted, "/-/ping", "")
	wantCode(t, "ping", rec, http.StatusOK)
	if strings.TrimSpace(rec.Body.String()) != `{}` {
		t.Errorf("ping = %s", rec.Body.String())
	}

	for _, tc := range []struct {
		method, path string
		code         int
		allow        string
	}{
		{http.MethodPost, "/pkg", 405, "GET, HEAD, PUT, DELETE"},
		{http.MethodGet, "/pkg/-rev/1-x", 405, "GET, HEAD, PUT, DELETE"},
		{http.MethodPut, "/pkg/-/pkg-1.0.0.tgz", 405, "GET, HEAD, DELETE"},
		{http.MethodGet, "/pkg/-/pkg-1.0.0.tgz/-rev/1", 405, "GET, HEAD, DELETE"},
		{http.MethodPut, "/-/ping", 405, "GET, HEAD"},
		{http.MethodPut, "/-/whoami", 405, "GET, HEAD"},
		{http.MethodPut, "/-/package/pkg/dist-tags", 405, "GET, HEAD"},
		{http.MethodGet, "/-/package/pkg/dist-tags/latest", 405, "PUT, DELETE"},
		{http.MethodGet, "/-/search", 404, ""},
		{http.MethodGet, "/-/ping/-rev/1", 404, ""},
		{http.MethodGet, "/pkg/-rev/", 404, ""},
		{http.MethodGet, "/pkg/-rev/a%2fb", 404, ""},
		{http.MethodGet, "/-/package/pkg", 404, ""},
		{http.MethodGet, "/-/package/pkg/tags", 404, ""},
		{http.MethodGet, "/-/package/.bad/dist-tags", 404, ""},
		{http.MethodGet, "/-/package/pkg/dist-tags/a%20b", 404, ""},
		{http.MethodGet, "/-/package/pkg/dist-tags/a/b", 404, ""},
		{http.MethodGet, "/.bad", 404, ""},
	} {
		rec := e.do(tc.method, repoHosted, tc.path, tokAll, nil)
		wantCode(t, tc.method+" "+tc.path, rec, tc.code)
		if rec.Header().Get("Allow") != tc.allow {
			t.Errorf("%s %s: Allow = %q, want %q", tc.method, tc.path, rec.Header().Get("Allow"), tc.allow)
		}
	}
	// Outside the mount (the server never routes it here).
	h, err := NewHosted(e.cfgRepo(repoHosted), e.deps())
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/other/pkg", nil))
	wantCode(t, "outside mount", rec, http.StatusNotFound)
	// Without an authenticator, whoami answers anonymous.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/hosted/-/whoami", nil))
	if strings.TrimSpace(rec.Body.String()) != `{"username":"anonymous"}` {
		t.Errorf("whoami without auth = %s", rec.Body.String())
	}
}

// cfgRepo is a hosted npm repository named name with default settings.
func (e *hostedEnv) cfgRepo(name string) config.Repository {
	h := config.DefaultHosted()
	return config.Repository{Name: name, Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h}
}

// deps are hosted Deps on e's store without authentication.
func (e *hostedEnv) deps() format.Deps {
	e.t.Helper()
	blobs, err := blob.NewFS(e.t.Context(), e.blobDir)
	if err != nil {
		e.t.Fatal(err)
	}
	testutil.Pin(blobs, e.store)
	eng, err := policy.New(policy.Options{Repo: "x", Store: e.store})
	if err != nil {
		e.t.Fatal(err)
	}
	rec, err := audit.New(audit.Options{Output: io.Discard})
	if err != nil {
		e.t.Fatal(err)
	}
	return format.Deps{Hosted: e.store, Blobs: blobs, Policy: eng, Audit: rec}
}

func TestNewHosted(t *testing.T) {
	e := newHostedEnv(t, false)
	repo := e.cfgRepo("x")
	repo.Format = config.FormatPyPI
	if _, err := NewHosted(repo, e.deps()); err == nil || !strings.Contains(err.Error(), "not npm") {
		t.Errorf("format mismatch: %v", err)
	}
	d := e.deps()
	d.Hosted = nil
	if _, err := NewHosted(e.cfgRepo("x"), d); err == nil {
		t.Error("missing Hosted accepted")
	}
}

func TestHostedStoreFailures(t *testing.T) {
	e := newHostedEnv(t, false)
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, "pkg", "1.0.0", "a", "beta"), http.StatusCreated)
	for _, tc := range []struct {
		method string
		fail   string
		path   string
		body   any
	}{
		{fail: "ListHostedVersions", method: http.MethodGet, path: "/pkg"},
		{fail: "GetHostedDistTags", method: http.MethodGet, path: "/-/package/pkg/dist-tags"},
		{fail: "GetHostedFile", method: http.MethodGet, path: "/pkg/-/pkg-1.0.0.tgz"},
		{fail: "GetHostedVersion", method: http.MethodGet, path: "/pkg/-/pkg-1.0.0.tgz"},
		{fail: "GetHostedFile", method: http.MethodDelete, path: "/pkg/-/pkg-1.0.0.tgz"},
		{fail: "ListHostedVersions", method: http.MethodPut, path: "/pkg", body: map[string]any{}},
		{fail: "DeleteHostedVersion", method: http.MethodPut, path: "/pkg", body: map[string]any{"versions": map[string]any{}}},
		{fail: "GetHostedDistTags", method: http.MethodPut, path: "/pkg", body: betaDoc()},
	} {
		t.Run(tc.method+" "+tc.path+" "+tc.fail, func(t *testing.T) {
			e.store.fail = map[string]error{tc.fail: errors.New("store down")}
			t.Cleanup(func() { e.store.fail = map[string]error{} })
			var rec *httptest.ResponseRecorder
			if tc.body != nil {
				b, _ := json.Marshal(tc.body)
				rec = e.do(tc.method, repoHosted, tc.path, tokAll, bytes.NewReader(b))
			} else {
				rec = e.do(tc.method, repoHosted, tc.path, tokAll, nil)
			}
			wantError(t, tc.fail, rec, http.StatusInternalServerError, "internal error")
		})
	}
	// A version deleted by another unpublish meanwhile is skipped.
	e.store.fail = map[string]error{"DeleteHostedVersion": meta.ErrNotFound}
	wantCode(t, "raced unpublish", e.putJSON(repoHosted, "/pkg", tokAll, map[string]any{"versions": map[string]any{}}), http.StatusOK)
	e.store.fail = map[string]error{}

	// A missing blob.
	if err := os.RemoveAll(e.blobDir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.blobDir, 0o750); err != nil {
		t.Fatal(err)
	}
	wantCode(t, "GET without blob", e.get(repoHosted, "/pkg/-/pkg-1.0.0.tgz", tokReader), http.StatusInternalServerError)
	wantCode(t, "HEAD without blob", e.do(http.MethodHead, repoHosted, "/pkg/-/pkg-1.0.0.tgz", tokReader, nil), http.StatusInternalServerError)
}

// TestHostedCorruptManifest serves a stored manifest that is not JSON (not
// something a publish stores) as a 500, not a broken document.
func TestHostedCorruptManifest(t *testing.T) {
	p := &pkg{name: "x", versions: []meta.HostedVersion{{Version: "1.0.0", Metadata: []byte("{"), Deprecated: "d"}}}
	if _, _, err := p.document(); err == nil {
		t.Error("document accepted a corrupt manifest")
	}
	if _, err := storedManifest([]byte("{"), hostedStoredForTest(), "x", "1.0.0", nil); err == nil {
		t.Error("storedManifest accepted a corrupt manifest")
	}
}

func TestHostedPathParse(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want hostedRoute
	}{
		{"/pkg", hostedRoute{route: route{kind: routePackument, name: "pkg"}}},
		{"/@s%2fp/-rev/1-abc", hostedRoute{route: route{kind: routePackument, name: "@s/p"}, rev: "1-abc"}},
		{"/@s/p/-/p-1.0.0.tgz/-rev/2-x", hostedRoute{route: route{kind: routeTarball, name: "@s/p", file: "p-1.0.0.tgz"}, rev: "2-x"}},
		{"/-/whoami", hostedRoute{route: route{kind: routeWhoami}}},
		{"/-/ping", hostedRoute{route: route{kind: routePing}}},
		{"/-/package/p/dist-tags", hostedRoute{route: route{kind: routeDistTags, name: "p"}}},
		{"/-/package/@s%2Fp/dist-tags/next", hostedRoute{route: route{kind: routeDistTag, name: "@s/p"}, tag: "next"}},
		{"/-/package/@s/p/dist-tags/n%2Dx", hostedRoute{route: route{kind: routeDistTag, name: "@s/p"}, tag: "n-x"}},
	} {
		got, err := parseHostedPath(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("parseHostedPath(%q) = %+v, %v; want %+v", tc.in, got, err, tc.want)
		}
	}
	for _, in := range []string{
		"", "/", "/-/whoami/-rev/1", "/-/package/p/dist-tags/-rev/1", "/-/package/@s/dist-tags",
		"/-/package/p/dist-tags/%zz", "/p/-rev/%zz", "/-/package/p/dist-tags/" + strings.Repeat("a", maxTagLength+1),
	} {
		if got, err := parseHostedPath(in); err == nil {
			t.Errorf("parseHostedPath(%q) = %+v, want an error", in, got)
		}
	}
}

// betaDoc publishes pkg@2.0.0 under the tag beta only.
func betaDoc() map[string]any {
	d := publishDoc("pkg", "2.0.0", "x")
	d["dist-tags"] = map[string]any{"beta": "2.0.0"}
	return d
}
