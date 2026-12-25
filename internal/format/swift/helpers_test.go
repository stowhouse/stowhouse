package swift

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"slices"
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
	tokWriter  = "stw_swift_writer"  // read, write on every repository
	tokReader  = "stw_swift_reader"  // read
	tokDeleter = "stw_swift_deleter" // read, delete
	tokScoped  = "stw_swift_scoped"  // read, write on corp.*
	tokOther   = "stw_swift_other"   // read on other.*
)

// testRepos are the repositories of most tests: proxies of two upstreams,
// hosted repositories and a group.
const testRepos = `
  - {name: one, format: swift, type: proxy, upstream: {url: "%[1]s"}, policy: [no-old]}
  - {name: two, format: swift, type: proxy, upstream: {url: "%[2]s", exclude: ["evil.*"]}}
  - {name: aged, format: swift, type: proxy, upstream: {url: "%[1]s"}, policy: [age]}
  - {name: int, format: swift, type: hosted, policy: [no-old]}
  - {name: free, format: swift, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: all, format: swift, type: group, group: {members: [one, int, two], writable_member: int, exclusive: ["corp.*"]}}
`

// env is a set of repositories behind the server's authentication
// middleware, with two fake upstreams.
type env struct {
	t        *testing.T
	up, up2  *fakeupstream.Swift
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
	return format.Member{Name: name, Type: typ, Format: config.FormatSwift, Handler: h}, true
}

// newEnv builds testRepos.
func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, up: fakeupstream.NewSwift(t), up2: fakeupstream.NewSwift(t), store: testutil.NewStore(),
		audit: &testutil.SyncBuffer{}, registry: metrics.NewRegistry(), h: map[string]http.Handler{}, raw: map[string]http.Handler{}}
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
      package_list: {deny: [{ecosystem: swift, packages: ["**"], versions: ["<1.0.0"], reason: too old}]}
auth:
  tokens:
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %s, repositories: ["*"], scopes: [read, delete]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write], paths: ["corp.*"]}
    - {name: other, sha256: %s, repositories: ["*"], scopes: [read], paths: ["other.*"]}
`, repos, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokScoped), auth.Hash(tokOther))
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
			if deps.Policy, err = policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), Store: e.store, Claims: &claims{store: e.store}, DryRun: cfg.DryRunFor(repo)}); err != nil {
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
			e.h[repo.Name] = Problems(authn.Middleware(repo.Name, h))
		case config.TypeHosted:
			h, err = Format{}.NewHostedHandler(repo, deps)
			e.h[repo.Name] = Problems(authn.WritableMiddleware(repo.Name, h))
		default:
			h, err = Format{}.NewGroupHandler(repo, deps)
			e.h[repo.Name] = Problems(authn.GroupMiddleware(repo.Name, h))
		}
		if err != nil {
			t.Fatal(err)
		}
		e.raw[repo.Name] = h
	}
	return e
}

// request is a request as SwiftPM sends it: with the media type of the
// API's first version it wants, and a bearer token.
func (e *env) request(method, repo, p, token, accept string, hdr http.Header, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, format.MountPath(repo)+p, bytes.NewReader(body))
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header[k] = v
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
	if got := rec.Header().Get("Content-Version"); got != "1" && rec.Code != http.StatusNotModified {
		e.t.Errorf("%s %s/%s = %d with Content-Version %q", method, repo, p, rec.Code, got)
	}
	return rec
}

// acceptOf is the media type SwiftPM asks for at p.
func acceptOf(p string) string {
	switch {
	case strings.HasSuffix(p, ".zip"):
		return AcceptZip
	case strings.Contains(p, "/Package.swift"):
		return AcceptSwift
	}
	return AcceptJSON
}

func (e *env) do(method, repo, p, token string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.request(method, repo, p, token, acceptOf(p), nil, body)
}

// want sends the request and fails the test unless it is answered status
// with a body containing sub. An error must be problem details.
func (e *env) want(status int, sub, method, repo, p, token string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	rec := e.do(method, repo, p, token, body)
	if rec.Code != status || !strings.Contains(rec.Body.String(), sub) {
		e.t.Fatalf("%s %s/%s = %d %.400q, want %d containing %q", method, repo, p, rec.Code, rec.Body, status, sub)
	}
	if status >= 400 && method != http.MethodHead {
		var d problem
		if ct := rec.Header().Get("Content-Type"); ct != problemContentType || json.Unmarshal(rec.Body.Bytes(), &d) != nil || d.Detail == "" || d.Status != status {
			e.t.Errorf("%s %s/%s = %d: not problem details: %s %s", method, repo, p, status, ct, rec.Body)
		}
	}
	return rec
}

// get reads p and decodes it into v.
func (e *env) get(repo, p string, v any) *httptest.ResponseRecorder {
	e.t.Helper()
	rec := e.want(http.StatusOK, "", http.MethodGet, repo, p, tokReader, nil)
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		e.t.Fatalf("%s: Content-Type %q", p, ct)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		e.t.Fatalf("%s: %v", p, err)
	}
	return rec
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

const base = "https://stow.example/base/repository/"

// versions are the releases listed of a package, in order, and the latest
// after them.
func (e *env) versions(repo, pkg string) string {
	e.t.Helper()
	var d releasesDoc
	rec := e.get(repo, pkg, &d)
	var out []string
	for v, rel := range d.Releases {
		out = append(out, v)
		if want := base + repo + "/" + pkg + "/" + v; rel.URL != want {
			e.t.Errorf("%s %s %s: url %s, want %s", repo, pkg, v, rel.URL, want)
		}
	}
	slices.SortFunc(out, compareVersions)
	latest := ""
	for l := range strings.SplitSeq(rec.Header().Get("Link"), ", ") {
		if u, ok := strings.CutSuffix(l, `>; rel="latest-version"`); ok {
			latest = strings.TrimPrefix(u, "<"+base+repo+"/"+pkg+"/")
		}
	}
	return strings.Join(out, " ") + "; " + latest
}

// install fetches the source archive of a release as the client does, and
// checks what the answer says of it.
func (e *env) install(repo, pkg, vers string) []byte {
	e.t.Helper()
	rec := e.want(http.StatusOK, "", http.MethodGet, repo, pkg+"/"+vers+".zip", tokReader, nil)
	sum := sha256.Sum256(rec.Body.Bytes())
	hdr := rec.Header()
	_, name, _ := strings.Cut(pkg, "/")
	if hdr.Get("Digest") != "sha-256="+base64.StdEncoding.EncodeToString(sum[:]) || hdr.Get("Content-Type") != "application/zip" ||
		hdr.Get("Content-Disposition") != `attachment; filename="`+name+"-"+vers+`.zip"` {
		e.t.Errorf("%s %s %s: headers %v", repo, pkg, vers, hdr)
	}
	return rec.Body.Bytes()
}

// form is the body of a publish as SwiftPM sends it, and its content type.
// A part that is nil is left out.
func form(t *testing.T, archive, metadata, signature, metadataSignature []byte) (body []byte, contentType string) {
	t.Helper()
	var out bytes.Buffer
	mw := multipart.NewWriter(&out)
	part := func(name, typ string, b []byte) {
		if b == nil {
			return
		}
		hdr := textproto.MIMEHeader{}
		hdr.Set("Content-Disposition", `form-data; name="`+name+`"`)
		hdr.Set("Content-Type", typ)
		hdr.Set("Content-Transfer-Encoding", "binary")
		w, err := mw.CreatePart(hdr)
		if err == nil {
			_, err = w.Write(b)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	part("source-archive", "application/zip", archive)
	part("source-archive-signature", "application/octet-stream", signature)
	part("metadata", "application/json", metadata)
	part("metadata-signature", "application/octet-stream", metadataSignature)
	_ = mw.Close()
	return out.Bytes(), mw.FormDataContentType()
}

// publish publishes a source archive as `swift package-registry publish`
// does.
func (e *env) publish(repo, token, pkg, vers string, archive, metadata []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	body, ct := form(e.t, archive, metadata, nil, nil)
	return e.request(http.MethodPut, repo, strings.TrimSuffix(pkg+"/"+vers, "/"), token, AcceptJSON, http.Header{"Content-Type": {ct}, "Expect": {"100-continue"}}, body)
}

// push publishes a release of a library.
func (e *env) push(repo, pkg, vers string) {
	e.t.Helper()
	_, name, _ := strings.Cut(pkg, "/")
	b := fakeupstream.SwiftPackage(e.t, name, vers)
	rec := e.publish(repo, tokWriter, pkg, vers, b, []byte(`{"description":"The `+name+` package."}`))
	if rec.Code != http.StatusCreated || rec.Header().Get("Location") != base+repo+"/"+pkg+"/"+vers {
		e.t.Fatalf("publish %s %s to %s = %d %s (Location %s)", pkg, vers, repo, rec.Code, rec.Body, rec.Header().Get("Location"))
	}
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

func sha(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func basic(user, password string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
}
