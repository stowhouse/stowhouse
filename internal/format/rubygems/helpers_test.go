package rubygems

import (
	"bytes"
	"context"
	"encoding/hex"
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
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// Tokens of the test configuration.
const (
	tokWriter  = "stw_gems_writer"  // read, write on every repository
	tokReader  = "stw_gems_reader"  // read
	tokDeleter = "stw_gems_deleter" // read, delete
	tokScoped  = "stw_gems_scoped"  // read, write on acme-*
)

// env is a set of gem repositories behind the server's authentication
// middleware, with two fake upstreams.
type env struct {
	t        *testing.T
	up, up2  *fakeupstream.RubyGems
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
	return format.Member{Name: name, Type: typ, Format: config.FormatRubyGems, Handler: h}, true
}

// newEnv builds the repositories of the YAML list repos, in which %[1]s
// and %[2]s are the fakes' URLs, with the policy rules gemRules.
func newEnv(t *testing.T, repos string) *env {
	t.Helper()
	e := &env{t: t, up: fakeupstream.NewRubyGems(t), up2: fakeupstream.NewRubyGems(t), store: testutil.NewStore(),
		audit: &testutil.SyncBuffer{}, registry: metrics.NewRegistry(), h: map[string]http.Handler{}, raw: map[string]http.Handler{}}
	repos = strings.NewReplacer("%[1]s", e.up.URL, "%[2]s", e.up2.URL).Replace(repos)
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {base_url: "https://stow.example/base"}
osv: {enabled: true}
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
`, repos, gemRules, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokScoped))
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
			if deps.Policy, err = policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), Store: e.store, DryRun: cfg.DryRunFor(repo), FeedStateTTL: time.Nanosecond}); err != nil {
				t.Fatal(err)
			}
		}
		var h http.Handler
		switch repo.Type {
		case config.TypeProxy:
			if !strings.Contains(src, "metadata_ttl") {
				repo.Upstream.MetadataTTL = config.Duration(time.Nanosecond)
			}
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

// gem is version token of the gem name.
func gem(name, token string, requires ...string) fakeupstream.Gem {
	v, platform, ok := SplitVersion(token)
	if !ok {
		panic(token)
	}
	if platform == AnyPlatform {
		platform = ""
	}
	return fakeupstream.Gem{Name: name, Version: v, Platform: platform, Requires: requires}
}

// push uploads g to repo as gem push does and returns it.
func (e *env) push(repo string, g fakeupstream.Gem) []byte {
	e.t.Helper()
	b := fakeupstream.GemFile(e.t, g)
	e.want(http.StatusOK, "Successfully registered gem: "+g.Name+" (", http.MethodPost, repo, "api/v1/gems", tokWriter, b)
	return b
}

func (e *env) get(repo, p, token string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.want(http.StatusOK, "", http.MethodGet, repo, p, token, nil)
}

// wantVersions fails the test unless the versions file of repo lists the
// gems and versions want, "name token,token; name token", in its order,
// and the MD5 of each gem's last line is its info file's, except for the
// gems in filtered.
func (e *env) wantVersions(repo, token, want string, filtered ...string) {
	e.t.Helper()
	body := e.get(repo, "versions", token).Body.String()
	_, text, ok := strings.Cut(body, indexHead)
	if !ok {
		e.t.Fatalf("versions of %s: %q", repo, body)
	}
	var got []string
	sums := map[string]string{}
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		got = append(got, f[0]+" "+f[1])
		sums[f[0]] = f[2]
	}
	if s := strings.Join(got, "; "); s != want {
		e.t.Fatalf("%s lists %q, want %q", repo, s, want)
	}
	for name, sum := range sums {
		info := bytesDocument(e.get(repo, "info/"+name, token).Body.Bytes())
		if same := sum == hex.EncodeToString(info.md5[:]); same == slices.Contains(filtered, name) {
			e.t.Errorf("the MD5 of %s in %s is its info file's: %v", name, repo, same)
		}
	}
}

// infoTokens are the versions the info file of name lists.
func (e *env) infoTokens(repo, name string) string {
	e.t.Helper()
	x, err := parseInfo(e.get(repo, "info/"+name, tokReader).Body.Bytes())
	if err != nil || x.dropped > 0 {
		e.t.Fatalf("info/%s of %s: %+v, %v", name, repo, x, err)
	}
	var out []string
	for _, l := range x.lines {
		out = append(out, l.token)
	}
	return strings.Join(out, " ")
}

func (e *env) wantInfo(repo, name, want string) {
	e.t.Helper()
	if got := e.infoTokens(repo, name); got != want {
		e.t.Fatalf("info/%s of %s lists %q, want %q", name, repo, got, want)
	}
}

// audited reports how many audit events have action and coords, and rule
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
