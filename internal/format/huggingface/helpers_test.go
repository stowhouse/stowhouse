package huggingface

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
	tokWriter = "stw_hf_writer" // read, write, delete on every repository
	tokReader = "stw_hf_reader" // read
	tokScoped = "stw_hf_scoped" // read, write on acme/*
)

const (
	hubBase  = "https://hub.example"
	hub2Base = "https://hub2.example"
	cdnBase  = "https://cdn.example"
)

// hfRules are the policy rules of every test configuration.
const hfRules = `{name: min-age, type: min-age, min_age: 7d}, {name: licences, type: licence, licence: {allow: [MIT, Apache-2.0], on_unknown: deny}},
    {name: deny-evil, type: package-list, package_list: {deny: [{ecosystem: huggingface, packages: ["evil/**", "datasets/evil/**"], reason: not here}]}}`

// hubTransport serves the fake Hub at hubBase, its CDN at cdnBase and a
// second Hub at hub2Base, and nothing else. down takes the first Hub and
// its CDN away.
type hubTransport struct {
	hub, hub2 *fakeupstream.HuggingFace
	down      bool
}

func (x *hubTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := req.URL.Scheme + "://" + req.URL.Host
	hub := x.hub
	if base == hub2Base {
		hub = x.hub2
	} else if x.down {
		return nil, errors.New("connection refused")
	}
	if base != hubBase && base != hub2Base && base != cdnBase {
		return nil, fmt.Errorf("no such host %s", req.URL.Host)
	}
	if base == cdnBase && !strings.HasPrefix(req.URL.Path, "/lfs/") {
		return nil, fmt.Errorf("the CDN serves no %s", req.URL.Path)
	}
	rec := httptest.NewRecorder()
	hub.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

// env is a set of huggingface repositories behind the server's
// authentication middleware, with two fake Hubs.
type env struct {
	t     *testing.T
	hub   *fakeupstream.HuggingFace
	hub2  *fakeupstream.HuggingFace
	web   *hubTransport
	store *testutil.Store
	audit *testutil.SyncBuffer
	now   time.Time
	h     map[string]http.Handler
	types map[string]string
}

// Member implements format.Members.
func (e *env) Member(name string) (format.Member, bool) {
	h, ok := e.h[name]
	if !ok {
		return format.Member{}, false
	}
	return format.Member{Name: name, Type: e.types[name], Format: config.FormatHuggingFace, Handler: h}, true
}

// newEnv builds the repositories of the YAML list repos.
func newEnv(t *testing.T, repos string) *env {
	t.Helper()
	hub := fakeupstream.NewHuggingFaceHandler(hubBase)
	hub.CDN = cdnBase
	hub2 := fakeupstream.NewHuggingFaceHandler(hub2Base)
	e := &env{t: t, hub: hub, hub2: hub2, web: &hubTransport{hub: hub, hub2: hub2}, store: testutil.NewStore(), audit: &testutil.SyncBuffer{},
		now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), h: map[string]http.Handler{}, types: map[string]string{}}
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
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write, delete]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write], paths: ["acme/*"]}
`, repos, hfRules, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokScoped))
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
	now := func() time.Time { return e.now }
	for _, repo := range cfg.Repositories {
		deps := format.Deps{Hosted: e.store, Members: e, Blobs: fs, Audit: rec, Metrics: m, Auth: authn, Usage: e.store,
			Search: e.store, BaseURL: cfg.Server.BaseURL}
		if repo.Type != config.TypeGroup {
			if deps.Policy, err = policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), Store: e.store, DryRun: cfg.DryRunFor(repo), Now: now}); err != nil {
				t.Fatal(err)
			}
		}
		var h http.Handler
		switch repo.Type {
		case config.TypeProxy:
			if deps.Upstream, err = upstream.New(upstream.Options{Repo: repo.Name, Config: repo.Upstream, Blobs: fs, Meta: e.store,
				HTTPClient: &http.Client{Transport: e.web}, Now: now, Getenv: func(k string) string {
					if k == "HF_TEST_TOKEN" {
						return "hub-secret"
					}
					return ""
				}}); err != nil {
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
		e.types[repo.Name] = repo.Type
	}
	return e
}

// do sends method for p below repo with token.
func (e *env) do(method, repo, p, token string, body []byte, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, format.MountPath(repo)+p, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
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

// want sends the request as the reader and fails the test unless it is
// answered status with a body containing sub.
func (e *env) want(status int, sub, method, repo, p string, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	rec := e.do(method, repo, p, tokReader, nil, hdr...)
	if rec.Code != status || !strings.Contains(rec.Body.String(), sub) {
		e.t.Fatalf("%s %s/%s = %d %.400q, want %d containing %q", method, repo, p, rec.Code, rec.Body, status, sub)
	}
	return rec
}

func (e *env) get(repo, p string, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.want(http.StatusOK, "", http.MethodGet, repo, p, hdr...)
}

// old is a commit date that min-age passes, were it the only clock.
var old = time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)

// age moves the clock past min-age's hold on what was seen so far.
func (e *env) age() { e.now = e.now.Add(8 * 24 * time.Hour) }
