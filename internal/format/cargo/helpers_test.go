package cargo

import (
	"bytes"
	"context"
	"io"
	"log"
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
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

const testRepo = "crates"

// env is a running cargo repository in front of a fakeupstream.Cargo
// index.
type env struct {
	up       *fakeupstream.Cargo
	store    *testutil.MemStore
	audit    *testutil.SyncBuffer
	registry *metrics.Registry
	handler  *Handler
	srv      *httptest.Server
	repoURL  string
	// inflight lets tests wait for the handler to return (and so to have
	// written its audit event) after a response.
	inflight testutil.Inflight
}

type envOptions struct {
	rules []config.Rule
	now   time.Time // policy clock; zero means time.Now
	// malicious records for the crates.io ecosystem; setting any marks the
	// feed synced.
	malicious []meta.MaliciousRecord
	dryRun    bool
	// artifactHosts is upstream.artifact_hosts.
	artifactHosts []string
	// auth, when set, is the repository's authenticator: config.json's
	// auth-required follows it and the handler is wrapped in its
	// middleware.
	auth *auth.Authenticator
	// baseURL is server.base_url.
	baseURL string
	// tls serves the repository over https (the test server's own
	// certificate).
	tls bool
}

func newEnv(t *testing.T, o envOptions) *env {
	t.Helper()
	ctx := context.Background()
	e := &env{up: fakeupstream.NewCargo(t), store: testutil.NewMemStore(), audit: &testutil.SyncBuffer{}, registry: metrics.NewRegistry()}
	blobs, err := blob.NewFS(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, e.store)
	if len(o.malicious) > 0 {
		err := e.store.ReplaceMalicious(ctx, "crates.io", o.malicious, meta.FeedState{
			Ecosystem: "crates.io", ETag: `"feed-1"`, LastSuccess: time.Now(), LastAttempt: time.Now(),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	upCfg := config.Upstream{
		URL:              e.up.URL,
		Timeout:          config.Duration(10 * time.Second),
		MetadataTTL:      config.Duration(time.Hour),
		MaxStale:         config.Duration(24 * time.Hour),
		NegativeTTL:      config.Duration(time.Minute),
		MaxArtifactBytes: config.DefaultCargoMaxArtifactBytes,
		Breaker:          config.Breaker{FailureThreshold: 100, OpenFor: config.Duration(time.Second)},
		ArtifactHosts:    o.artifactHosts,
	}
	up, err := upstream.New(upstream.Options{Repo: testRepo, Config: upCfg, Blobs: blobs, Meta: e.store})
	if err != nil {
		t.Fatal(err)
	}
	var now func() time.Time
	if !o.now.IsZero() {
		now = func() time.Time { return o.now }
	}
	for i := range o.rules {
		if o.rules[i].OnError == "" {
			o.rules[i].OnError = config.FailClosed
		}
	}
	eng, err := policy.New(policy.Options{
		Repo: testRepo, Rules: o.rules, DecisionCacheTTL: time.Hour, Store: e.store, Now: now, DryRun: o.dryRun,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := audit.New(audit.Options{Output: e.audit})
	if err != nil {
		t.Fatal(err)
	}
	repo := config.Repository{Name: testRepo, Format: config.FormatCargo, Type: config.TypeProxy, Upstream: upCfg}
	e.handler, err = New(repo, format.Deps{
		Upstream: up, Blobs: blobs, Policy: eng, Audit: rec, Metrics: metrics.New(e.registry),
		Auth: o.auth, BaseURL: o.baseURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	var h http.Handler = e.handler
	if o.auth != nil {
		h = o.auth.Middleware(testRepo, h)
	}
	mux := http.NewServeMux()
	mux.Handle(format.MountPath(testRepo), e.inflight.Wrap(h))
	e.srv = httptest.NewUnstartedServer(mux)
	if o.tls {
		e.srv.Config.ErrorLog = log.New(io.Discard, "", 0) // clients' probes end handshakes early
		e.srv.StartTLS()
	} else {
		e.srv.Start()
	}
	t.Cleanup(e.srv.Close)
	e.repoURL = e.srv.URL + "/repository/" + testRepo
	return e
}

// authenticator returns an authenticator for the test repository with one
// read token named "ci", and anonymous read as given.
func authenticator(t *testing.T, token string, anonymous bool) *auth.Authenticator {
	t.Helper()
	cfg := &config.Config{
		Repositories: []config.Repository{{Name: testRepo, Format: config.FormatCargo, Type: config.TypeProxy}},
		Auth: config.Auth{AnonymousRead: anonymous, Tokens: []config.Token{{
			Name: "ci", SHA256: auth.Hash(token), Repositories: []string{testRepo}, Scopes: []string{config.ScopeRead},
		}}},
	}
	a, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func minAge(d time.Duration) config.Rule {
	return config.Rule{Name: "min-age", Type: config.RuleMinAge, MinAge: config.Duration(d)}
}

func osvRule() config.Rule { return config.Rule{Name: "osv", Type: config.RuleOSVMalicious} }

// malVersions is an advisory marking the listed versions of a crate
// malicious. The name is stored normalised, as OSV ingest stores it.
func malVersions(name, id string, versions ...string) meta.MaliciousRecord {
	return meta.MaliciousRecord{Ecosystem: "crates.io", Name: normalized(name), ID: id, Summary: "test advisory", Versions: versions}
}

// malAll is an advisory marking every version of a crate malicious.
func malAll(name, id string) meta.MaliciousRecord {
	return meta.MaliciousRecord{
		Ecosystem: "crates.io", Name: normalized(name), ID: id, Summary: "test advisory",
		Ranges: []meta.Range{{Type: "SEMVER", Events: []meta.Event{{Introduced: "0"}}}},
	}
}

func normalized(name string) string { return strings.ReplaceAll(strings.ToLower(name), "_", "-") }

// response is what tests inspect of a stowhouse response.
type response struct {
	StatusCode int
	Header     http.Header
}

// do sends method to the stowhouse server for p below the repository.
func (e *env) do(t *testing.T, method, p string, hdr http.Header) (response, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, e.repoURL+p, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	e.inflight.Wait()
	return response{StatusCode: resp.StatusCode, Header: resp.Header}, body
}

func (e *env) get(t *testing.T, p string) (response, []byte) {
	t.Helper()
	return e.do(t, http.MethodGet, p, nil)
}

// versions returns the "vers" of every line of an index file, in order,
// read as cargo reads it (exact keys; encoding/json would also accept
// "VERS").
func versions(t *testing.T, body []byte) []string {
	t.Helper()
	var out []string
	for l := range strings.SplitSeq(strings.TrimSuffix(string(body), "\n"), "\n") {
		if l == "" {
			continue
		}
		f, err := parseLine([]byte(l))
		if err != nil {
			t.Fatalf("index line %q: %v", l, err)
		}
		out = append(out, f.vers)
	}
	return out
}

// auditDenied reports whether the audit log has a deny decision for
// coords whose reason (or rule) contains want.
func auditDenied(t *testing.T, e *env, coords, want string) bool {
	t.Helper()
	e.inflight.Wait() // a real client may have returned before the handler
	for _, l := range e.audit.Lines(t) {
		reason, _ := l["reason"].(string)
		rule, _ := l["rule"].(string)
		if l["action"] == "decision" && l["coords"] == coords && l["decision"] == "deny" &&
			(strings.Contains(reason, want) || strings.Contains(rule, want)) {
			return true
		}
	}
	return false
}

// auditHasServe reports whether the audit log has a serve event for coords
// by principal (any, when empty).
func auditHasServe(t *testing.T, e *env, coords, principal string) bool {
	t.Helper()
	e.inflight.Wait() // a real client may have returned before the handler
	for _, l := range e.audit.Lines(t) {
		if l["action"] == "serve" && l["coords"] == coords && (principal == "" || l["principal"] == principal) {
			return true
		}
	}
	return false
}

// metric returns the exposition line of counter name for the test
// repository, or "".
func (e *env) metric(name string) string {
	var b bytes.Buffer
	e.registry.WriteTo(&b)
	for l := range strings.SplitSeq(b.String(), "\n") {
		if strings.HasPrefix(l, name+`{repo="`+testRepo+`"}`) {
			return l
		}
	}
	return ""
}

// upstreamRequests returns the fake's requests containing sub.
func (e *env) upstreamRequests(sub string) []string {
	var out []string
	for _, r := range e.up.Requests() {
		if strings.Contains(r, sub) {
			out = append(out, r)
		}
	}
	return out
}
