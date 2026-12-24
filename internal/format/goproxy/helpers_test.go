package goproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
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

const (
	testRepo = "go-proxy"
	toml     = "github.com/BurntSushi/toml"
	tomlEsc  = "github.com/!burnt!sushi/toml"
	xerrors  = "golang.org/x/xerrors"
	pseudo   = "v0.0.0-20240903120638-7835f813f4da"
)

// env is a running go repository in front of a fakeupstream.Go proxy and
// checksum database.
type env struct {
	inflight testutil.Inflight
	up       *fakeupstream.Go
	store    *testutil.MemStore
	audit    *testutil.SyncBuffer
	registry *metrics.Registry
	handler  *Handler
	srv      *httptest.Server
	repoURL  string
}

type envOptions struct {
	rules []config.Rule
	now   time.Time // policy clock; zero means time.Now
	// clock, when set, is the policy clock instead of now (a test that
	// moves time).
	clock func() time.Time
	// malicious records for the Go ecosystem; setting any marks the feed
	// synced.
	malicious []meta.MaliciousRecord
	dryRun    bool
	private   []string
	// sumdb replaces the fake's checksum database (the recorded
	// sum.golang.org test).
	sumdb *config.GoSumDB
	// wrap, when set, wraps the handler (authentication in the client
	// test).
	wrap func(http.Handler) http.Handler
}

func newEnv(t *testing.T, o envOptions) *env {
	t.Helper()
	ctx := context.Background()
	e := &env{up: fakeupstream.NewGo(t), store: testutil.NewMemStore(), audit: &testutil.SyncBuffer{}, registry: metrics.NewRegistry()}
	blobs, err := blob.NewFS(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, e.store)
	if len(o.malicious) > 0 {
		err := e.store.ReplaceMalicious(ctx, "Go", o.malicious, meta.FeedState{
			Ecosystem: "Go", ETag: `"feed-1"`, LastSuccess: time.Now(), LastAttempt: time.Now(),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	upCfg := config.Upstream{
		URL: e.up.URL,
		// It bounds the storing of what is fetched too, which a busy
		// test machine is slow at.
		Timeout:     config.Duration(time.Minute),
		MetadataTTL: config.Duration(time.Hour),
		MaxStale:    config.Duration(24 * time.Hour),
		NegativeTTL: config.Duration(time.Minute),
		Breaker:     config.Breaker{FailureThreshold: 100, OpenFor: config.Duration(time.Second)},
	}
	sum := config.GoSumDB{Name: e.up.SumDBName, URL: e.up.SumDBURL, PublicKey: e.up.SumDBKey}
	if o.sumdb != nil {
		sum = *o.sumdb
	}
	up, err := upstream.New(upstream.Options{Repo: testRepo, Config: upCfg, Blobs: blobs, Meta: e.store})
	if err != nil {
		t.Fatal(err)
	}
	sumCfg := upCfg
	sumCfg.URL = sum.URL
	sumUp, err := upstream.New(upstream.Options{Repo: testRepo + "/sumdb", Config: sumCfg, Blobs: blobs, Meta: e.store})
	if err != nil {
		t.Fatal(err)
	}
	logs := &testutil.SyncBuffer{}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the server's log:\n%s", logs.String())
		}
	})
	var now func() time.Time
	if !o.now.IsZero() {
		now = func() time.Time { return o.now }
	}
	if o.clock != nil {
		now = o.clock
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
	repo := config.Repository{
		Name: testRepo, Format: config.FormatGo, Type: config.TypeProxy, Upstream: upCfg,
		Go: &config.GoSettings{SumDB: sum, PrivatePatterns: o.private},
	}
	e.handler, err = New(repo, format.Deps{
		Upstream: up, SumDB: sumUp, Blobs: blobs, Policy: eng, Audit: rec, Metrics: metrics.New(e.registry),
		Logger: slog.New(slog.NewTextHandler(logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	var h http.Handler = e.handler
	if o.wrap != nil {
		h = o.wrap(h)
	}
	mux := http.NewServeMux()
	mux.Handle(format.MountPath(testRepo), e.inflight.Wrap(h))
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)
	e.repoURL = e.srv.URL + "/repository/" + testRepo
	return e
}

// seenSince records that the repository first saw each version of mod at
// at, so min-age judges them by their .info Time alone when that is later
// (ADR 0011 as amended).
func (e *env) seenSince(t *testing.T, at time.Time, mod string, versions ...string) {
	t.Helper()
	for _, v := range versions {
		if _, err := e.store.FirstSeen(t.Context(), testRepo, coords(mod, v), at); err != nil {
			t.Fatal(err)
		}
	}
}

func minAge(d time.Duration) config.Rule {
	return config.Rule{Name: "min-age", Type: config.RuleMinAge, MinAge: config.Duration(d)}
}

func osvRule() config.Rule { return config.Rule{Name: "osv", Type: config.RuleOSVMalicious} }

// malVersions is an advisory marking the listed versions of a module
// malicious, written as OSV writes Go versions: without the "v".
func malVersions(mod, id string, versions ...string) meta.MaliciousRecord {
	for i, v := range versions {
		versions[i] = strings.TrimPrefix(v, "v")
	}
	return meta.MaliciousRecord{Ecosystem: "Go", Name: mod, ID: id, Summary: "test advisory", Versions: versions}
}

// malAll is an advisory marking every version of a module malicious.
func malAll(mod, id string) meta.MaliciousRecord {
	return meta.MaliciousRecord{
		Ecosystem: "Go", Name: mod, ID: id, Summary: "test advisory",
		Ranges: []meta.Range{{Type: "SEMVER", Events: []meta.Event{{Introduced: "0"}}}},
	}
}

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
	// Audit events can follow the response; let the handler finish.
	e.inflight.Wait()
	return response{StatusCode: resp.StatusCode, Header: resp.Header}, body
}

func (e *env) get(t *testing.T, p string) (response, []byte) {
	t.Helper()
	return e.do(t, http.MethodGet, p, nil)
}

// auditHas reports whether the audit log has an event of action for
// coords with decision, whose reason (and rule, when set) contain want.
func auditHas(t *testing.T, e *env, action, coords, decision, want string) bool {
	t.Helper()
	for _, l := range e.audit.Lines(t) {
		reason, _ := l["reason"].(string)
		rule, _ := l["rule"].(string)
		if l["action"] == action && l["coords"] == coords && l["decision"] == decision &&
			(strings.Contains(reason, want) || strings.Contains(rule, want)) {
			return true
		}
	}
	return false
}

// metric returns the exposition line of the integrity failure counter for
// the test repository, or "".
func (e *env) metric(t *testing.T, name string) string {
	t.Helper()
	var b bytes.Buffer
	e.registry.WriteTo(&b)
	for l := range strings.SplitSeq(b.String(), "\n") {
		if strings.HasPrefix(l, name+`{repo="`+testRepo+`"}`) {
			return l
		}
	}
	return ""
}

func readFixture(t testing.TB, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(rel))) //nolint:gosec // Test fixture.
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decodeInfo(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("decode info: %v\n%s", err, b)
	}
	return m
}

// upstreamRequests returns the fake proxy's requests containing sub.
func (e *env) upstreamRequests(sub string) []string {
	var out []string
	for _, r := range e.up.Requests() {
		if strings.Contains(r, sub) {
			out = append(out, r)
		}
	}
	return out
}
