package npm

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// fixtureRegistry is an httptest upstream npm registry serving the recorded
// packuments under testdata/upstream (full form only, as stowhouse always
// requests it) and tarballs under testdata/tarballs, plus per-test
// overrides.
type fixtureRegistry struct {
	t        *testing.T
	srv      *httptest.Server
	mu       sync.Mutex
	override map[string][]byte // by unescaped request path
	status   int               // when non-zero, every response has this status
	requests []string
	posted   [][]byte // the bodies of the POST requests, in order
}

func newFixtureRegistry(t *testing.T) *fixtureRegistry {
	t.Helper()
	f := &fixtureRegistry{t: t, override: map[string][]byte{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fixtureRegistry) set(path string, body []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.override[path] = body
}

func (f *fixtureRegistry) setStatus(code int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = code
}

func (f *fixtureRegistry) requested() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

// posts returns the bodies of the POST requests so far.
func (f *fixtureRegistry) posts() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.posted...)
}

func (f *fixtureRegistry) serve(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	if r.Method == http.MethodPost {
		f.posted = append(f.posted, b)
	}
	f.requests = append(f.requests, r.URL.EscapedPath())
	body, ok := f.override[r.URL.Path]
	status := f.status
	f.mu.Unlock()
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	if !ok {
		body, ok = fixtureFile(r.URL.Path)
	}
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"Not found"}`)
		return
	}
	if strings.HasSuffix(r.URL.Path, ".tgz") {
		w.Header().Set("Content-Type", "application/octet-stream")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	_, _ = w.Write(body)
}

// fixtureFile maps an upstream path to a recorded file: "/@scope/pkg" to
// upstream/@scope__pkg.json, "/<name>/-/<file>" to tarballs/<file>.
func fixtureFile(p string) ([]byte, bool) {
	p = strings.TrimPrefix(p, "/")
	var path string
	if i := strings.Index(p, "/-/"); i >= 0 {
		path = filepath.Join("testdata", "tarballs", filepath.Base(p[i+3:]))
	} else {
		path = filepath.Join("testdata", "upstream", strings.ReplaceAll(p, "/", "__")+".json")
	}
	b, err := os.ReadFile(path) //nolint:gosec // Test fixture path built from the request.
	return b, err == nil
}

func readFixture(t testing.TB, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", rel)) //nolint:gosec // Test fixture.
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// env is a running npm repository backed by a fixture registry.
type env struct {
	inflight testutil.Inflight
	reg      *fixtureRegistry
	store    *testutil.MemStore
	blobs    blob.Store
	audit    *testutil.SyncBuffer
	handler  *Handler
	srv      *httptest.Server
	repoURL  string
}

type envOptions struct {
	rules   []config.Rule
	now     time.Time // policy clock; zero means time.Now
	baseURL string
	// noCache disables the decision cache.
	noCache bool
	// upstreamTTL is the metadata TTL; zero means 1h.
	upstreamTTL time.Duration
	// malicious records for the npm ecosystem; setting any marks the
	// feed synced.
	malicious []meta.MaliciousRecord
	synced    bool
	trusted   []string
	// artifactHosts is upstream.artifact_hosts.
	artifactHosts []string
	// dryRun puts the repository in policy dry-run.
	dryRun bool
	// claims are the hosted claims the policy engine reads.
	claims policy.ClaimSource
	// search is the package search index.
	search meta.Search
	// exclude is upstream.exclude.
	exclude []string
	// noDocuments runs without format.Deps.Documents.
	noDocuments bool
}

const testRepo = "npm-proxy"

func newEnv(t *testing.T, o envOptions) *env {
	t.Helper()
	ctx := context.Background()
	e := &env{reg: newFixtureRegistry(t), store: testutil.NewMemStore(), audit: &testutil.SyncBuffer{}}
	var err error
	e.blobs, err = blob.NewFS(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(e.blobs.(blob.PinnerSetter), e.store)
	if len(o.malicious) > 0 || o.synced {
		err := e.store.ReplaceMalicious(ctx, "npm", o.malicious, meta.FeedState{
			Ecosystem: "npm", ETag: `"feed-1"`, LastSuccess: time.Now(), LastAttempt: time.Now(),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	ttl := o.upstreamTTL
	if ttl == 0 {
		ttl = time.Hour
	}
	up, err := upstream.New(upstream.Options{
		Repo: testRepo,
		Config: config.Upstream{
			URL:           e.reg.srv.URL,
			Timeout:       config.Duration(10 * time.Second),
			MetadataTTL:   config.Duration(ttl),
			MaxStale:      config.Duration(24 * time.Hour),
			NegativeTTL:   config.Duration(time.Minute),
			Breaker:       config.Breaker{FailureThreshold: 100, OpenFor: config.Duration(time.Second)},
			ArtifactHosts: o.artifactHosts,
		},
		Blobs: e.blobs,
		Meta:  e.store,
	})
	if err != nil {
		t.Fatal(err)
	}
	var now func() time.Time
	if !o.now.IsZero() {
		now = func() time.Time { return o.now }
	}
	cacheTTL := time.Hour
	if o.noCache {
		cacheTTL = 0
	}
	for i := range o.rules {
		if o.rules[i].OnError == "" {
			o.rules[i].OnError = config.FailClosed
		}
	}
	eng, err := policy.New(policy.Options{
		Repo: testRepo, Rules: o.rules, DecisionCacheTTL: cacheTTL, Store: e.store, Now: now, DryRun: o.dryRun, Claims: o.claims,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := audit.New(audit.Options{Output: e.audit})
	if err != nil {
		t.Fatal(err)
	}
	var trusted []netip.Prefix
	for _, p := range o.trusted {
		trusted = append(trusted, netip.MustParsePrefix(p))
	}
	repo := config.Repository{
		Name: testRepo, Format: config.FormatNPM, Type: config.TypeProxy,
		Upstream: config.Upstream{URL: e.reg.srv.URL, ArtifactHosts: o.artifactHosts, Exclude: o.exclude},
	}
	docs := format.NewDocumentCache(64 << 20)
	if o.noDocuments {
		docs = nil
	}
	e.handler, err = New(repo, format.Deps{
		Documents:      docs,
		Upstream:       up,
		Blobs:          e.blobs,
		Policy:         eng,
		Audit:          rec,
		BaseURL:        o.baseURL,
		TrustedProxies: trusted,
		Search:         o.search,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(format.MountPath(testRepo), e.inflight.Wrap(e.handler))
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)
	e.repoURL = e.srv.URL + "/repository/" + testRepo
	if o.baseURL != "" {
		e.repoURL = strings.TrimSuffix(o.baseURL, "/") + "/repository/" + testRepo
	}
	return e
}

// response is what tests inspect of a stowhouse response; get has already
// read and closed the body.
type response struct {
	StatusCode int
	Header     http.Header
}

// get sends a GET to the stowhouse server for path below the repository.
func (e *env) get(t *testing.T, path string, hdr http.Header) (response, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.srv.URL+"/repository/"+testRepo+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	maps.Copy(req.Header, hdr)
	resp, err := e.srv.Client().Do(req)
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

// publishTime returns a version's time from a recorded packument.
func fixturePublishTime(t *testing.T, file, version string) time.Time {
	t.Helper()
	var doc struct {
		Time map[string]string `json:"time"`
	}
	if err := json.Unmarshal(readFixture(t, "upstream/"+file), &doc); err != nil {
		t.Fatal(err)
	}
	ts, err := time.Parse(time.RFC3339Nano, doc.Time[version])
	if err != nil {
		t.Fatalf("%s time[%s]: %v", file, version, err)
	}
	return ts
}

// decodePackument decodes a response body for assertions.
type packumentDoc struct {
	Name     string                     `json:"name"`
	DistTags map[string]string          `json:"dist-tags"`
	Versions map[string]json.RawMessage `json:"versions"`
	Time     map[string]json.RawMessage `json:"time"`
	Modified string                     `json:"modified"`
}

func decodePackument(t *testing.T, b []byte) packumentDoc {
	t.Helper()
	var p packumentDoc
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatalf("decode packument: %v\n%s", err, truncate(b))
	}
	return p
}

func tarballOf(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var m struct {
		Dist struct {
			Tarball string `json:"tarball"`
		} `json:"dist"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m.Dist.Tarball
}

func truncate(b []byte) string {
	if len(b) > 400 {
		return string(b[:400]) + "..."
	}
	return string(b)
}
