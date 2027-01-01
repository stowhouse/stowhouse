package pypi

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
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
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// fixtureIndex is an httptest upstream PyPI serving the recorded project
// pages under testdata/upstream (JSON form only, as stowhouse always
// requests it) at /simple/<project>/, and the recorded files under
// testdata/files at any path ending in their name (the /packages/... paths
// the pages list on files.pythonhosted.org), plus per-test overrides.
type fixtureIndex struct {
	srv      *httptest.Server
	mu       sync.Mutex
	override map[string][]byte // by unescaped request path
	status   int               // when non-zero, every response has this status
	requests []string          // "host path" of every request
}

func newFixtureIndex(t *testing.T) *fixtureIndex {
	t.Helper()
	f := &fixtureIndex{override: map[string][]byte{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fixtureIndex) set(p string, body []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.override[p] = body
}

func (f *fixtureIndex) setStatus(code int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = code
}

func (f *fixtureIndex) requested() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

// fileRequests returns the requests for anything but a project page.
func (f *fixtureIndex) fileRequests() []string {
	var out []string
	for _, r := range f.requested() {
		if !strings.Contains(r, " /simple/") {
			out = append(out, r)
		}
	}
	return out
}

func (f *fixtureIndex) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Host+" "+r.URL.EscapedPath())
	body, ok := f.override[r.URL.Path]
	status := f.status
	f.mu.Unlock()
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	project, isPage := strings.CutPrefix(r.URL.Path, "/simple/")
	if !ok {
		var file string
		if isPage {
			file = filepath.Join("testdata", "upstream", strings.TrimSuffix(project, "/")+".json")
		} else {
			file = filepath.Join("testdata", "files", path.Base(r.URL.Path))
		}
		b, err := os.ReadFile(file) //nolint:gosec // Test fixture path built from the request.
		body, ok = b, err == nil
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	if isPage {
		w.Header().Set("Content-Type", mediaJSON)
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	_, _ = w.Write(body) //nolint:gosec // Test fixture server; the bytes are recorded fixtures.
}

// redirectTransport sends requests for the hosts in to the fixture server,
// so file URLs on files.pythonhosted.org in the recorded pages are fetched
// from testdata without touching the network, while stowhouse still sees
// (and checks) the original URL.
type redirectTransport struct {
	to    *url.URL
	hosts map[string]bool
	base  http.RoundTripper
}

func (rt *redirectTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if rt.hosts[r.URL.Hostname()] {
		r = r.Clone(r.Context())
		r.URL.Scheme, r.URL.Host = rt.to.Scheme, rt.to.Host
	}
	return rt.base.RoundTrip(r)
}

func readFixture(t testing.TB, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", rel)) //nolint:gosec // Test fixture.
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// env is a running PyPI repository backed by a fixture index.
type env struct {
	inflight testutil.Inflight
	idx      *fixtureIndex
	store    *testutil.MemStore
	events   *testutil.Store // The audit log.
	audit    *testutil.SyncBuffer
	handler  *Handler
	srv      *httptest.Server
	repoURL  string
	// With envOptions.provenance: the attestation store and the recorder
	// the handler and its attestation source record through, and the
	// downloads the handler reports.
	attest   *testutil.Store
	recorder *provenance.Recorder
	touches  touchLog
}

type envOptions struct {
	rules []config.Rule
	now   time.Time // policy clock; zero means time.Now
	// malicious records for the PyPI ecosystem; setting any marks the feed
	// synced.
	malicious []meta.MaliciousRecord
	// artifactHosts is upstream.artifact_hosts; nil means the pypi default.
	artifactHosts []string
	// dryRun puts the repository in policy dry-run.
	dryRun bool
	// provenance gives the repository attestation evidence trusting the
	// test sigstore, with the PyPI attestation source, and a recorder.
	provenance bool
	// projectList is pypi.project_list, include and exclude the upstream
	// patterns.
	projectList      bool
	include, exclude []string
	// noDocuments runs without format.Deps.Documents.
	noDocuments bool
}

const testRepo = "pypi-proxy"

func newEnv(t *testing.T, o envOptions) *env {
	t.Helper()
	ctx := context.Background()
	e := &env{idx: newFixtureIndex(t), store: testutil.NewMemStore(), events: testutil.NewStore(), audit: &testutil.SyncBuffer{}}
	blobs, err := blob.NewFS(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, e.store)
	if len(o.malicious) > 0 {
		err := e.store.ReplaceMalicious(ctx, "PyPI", o.malicious, meta.FeedState{
			Ecosystem: "PyPI", ETag: `"feed-1"`, LastSuccess: time.Now(), LastAttempt: time.Now(),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	hosts := o.artifactHosts
	if hosts == nil {
		hosts = []string{config.DefaultPyPIArtifactHost}
	}
	upCfg := config.Upstream{
		URL:           e.idx.srv.URL,
		Timeout:       config.Duration(10 * time.Second),
		MetadataTTL:   config.Duration(time.Hour),
		MaxStale:      config.Duration(24 * time.Hour),
		NegativeTTL:   config.Duration(time.Minute),
		Breaker:       config.Breaker{FailureThreshold: 100, OpenFor: config.Duration(time.Second)},
		ArtifactHosts: hosts,
		Include:       o.include,
		Exclude:       o.exclude,
	}
	to, err := url.Parse(e.idx.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	httpClient := &http.Client{Transport: &redirectTransport{
		to: to, hosts: map[string]bool{config.DefaultPyPIArtifactHost: true}, base: http.DefaultTransport,
	}}
	up, err := upstream.New(upstream.Options{
		Repo: testRepo, Config: upCfg, Blobs: blobs, Meta: e.store, HTTPClient: httpClient,
	})
	if err != nil {
		t.Fatal(err)
	}
	repo := config.Repository{Name: testRepo, Format: config.FormatPyPI, Type: config.TypeProxy, Upstream: upCfg}
	if o.projectList {
		repo.PyPI = &config.PyPISettings{ProjectList: true}
	}
	var facts policy.Facts
	if o.provenance {
		facts = e.withProvenance(t, repo, up)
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
		Repo: testRepo, Rules: o.rules, DecisionCacheTTL: time.Hour, Store: e.store, Now: now, DryRun: o.dryRun, Facts: facts,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := audit.New(audit.Options{Output: e.audit, Store: e.events})
	if err != nil {
		t.Fatal(err)
	}
	docs := format.NewDocumentCache(64 << 20)
	if o.noDocuments {
		docs = nil
	}
	e.handler, err = New(repo, format.Deps{Upstream: up, Documents: docs, Blobs: blobs, Policy: eng, Audit: rec, Provenance: e.recorder, Access: &e.touches})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(format.MountPath(testRepo), e.inflight.Wrap(e.handler))
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)
	e.repoURL = e.srv.URL + "/repository/" + testRepo
	return e
}

// withProvenance sets up e's attestation store and recorder, trusting the
// test sigstore, and returns the evidence for repo's policy: the stored
// attestations and repo's attestation source over up.
func (e *env) withProvenance(t *testing.T, repo config.Repository, up *upstream.Client) policy.Facts {
	t.Helper()
	_, root := testSigstore(t)
	e.attest = testutil.NewStore()
	blobs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, e.attest)
	e.recorder = &provenance.Recorder{Store: e.attest, Blobs: blobs, Roots: root}
	src, err := Format{}.AttestationSource(repo, format.Deps{Upstream: up, Provenance: e.recorder})
	if err != nil {
		t.Fatal(err)
	}
	return provenance.NewFacts(e.attest, blobs, root, src)
}

func minAge(d time.Duration) config.Rule {
	return config.Rule{Name: "min-age", Type: config.RuleMinAge, MinAge: config.Duration(d)}
}

func osvRule() config.Rule { return config.Rule{Name: "osv", Type: config.RuleOSVMalicious} }

// malAll is an advisory marking every version of a PyPI project malicious.
func malAll(name, id string) meta.MaliciousRecord {
	return meta.MaliciousRecord{
		Ecosystem: "PyPI", Name: name, ID: id, Summary: "test advisory",
		Ranges: []meta.Range{{Type: "ECOSYSTEM", Events: []meta.Event{{Introduced: "0"}}}},
	}
}

// malVersions is an advisory marking the listed versions malicious.
func malVersions(name, id string, versions ...string) meta.MaliciousRecord {
	return meta.MaliciousRecord{Ecosystem: "PyPI", Name: name, ID: id, Summary: "test advisory", Versions: versions}
}

// response is what tests inspect of a stowhouse response; get has already
// read and closed the body.
type response struct {
	StatusCode int
	Header     http.Header
}

// get sends a GET to the stowhouse server for p below the repository,
// without following redirects.
func (e *env) get(t *testing.T, p string, hdr http.Header) (response, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.repoURL+p, nil)
	if err != nil {
		t.Fatal(err)
	}
	maps.Copy(req.Header, hdr)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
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

var acceptJSON = http.Header{"Accept": {mediaJSON}}

// pageDoc decodes a JSON project page for assertions.
type pageDoc struct {
	Meta struct {
		APIVersion string `json:"api-version"`
		LastSerial *int64 `json:"_last-serial"`
	} `json:"meta"`
	Name     string           `json:"name"`
	Versions []string         `json:"versions"`
	Files    []map[string]any `json:"files"`
}

func decodePage(t *testing.T, b []byte) pageDoc {
	t.Helper()
	var p pageDoc
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatalf("decode page: %v\n%s", err, b)
	}
	return p
}

// filenames returns the file names of a decoded page.
func (p pageDoc) filenames() []string {
	var out []string
	for _, f := range p.Files {
		out = append(out, f["filename"].(string)) //nolint:forcetypeassert // Test: a panic is a failure.
	}
	return out
}

// fixtureUploadTime returns a file's upload-time from the recorded six page.
func fixtureUploadTime(t *testing.T, file string) time.Time {
	t.Helper()
	var doc struct {
		Files []struct {
			Filename   string `json:"filename"`
			UploadTime string `json:"upload-time"`
		} `json:"files"`
	}
	if err := json.Unmarshal(readFixture(t, "upstream/six.json"), &doc); err != nil {
		t.Fatal(err)
	}
	for _, f := range doc.Files {
		if f.Filename == file {
			ts, err := time.Parse(time.RFC3339Nano, f.UploadTime)
			if err != nil {
				t.Fatal(err)
			}
			return ts
		}
	}
	t.Fatalf("%s not in the six fixture", file)
	return time.Time{}
}
