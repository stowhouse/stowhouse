package maven

import (
	"bytes"
	"cmp"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

const testRepo = "central"

// old is a publish time well past any minimum age in the tests.
var old = time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)

// env is a running maven repository in front of a fakeupstream.Maven.
type env struct {
	up    *fakeupstream.Maven
	store *testutil.MemStore
	blobs blob.Store
	// blobDir is the blob store's directory, for tests that corrupt it.
	blobDir  string
	audit    *testutil.SyncBuffer
	logs     *testutil.SyncBuffer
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
	// malicious records for the Maven ecosystem; setting any marks the
	// feed synced.
	malicious []meta.MaliciousRecord
	dryRun    bool
	// upstreamURL replaces the fake's URL (to point at a closed port).
	upstreamURL string
	// credentials authenticate the upstream client, reading the variables
	// they name from env.
	credentials *config.UpstreamCredentials
	env         map[string]string
	// optionalChecksums sets maven.require_checksums false.
	optionalChecksums bool
	// maxArtifactBytes is upstream.max_artifact_bytes (0: the maven
	// default).
	maxArtifactBytes int64
	// approvals is the engine's approval source (ADR 0052).
	approvals policy.ApprovalSource
	// versionPolicy is maven.version_policy.
	versionPolicy string
	// metadataTTL is upstream.metadata_ttl (0: an hour).
	metadataTTL time.Duration
}

func newEnv(t *testing.T, o envOptions) *env {
	t.Helper()
	ctx := context.Background()
	e := &env{up: fakeupstream.NewMaven(t), store: testutil.NewMemStore(), audit: &testutil.SyncBuffer{},
		logs: &testutil.SyncBuffer{}, registry: metrics.NewRegistry()}
	e.blobDir = t.TempDir()
	blobs, err := blob.NewFS(ctx, e.blobDir)
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, e.store)
	e.blobs = blobs
	if len(o.malicious) > 0 {
		err := e.store.ReplaceMalicious(ctx, "Maven", o.malicious, meta.FeedState{
			Ecosystem: "Maven", ETag: `"feed-1"`, LastSuccess: time.Now(), LastAttempt: time.Now(),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	upURL := e.up.URL
	if o.upstreamURL != "" {
		upURL = o.upstreamURL
	}
	upCfg := config.Upstream{
		URL:              upURL,
		Timeout:          config.Duration(10 * time.Second),
		MetadataTTL:      config.Duration(cmp.Or(o.metadataTTL, time.Hour)),
		MaxStale:         config.Duration(24 * time.Hour),
		NegativeTTL:      config.Duration(time.Minute),
		Breaker:          config.Breaker{FailureThreshold: 100, OpenFor: config.Duration(time.Second)},
		Credentials:      o.credentials,
		MaxArtifactBytes: cmp.Or(o.maxArtifactBytes, config.DefaultMavenMaxArtifactBytes),
	}
	up, err := upstream.New(upstream.Options{Repo: testRepo, Config: upCfg, Blobs: blobs, Meta: e.store,
		Getenv: func(k string) string { return o.env[k] }})
	if err != nil {
		t.Fatal(err)
	}
	for i := range o.rules {
		if o.rules[i].OnError == "" {
			o.rules[i].OnError = config.FailClosed
		}
	}
	eng, err := policy.New(policy.Options{
		Repo: testRepo, Rules: o.rules, DecisionCacheTTL: time.Hour, Store: e.store, DryRun: o.dryRun,
		Approvals: o.approvals, Facts: provenance.NewFacts(nil, blobs, &sigstore.TrustedRoot{}),
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := audit.New(audit.Options{Output: e.audit})
	if err != nil {
		t.Fatal(err)
	}
	repo := config.Repository{Name: testRepo, Format: config.FormatMaven, Type: config.TypeProxy, Upstream: upCfg,
		Maven: &config.MavenSettings{RequireChecksums: !o.optionalChecksums, VersionPolicy: o.versionPolicy}}
	e.handler, err = New(repo, format.Deps{
		Upstream: up, Blobs: blobs, Policy: eng, Audit: rec, Metrics: metrics.New(e.registry),
		Logger: newLogger(e.logs),
	})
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

// add publishes a jar version of org.example:lib on the fake upstream.
func (e *env) add(t *testing.T, version string, published time.Time) {
	t.Helper()
	e.up.Add(t, fakeupstream.MavenArtifact{Group: group, Artifact: artifact, Version: version, Published: published})
}

func minAge(d time.Duration) config.Rule {
	return config.Rule{Name: "min-age", Type: config.RuleMinAge, MinAge: config.Duration(d)}
}

func osvRule() config.Rule { return config.Rule{Name: "osv", Type: config.RuleOSVMalicious} }

// malVersions is an advisory marking the listed versions of group:artifact
// malicious.
func malVersions(name, id string, versions ...string) meta.MaliciousRecord {
	return meta.MaliciousRecord{Ecosystem: "Maven", Name: name, ID: id, Summary: "test advisory", Versions: versions}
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
	e.inflight.Wait()
	return response{StatusCode: resp.StatusCode, Header: resp.Header}, body
}

func (e *env) get(t *testing.T, p string) (response, []byte) {
	t.Helper()
	return e.do(t, http.MethodGet, p, nil)
}

// auditDenied reports whether the audit log has a deny decision for
// coords whose reason (or rule) contains want.
func auditDenied(t *testing.T, e *env, coords, want string) bool {
	t.Helper()
	e.inflight.Wait()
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

// auditCount counts the audit events of action for coords.
func auditCount(t *testing.T, e *env, action, coords string) int {
	t.Helper()
	e.inflight.Wait()
	n := 0
	for _, l := range e.audit.Lines(t) {
		if l["action"] == action && l["coords"] == coords {
			n++
		}
	}
	return n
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

func newLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// versionsOf parses a rendered maven-metadata.xml and returns it.
func versionsOf(t *testing.T, body []byte) *metadata {
	t.Helper()
	m, err := parseMetadata(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("rendered metadata does not parse: %v\n%s", err, body)
	}
	return m
}
