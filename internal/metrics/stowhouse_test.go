package metrics

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/exploit"
	"github.com/stowhouse/stowhouse/internal/osv"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

type want struct {
	name   string
	labels map[string]string
	value  float64
}

func checkValues(t *testing.T, e *exposition, wants []want) {
	t.Helper()
	for _, w := range wants {
		got, ok := e.value(w.name, w.labels)
		if !ok {
			t.Errorf("%s%v missing", w.name, w.labels)
			continue
		}
		if got != w.value {
			t.Errorf("%s%v = %v, want %v", w.name, w.labels, got, w.value)
		}
	}
}

func TestCodeClassAndMethod(t *testing.T) {
	for status, want := range map[int]string{0: "error", 100: "1xx", 200: "2xx", 304: "3xx", 404: "4xx", 503: "5xx", 599: "5xx", 600: "other", 42: "other", -1: "other"} {
		if got := codeClass(status); got != want {
			t.Errorf("codeClass(%d) = %q, want %q", status, got, want)
		}
	}
	for m, want := range map[string]string{"GET": "GET", "HEAD": "HEAD", "DELETE": "DELETE", "get": "other", "PROPFIND": "other", "": "other"} {
		if got := method(m); got != want {
			t.Errorf("method(%q) = %q, want %q", m, got, want)
		}
	}
}

func TestUpstreamObserver(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	m.RegisterRepo("npm")
	m.RegisterRepo("pypi")
	var obs upstream.Observer = m
	obs.ObserveRequest(upstream.RequestEvent{Repo: "npm", Kind: upstream.KindMetadata, Status: 200, Duration: 20 * time.Millisecond})
	obs.ObserveRequest(upstream.RequestEvent{Repo: "npm", Kind: upstream.KindMetadata, Status: 304, Duration: 30 * time.Millisecond})
	obs.ObserveRequest(upstream.RequestEvent{Repo: "npm", Kind: upstream.KindArtifact, Err: errors.New("reset"), Duration: time.Second})
	obs.ObserveCache("npm", upstream.KindMetadata, upstream.CacheHit)
	obs.ObserveCache("npm", upstream.KindMetadata, upstream.CacheHit)
	obs.ObserveCache("npm", upstream.KindArtifact, upstream.CacheStale)
	obs.ObserveBreaker("npm", upstream.BreakerClosed, upstream.BreakerOpen)
	obs.ObserveBreaker("npm", upstream.BreakerOpen, upstream.BreakerHalfOpen)

	_, e := scrape(t, r)
	checkValues(t, e, []want{
		{"stowhouse_upstream_requests_total", map[string]string{"repo": "npm", "kind": "metadata", "code_class": "2xx"}, 1},
		{"stowhouse_upstream_requests_total", map[string]string{"repo": "npm", "kind": "metadata", "code_class": "3xx"}, 1},
		{"stowhouse_upstream_requests_total", map[string]string{"repo": "npm", "kind": "artifact", "code_class": "error"}, 1},
		{"stowhouse_upstream_request_duration_seconds_count", map[string]string{"repo": "npm", "kind": "metadata"}, 2},
		{"stowhouse_upstream_request_duration_seconds_bucket", map[string]string{"repo": "npm", "kind": "metadata", "le": "0.025"}, 1},
		{"stowhouse_upstream_request_duration_seconds_sum", map[string]string{"repo": "npm", "kind": "artifact"}, 1},
		{"stowhouse_cache_results_total", map[string]string{"repo": "npm", "kind": "metadata", "result": "hit"}, 2},
		{"stowhouse_cache_results_total", map[string]string{"repo": "npm", "kind": "artifact", "result": "stale"}, 1},
		{"stowhouse_upstream_breaker_state", map[string]string{"repo": "npm"}, 2},
		{"stowhouse_upstream_breaker_state", map[string]string{"repo": "pypi"}, 0},
		{"stowhouse_upstream_breaker_transitions_total", map[string]string{"repo": "npm", "from": "closed", "to": "open"}, 1},
		{"stowhouse_upstream_breaker_transitions_total", map[string]string{"repo": "npm", "from": "open", "to": "half-open"}, 1},
	})
}

func TestPolicyObserver(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	var obs policy.Observer = m
	c := coord.Coordinates{Ecosystem: "npm", Name: "left-pad", Version: "1.0.0"}
	obs.ObserveRule("npm", c, policy.RuleResult{Rule: "malware", Outcome: policy.Deny, Verdict: policy.Deny})
	obs.ObserveRule("npm", c, policy.RuleResult{Rule: "age", Outcome: policy.Deny, Verdict: policy.Allow, DryRun: true})
	obs.ObserveRule("npm", c, policy.RuleResult{Rule: "age", Outcome: policy.Allow, Verdict: policy.Allow, Err: policy.ErrNoPublishTime})
	obs.ObserveEvaluation(policy.EvaluationEvent{Repo: "npm", Result: policy.Result{Verdict: policy.Deny, Rule: "malware"}, Duration: time.Millisecond})
	obs.ObserveEvaluation(policy.EvaluationEvent{Repo: "npm", Result: policy.Result{Verdict: policy.Allow, FromCache: true}})
	obs.ObserveEvaluation(policy.EvaluationEvent{Repo: "npm", Result: policy.Result{Verdict: policy.Allow}, CacheErr: errors.New("db down")})

	_, e := scrape(t, r)
	checkValues(t, e, []want{
		{"stowhouse_policy_decisions_total", map[string]string{"repo": "npm", "rule": "malware", "verdict": "deny", "dry_run": "false"}, 1},
		{"stowhouse_policy_decisions_total", map[string]string{"repo": "npm", "rule": "age", "verdict": "deny", "dry_run": "true"}, 1},
		{"stowhouse_policy_decisions_total", map[string]string{"repo": "npm", "rule": "age", "verdict": "allow", "dry_run": "false"}, 1},
		{"stowhouse_policy_rule_errors_total", map[string]string{"repo": "npm", "rule": "age"}, 1},
		{"stowhouse_policy_verdicts_total", map[string]string{"repo": "npm", "rule": "malware", "verdict": "deny"}, 1},
		{"stowhouse_policy_verdicts_total", map[string]string{"repo": "npm", "rule": "", "verdict": "allow"}, 2},
		{"stowhouse_policy_cache_total", map[string]string{"repo": "npm", "result": "miss"}, 1},
		{"stowhouse_policy_cache_total", map[string]string{"repo": "npm", "result": "hit"}, 1},
		{"stowhouse_policy_cache_total", map[string]string{"repo": "npm", "result": "error"}, 1},
		{"stowhouse_policy_evaluation_duration_seconds_count", map[string]string{"repo": "npm"}, 3},
	})
}

func TestOSVObserver(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	m.now = func() time.Time { return time.Unix(1_700_000_000, 0) }
	var obs osv.Observer = m
	obs.ObserveSync(osv.Result{Ecosystem: "npm", Outcome: osv.OutcomeUpdated, Records: 120, Vulnerabilities: 340, Archive: osv.ArchiveStats{DroppedAffected: 2}})
	m.now = func() time.Time { return time.Unix(1_700_000_100, 0) }
	obs.ObserveSync(osv.Result{Ecosystem: "npm", Outcome: osv.OutcomeFailed, Records: 120, Err: errors.New("boom")})
	obs.ObserveSync(osv.Result{Ecosystem: "npm", Outcome: osv.OutcomeSkipped})
	obs.ObserveSync(osv.Result{Ecosystem: "PyPI", Outcome: osv.OutcomeNotModified, Records: 7})

	_, e := scrape(t, r)
	checkValues(t, e, []want{
		{"stowhouse_osv_sync_total", map[string]string{"ecosystem": "npm", "outcome": "updated"}, 1},
		{"stowhouse_osv_sync_total", map[string]string{"ecosystem": "npm", "outcome": "failed"}, 1},
		{"stowhouse_osv_sync_total", map[string]string{"ecosystem": "npm", "outcome": "skipped"}, 1},
		{"stowhouse_osv_records", map[string]string{"ecosystem": "npm"}, 120},
		{"stowhouse_osv_vulnerability_records", map[string]string{"ecosystem": "npm"}, 340},
		{"stowhouse_osv_dropped_affected_total", map[string]string{"ecosystem": "npm"}, 2},
		{"stowhouse_osv_last_success_timestamp_seconds", map[string]string{"ecosystem": "npm"}, 1_700_000_000},
		{"stowhouse_osv_records", map[string]string{"ecosystem": "PyPI"}, 7},
		{"stowhouse_osv_last_success_timestamp_seconds", map[string]string{"ecosystem": "PyPI"}, 1_700_000_100},
	})
}

func TestAuditObserverAndBlobBytes(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	m.ObserveAuditDropped(3)
	m.ObserveAuditStoreError()
	m.BlobServed("npm", 1024)
	m.BlobServed("npm", 1)
	_, e := scrape(t, r)
	checkValues(t, e, []want{
		{"stowhouse_audit_dropped_total", map[string]string{}, 3},
		{"stowhouse_audit_store_errors_total", map[string]string{}, 1},
		{"stowhouse_blob_bytes_served_total", map[string]string{"repo": "npm"}, 1025},
	})
}

func TestRetryObservers(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	m.MetadataRetry()
	m.MetadataRetry()
	m.S3Retry()
	_, e := scrape(t, r)
	checkValues(t, e, []want{
		{"stowhouse_metadata_retries_total", map[string]string{}, 2},
		{"stowhouse_s3_retries_total", map[string]string{}, 1},
	})
}

func TestBlobStoreRetry(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	m.BlobStoreRetry("s3")
	m.BlobStoreRetry("azure")
	m.BlobStoreRetry("azure")
	_, e := scrape(t, r)
	checkValues(t, e, []want{
		{"stowhouse_blob_store_retries_total", map[string]string{"store": "s3"}, 1},
		{"stowhouse_blob_store_retries_total", map[string]string{"store": "azure"}, 2},
		{"stowhouse_s3_retries_total", map[string]string{}, 1},
	})
}

func TestBlobFallbackRead(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	m.BlobFallbackRead(true)
	m.BlobFallbackRead(true)
	m.BlobFallbackRead(false)
	_, e := scrape(t, r)
	checkValues(t, e, []want{
		{"stowhouse_blob_fallback_reads_total", map[string]string{"result": "found"}, 2},
		{"stowhouse_blob_fallback_reads_total", map[string]string{"result": "missing"}, 1},
	})
}

func TestInstrumentHTTP(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hi") })
	mux.HandleFunc("/empty", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/denied", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusForbidden) })
	mux.HandleFunc("/stream", func(w http.ResponseWriter, _ *http.Request) {
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Errorf("flush through wrapper: %v", err)
		}
		if _, ok := w.(io.ReaderFrom); !ok {
			t.Error("wrapper hides io.ReaderFrom")
		}
		_, _ = w.(io.ReaderFrom).ReadFrom(strings.NewReader("data"))
	})
	srv := httptest.NewServer(m.InstrumentHTTP("npm", mux))
	defer srv.Close()

	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{http.MethodGet, "/ok", 200},
		{http.MethodGet, "/empty", 200},
		{http.MethodGet, "/denied", 403},
		{http.MethodGet, "/stream", 200},
		{"PROPFIND", "/ok", 200},
	} {
		req, _ := http.NewRequestWithContext(t.Context(), tc.method, srv.URL+tc.path, http.NoBody)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Errorf("%s %s: status %d", tc.method, tc.path, resp.StatusCode)
		}
	}
	_, e := scrape(t, r)
	checkValues(t, e, []want{
		{"stowhouse_http_requests_total", map[string]string{"repo": "npm", "code_class": "2xx", "method": "GET"}, 3},
		{"stowhouse_http_requests_total", map[string]string{"repo": "npm", "code_class": "4xx", "method": "GET"}, 1},
		{"stowhouse_http_requests_total", map[string]string{"repo": "npm", "code_class": "2xx", "method": "other"}, 1},
		{"stowhouse_http_request_duration_seconds_count", map[string]string{"repo": "npm"}, 5},
	})
}

func TestMultiObservers(t *testing.T) {
	r := NewRegistry()
	a, b := New(r), New(NewRegistry())
	upstream.MultiObserver(a, nil, b).ObserveCache("npm", upstream.KindMetadata, upstream.CacheMiss)
	policy.MultiObserver(a, nil, b).ObserveEvaluation(policy.EvaluationEvent{Repo: "npm", Result: policy.Result{Verdict: policy.Allow}})
	osv.MultiObserver(a, nil, b).ObserveSync(osv.Result{Ecosystem: "npm", Outcome: osv.OutcomeFailed})
	for _, m := range []*Metrics{a, b} {
		if v := m.cacheResults.With("npm", "metadata", "miss").Value(); v != 1 {
			t.Errorf("upstream multi: %v", v)
		}
		if v := m.policyCache.With("npm", "miss").Value(); v != 1 {
			t.Errorf("policy multi: %v", v)
		}
		if v := m.osvSyncs.With("npm", "failed").Value(); v != 1 {
			t.Errorf("osv multi: %v", v)
		}
	}
	upstream.MultiObserver(a).ObserveRequest(upstream.RequestEvent{Repo: "npm", Kind: upstream.KindArtifact, Status: 200})
	upstream.MultiObserver(a).ObserveBreaker("npm", upstream.BreakerClosed, upstream.BreakerOpen)
	policy.MultiObserver(a).ObserveRule("npm", coord.Coordinates{}, policy.RuleResult{Rule: "r", Outcome: policy.Allow})
	if a.upstreamRequests.With("npm", "artifact", "2xx").Value() != 1 || a.breakerState.With("npm").Value() != 1 ||
		a.policyDecisions.With("npm", "r", "allow", "false").Value() != 1 {
		t.Error("multi observer did not forward every method")
	}
}

func TestPolicyDryRunGauge(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	m.SetPolicyDryRun("npm", true)
	m.SetPolicyDryRun("pypi", false)
	m.SetPolicyDryRun("cargo", true)
	m.SetPolicyDryRun("cargo", false)
	_, e := scrape(t, r)
	checkValues(t, e, []want{
		{"stowhouse_policy_dry_run", map[string]string{"repo": "npm"}, 1},
		{"stowhouse_policy_dry_run", map[string]string{"repo": "pypi"}, 0},
		{"stowhouse_policy_dry_run", map[string]string{"repo": "cargo"}, 0},
	})
}

func TestRuntimeRepositoryMetrics(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	m.RegisterRepo("npm2")
	m.SetPolicyDryRun("npm2", true)
	m.ObserveRuntimeRepositories(true, 2, []string{"broken", "old"}, nil)
	m.ObserveRuntimeRepositories(false, 0, nil, nil)
	_, e := scrape(t, r)
	checkValues(t, e, []want{
		{"stowhouse_upstream_breaker_state", map[string]string{"repo": "npm2"}, 0},
		{"stowhouse_policy_dry_run", map[string]string{"repo": "npm2"}, 1},
		{"stowhouse_runtime_repositories", nil, 2},
		{"stowhouse_runtime_repository_invalid", map[string]string{"repo": "broken"}, 1},
		{"stowhouse_runtime_repository_invalid", map[string]string{"repo": "old"}, 1},
		{"stowhouse_runtime_repository_loads_total", map[string]string{"outcome": "ok"}, 1},
		{"stowhouse_runtime_repository_loads_total", map[string]string{"outcome": "error"}, 1},
	})

	// A removed repository's gauges go away; a fixed one leaves the
	// invalid gauge.
	m.UnregisterRepo("npm2")
	m.ObserveRuntimeRepositories(true, 1, []string{"broken"}, []string{"old"})
	body, e := scrape(t, r)
	for _, gone := range []string{`stowhouse_upstream_breaker_state{repo="npm2"}`, `stowhouse_policy_dry_run{repo="npm2"}`,
		`stowhouse_runtime_repository_invalid{repo="old"}`} {
		if strings.Contains(body, gone) {
			t.Errorf("scrape still has %s", gone)
		}
	}
	checkValues(t, e, []want{
		{"stowhouse_runtime_repositories", nil, 1},
		{"stowhouse_runtime_repository_invalid", map[string]string{"repo": "broken"}, 1},
	})
	m.RegisterRepo("npm2")
	checkValues(t, mustScrape(t, r), []want{{"stowhouse_upstream_breaker_state", map[string]string{"repo": "npm2"}, 0}})
}

func TestRuntimeRuleMetrics(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	m.ObserveRuntimeRules([]string{"broken", "old"}, nil)
	checkValues(t, mustScrape(t, r), []want{
		{"stowhouse_runtime_rule_invalid", map[string]string{"rule": "broken"}, 1},
		{"stowhouse_runtime_rule_invalid", map[string]string{"rule": "old"}, 1},
	})
	// A fixed or deleted rule leaves the gauge.
	m.ObserveRuntimeRules([]string{"broken"}, []string{"old"})
	body, e := scrape(t, r)
	if strings.Contains(body, `stowhouse_runtime_rule_invalid{rule="old"}`) {
		t.Error(`scrape still has stowhouse_runtime_rule_invalid{rule="old"}`)
	}
	checkValues(t, e, []want{{"stowhouse_runtime_rule_invalid", map[string]string{"rule": "broken"}, 1}})
}

// TestUnregisterGoRepo removes a Go repository whose checksum-database
// breaker has changed state: both breaker series go, and a rebuild of the
// repository drops the old checksum-database series too.
func TestUnregisterGoRepo(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	m.RegisterRepo("go2")
	m.ObserveBreaker("go2/sumdb", upstream.BreakerClosed, upstream.BreakerOpen)
	checkValues(t, mustScrape(t, r), []want{{"stowhouse_upstream_breaker_state", map[string]string{"repo": "go2/sumdb"}, 1}})
	m.RegisterRepo("go2")
	if body, _ := scrape(t, r); strings.Contains(body, `stowhouse_upstream_breaker_state{repo="go2/sumdb"}`) {
		t.Error("a rebuilt repository still reports its old checksum-database breaker state")
	}
	m.ObserveBreaker("go2/sumdb", upstream.BreakerClosed, upstream.BreakerOpen)
	m.UnregisterRepo("go2")
	body, _ := scrape(t, r)
	for _, gone := range []string{`stowhouse_upstream_breaker_state{repo="go2"}`, `stowhouse_upstream_breaker_state{repo="go2/sumdb"}`} {
		if strings.Contains(body, gone) {
			t.Errorf("scrape still has %s", gone)
		}
	}
}

func mustScrape(t *testing.T, r *Registry) *exposition {
	t.Helper()
	_, e := scrape(t, r)
	return e
}

func TestHostedUploadMetrics(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	m.HostedUpload("files", "generic", "created", 10)
	m.HostedUpload("files", "generic", "replaced", 5)
	m.HostedUpload("files", "generic", "conflict", 0)
	_, e := scrape(t, r)
	checkValues(t, e, []want{
		{"stowhouse_hosted_uploads_total", map[string]string{"repo": "files", "format": "generic", "result": "created"}, 1},
		{"stowhouse_hosted_uploads_total", map[string]string{"repo": "files", "format": "generic", "result": "conflict"}, 1},
		{"stowhouse_hosted_upload_bytes_total", map[string]string{"repo": "files"}, 15},
	})
}

func TestSearchIndexMetrics(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	m.ObserveSearchIndex("npm", "skipped")
	m.ObserveSearchIndex("npm", "skipped")
	m.ObserveSearchIndex("npm", "retried")
	m.SetSearchIndexPending(1)
	_, e := scrape(t, r)
	checkValues(t, e, []want{
		{"stowhouse_search_index_work_total", map[string]string{"repo": "npm", "result": "skipped"}, 2},
		{"stowhouse_search_index_work_total", map[string]string{"repo": "npm", "result": "retried"}, 1},
		{"stowhouse_search_index_pending", map[string]string{}, 1},
	})
}

func TestGroupMemberMetrics(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	m.GroupMemberRequest("all", "internal", "miss")
	m.GroupMemberRequest("all", "public", "hit")
	m.GroupMemberRequest("all", "public", "hit")
	_, e := scrape(t, r)
	checkValues(t, e, []want{
		{"stowhouse_group_member_requests_total", map[string]string{"group": "all", "member": "internal", "result": "miss"}, 1},
		{"stowhouse_group_member_requests_total", map[string]string{"group": "all", "member": "public", "result": "hit"}, 2},
	})
}

// TestUpstreamOfflineGauge: the gauge follows the setting and goes with the
// repository's upstream.
func TestUpstreamOfflineGauge(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	for _, repo := range []string{"a", "b", "c"} {
		m.SetUpstreamOffline(repo, true)
	}
	m.SetUpstreamOffline("a", false)
	checkValues(t, mustScrape(t, r), []want{
		{"stowhouse_upstream_offline", map[string]string{"repo": "a"}, 0},
		{"stowhouse_upstream_offline", map[string]string{"repo": "b"}, 1},
	})
	m.UnregisterRepo("b")
	m.RetypeRepo("c", false, true) // hosted
	body, _ := scrape(t, r)
	for _, repo := range []string{"b", "c"} {
		if strings.Contains(body, `stowhouse_upstream_offline{repo="`+repo+`"}`) {
			t.Errorf("%s still has the gauge", repo)
		}
	}
}

// TestRetypeRepo removes the gauges a repository rebuilt as another type
// no longer has, and only those.
func TestRetypeRepo(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	m.RegisterRepo("r")
	m.ObserveBreaker("r/sumdb", upstream.BreakerClosed, upstream.BreakerOpen)
	m.SetPolicyDryRun("r", true)
	m.RetypeRepo("r", true, true)
	checkValues(t, mustScrape(t, r), []want{
		{"stowhouse_upstream_breaker_state", map[string]string{"repo": "r"}, 0},
		{"stowhouse_policy_dry_run", map[string]string{"repo": "r"}, 1},
	})
	m.RetypeRepo("r", false, true) // hosted
	body, e := scrape(t, r)
	for _, gone := range []string{`stowhouse_upstream_breaker_state{repo="r"}`, `stowhouse_upstream_breaker_state{repo="r/sumdb"}`} {
		if strings.Contains(body, gone) {
			t.Errorf("hosted: scrape still has %s", gone)
		}
	}
	checkValues(t, e, []want{{"stowhouse_policy_dry_run", map[string]string{"repo": "r"}, 1}})
	m.RetypeRepo("r", false, false) // group
	if body, _ := scrape(t, r); strings.Contains(body, `stowhouse_policy_dry_run{repo="r"}`) {
		t.Error("group: scrape still has the dry-run gauge")
	}
}

// TestRepositoryInfo keeps one stowhouse_repository_info series per
// repository: set at mount, replaced when the repository is rebuilt as
// another type or format, and removed when it is no longer served.
func TestRepositoryInfo(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	m.SetRepositoryInfo("npm", "proxy", "npm")
	m.SetRepositoryInfo("files", "hosted", "generic")
	m.SetRepositoryInfo("npm", "proxy", "npm") // rebuilt unchanged
	checkValues(t, mustScrape(t, r), []want{
		{"stowhouse_repository_info", map[string]string{"repo": "npm", "type": "proxy", "format": "npm"}, 1},
		{"stowhouse_repository_info", map[string]string{"repo": "files", "type": "hosted", "format": "generic"}, 1},
	})

	m.SetRepositoryInfo("npm", "group", "npm") // retyped
	body, e := scrape(t, r)
	if strings.Contains(body, `stowhouse_repository_info{repo="npm",type="proxy",format="npm"}`) {
		t.Error("a retyped repository still reports its old type")
	}
	checkValues(t, e, []want{{"stowhouse_repository_info", map[string]string{"repo": "npm", "type": "group", "format": "npm"}, 1}})

	m.UnregisterRepo("npm")
	m.UnregisterRepo("never-registered")
	body, e = scrape(t, r)
	if strings.Contains(body, `stowhouse_repository_info{repo="npm"`) {
		t.Error("an unregistered repository still has its info series")
	}
	checkValues(t, e, []want{{"stowhouse_repository_info", map[string]string{"repo": "files", "type": "hosted", "format": "generic"}, 1}})
}

// TestReadinessMetrics sets stowhouse_ready from each check and counts
// every failed check by name.
func TestReadinessMetrics(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	// Every check's series exists at 0 before any check runs.
	zero := []want{}
	for _, c := range ReadinessChecks {
		zero = append(zero, want{"stowhouse_readiness_check_failures_total", map[string]string{"check": c}, 0})
	}
	checkValues(t, mustScrape(t, r), zero)
	m.ObserveReadiness(true, nil)
	checkValues(t, mustScrape(t, r), append(zero, want{"stowhouse_ready", map[string]string{}, 1}))
	m.ObserveReadiness(false, []string{"metadata_store", "osv"})
	m.ObserveReadiness(false, []string{"metadata_store"})
	checkValues(t, mustScrape(t, r), []want{
		{"stowhouse_ready", map[string]string{}, 0},
		{"stowhouse_readiness_check_failures_total", map[string]string{"check": "metadata_store"}, 2},
		{"stowhouse_readiness_check_failures_total", map[string]string{"check": "osv"}, 1},
		{"stowhouse_readiness_check_failures_total", map[string]string{"check": "blob_store"}, 0},
	})
	m.ObserveReadiness(true, nil)
	checkValues(t, mustScrape(t, r), []want{{"stowhouse_ready", map[string]string{}, 1}})
}

// TestZeroSeries checks that a registered proxy repository has the counter
// series the alerts take increase() of from the start, at 0, so its first
// event is an increase; that they count; and that they go when the
// repository is unregistered or loses its upstream.
func TestZeroSeries(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	zero := func(repo string, v float64) []want {
		return []want{
			{"stowhouse_integrity_failures_total", map[string]string{"repo": repo}, v},
			{"stowhouse_cache_results_total", map[string]string{"repo": repo, "kind": "metadata", "result": "stale"}, v},
			{"stowhouse_upstream_requests_total", map[string]string{"repo": repo, "kind": "metadata", "code_class": "error"}, v},
			{"stowhouse_upstream_requests_total", map[string]string{"repo": repo, "kind": "metadata", "code_class": "5xx"}, v},
			{"stowhouse_upstream_requests_total", map[string]string{"repo": repo, "kind": "artifact", "code_class": "error"}, v},
			{"stowhouse_upstream_requests_total", map[string]string{"repo": repo, "kind": "artifact", "code_class": "5xx"}, v},
		}
	}
	m.RegisterRepo("go")
	m.RegisterRepo("npm")
	checkValues(t, mustScrape(t, r), zero("go", 0))

	m.IntegrityFailure("go")
	m.ObserveCache("go", upstream.KindMetadata, upstream.CacheStale)
	m.ObserveRequest(upstream.RequestEvent{Repo: "go", Kind: upstream.KindMetadata, Err: errors.New("reset")})
	m.ObserveRequest(upstream.RequestEvent{Repo: "go", Kind: upstream.KindMetadata, Status: 502})
	m.ObserveRequest(upstream.RequestEvent{Repo: "go", Kind: upstream.KindArtifact})
	m.ObserveRequest(upstream.RequestEvent{Repo: "go", Kind: upstream.KindArtifact, Status: 503})
	m.RegisterRepo("go") // a rebuild keeps the counts
	checkValues(t, mustScrape(t, r), zero("go", 1))

	m.UnregisterRepo("go")
	m.RetypeRepo("npm", false, true) // hosted now
	body, _ := scrape(t, r)
	for _, repo := range []string{"go", "npm"} {
		for _, name := range []string{"stowhouse_integrity_failures_total", "stowhouse_cache_results_total", "stowhouse_upstream_requests_total"} {
			if strings.Contains(body, name+`{repo="`+repo+`"`) {
				t.Errorf("%s still has a %s series", repo, name)
			}
		}
	}
}

// TestRestoreOSVLastSuccess sets the gauge from the stored feed state and
// leaves it unset for a feed that never synced.
func TestRestoreOSVLastSuccess(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	m.RestoreOSVLastSuccess("npm", time.Unix(1_700_000_000, 0))
	m.RestoreOSVLastSuccess("PyPI", time.Time{})
	body, e := scrape(t, r)
	checkValues(t, e, []want{{"stowhouse_osv_last_success_timestamp_seconds", map[string]string{"ecosystem": "npm"}, 1_700_000_000}})
	if strings.Contains(body, `stowhouse_osv_last_success_timestamp_seconds{ecosystem="PyPI"}`) {
		t.Error("a never-synced feed has a last-success series")
	}
	m.now = func() time.Time { return time.Unix(1_700_000_500, 0) }
	m.ObserveSync(osv.Result{Ecosystem: "npm", Outcome: osv.OutcomeNotModified, Records: 1})
	checkValues(t, mustScrape(t, r), []want{{"stowhouse_osv_last_success_timestamp_seconds", map[string]string{"ecosystem": "npm"}, 1_700_000_500}})
}

// TestExploitFeedMetrics counts every sync, and keeps the records and the
// last success of a sync that failed or was another replica's.
func TestExploitFeedMetrics(t *testing.T) {
	r := NewRegistry()
	m := New(r)
	m.RestoreExploitLastSuccess("epss", time.Time{})
	m.RestoreExploitLastSuccess("kev", time.Unix(100, 0))
	checkValues(t, mustScrape(t, r), []want{{"stowhouse_exploit_feed_last_success_timestamp_seconds", map[string]string{"feed": "kev"}, 100}})
	if body, _ := scrape(t, r); strings.Contains(body, `feed="epss"`) {
		t.Error("a feed that never synced has a series")
	}
	m.now = func() time.Time { return time.Unix(200, 0) }
	m.ObserveExploitSync(exploit.Result{Feed: "kev", Outcome: osv.OutcomeUpdated, Records: 7})
	m.now = func() time.Time { return time.Unix(300, 0) }
	m.ObserveExploitSync(exploit.Result{Feed: "kev", Outcome: osv.OutcomeFailed})
	m.ObserveExploitSync(exploit.Result{Feed: "kev", Outcome: osv.OutcomeSkipped})
	kev := map[string]string{"feed": "kev"}
	checkValues(t, mustScrape(t, r), []want{
		{"stowhouse_exploit_feed_records", kev, 7}, {"stowhouse_exploit_feed_last_success_timestamp_seconds", kev, 200},
		{"stowhouse_exploit_feed_sync_total", map[string]string{"feed": "kev", "outcome": "failed"}, 1},
	})
	m.ObserveExploitSync(exploit.Result{Feed: "kev", Outcome: osv.OutcomeNotModified, Records: 7})
	checkValues(t, mustScrape(t, r), []want{{"stowhouse_exploit_feed_last_success_timestamp_seconds", kev, 300}})
}
