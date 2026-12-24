package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/replication"
)

// rateLimitConfig limits each token and address to %[2]d requests; the next
// one is 100 s away. %[1]q is the blob path, %[3]s the tokens.
const rateLimitConfig = `version: 1
file_definitions_enabled: true
server:
  listen: "127.0.0.1:0"
  shutdown_drain_delay: 0s
  base_url: "http://127.0.0.1"
  rate_limits:
    per_principal: {requests_per_second: 0.01, burst: %[2]d}
    anonymous: {requests_per_second: 0.01, burst: %[2]d}
    overrides: [{principals: ["free-*"], unlimited: true}]
storage:
  blob: {type: fs, fs: {path: %[1]q}}
  metadata: {type: postgres, postgres: {dsn_env: STOWHOUSE_SERVER_TEST_DSN}}
osv: {enabled: false}
ui: {enabled: true, local_users: {enabled: true}}
metrics: {require_token: true}
mcp: {enabled: true}
replication: {source: true}
repositories:
  - {name: npm, format: npm, type: hosted}
  - {name: npm-b, format: npm, type: hosted}
  - {name: npm-all, format: npm, type: group, group: {members: [npm, npm-b]}}
  - {name: crates, format: cargo, type: hosted}
  - {name: files, format: generic, type: hosted, anonymous_read: true}
  - {name: images, format: oci, type: hosted, anonymous_read: true}
auth:
  tokens:
%[3]s`

func startRateLimited(t *testing.T, burst int, tokens ...string) *running {
	t.Helper()
	var list strings.Builder
	for _, name := range tokens {
		scopes := "[read, write, delete, replicate]"
		if strings.HasPrefix(name, "admin") {
			scopes = "[admin]"
		}
		fmt.Fprintf(&list, "    - {name: %s, sha256: %s, repositories: [\"*\"], scopes: %s}\n", name, auth.Hash("stw_"+name), scopes)
	}
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(rateLimitConfig, t.TempDir(), burst, list.String())))
	if err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)
	return r
}

// TestRateLimitedResponses: every kind of endpoint that takes a token
// answers 429 past the limit, in the shape its clients read.
func TestRateLimitedResponses(t *testing.T) {
	routes := []struct{ name, method, path, contentType, body string }{
		{"npm", "GET", "/repository/npm/left-pad", "application/json", `{"error":"%s"}`},
		{"group", "GET", "/repository/npm-all/left-pad", "application/json", `{"error":"%s"}`},
		{"cargo", "GET", "/repository/crates/config.json", "application/json", `{"errors":[{"detail":"%s"}]}`},
		{"generic", "GET", "/repository/files/a.txt", "text/plain; charset=utf-8", "%s"},
		{"upload", "PUT", "/repository/files/a.txt", "text/plain; charset=utf-8", "%s"},
		{"oci", "GET", "/v2/images/app/manifests/1.0", "application/json", `{"errors":[{"code":"TOOMANYREQUESTS","message":"%s"}]}`},
		{"oci-ping", "GET", "/v2/", "application/json", `{"errors":[{"code":"TOOMANYREQUESTS","message":"%s"}]}`},
		{"catalog", "GET", "/v2/_catalog", "application/json", `{"errors":[{"code":"TOOMANYREQUESTS","message":"%s"}]}`},
		{"latest", "GET", "/api/v1/hosted/npm/packages/left-pad/latest", "application/json; charset=utf-8", `"%s"`},
		{"builds", "GET", "/api/v1/builds", "application/json; charset=utf-8", `"%s"`},
		{"evaluate", "POST", "/api/v1/policy/evaluate", "application/json; charset=utf-8", `"%s"`},
		{"nearest", "POST", "/api/v1/policy/nearest", "application/json; charset=utf-8", `"%s"`},
		{"mcp", "POST", "/mcp", "application/json", `"message":"%s"`},
		{"profile", "GET", "/api/v1/profiles/agents/client-config", "application/json; charset=utf-8", `"%s"`},
		{"promotions", "POST", "/api/v1/promotions", "application/json; charset=utf-8", `"%s"`},
		{"admin-api", "GET", "/api/v1/repositories", "application/json; charset=utf-8", `"%s"`},
	}
	names := make([]string, len(routes))
	for i, tt := range routes {
		names[i] = tt.name
	}
	r := startRateLimited(t, 1, names...)
	for _, tt := range routes {
		t.Run(tt.name, func(t *testing.T) {
			hdr := bearer("stw_" + tt.name)
			if resp, body := r.do(t, tt.method, tt.path, hdr...); resp.StatusCode == http.StatusTooManyRequests {
				t.Fatalf("the first request: %d %s", resp.StatusCode, body)
			}
			resp, body := r.do(t, tt.method, tt.path, hdr...)
			retry := resp.Header.Get("Retry-After")
			msg := fmt.Sprintf(`too many requests: the limit of "%s" is reached; retry in %s s`, tt.name, retry)
			if strings.Contains(tt.contentType, "json") {
				msg = strings.ReplaceAll(msg, `"`, `\"`)
			}
			if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, fmt.Sprintf(tt.body, msg)) {
				t.Errorf("past the limit: %d %s", resp.StatusCode, body)
			}
			if ct := resp.Header.Get("Content-Type"); ct != tt.contentType {
				t.Errorf("Content-Type %q, want %q", ct, tt.contentType)
			}
			if retry != "100" && retry != "99" {
				t.Errorf("Retry-After %q", retry)
			}
		})
	}
	// The access log names whom the limit stopped.
	if err := r.stop(t); err != nil {
		t.Fatal(err)
	}
	found := false
	for line := range strings.Lines(r.logs.String()) {
		found = found || strings.Contains(line, `"repo":"npm","path":"/repository/npm/left-pad","status":429`) && strings.Contains(line, `"principal":"npm"`)
	}
	if !found {
		t.Errorf("the access log does not name the principal of a 429:\n%s", r.logs)
	}
}

// TestRateLimitExempt: what probes, scrapers and replication targets ask is
// never limited, nor is the web UI's sign-in; a group's members count as
// nothing; anonymous requests have a limit of their own.
func TestRateLimitExempt(t *testing.T) {
	const burst = 3
	r := startRateLimited(t, burst, "worker", "scraper", "replica", "free-ops", "grouped")
	many := func(what, path string, hdr ...string) (ok, limited int) {
		t.Helper()
		for range 5 * burst {
			switch resp, body := r.do(t, http.MethodGet, path, hdr...); resp.StatusCode {
			case http.StatusTooManyRequests:
				limited++
			case http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError:
				t.Fatalf("%s: %d %s", what, resp.StatusCode, body)
			default:
				ok++
			}
		}
		return ok, limited
	}
	if _, limited := many("worker", "/repository/files/a", bearer("stw_worker")...); limited != 4*burst {
		t.Errorf("worker: %d limited", limited)
	}
	for _, tt := range []struct {
		what, path string
		hdr        []string
	}{
		{"liveness of a limited token", "/healthz", bearer("stw_worker")},
		{"readiness", "/readyz", bearer("stw_worker")},
		{"version", "/version", nil},
		{"metrics", "/metrics", bearer("stw_scraper")},
		{"metrics of a limited token", "/metrics", bearer("stw_worker")},
		{"replication feed", strings.Replace(strings.TrimPrefix(replication.FeedRoute, "GET "), "{repo}", "npm", 1), bearer("stw_replica")},
		{"replicated blob", "/api/v1/blobs/sha256:" + strings.Repeat("0", 64), bearer("stw_replica")},
		{"sign-in page", "/ui/login", nil},
		{"unlimited token", "/repository/files/a", bearer("stw_free-ops")},
	} {
		if _, limited := many(tt.what, tt.path, tt.hdr...); limited != 0 {
			t.Errorf("%s: limited %d times", tt.what, limited)
		}
	}
	if ok, _ := many("group", "/repository/npm-all/left-pad", bearer("stw_grouped")...); ok != burst {
		t.Errorf("group of two: %d requests let through, want %d: its members count too", ok, burst)
	}
	// Without credentials: one limit for the address, whichever the path; a
	// 401 costs nothing.
	for range 5 * burst {
		if code, _ := r.get(t, "/repository/npm/left-pad"); code != http.StatusUnauthorized {
			t.Fatalf("closed repository without credentials: %d", code)
		}
	}
	total := 0
	for _, path := range []string{"/repository/files/a", "/v2/images/app/tags/list", "/v2/_catalog", "/api/v1/hosted/files/packages/x/latest"} {
		if code, _ := r.get(t, path); code != http.StatusTooManyRequests {
			total++
		}
	}
	if total != burst {
		t.Errorf("anonymous requests let through: %d, want %d", total, burst)
	}
	resp, body := r.do(t, http.MethodGet, "/v2/_catalog")
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, "TOOMANYREQUESTS") || resp.Header.Get("Retry-After") == "" {
		t.Errorf("anonymous catalog: %d %s", resp.StatusCode, body)
	}

	_, metrics := r.get(t, "/metrics", bearer("stw_scraper")...)
	for _, want := range []string{
		fmt.Sprintf(`stowhouse_rate_limited_requests_total{repo="files",kind="principal"} %d`, 4*burst),
		fmt.Sprintf(`stowhouse_rate_limited_requests_total{repo="npm-all",kind="principal"} %d`, 4*burst),
		`stowhouse_rate_limited_requests_total{repo="",kind="anonymous"} 2`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("/metrics lacks %s", want)
		}
	}
	if strings.Contains(metrics, `reason="rate_limited"`) {
		t.Error("a request limit was counted as failed authentication")
	}
	if n := strings.Count(r.logs.String(), "refused by server.rate_limits"); n != 1 {
		t.Errorf("%d warnings within a minute, want 1", n)
	}
}
