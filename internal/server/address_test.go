package server

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var patternVar = regexp.MustCompile(`\{[^}]*\}`)

// TestAllowedCIDRsEveryEndpoint: whatever endpoint this server mounts, a token
// used from outside its allowed_cidrs is answered as an unknown one is, and
// where a token is needed it is accepted from inside (ADR 0130).
func TestAllowedCIDRsEveryEndpoint(t *testing.T) {
	const admin, worker = "stw_bound-admin-token", "stw_bound-worker-token"
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(rateLimitConfig, t.TempDir(), 1000000, fmt.Sprintf(
		"    - {name: bound-admin, sha256: %s, repositories: [\"*\"], scopes: [admin], allowed_cidrs: [10.0.0.0/8]}\n"+
			"    - {name: bound-worker, sha256: %s, repositories: [\"*\"], scopes: [read, write, delete, replicate], allowed_cidrs: [10.0.0.0/8]}\n",
		auth.Hash(admin), auth.Hash(worker)))))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.TrustedProxies = []string{"127.0.0.1/32"}
	store := newFakeStore()
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)

	routes := append(r.srv.Endpoints(),
		"GET /repository/npm/left-pad", "GET /repository/npm-all/left-pad", "PUT /repository/npm/left-pad", "GET /repository/crates/config.json",
		"GET /repository/files/a.txt", "PUT /repository/files/a.txt", "DELETE /repository/files/a.txt",
		"GET /v2/images/app/manifests/1.0", "POST /v2/images/app/blobs/uploads/")
	// Each request has an address of its own, for the failure budget.
	n := 0
	send := func(method, path, net, token string) (int, string) {
		n++
		hdr := []string{"X-Forwarded-For", fmt.Sprintf("%s.%d.%d", net, n/250, n%250+1)}
		if token != "" {
			hdr = append(hdr, bearer(token)...)
		}
		resp, body := r.do(t, method, path, hdr...)
		return resp.StatusCode, body
	}
	guarded := 0
	for _, pattern := range routes {
		method, path, ok := strings.Cut(pattern, " ")
		if !ok {
			method, path = http.MethodGet, pattern
		}
		path = patternVar.ReplaceAllString(strings.TrimSuffix(path, "{$}"), "x")
		if path == "/metrics" {
			continue // Its numbers change; below.
		}
		code, body := send(method, path, "203.0", "stw_nobody-has-this")
		for _, token := range []string{admin, worker} {
			if c, b := send(method, path, "203.0", token); c != code || code == http.StatusUnauthorized && b != body {
				t.Errorf("%s from outside: %d %.200s; an unknown token gets %d %.200s", pattern, c, b, code, body)
			}
		}
		if code != http.StatusUnauthorized || strings.HasPrefix(path, "/ui/") {
			continue // It takes no token; the web UI takes a session.
		}
		guarded++
		token := worker
		if strings.HasPrefix(path, "/api/") && !strings.HasPrefix(path, "/api/v1/replication/") {
			token = admin
		}
		if c, b := send(method, path, "10.1", token); c == http.StatusUnauthorized {
			t.Errorf("%s from inside: %d %.200s", pattern, c, b)
		}
	}
	if guarded < 50 {
		t.Errorf("only %d of %d routes took a token", guarded, len(routes))
	}
	if code, _ := send("GET", "/metrics", "203.0", worker); code != http.StatusUnauthorized {
		t.Errorf("/metrics from outside: %d", code)
	}
	code, body := send("GET", "/metrics", "10.1", worker)
	if code != http.StatusOK || !strings.Contains(body, `stowhouse_auth_failures_total{repo="npm",reason="address"} 4`) {
		t.Errorf("/metrics from inside: %d, without the refusals of npm", code)
	}

	if err := r.stop(t); err != nil {
		t.Fatal(err)
	}
	rows, _ := store.ListAudit(t.Context(), meta.AuditFilter{Action: meta.ActionTokenRefuse, Limit: 1})
	if len(rows) != 1 || rows[0].Coordinates.Ecosystem != meta.AuditEcosystemToken || !strings.HasPrefix(rows[0].Principal, "bound-") ||
		!strings.Contains(rows[0].Reason, "allowed_cidrs=10.0.0.0/8") || !strings.HasPrefix(rows[0].ClientIP, "203.0.") {
		t.Errorf("audited %+v", rows)
	}
	if logs := r.logs.String() + r.audit.String(); strings.Contains(logs, admin) || strings.Contains(logs, worker) {
		t.Error("a token reached the logs")
	}
}
