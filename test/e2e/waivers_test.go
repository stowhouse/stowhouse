//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// waiversConfig is a node with an npm proxy that refuses severe
// vulnerabilities, a hosted npm repository, and the admin API. %[1]q is its
// own URL, %[2]q the upstream's, %[3]q the OSV bucket's, %[4]s and %[5]s the
// sha256 of a publisher's and an admin's token, %[6]q the identity provider's
// URL; the doubled verbs are boot's.
const waiversConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm, format: npm, type: proxy, upstream: {url: %[2]q, artifact_hosts: []}, policy: [severe]}
  - {name: internal, format: npm, type: hosted}
policy:
  rules:
    - name: severe
      type: osv-vulnerability
      osv_vulnerability: {max_severity: medium}
osv: {url: %[3]q, sync_interval: 1h, vulnerabilities: true}
runtime_repositories: {enabled: true}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ci, sha256: %[4]s, repositories: ["*"], scopes: [read, write]}
    - {name: admin, sha256: %[5]s, repositories: ["*"], scopes: [read, admin]}
ui:
  enabled: true
  oidc:
    issuer: %[6]q
    client_id: stowhouse
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
`

// TestWaivers has real npm refused a version with two vulnerabilities, which
// it still is with one of them waived, installs once both are and is refused
// again after a revocation and an expiry, on Postgres; the repository's VEX
// document says what is accepted; and a published version takes a VEX document
// from who may publish it.
func TestWaivers(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	reg := fakeupstream.NewNPM(t)
	reg.Add(t, "e2e-waived", "1.0.0", nil, time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC))
	feed := fakeupstream.NewOSV(t)
	feed.Set(t, "npm", append(fakeupstream.RecordedOSV(t, "npm"),
		fakeupstream.VulnRecord(t, "GHSA-e2e0-0000-0001", "CVE-2099-0001", "HIGH", "npm", "e2e-waived", "1.1.0"),
		fakeupstream.VulnRecord(t, "GHSA-e2e0-0000-0002", "CVE-2099-0002", "CRITICAL", "npm", "e2e-waived", "1.1.0"))...)
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	token, sum := newToken(t)
	admin, adminSum := newToken(t)
	n := bootAt(t, func(base string) string {
		return fmt.Sprintf(waiversConfig, base, reg.URL, feed.URL, sum, adminSum, idp.URL)
	}, 60*time.Second)

	install := func() (string, error) {
		t.Helper()
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "project", "version": "1.0.0", "private": true})
		return npmRun(t, npm, dir, n.url+"/repository/npm", token, "install", "e2e-waived@1.0.0")
	}
	do := func(method, path, tok, body string, want int) string {
		t.Helper()
		code, answer, err := haDo(t, method, n.url+path, tok, body)
		if err != nil || code != want {
			t.Fatalf("%s %s = %d %s %v, want %d", method, path, code, answer, err, want)
		}
		return answer
	}
	waive := func(id, advisory, lasts string) {
		t.Helper()
		do(http.MethodPost, "/api/v1/approvals", admin, `{"id":"`+id+`","repository":"npm","package":"e2e-waived","advisory":"`+advisory+
			`","reason":"e2e: not called","expires_in":"`+lasts+`"}`, http.StatusCreated)
	}

	if out, err := install(); err == nil {
		t.Fatalf("npm installed the vulnerable version:\n%s", out)
	}
	do(http.MethodPost, "/api/v1/approvals", token, `{}`, http.StatusForbidden)
	waive("sec-1", "cve-2099-0001", "24h")
	if out, err := install(); err == nil {
		t.Errorf("npm installed a version with one of two vulnerabilities waived:\n%s", out)
	}
	n.requireRefusal(t, "npm:e2e-waived@1.0.0", "severe", "GHSA-e2e0-0000-0002")
	waive("sec-2", "GHSA-e2e0-0000-0002", "24h")
	if out, err := install(); err != nil {
		t.Errorf("npm install with both waived: %v\n%s", err, out)
	}

	const export = "/api/v1/vulnerabilities.vex?repo=npm"
	var doc struct {
		Statements []struct {
			Vulnerability struct{ Name string }
			Status        string
			Action        string `json:"action_statement"`
		}
	}
	openvex := do(http.MethodGet, export, admin, "", http.StatusOK)
	if err := json.Unmarshal([]byte(openvex), &doc); err != nil || len(doc.Statements) != 2 {
		t.Fatalf("VEX = %s, %v", openvex, err)
	}
	for i, st := range doc.Statements {
		if st.Status != "affected" || !strings.Contains(st.Action, fmt.Sprintf("(waiver sec-%d): e2e: not called", i+1)) {
			t.Errorf("stated %+v", st)
		}
	}
	t.Logf("OpenVEX: %s", openvex)
	t.Logf("CycloneDX: %s", do(http.MethodGet, export+"&format=cyclonedx", admin, "", http.StatusOK))

	// Its end takes a waiver back, whoever set it.
	do(http.MethodPost, "/api/v1/approvals/sec-2/revoke", admin, "", http.StatusOK)
	if out, err := install(); err == nil {
		t.Errorf("npm installed the version after a revocation:\n%s", out)
	}
	tarball := "/repository/npm/e2e-waived/-/e2e-waived-1.0.0.tgz"
	waive("sec-3", "CVE-2099-0002", "10s")
	do(http.MethodGet, tarball, token, "", http.StatusOK)
	time.Sleep(11 * time.Second)
	do(http.MethodGet, tarball, token, "", http.StatusForbidden)

	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "e2e-own", "version": "1.0.0"})
	if out, err := npmRun(t, npm, dir, n.url+"/repository/internal", token, "publish"); err != nil {
		t.Fatalf("npm publish: %v\n%s", err, out)
	}
	vex := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://acme.example/vex","author":"Acme","timestamp":"2026-01-02T00:00:00Z","version":1,
		"statements":[{"vulnerability":{"name":"CVE-2099-0003"},"products":[{"@id":"pkg:npm/e2e-own@1.0.0"}],"status":"not_affected","justification":"component_not_present"}]}`
	do(http.MethodPut, "/api/v1/hosted/internal/vex/e2e-own/1.0.0", token, vex, http.StatusCreated)
	do(http.MethodPut, "/api/v1/hosted/internal/vex/e2e-own/1.0.0", token, vex, http.StatusOK)
	if got := do(http.MethodGet, "/api/v1/packages/internal/e2e-own/1.0.0/vex", admin, "", http.StatusOK); !strings.Contains(got, `"vulnerability":"CVE-2099-0003"`) ||
		!strings.Contains(got, `"counts":false`) || !strings.Contains(got, `"created_by":"ci"`) {
		t.Errorf("documents = %s", got)
	}
}
