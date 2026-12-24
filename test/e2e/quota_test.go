//go:build e2e

package e2e

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// quotaConfig is a node with three hosted npm repositories: "tiny", whose
// quota no package fits, "roomy", and "scoped", whose scope @small has a
// limit no package fits and whose other scopes have none. %[1]s is the publisher's sha256;
// the doubled verbs are boot's.
const quotaConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: tiny, format: npm, type: hosted, quota: {max_bytes: 64}}
  - {name: roomy, format: npm, type: hosted, quota: {max_bytes: 10485760}}
  - {name: scoped, format: npm, type: hosted, quota: {namespaces: {"@small": 64}}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[1]s, repositories: [tiny, roomy, scoped], scopes: [read, write]}
`

// TestQuotaNPM publishes with a real npm client to a repository whose quota
// the package does not fit: npm reports the 403 and stowhouse's message
// naming quota.max_bytes, and nothing is published; the same package
// publishes to a repository with room (ADR 0044).
func TestQuotaNPM(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	tok, digest := newToken(t)
	n := boot(t, fmt.Sprintf(quotaConfig, digest), 60*time.Second)
	const name = "@e2e/quota"
	pkg := npmHostedPackage(t, name, "1.0.0")

	out, err := npmRun(t, npm, pkg, n.url+"/repository/tiny", tok, "publish")
	if err == nil {
		t.Fatalf("npm publish to a full repository succeeded:\n%s", out)
	}
	if !strings.Contains(out, "403") || !strings.Contains(out, "is over its storage quota (quota.max_bytes)") {
		t.Errorf("npm's refusal does not carry the quota message:\n%s", out)
	}
	if out, err := npmRun(t, npm, pkg, n.url+"/repository/roomy", tok, "publish"); err != nil {
		t.Fatalf("npm publish with room: %v\n%s", err, out)
	}
	if doc := npmHostedPackument(t, n.url+"/repository/roomy", tok, name); doc["name"] != name {
		t.Errorf("packument after publish = %v", doc)
	}
	refused := 0
	for _, l := range n.audit(t) {
		if l.Action == "hosted_refuse" && l.Repo == "tiny" && strings.Contains(l.Reason, "quota.max_bytes") {
			refused++
		}
	}
	if refused != 1 {
		t.Errorf("audit: %d quota refusals in tiny, want 1", refused)
	}
}

// TestQuotaNamespaceNPM publishes with a real npm client into a scope whose
// limit (quota.namespaces) the package does not fit: npm reports the 403
// and the message naming the namespace, and nothing is published; a package
// of another scope of the same repository publishes (ADR 0044, amendment of
// namespace quotas).
func TestQuotaNamespaceNPM(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	tok, digest := newToken(t)
	n := boot(t, fmt.Sprintf(quotaConfig, digest), 60*time.Second)

	out, err := npmRun(t, npm, npmHostedPackage(t, "@small/lib", "1.0.0"), n.url+"/repository/scoped", tok, "publish")
	if err == nil {
		t.Fatalf("npm publish into a full namespace succeeded:\n%s", out)
	}
	if !strings.Contains(out, "403") || !strings.Contains(out, "namespace @small") || !strings.Contains(out, "(quota.namespaces)") {
		t.Errorf("npm's refusal does not name the namespace limit:\n%s", out)
	}
	if out, err := npmRun(t, npm, npmHostedPackage(t, "@other/lib", "1.0.0"), n.url+"/repository/scoped", tok, "publish"); err != nil {
		t.Fatalf("npm publish into a scope without a limit: %v\n%s", err, out)
	}
	if doc := npmHostedPackument(t, n.url+"/repository/scoped", tok, "@other/lib"); doc["name"] != "@other/lib" {
		t.Errorf("packument after publish = %v", doc)
	}
}
