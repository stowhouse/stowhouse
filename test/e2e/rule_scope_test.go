//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// ruleScopeConfig is a node with a staging repository and a prod one whose
// policy says "refuse the promotion of a young acme-* package, and only warn
// when anything young is downloaded" (ADR 0113). The verbs are
// promoteConfig's: %[1]s is the sha256 of the one token.
const ruleScopeConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm-staging, format: npm, type: hosted}
  - {name: npm-prod, format: npm, type: hosted, policy: [young-warn, young-acme]}
policy:
  rules:
    - {name: young-warn, type: min-age, min_age: 7d, stages: [download], dry_run: true}
    - {name: young-acme, type: min-age, min_age: 7d, stages: [promote], packages: ["acme-*"]}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ci, sha256: %[1]s, repositories: ["*"], scopes: [read, write]}
`

// TestRuleScope publishes with npm to staging and prod, promotes, and
// installs from prod: the promotion rule refuses only the package it is for,
// and never a download; the warning is on record under its own name.
func TestRuleScope(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	token, sum := newToken(t)
	n := boot(t, fmt.Sprintf(ruleScopeConfig, sum), 60*time.Second)
	staging, prod := n.url+"/repository/npm-staging", n.url+"/repository/npm-prod"
	for _, name := range []string{"acme-e2e", "other-e2e"} {
		if out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.0.0"), staging, token, "publish"); err != nil {
			t.Fatalf("npm publish %s: %v\n%s", name, err, out)
		}
	}
	promote := func(name string) (int, map[string]any) {
		return promotePost(t, n.url, token, `{"from":"npm-staging","to":"npm-prod","package":"`+name+`","version":"1.0.0"}`)
	}
	if code, body := promote("acme-e2e"); code != http.StatusUnprocessableEntity || body["rule"] != "young-acme" || body["stage"] != "promote" {
		t.Errorf("promotion of acme-e2e = %d %v, want a refusal by young-acme", code, body)
	}
	if code, body := promote("other-e2e"); code != http.StatusCreated {
		t.Errorf("promotion of other-e2e = %d %v", code, body)
	}
	// A direct publish is not a promotion, and a download is neither.
	if out, err := npmRun(t, npm, npmHostedPackage(t, "acme-e2e", "1.0.0"), prod, token, "publish"); err != nil {
		t.Fatalf("npm publish acme-e2e to prod: %v\n%s", err, out)
	}
	for _, name := range []string{"acme-e2e", "other-e2e"} {
		if got := npmHostedInstall(t, npm, prod, token, name, "1.0.0"); got != "1.0.0" {
			t.Errorf("installed %s@%s", name, got)
		}
		got := evaluateOne(t, n, token, "npm-prod", "npm:"+name+"@1.0.0")
		if got.Outcome != "allowed" || len(got.DryRunFindings) != 1 || got.DryRunFindings[0] != "young-warn" {
			t.Errorf("evaluation of %s = %+v, want allowed with a warning by young-warn", name, got)
		}
	}
	log, err := os.ReadFile(n.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	warned := 0
	for l := range strings.Lines(string(log)) {
		if strings.Contains(l, `"dry_run_rules":["young-warn"]`) {
			warned++
		}
	}
	if warned == 0 || strings.Contains(string(log), `"dry_run_rules":["young-acme"`) {
		t.Errorf("%d warnings by young-warn in the audit log, want some and none by young-acme:\n%s", warned, log)
	}
}
