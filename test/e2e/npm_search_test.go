//go:build e2e

package e2e

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// npmSearchConfig is a node with one hosted npm repository, a group over
// it, and three tokens: "publisher" may write the repository, "reader"
// may read the repository and the group, and "scoped" may read only
// @e2e/* packages of them. %[1]s..%[3]s are their sha256s; the doubled
// verbs are boot's.
const npmSearchConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npmhosted, format: npm, type: hosted}
  - {name: npmall, format: npm, type: group, group: {members: [npmhosted]}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[1]s, repositories: [npmhosted], scopes: [read, write]}
    - {name: reader, sha256: %[2]s, repositories: [npmhosted, npmall], scopes: [read]}
    - {name: scoped, sha256: %[3]s, repositories: [npmhosted, npmall], scopes: [read], paths: ["@e2e/*"]}
`

// TestHostedNPMSearch publishes packages with npm publish and finds them
// with npm search, through the hosted repository and through a group, as
// each token may see them.
func TestHostedNPMSearch(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	pubTok, pubDigest := newToken(t)
	readTok, readDigest := newToken(t)
	scopedTok, scopedDigest := newToken(t)
	n := boot(t, fmt.Sprintf(npmSearchConfig, pubDigest, readDigest, scopedDigest), 60*time.Second)
	hosted := n.url + "/repository/npmhosted"

	for _, name := range []string{"@e2e/searchable", "searchable-tools"} {
		if out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.0.0"), hosted, pubTok, "publish"); err != nil {
			t.Fatalf("npm publish %s: %v\n%s", name, err, out)
		}
	}
	for _, tc := range []struct {
		registry, token string
		want, not       []string
	}{
		{hosted, readTok, []string{`"name":"@e2e/searchable"`, `"name":"searchable-tools"`}, nil},
		{n.url + "/repository/npmall", readTok, []string{`"name":"@e2e/searchable"`, `"name":"searchable-tools"`}, nil},
		{hosted, scopedTok, []string{`"name":"@e2e/searchable"`}, []string{`"name":"searchable-tools"`}},
		{n.url + "/repository/npmall", scopedTok, []string{`"name":"@e2e/searchable"`}, []string{`"name":"searchable-tools"`}},
	} {
		out, err := npmRun(t, npm, t.TempDir(), tc.registry, tc.token, "search", "--json", "searchable")
		if err != nil {
			t.Fatalf("npm search at %s: %v\n%s", tc.registry, err, out)
		}
		for _, w := range tc.want {
			if !strings.Contains(out, w) {
				t.Errorf("npm search at %s lacks %s:\n%s", tc.registry, w, out)
			}
		}
		for _, w := range tc.not {
			if strings.Contains(out, w) {
				t.Errorf("npm search at %s shows %s to a token that may not read it:\n%s", tc.registry, w, out)
			}
		}
	}
	// The human-readable form shows the description npm published.
	out, err := npmRun(t, npm, t.TempDir(), hosted, readTok, "search", "searchable-tools")
	if err != nil || !strings.Contains(out, "stowhouse hosted e2e") {
		t.Errorf("npm search table: %v\n%s", err, out)
	}
}
