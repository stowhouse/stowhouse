//go:build e2e

package e2e

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// workloadConfig is a node with hosted npm and PyPI repositories and no
// stored token at all: two fake issuers are trusted through
// auth.federation (ADR 0023). "release" admits GitHub-shaped tokens of
// acme/app on main to publish @acme/* to npmhosted and anything to
// pyhosted; "builder" admits the ci:builder Kubernetes service account
// to read both. %[1]s and %[2]s are the issuers; the doubled verbs are
// boot's.
const workloadConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npmhosted, format: npm, type: hosted}
  - {name: pyhosted, format: pypi, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  federation:
    - name: release
      issuer: %[1]q
      audience: stowhouse
      claims: {repository: acme/app, ref: refs/heads/main}
      repositories: [npmhosted, pyhosted]
      scopes: [read, write]
      paths: ["@acme/*", "stw-workload-*"]
    - name: builder
      issuer: %[2]q
      audience: stowhouse
      claims: {sub: "system:serviceaccount:ci:builder"}
      repositories: [npmhosted, pyhosted]
`

// TestWorkloadIdentity publishes with npm and uv using only a GitHub
// Actions-shaped OIDC token (RS256, from the issuer's JWKS), installs with
// a Kubernetes-shaped one (ES256), and checks the refusals: another
// branch, a package outside the rule's paths, and a pod's token writing.
func TestWorkloadIdentity(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	gh := testutil.NewOIDCProvider(t, "unused", false)
	k8s := testutil.NewOIDCProvider(t, "unused", false)
	k8s.RotateKey(testutil.AlgES256)
	n := boot(t, fmt.Sprintf(workloadConfig, gh.URL, k8s.URL), 60*time.Second)
	registry := n.url + "/repository/npmhosted"
	release := gh.MintWorkloadToken("stowhouse", testutil.GitHubClaims("acme/app", "refs/heads/main"))
	feature := gh.MintWorkloadToken("stowhouse", testutil.GitHubClaims("acme/app", "refs/heads/feature"))
	pod := k8s.MintWorkloadToken("stowhouse", testutil.KubernetesClaims("ci", "builder"))
	const name = "@acme/workload"

	if out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.0.0"), registry, release, "publish"); err != nil {
		t.Fatalf("npm publish with a GitHub token: %v\n%s", err, out)
	}
	if got := npmHostedInstall(t, npm, registry, pod, name, "^1.0.0"); got != "1.0.0" {
		t.Errorf("installed %s with a Kubernetes token, want 1.0.0", got)
	}
	for _, tc := range []struct{ what, pkg, token string }{
		{"a feature branch", name, feature},
		{"a package outside the rule's paths", "@other/workload", release},
		{"a Kubernetes token", name, pod},
	} {
		out, err := npmRun(t, npm, npmHostedPackage(t, tc.pkg, "1.1.0"), registry, tc.token, "publish")
		if err == nil || !strings.Contains(out, "403") {
			t.Errorf("npm publish of %s with %s: err %v, want a 403 failure\n%s", tc.pkg, tc.what, err, out)
		}
	}

	t.Run("uv publish", func(t *testing.T) {
		uv := testutil.LookClient(t, "uv")
		lib := writeProject(t, "stw-workload-lib", "0.1.0")
		if out, err := uvRun(t, uv, lib, "build", "--no-cache"); err != nil {
			t.Fatalf("uv build: %v\n%s", err, out)
		}
		var dists []string
		for _, pat := range []string{"*.whl", "*.tar.gz"} {
			got, err := filepath.Glob(filepath.Join(lib, "dist", pat))
			if err != nil || len(got) != 1 {
				t.Fatalf("dist %s: %v %v", pat, got, err)
			}
			dists = append(dists, got...)
		}
		out, err := uvRun(t, uv, lib, append([]string{"publish", "--publish-url", n.url + "/repository/pyhosted/legacy/",
			"--no-cache", "--token", release}, dists...)...)
		if err != nil {
			t.Fatalf("uv publish with a GitHub token: %v\n%s", err, out)
		}
		code, body, err := tokenGet(t, n.url+"/repository/pyhosted/simple/stw-workload-lib/", pod)
		if err != nil || code != 200 || !strings.Contains(body, "stw_workload_lib-0.1.0") {
			t.Errorf("simple page with a Kubernetes token: %d %v\n%.300s", code, err, body)
		}
	})

	principal := "oidc:release:repo:acme/app:ref:refs/heads/main"
	var published int
	for _, l := range n.audit(t) {
		if l.Action == "hosted_publish" && l.Principal == principal {
			published++
		}
	}
	if published < 1 {
		t.Errorf("no hosted_publish audited for %s", principal)
	}
}
