//go:build e2e

package e2e

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// exitConfigTemplate is the M3 exit test's node: hosted npm and oci
// repositories, an npm group over the hosted one, the admin API (the web
// UI, signed in through a fake provider nobody uses here) and no stored
// token at all. Three federation rules trust two fake issuers: "github"
// (GitHub-shaped, RS256) lets acme/app on main publish @acme/* and push
// acme/*; "k8s" (Kubernetes-shaped, ES256) lets the ci:builder service
// account read; "ops" makes the ops:admin service account an admin of the
// admin API, so even the runtime rules are written with a workload token.
// Formatted once by the test (%[1]q base URL ... %[5]q UI provider) and
// again by uiNodes (the doubled verbs).
const exitConfigTemplate = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm-internal, format: npm, type: hosted}
  - {name: npm-all, format: npm, type: group, group: {members: [npm-internal]}}
  - {name: oci-internal, format: oci, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  federation:
    - name: github
      issuer: %[2]q
      audience: stowhouse
      claims: {repository: acme/app, ref: refs/heads/main}
      repositories: [npm-internal, oci-internal]
      scopes: [read, write]
      paths: ["@acme/*", "acme/*"]
    - name: k8s
      issuer: %[3]q
      audience: stowhouse
      claims: {sub: "system:serviceaccount:ci:builder"}
      repositories: [npm-internal, npm-all, oci-internal]
    - name: ops
      issuer: %[3]q
      audience: stowhouse
      claims: {sub: "system:serviceaccount:ops:admin"}
      repositories: ["*"]
      scopes: [read, admin]
ui:
  enabled: true
  oidc:
    issuer: %[4]q
    client_id: %[5]s
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
runtime_repositories:
  enabled: true
  poll_interval: 1s
  # The fake issuers listen on loopback, which the SSRF guard refuses for
  # runtime federation rules by default; production leaves this false.
  allow_private_upstreams: true
`

// TestM3ExitWorkloadIdentity is the workload identity part of the M3 exit
// test (PLAN section 4): two replicas on one metadata store (one Postgres
// schema in CI, one in-memory store locally) and no stored token. npm
// publishes with a GitHub-shaped OIDC token on one replica and installs
// through a group with a Kubernetes-shaped one on the other; another
// branch, an expired token, a wrong audience, an HS256 forgery and the
// pod's token writing are all refused; a runtime federation rule written
// through the admin API on one replica admits its workload on the other
// within the poll interval, and its deletion takes effect as fast. The oci
// part pushes and pulls an image the same way once oci push exists.
func TestM3ExitWorkloadIdentity(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	gh := testutil.NewOIDCProvider(t, "unused", false)
	k8s := testutil.NewOIDCProvider(t, "unused", false)
	k8s.RotateKey(testutil.AlgES256)
	a, b := uiNodes(t, func(baseURL string) string {
		return fmt.Sprintf(exitConfigTemplate, baseURL, gh.URL, k8s.URL, idp.URL, idp.ClientID)
	})
	replicas := []*node{a, b}

	release := gh.MintWorkloadToken("stowhouse", testutil.GitHubClaims("acme/app", "refs/heads/main"))
	pod := k8s.MintWorkloadToken("stowhouse", testutil.KubernetesClaims("ci", "builder"))
	ops := k8s.MintWorkloadToken("stowhouse", testutil.KubernetesClaims("ops", "admin"))
	const name = "@acme/lib"
	packument := "/repository/npm-internal/" + url.PathEscape(name)

	t.Run("publish and install with OIDC only", func(t *testing.T) {
		if out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.0.0"), a.url+"/repository/npm-internal", release, "publish"); err != nil {
			t.Fatalf("npm publish on replica A with a GitHub token: %v\n%s", err, out)
		}
		if got := npmHostedInstall(t, npm, b.url+"/repository/npm-all", pod, name, "^1.0.0"); got != "1.0.0" {
			t.Errorf("installed %s through the group on replica B with a Kubernetes token, want 1.0.0", got)
		}
		principal := "oidc:github:repo:acme/app:ref:refs/heads/main"
		var published bool
		for _, l := range a.audit(t) {
			published = published || l.Action == "hosted_publish" && l.Principal == principal
		}
		if !published {
			t.Errorf("no hosted_publish audited for %s", principal)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		feature := gh.MintWorkloadToken("stowhouse", testutil.GitHubClaims("acme/app", "refs/heads/feature"))
		out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.1.0"), a.url+"/repository/npm-internal", feature, "publish")
		if err == nil || !strings.Contains(out, "403") {
			t.Errorf("npm publish from a feature branch: err %v, want a 403 failure\n%s", err, out)
		}
		if logs := a.logs.String(); !strings.Contains(logs, "matches no rule's claims") || !strings.Contains(logs, "github") {
			t.Errorf("the refusal is not logged with the rule:\n%s", logs)
		}
		out, err = npmRun(t, npm, npmHostedPackage(t, name, "1.2.0"), a.url+"/repository/npm-internal", pod, "publish")
		if err == nil || !strings.Contains(out, "403") {
			t.Errorf("npm publish with the Kubernetes token: err %v, want a 403 failure\n%s", err, out)
		}
		expired := gh.MintWorkloadToken("stowhouse", withClaims(testutil.GitHubClaims("acme/app", "refs/heads/main"), map[string]any{
			"iat": time.Now().Add(-time.Hour).Unix(), "nbf": time.Now().Add(-time.Hour).Unix(), "exp": time.Now().Add(-30 * time.Minute).Unix(),
		}))
		for _, tc := range []struct{ what, token string }{
			{"an expired token", expired},
			{"a wrong audience", gh.MintWorkloadToken("https://github.com/acme", testutil.GitHubClaims("acme/app", "refs/heads/main"))},
			{"an HS256 forgery keyed with the issuer's public key", forgeHS256(t, gh)},
		} {
			for _, n := range replicas {
				if code, body, err := tokenGet(t, n.url+packument, tc.token); err != nil || code != http.StatusUnauthorized {
					t.Errorf("%s on %s: %d %v, want 401\n%.200s", tc.what, n.url, code, err, body)
				}
			}
		}
	})

	t.Run("runtime federation rule across replicas", func(t *testing.T) {
		deployer := gh.MintWorkloadToken("stowhouse", testutil.GitHubClaims("acme/deploy", "refs/heads/main"))
		// Verified, but no rule's claims match: authenticated with no
		// grants.
		waitStatus(t, replicas, packument, deployer, http.StatusForbidden, "no rule for acme/deploy")
		rule := `{"name": "deploy", "issuer": ` + jsonString(gh.URL) + `, "audience": "stowhouse",
			"claims": {"repository": "acme/deploy"}, "repositories": ["npm-internal"]}`
		code, body := bearer(t, http.MethodPost, a.url+"/api/v1/federation", ops, rule)
		if code != http.StatusCreated {
			t.Fatalf("create a runtime federation rule with the ops workload token: %d %s", code, body)
		}
		var created struct {
			Version int64 `json:"version"`
		}
		if err := json.Unmarshal([]byte(body), &created); err != nil || created.Version == 0 {
			t.Fatalf("created %s: %v", body, err)
		}
		if code, body := bearer(t, http.MethodPost, a.url+"/api/v1/federation", pod, rule); code != http.StatusForbidden {
			t.Errorf("create with a token without the admin scope: %d %s, want 403", code, body)
		}
		waitStatus(t, replicas, packument, deployer, http.StatusOK, "the runtime rule")
		if code, body := bearer(t, http.MethodGet, b.url+"/api/v1/export/federation", ops, ""); code != http.StatusOK || !strings.Contains(body, "name: deploy") {
			t.Errorf("export on replica B: %d %s", code, body)
		}

		del, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, a.url+"/api/v1/federation/deploy", nil)
		if err != nil {
			t.Fatal(err)
		}
		del.Header.Set("Authorization", "Bearer "+ops)
		del.Header.Set("If-Match", fmt.Sprintf("%q", fmt.Sprint(created.Version)))
		resp, err := http.DefaultClient.Do(del)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("delete the runtime rule: %d", resp.StatusCode)
		}
		waitStatus(t, replicas, packument, deployer, http.StatusForbidden, "the runtime rule deleted")
	})

	t.Run("oci push and pull with OIDC only", func(t *testing.T) {
		requireOCIPush(t, a, release)
		crane := testutil.LookClient(t, "crane")
		image := strings.TrimPrefix(a.url, "http://") + "/oci-internal/acme/app:1.0"
		if out, err := craneRun(t, crane, a, release, "append", "--insecure", "-f", layerTar(t), "-t", image); err != nil {
			t.Fatalf("crane append (push) on replica A with a GitHub token: %v\n%s", err, out)
		}
		digest, err := craneRun(t, crane, a, release, "digest", "--insecure", image)
		if err != nil {
			t.Fatalf("crane digest: %v\n%s", err, digest)
		}
		byDigest := strings.TrimPrefix(b.url, "http://") + "/oci-internal/acme/app@" + strings.TrimSpace(digest)
		if out, err := craneRun(t, crane, b, pod, "pull", "--insecure", byDigest, filepath.Join(t.TempDir(), "image.tar")); err != nil {
			t.Errorf("crane pull by digest on replica B with a Kubernetes token: %v\n%s", err, out)
		}
		other := strings.TrimPrefix(a.url, "http://") + "/oci-internal/acme/app:pod"
		if out, err := craneRun(t, crane, a, pod, "append", "--insecure", "-f", layerTar(t), "-t", other); err == nil {
			t.Errorf("crane push with the Kubernetes token succeeded, want 403\n%s", out)
		}
	})
}

// withClaims returns c with extra on top.
func withClaims(c, extra map[string]any) map[string]any {
	for k, v := range extra {
		c[k] = v
	}
	return c
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// forgeHS256 returns a GitHub-shaped token for p's issuer signed with
// HS256 keyed with p's public key in PEM: the algorithm-confusion attack a
// verifier that lets the token pick its algorithm falls for.
func forgeHS256(t *testing.T, p *testutil.OIDCProvider) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(p.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	now := time.Now()
	claims := withClaims(testutil.GitHubClaims("acme/app", "refs/heads/main"), map[string]any{
		"iss": p.URL, "aud": "stowhouse", "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})
	seg := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	input := seg(map[string]any{"alg": "HS256", "typ": "JWT"}) + "." + seg(claims)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// requireOCIPush skips the test while stowhouse oci repositories cannot
// be pushed to: the oci format on main serves pulls only until the push
// slice lands, and then this part of the exit test runs.
func requireOCIPush(t *testing.T, n *node, token string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, n.url+"/v2/oci-internal/acme/app/blobs/uploads/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("oidc", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusMethodNotAllowed {
		t.Skip("oci push is not supported on this build yet (the M3 oci push slice adds it); the oci part of the M3 exit test runs once it lands")
	}
}

// craneRun runs crane against n with user "oidc" and token as the
// password, in a private DOCKER_CONFIG.
func craneRun(t *testing.T, crane string, n *node, token string, args ...string) (string, error) {
	t.Helper()
	cfgDir := t.TempDir()
	host := strings.TrimPrefix(n.url, "http://")
	auths := map[string]any{"auths": map[string]any{host: map[string]string{
		"auth": base64.StdEncoding.EncodeToString([]byte("oidc:" + token)),
	}}}
	b, err := json.Marshal(auths)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), crane, args...) //nolint:gosec // Test runs the crane found on PATH.
	cmd.Env = append(testutil.LoaderEnv(), "PATH="+os.Getenv("PATH"), "HOME="+cfgDir, "DOCKER_CONFIG="+cfgDir)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// layerTar writes a one-file tar archive for crane append.
func layerTar(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("stowhouse m3 exit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "layer.tar")
	if out, err := exec.CommandContext(t.Context(), "tar", "-cf", p, "-C", dir, "hello.txt").CombinedOutput(); err != nil {
		t.Fatalf("tar: %v\n%s", err, out)
	}
	return p
}

// githubRepository is the repository whose workflow tokens the online
// variant trusts.
const githubRepository = "stowhouse/stowhouse"

// onlineWorkloadConfig is a node with one hosted npm repository whose only
// credential is the real GitHub Actions ID token of githubRepository's
// workflow. %[1]q is the repository ("owner/name"); the doubled verbs are
// boot's.
const onlineWorkloadConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm-internal, format: npm, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  federation:
    - name: github
      issuer: https://token.actions.githubusercontent.com
      audience: stowhouse-e2e
      claims: {repository: %[1]q}
      repositories: [npm-internal]
      scopes: [read, write]
`

// TestM3ExitOnlineGitHubOIDC is the online variant of the workload
// identity exit test (e2e-online.yml, with permissions: id-token: write):
// npm publishes and installs with the job's real GitHub Actions ID token,
// which stowhouse verifies against token.actions.githubusercontent.com's
// published keys. In GitHub Actions without an ID token (the permission
// missing) it fails rather than skips, so the weekly job cannot silently
// stop testing it.
func TestM3ExitOnlineGitHubOIDC(t *testing.T) {
	if os.Getenv(onlineEnv) != "1" {
		t.Skipf("%s is not 1", onlineEnv)
	}
	reqURL, reqTok := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if reqURL == "" || reqTok == "" {
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			t.Fatal("no GitHub Actions ID token: the job needs permissions: id-token: write")
		}
		t.Skip("not in GitHub Actions: no ID token to test with")
	}
	if repo := os.Getenv("GITHUB_REPOSITORY"); repo != githubRepository {
		t.Skipf("running in %s, not %s, whose tokens the rule trusts", repo, githubRepository)
	}
	npm := testutil.LookClient(t, "npm")
	n := boot(t, fmt.Sprintf(onlineWorkloadConfig, githubRepository), 60*time.Second)
	registry := n.url + "/repository/npm-internal"
	name := "@stw-e2e/online-" + randHex(4)
	// Minted immediately before each step: the token lives minutes.
	if out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.0.0"), registry, githubIDToken(t, reqURL, reqTok), "publish"); err != nil {
		t.Fatalf("npm publish with the job's GitHub ID token: %v\n%s", err, out)
	}
	if got := npmHostedInstall(t, npm, registry, githubIDToken(t, reqURL, reqTok), name, "^1.0.0"); got != "1.0.0" {
		t.Errorf("installed %s with the job's GitHub ID token, want 1.0.0", got)
	}
}

// githubIDToken asks the Actions runtime for an ID token with audience
// stowhouse-e2e. Neither the request token nor the ID token is logged.
func githubIDToken(t *testing.T, reqURL, reqTok string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, reqURL+"&audience=stowhouse-e2e", nil) //nolint:gosec // The Actions runtime's own URL.
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "bearer "+reqTok)
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // The Actions runtime's own URL.
	if err != nil {
		t.Fatal("request an ID token: the Actions runtime is unreachable")
	}
	defer resp.Body.Close()
	var out struct {
		Value string `json:"value"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&out) != nil || out.Value == "" {
		t.Fatalf("request an ID token: status %d, or no token in the answer", resp.StatusCode)
	}
	return out.Value
}
