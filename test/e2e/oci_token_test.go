//go:build e2e

package e2e

import (
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// ociTokenConfig is a node with the registry token flow on (ADR 0144):
// challenge %[1]s, signed with the key in file %[2]q. "images" and "other"
// are closed hosted oci repositories and "pub" is open to anonymous reads.
// images.registry.test names "images", and every other subdomain of
// registry.test the repository of its first label. %[3]s is the sha256 of
// the token "e2e", which reads and writes everything, and %[4]s that of
// "team", which reads images/team/** alone; the doubled verbs are boot's.
const ociTokenConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: images, format: oci, type: hosted}
  - {name: other, format: oci, type: hosted}
  - {name: pub, format: oci, type: hosted, anonymous_read: true}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[3]s, repositories: ["*"], scopes: [read, write]}
    - {name: team, sha256: %[4]s, repositories: [images], scopes: [read], paths: ["team/**"]}
oci:
  token_auth: {key_file: %[2]q, challenge: %[1]s}
  hosts:
    - {host: images.registry.test, repository: images}
    - {host: "*.registry.test"}
`

// hostCrane is c for the hostnames that name a repository: crane reaches
// them through the node as its HTTP proxy, so that no name has to resolve,
// and holds token for each of hosts. An empty token holds no credentials.
func hostCrane(t *testing.T, c *craneEnv, nodeURL, token string, hosts ...string) func(args ...string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	auths := map[string]any{}
	for _, h := range hosts {
		if token != "" {
			auths[h] = map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte("e2e:" + token))}
		}
	}
	writeJSON(t, filepath.Join(dir, "config.json"), map[string]any{"auths": auths})
	return func(args ...string) (string, error) {
		cmd := exec.CommandContext(t.Context(), c.bin, append(args, "--insecure")...) //nolint:gosec // Test runs the pinned client.
		cmd.Env = append([]string{"HOME=" + t.TempDir(), "DOCKER_CONFIG=" + dir, "PATH=" + os.Getenv("PATH"), "HTTP_PROXY=" + nodeURL, "http_proxy=" + nodeURL}, testutil.LoaderEnv()...)
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
}

// TestOCITokenFlow drives the registry token flow and the hostnames that
// name a repository with crane, whose registry client (go-containerregistry)
// is the one ko, cosign, kaniko and the Kubernetes credential providers
// build on: a push, pulls, a cross-repository copy, tag and catalog
// listings, with a token, without one and with one that may not.
func TestOCITokenFlow(t *testing.T) {
	t.Parallel()
	crane := testutil.LookClient(t, "crane")
	for _, challenge := range []string{"bearer", "both"} {
		t.Run(challenge, func(t *testing.T) {
			t.Parallel()
			key := filepath.Join(t.TempDir(), "registry.key")
			if err := os.WriteFile(key, []byte(strings.Repeat("k", 48)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			token, digest := newToken(t)
			team, teamDigest := newToken(t)
			n := boot(t, fmt.Sprintf(ociTokenConfig, challenge, key, digest, teamDigest), 60*time.Second)
			c := newCraneEnv(t, crane, n.url, token)
			layer := layerTar(t)

			// A push and a pull by path, through the challenge.
			ref := c.ref("images", "team/app:1")
			if out, err := c.run(t, "append", "--oci-empty-base", "-f", layer, "-t", ref); err != nil {
				t.Fatalf("crane append %s: %v\n%s", ref, err, out)
			}
			want, err := c.run(t, "digest", ref)
			if err != nil || !strings.HasPrefix(want, "sha256:") {
				t.Fatalf("crane digest %s = %q, %v", ref, want, err)
			}
			if out, err := c.run(t, "pull", "--format=oci", ref, filepath.Join(t.TempDir(), "layout")); err != nil {
				t.Fatalf("crane pull: %v\n%s", err, out)
			}
			if out, err := c.run(t, "ls", c.ref("images", "team/app")); err != nil || out != "1" {
				t.Errorf("crane ls = %q, %v", out, err)
			}
			// A copy to another repository mounts the blobs, which needs
			// both scopes in one token.
			if out, err := c.run(t, "copy", ref, c.ref("other", "team/copy:1")); err != nil {
				t.Fatalf("crane copy: %v\n%s", err, out)
			}
			if out, err := c.run(t, "copy", ref, c.ref("pub", "lib/tool:1")); err != nil {
				t.Fatalf("crane copy to pub: %v\n%s", err, out)
			}
			if out, err := c.run(t, "digest", c.ref("other", "team/copy:1")); err != nil || out != want {
				t.Errorf("the copy's digest = %q, %v; want %s", out, err, want)
			}
			if out, err := c.run(t, "catalog", c.host); err != nil || out != "images/team/app\nother/team/copy\npub/lib/tool" {
				t.Errorf("crane catalog = %q, %v", out, err)
			}
			published := false
			for _, l := range n.audit(t) {
				published = published || l.Action == "hosted_publish" && l.Repo == "images" && l.Principal == "e2e"
			}
			if !published {
				t.Error("the audit log does not name the token the registry tokens were issued for")
			}

			// Without credentials: the open repository, and no other.
			anon := newCraneEnv(t, crane, n.url, "")
			writeJSON(t, filepath.Join(anon.config, "config.json"), map[string]any{"auths": map[string]any{}})
			if out, err := anon.run(t, "digest", anon.ref("pub", "lib/tool:1")); err != nil || out != want {
				t.Errorf("anonymous digest of the open repository = %q, %v", out, err)
			}
			if out, err := anon.run(t, "digest", ref); err == nil {
				t.Errorf("anonymous digest of a closed repository = %q", out)
			}
			if out, err := anon.run(t, "append", "--oci-empty-base", "-f", layer, "-t", anon.ref("pub", "lib/evil:1")); err == nil {
				t.Errorf("anonymous push to the open repository worked: %s", out)
			}
			// A token that reads images/team/** alone.
			limited := newCraneEnv(t, crane, n.url, team)
			if out, err := limited.run(t, "digest", ref); err != nil || out != want {
				t.Errorf("team's digest = %q, %v", out, err)
			}
			if out, err := limited.run(t, "digest", limited.ref("other", "team/copy:1")); err == nil {
				t.Errorf("team read another repository: %s", out)
			}
			if out, err := limited.run(t, "append", "--oci-empty-base", "-f", layer, "-t", limited.ref("images", "team/app:2")); err == nil {
				t.Errorf("team pushed: %s", out)
			}
			// A wrong password gets no token.
			bad := newCraneEnv(t, crane, n.url, "stw_"+"not_a_token_at_all")
			if out, err := bad.run(t, "digest", bad.ref("pub", "lib/tool:1")); err == nil {
				t.Errorf("a wrong password read the open repository as if it were none: %s", out)
			}

			// By hostname: the same images without the repository's name.
			const host = "images.registry.test"
			byHost := hostCrane(t, c, n.url, token, host, "other.registry.test")
			if out, err := byHost("digest", host+"/team/app:1"); err != nil || out != want {
				t.Fatalf("crane digest by hostname = %q, %v; want %s", out, err, want)
			}
			if out, err := byHost("append", "--oci-empty-base", "-f", layer, "-t", host+"/team/byhost:1"); err != nil {
				t.Fatalf("crane append by hostname: %v\n%s", err, out)
			}
			if out, err := byHost("copy", host+"/team/byhost:1", host+"/team/byhost-copy:1"); err != nil {
				t.Fatalf("crane copy within the hostname: %v\n%s", err, out)
			}
			if out, err := c.run(t, "digest", c.ref("images", "team/byhost-copy:1")); err != nil || !strings.HasPrefix(out, "sha256:") {
				t.Errorf("pushed by hostname, read by path = %q, %v", out, err)
			}
			if out, err := byHost("ls", host+"/team/app"); err != nil || out != "1" {
				t.Errorf("crane ls by hostname = %q, %v", out, err)
			}
			if out, err := byHost("catalog", host); err != nil || out != "team/app\nteam/byhost\nteam/byhost-copy" {
				t.Errorf("crane catalog by hostname = %q, %v", out, err)
			}
			if out, err := byHost("digest", "other.registry.test/team/copy:1"); err != nil || out != want {
				t.Errorf("crane digest by the wildcard's hostname = %q, %v", out, err)
			}
			if out, err := hostCrane(t, c, n.url, "", host)("digest", host+"/team/app:1"); err == nil {
				t.Errorf("anonymous digest by hostname of a closed repository = %q", out)
			}
			if out, err := hostCrane(t, c, n.url, "")("digest", "pub.registry.test/lib/tool:1"); err != nil || out != want {
				t.Errorf("anonymous digest by hostname of the open repository = %q, %v", out, err)
			}
		})
	}
}

// TestOCITokenFlowContainerd pushes and pulls a two-platform image with
// containerd's registry client (what docker with the containerd image
// store, BuildKit, nerdctl and the kubelet pull through) against a node
// that challenges for registry tokens: the repository is closed, so every
// request goes through the token endpoint.
func TestOCITokenFlowContainerd(t *testing.T) {
	t.Parallel()
	for _, challenge := range []string{"bearer", "both"} {
		t.Run(challenge, func(t *testing.T) {
			t.Parallel()
			key := filepath.Join(t.TempDir(), "registry.key")
			if err := os.WriteFile(key, []byte(strings.Repeat("k", 48)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			token, digest := newToken(t)
			team, teamDigest := newToken(t)
			n := boot(t, fmt.Sprintf(ociTokenConfig, challenge, key, digest, teamDigest), 60*time.Second)
			host := strings.TrimPrefix(n.url, "http://")
			c := containerdClient(t, token)
			img := writeTwoPlatformLayout(t, t.TempDir(), t.Name())
			ref := host + "/images/team/ctr:1.0"
			if err := c.push(t, img.layout, ref); err != nil {
				t.Fatalf("push: %v", err)
			}
			for _, r := range []string{ref, host + "/images/team/ctr@" + img.index} {
				dir := t.TempDir()
				got, err := c.pull(t, r, dir)
				if err != nil || got != img.index {
					t.Fatalf("pull %s = %q, %v; pushed %s", r, got, err, img.index)
				}
				for _, d := range img.blobs {
					if !exists(filepath.Join(dir, "blobs", "sha256", strings.TrimPrefix(d, "sha256:"))) {
						t.Errorf("pull %s lacks %s", r, d)
					}
				}
			}
			// A token that reads images/team/** alone pulls, and pushes
			// nothing and reads nothing else.
			limited := containerdClient(t, team)
			if got, err := limited.pull(t, ref, t.TempDir()); err != nil || got != img.index {
				t.Errorf("team's pull = %q, %v", got, err)
			}
			if err := limited.push(t, img.layout, host+"/images/team/other:1.0"); err == nil {
				t.Error("team pushed")
			}
			if err := c.push(t, img.layout, host+"/other/team/ctr:1.0"); err != nil {
				t.Fatalf("push to the other repository: %v", err)
			}
			if got, err := limited.pull(t, host+"/other/team/ctr:1.0", t.TempDir()); err == nil {
				t.Errorf("team pulled from another repository: %s", got)
			}
		})
	}
}
