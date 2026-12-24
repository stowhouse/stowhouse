//go:build e2e

package e2e

import (
	"encoding/base64"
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
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// ociProxyConfig is a node with two oci proxies of one upstream registry
// (%[1]q, with %[2]s its extra upstream settings): "images" with no rules
// and a one-second metadata_ttl, so a test can make its cached tags stale,
// and "aged" with an enforcing 7-day min-age. %[3]s is the token "e2e"'s
// sha256; the doubled verbs are boot's.
const ociProxyConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: images
    format: oci
    type: proxy
    upstream: {url: %[1]q, timeout: 300s, metadata_ttl: 1s%[2]s}
  - name: aged
    format: oci
    type: proxy
    upstream: {url: %[1]q, timeout: 300s%[2]s}
    policy: [min-age]
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 7d}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[3]s, repositories: ["*"], scopes: [read]}
`

// craneEnv runs crane against one node, with a private DOCKER_CONFIG
// holding the node's credentials (user "e2e", a stowhouse token as the
// password), as `crane auth login` would write it.
type craneEnv struct {
	bin, host, config string
}

func newCraneEnv(t *testing.T, bin, nodeURL, token string) *craneEnv {
	t.Helper()
	u, err := url.Parse(nodeURL)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "config.json"), map[string]any{
		"auths": map[string]any{u.Host: map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte("e2e:" + token))}},
	})
	return &craneEnv{bin: bin, host: u.Host, config: dir}
}

// run runs crane with args, talking plain http to the node (--insecure).
func (c *craneEnv) run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), c.bin, append(args, "--insecure")...) //nolint:gosec // Test runs the pinned client.
	cmd.Env = append([]string{"HOME=" + t.TempDir(), "DOCKER_CONFIG=" + c.config, "PATH=" + os.Getenv("PATH")}, testutil.LoaderEnv()...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// ref is the reference of image under repository repo on the node.
func (c *craneEnv) ref(repo, image string) string { return c.host + "/" + repo + "/" + image }

// TestOCIProxyOffline pulls a multi-platform image with crane through an
// oci proxy of a fake registry that, like Docker Hub and ghcr.io, answers
// every anonymous request with a bearer challenge. It checks the pulled
// content against the upstream's digests, the tag listing, stale serving
// once the registry is down, and a min-age refusal of a digest stowhouse
// has only just seen.
func TestOCIProxyOffline(t *testing.T) {
	t.Parallel()
	crane := testutil.LookClient(t, "crane")
	reg := fakeupstream.NewOCI(t)
	img := reg.AddImage(t, "acme/app", "1.0", "linux/amd64", "linux/arm64")
	reg.AddImage(t, "acme/app", "latest", "linux/amd64")
	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(ociProxyConfig, reg.URL, "", digest), 60*time.Second)
	c := newCraneEnv(t, crane, n.url, token)

	if out, err := c.run(t, "digest", c.ref("images", "acme/app:1.0")); err != nil || out != img.Index {
		t.Fatalf("crane digest = %q, %v; want %s", out, err, img.Index)
	}
	layout := filepath.Join(t.TempDir(), "layout")
	if out, err := c.run(t, "pull", "--format=oci", c.ref("images", "acme/app:1.0"), layout); err != nil {
		t.Fatalf("crane pull (every platform): %v\n%s", err, out)
	}
	for _, d := range append(append([]string{img.Index}, img.Manifests...), img.Blobs...) {
		if !exists(filepath.Join(layout, "blobs", "sha256", strings.TrimPrefix(d, "sha256:"))) {
			t.Errorf("pulled layout lacks %s", d)
		}
	}
	tarball := filepath.Join(t.TempDir(), "arm64.tar")
	if out, err := c.run(t, "pull", "--platform=linux/arm64", c.ref("images", "acme/app:1.0"), tarball); err != nil || !exists(tarball) {
		t.Fatalf("crane pull --platform linux/arm64: %v\n%s", err, out)
	}
	if out, err := c.run(t, "ls", c.ref("images", "acme/app")); err != nil || out != "1.0\nlatest" {
		t.Errorf("crane ls = %q, %v", out, err)
	}
	if !n.served(t, "oci:acme/app@"+img.Index) {
		t.Error("no serve audit event for the index")
	}

	// The registry goes down and the tag's metadata_ttl passes: the cached
	// tag is served stale and every blob from the cache.
	reg.Down(http.StatusServiceUnavailable, "")
	time.Sleep(1500 * time.Millisecond)
	layout = filepath.Join(t.TempDir(), "stale")
	if out, err := c.run(t, "pull", "--format=oci", c.ref("images", "acme/app:1.0"), layout); err != nil {
		t.Fatalf("crane pull with the registry down: %v\n%s", err, out)
	}
	if out, err := c.run(t, "digest", c.ref("images", "acme/app:2.0")); err == nil {
		t.Errorf("a tag never cached was served with the registry down: %s", out)
	}
	reg.Down(0, "")

	// A digest stowhouse saw for the first time just now is under the
	// minimum age, whatever the image's own "created" says (1985).
	out, err := c.run(t, "pull", "--format=oci", c.ref("aged", "acme/app:1.0"), filepath.Join(t.TempDir(), "aged"))
	if err == nil {
		t.Fatalf("crane pull of a just-seen image through the min-age repository succeeded:\n%s", out)
	}
	if !strings.Contains(out, "min-age") {
		t.Errorf("crane output does not carry the refusal's rule:\n%s", out)
	}
	n.requireRefusal(t, "oci:acme/app@"+img.Index, "min-age", "under the minimum age")
}

// TestOCIProxyOnline pulls real images through oci proxies of Docker Hub
// (an official image by its short name, with the realm on auth.docker.io
// and blobs redirected to Cloudflare) and of ghcr.io.
func TestOCIProxyOnline(t *testing.T) {
	if os.Getenv(onlineEnv) != "1" {
		t.Skipf("%s is not 1", onlineEnv)
	}
	crane := testutil.LookClient(t, "crane")
	token, digest := newToken(t)
	for _, tc := range []struct {
		name, url, extra, image string
	}{
		{"dockerhub", "https://registry-1.docker.io",
			", token_realm_hosts: [auth.docker.io]", "alpine:3.20"},
		{"ghcr", "https://ghcr.io", ", artifact_hosts: [pkg-containers.githubusercontent.com]", "oras-project/oras:v1.2.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := boot(t, fmt.Sprintf(ociProxyConfig, tc.url, tc.extra, digest), 60*time.Second)
			c := newCraneEnv(t, crane, n.url, token)
			tarball := filepath.Join(t.TempDir(), "image.tar")
			if out, err := c.run(t, "pull", "--platform=linux/amd64", c.ref("images", tc.image), tarball); err != nil || !exists(tarball) {
				t.Fatalf("crane pull %s: %v\n%s", tc.image, err, out)
			}
			if out, err := c.run(t, "digest", c.ref("images", tc.image)); err != nil || !strings.HasPrefix(out, "sha256:") {
				t.Errorf("crane digest = %q, %v", out, err)
			}
		})
	}
}
