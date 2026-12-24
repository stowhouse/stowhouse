//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// ociClientsOriginConfig is the node the clients push to: a hosted oci
// repository "images" and a group "all" whose only (and writable) member
// it is, readable anonymously so that the mirror node can proxy it. "e2e"
// (%[1]s, its sha256) may read, write and delete. The doubled verbs are
// boot's.
const ociClientsOriginConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: images, format: oci, type: hosted}
  - {name: all, format: oci, type: group, group: {members: [images], writable_member: images}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  anonymous_read: true
  tokens:
    - {name: e2e, sha256: %[1]s, repositories: ["*"], scopes: [read, write, delete]}
`

// ociClientsMirrorConfig is a node with one oci proxy, "mirror", of the
// origin node (%[1]q). "e2e" (%[2]s) may read it.
const ociClientsMirrorConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: mirror, format: oci, type: proxy, upstream: {url: %[1]q, timeout: 300s}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[2]s, repositories: ["*"], scopes: [read]}
`

// ociClient is one registry client under test: push copies the two-platform
// image in an OCI layout to ref, and pull copies ref, every platform, into
// an OCI layout at dir and returns the digest the client resolved ref to.
type ociClient struct {
	push func(t *testing.T, layout, ref string) error
	pull func(t *testing.T, ref, dir string) (string, error)
}

// TestOCIContainerdClient drives containerd's resolver, fetcher and pusher
// (what docker, BuildKit, nerdctl and the kubelet pull through) as a
// library, built from test/containerd, a module of its own, so that
// containerd's dependencies stay out of go.mod (ADR 0006, ADR 0005 as
// amended for OCI-C3).
func TestOCIContainerdClient(t *testing.T) {
	t.Parallel()
	token, digest := newToken(t)
	runOCIClient(t, digest, containerdClient(t, token))
}

// containerdClient builds the containerd client, which logs in with token.
func containerdClient(t *testing.T, token string) ociClient {
	t.Helper()
	goBin := testutil.LookClient(t, "go")
	bin := filepath.Join(t.TempDir(), "containerd-client")
	build := exec.CommandContext(t.Context(), goBin, "build", "-mod=readonly", "-o", bin, ".") //nolint:gosec // Test builds the pinned client.
	build.Dir = filepath.Join(fakeupstream.RepoRoot(t), "test", "containerd")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the containerd client: %v\n%s", err, out)
	}
	// run returns the client's stdout; its stderr (containerd's log) goes
	// into the error.
	run := func(t *testing.T, args ...string) (string, error) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), bin, args...) //nolint:gosec // The client built above.
		cmd.Env = append([]string{
			"HOME=" + t.TempDir(),
			"CONTAINERD_CLIENT_USERNAME=e2e",
			"CONTAINERD_CLIENT_PASSWORD=" + token,
		}, testutil.LoaderEnv()...)
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return "", fmt.Errorf("containerd-client %s: %w\n%s%s", strings.Join(args, " "), err, out, stderr.String())
		}
		return strings.TrimSpace(string(out)), nil
	}
	return ociClient{
		push: func(t *testing.T, layout, ref string) error {
			_, err := run(t, "push", layout, ref)
			return err
		},
		pull: func(t *testing.T, ref, dir string) (string, error) {
			return run(t, "pull", ref, dir)
		},
	}
}

// TestOCISkopeoClient drives skopeo (containers/image, which podman and
// CRI-O pull through), pinned in the Makefile (tools-oci). skopeo copies
// with --all and --preserve-digests, so it fails rather than convert a
// manifest on the way.
func TestOCISkopeoClient(t *testing.T) {
	t.Parallel()
	token, digest := newToken(t)
	runOCIClient(t, digest, skopeoClient(t, token))
}

// skopeoClient is skopeo with token as its credentials.
func skopeoClient(t *testing.T, token string) ociClient {
	t.Helper()
	skopeo := testutil.LookClient(t, "skopeo")
	home := t.TempDir()
	policy := filepath.Join(home, "policy.json")
	writeJSON(t, policy, map[string]any{"default": []map[string]string{{"type": "insecureAcceptAnything"}}})
	registries := filepath.Join(home, "registries.conf")
	if err := os.WriteFile(registries, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	creds := "e2e:" + token
	run := func(t *testing.T, args ...string) error {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), skopeo, append([]string{"--policy", policy, "--registries.d", home}, args...)...) //nolint:gosec // Test runs the pinned client.
		cmd.Env = append([]string{
			"HOME=" + home,
			"PATH=" + os.Getenv("PATH"),
			"REGISTRY_AUTH_FILE=" + filepath.Join(home, "auth.json"),
			"CONTAINERS_REGISTRIES_CONF=" + registries,
		}, testutil.LoaderEnv()...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("skopeo %s: %w\n%s", strings.Join(args, " "), err, out)
		}
		return nil
	}
	return ociClient{
		push: func(t *testing.T, layout, ref string) error {
			return run(t, "copy", "--all", "--preserve-digests", "--dest-tls-verify=false", "--dest-creds", creds,
				"oci:"+layout+":1.0", "docker://"+ref)
		},
		pull: func(t *testing.T, ref, dir string) (string, error) {
			if err := run(t, "copy", "--all", "--preserve-digests", "--src-tls-verify=false", "--src-creds", creds,
				"docker://"+ref, "oci:"+dir+":pulled"); err != nil {
				return "", err
			}
			var idx struct {
				Manifests []struct {
					Digest string `json:"digest"`
				} `json:"manifests"`
			}
			b, err := os.ReadFile(filepath.Join(dir, "index.json")) //nolint:gosec // The layout skopeo wrote.
			if err != nil {
				return "", err
			}
			if err := json.Unmarshal(b, &idx); err != nil {
				return "", fmt.Errorf("pulled index.json: %w: %s", err, b)
			}
			if len(idx.Manifests) != 1 {
				return "", fmt.Errorf("pulled index.json names %d manifests, want 1: %s", len(idx.Manifests), b)
			}
			return idx.Manifests[0].Digest, nil
		},
	}
}

// runOCIClient boots an origin node and a mirror node proxying it, has c
// push a two-platform image to the hosted repository and another through
// the group, and has it pull each by tag and by digest from the hosted
// repository, the group and the proxy. Every pull must resolve to the
// pushed index's digest and fetch every manifest, config and layer.
func runOCIClient(t *testing.T, digest string, c ociClient) {
	t.Helper()
	origin := boot(t, fmt.Sprintf(ociClientsOriginConfig, digest), 60*time.Second)
	mirror := boot(t, fmt.Sprintf(ociClientsMirrorConfig, origin.url, digest), 60*time.Second)
	host := strings.TrimPrefix(origin.url, "http://")
	mirrorHost := strings.TrimPrefix(mirror.url, "http://")

	for _, via := range []struct{ name, repo string }{{"hosted", "images"}, {"group", "all"}} {
		t.Run(via.name, func(t *testing.T) {
			name := "clients/" + via.name
			img := writeTwoPlatformLayout(t, t.TempDir(), t.Name())
			if err := c.push(t, img.layout, host+"/"+via.repo+"/"+name+":1.0"); err != nil {
				t.Fatalf("push through %s: %v", via.repo, err)
			}
			for _, from := range []struct{ name, prefix string }{
				{"hosted", host + "/images/"},
				{"group", host + "/all/"},
				{"proxy", mirrorHost + "/mirror/images/"},
			} {
				for _, ref := range []string{from.prefix + name + ":1.0", from.prefix + name + "@" + img.index} {
					dir := t.TempDir()
					got, err := c.pull(t, ref, dir)
					if err != nil {
						t.Errorf("pull %s from the %s: %v", ref, from.name, err)
						continue
					}
					if got != img.index {
						t.Errorf("pull %s from the %s resolved %s; pushed %s", ref, from.name, got, img.index)
					}
					for _, d := range img.blobs {
						if !exists(filepath.Join(dir, "blobs", "sha256", strings.TrimPrefix(d, "sha256:"))) {
							t.Errorf("pull %s from the %s lacks %s", ref, from.name, d)
						}
					}
				}
			}
		})
	}
}

// ociLayoutImage is a two-platform image written as an OCI layout.
type ociLayoutImage struct {
	layout string
	index  string   // the image index's digest
	blobs  []string // every digest the index reaches, itself included
}

// writeTwoPlatformLayout writes an OCI layout at dir holding an image index
// tagged 1.0 of a linux/amd64 and a linux/arm64 image, each one
// uncompressed layer whose file names label, so two calls with different
// labels write different images.
func writeTwoPlatformLayout(t *testing.T, dir, label string) ociLayoutImage {
	t.Helper()
	img := ociLayoutImage{layout: dir}
	if err := os.MkdirAll(filepath.Join(dir, "blobs", "sha256"), 0o750); err != nil {
		t.Fatal(err)
	}
	put := func(mediaType string, b []byte) map[string]any {
		sum := sha256.Sum256(b)
		d := "sha256:" + hex.EncodeToString(sum[:])
		if err := os.WriteFile(filepath.Join(dir, "blobs", "sha256", hex.EncodeToString(sum[:])), b, 0o600); err != nil { //nolint:gosec // G703: in the test's layout.
			t.Fatal(err)
		}
		img.blobs = append(img.blobs, d)
		return map[string]any{"mediaType": mediaType, "digest": d, "size": len(b)}
	}
	marshal := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var manifests []map[string]any
	for _, arch := range []string{"amd64", "arm64"} {
		tarPath := filepath.Join(t.TempDir(), "layer.tar")
		writeLayer(t, tarPath, "hello.txt", label+" linux/"+arch+"\n")
		layerBytes, err := os.ReadFile(tarPath) //nolint:gosec // Written above.
		if err != nil {
			t.Fatal(err)
		}
		layer := put("application/vnd.oci.image.layer.v1.tar", layerBytes)
		config := put("application/vnd.oci.image.config.v1+json", marshal(map[string]any{
			"architecture": arch,
			"os":           "linux",
			"rootfs":       map[string]any{"type": "layers", "diff_ids": []any{layer["digest"]}},
		}))
		m := put("application/vnd.oci.image.manifest.v1+json", marshal(map[string]any{
			"schemaVersion": 2,
			"mediaType":     "application/vnd.oci.image.manifest.v1+json",
			"config":        config,
			"layers":        []any{layer},
		}))
		m["platform"] = map[string]string{"architecture": arch, "os": "linux"}
		manifests = append(manifests, m)
	}
	index := put("application/vnd.oci.image.index.v1+json", marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests":     manifests,
	}))
	img.index = index["digest"].(string) //nolint:forcetypeassert // put sets a string.
	index["annotations"] = map[string]string{"org.opencontainers.image.ref.name": "1.0"}
	writeJSON(t, filepath.Join(dir, "index.json"), map[string]any{"schemaVersion": 2, "manifests": []any{index}})
	writeJSON(t, filepath.Join(dir, "oci-layout"), map[string]string{"imageLayoutVersion": "1.0.0"})
	return img
}
