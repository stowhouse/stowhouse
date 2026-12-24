//go:build e2e

package e2e

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// ociConfig is a node with one hosted oci repository and two tokens:
// "pusher" may read, write and delete, "puller" may only read. %[1]s and
// %[2]s are their sha256s; the doubled verbs are boot's.
const ociConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: images, format: oci, type: hosted, oci: {immutable_tags: ["v*"]}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: pusher, sha256: %[1]s, repositories: [images], scopes: [read, write, delete]}
    - {name: puller, sha256: %[2]s, repositories: [images], scopes: [read]}
`

// ociClients runs the OCI clients with a private home and one registry
// credentials file (docker's config.json format, which crane, cosign,
// oras and helm all read) holding token for the node.
type ociClients struct {
	t    *testing.T
	host string // host:port of the node
	dir  string // the working directory
	env  []string
	cfg  string // the credentials file
}

func newOCIClients(t *testing.T, n *node, token string) *ociClients {
	t.Helper()
	home := t.TempDir()
	c := &ociClients{t: t, host: strings.TrimPrefix(strings.TrimPrefix(n.url, "https:"), "http:")[2:], dir: t.TempDir(), cfg: filepath.Join(home, "docker", "config.json")}
	auth := base64.StdEncoding.EncodeToString([]byte("ci:" + token))
	if err := os.MkdirAll(filepath.Dir(c.cfg), 0o700); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, c.cfg, map[string]any{"auths": map[string]any{c.host: map[string]string{"auth": auth}}})
	c.env = append([]string{
		"HOME=" + home,
		"PATH=" + os.Getenv("PATH"),
		"DOCKER_CONFIG=" + filepath.Dir(c.cfg),
		"HELM_REGISTRY_CONFIG=" + c.cfg,
		"HELM_CACHE_HOME=" + filepath.Join(home, "helm-cache"),
		"HELM_CONFIG_HOME=" + filepath.Join(home, "helm-config"),
		"HELM_DATA_HOME=" + filepath.Join(home, "helm-data"),
		"COSIGN_PASSWORD=",
		"COSIGN_YES=true",
		"TUF_ROOT=" + filepath.Join(home, "sigstore"),
	}, testutil.LoaderEnv()...)
	return c
}

// run runs bin with args in the working directory and returns its
// combined output.
func (c *ociClients) run(bin string, args ...string) (string, error) {
	c.t.Helper()
	cmd := exec.CommandContext(c.t.Context(), bin, args...) //nolint:gosec // Test runs the client under test.
	cmd.Dir, cmd.Env = c.dir, c.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// must runs bin and fails the test if it fails.
func (c *ociClients) must(bin string, args ...string) string {
	c.t.Helper()
	out, err := c.run(bin, args...)
	if err != nil {
		c.t.Fatalf("%s %s: %v\n%s", filepath.Base(bin), strings.Join(args, " "), err, out)
	}
	return out
}

// ref is an image reference on the node.
func (c *ociClients) ref(image string) string { return c.host + "/images/" + image }

// writeLayer writes a layer tarball holding one file, name, with content.
func writeLayer(t *testing.T, path, name, content string) {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), ModTime: time.Unix(0, 0)}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tw, content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// tarFile returns the content of name in the tarball at path.
func tarFile(t *testing.T, path, name string) string {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // Test file.
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			t.Fatalf("%s has no %s", path, name)
		}
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimPrefix(h.Name, "./") == name {
			b, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
	}
}

// TestOCIClients drives the real OCI clients CI can run (ADR 0005, as
// amended for OCI: crane, oras, helm and cosign; the docker CLI needs a
// daemon and is a manual runbook check) against a hosted oci repository:
// crane pushes, tags, copies (a cross-image mount), lists, pulls and
// deletes an image; oras pushes an artifact, attaches a referrer to it and
// discovers it through the referrers API; helm pushes and pulls a chart;
// cosign signs the image with a key and verifies the signature. A read-only
// token cannot push, and an immutable tag cannot move.
func TestOCIClients(t *testing.T) {
	t.Parallel()
	crane := testutil.LookClient(t, "crane")
	oras := testutil.LookClient(t, "oras")
	helm := testutil.LookClient(t, "helm")
	cosign := testutil.LookClient(t, "cosign")
	pushTok, pushDigest := newToken(t)
	pullTok, pullDigest := newToken(t)
	n := boot(t, fmt.Sprintf(ociConfig, pushDigest, pullDigest), 60*time.Second)
	c := newOCIClients(t, n, pushTok)

	// crane: an image of one layer, pushed, tagged, copied and pulled.
	writeLayer(t, filepath.Join(c.dir, "layer.tar"), "hello.txt", "hello from stowhouse\n")
	c.must(crane, "append", "--insecure", "--oci-empty-base", "-f", "layer.tar", "-t", c.ref("acme/app:1.0"))
	digest := strings.TrimSpace(c.must(crane, "digest", "--insecure", c.ref("acme/app:1.0")))
	if !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("crane digest = %q", digest)
	}
	c.must(crane, "tag", "--insecure", c.ref("acme/app:1.0"), "latest")
	c.must(crane, "copy", "--insecure", c.ref("acme/app:1.0"), c.ref("acme/copy:1.0"))
	if got := strings.TrimSpace(c.must(crane, "digest", "--insecure", c.ref("acme/copy:1.0"))); got != digest {
		t.Errorf("copied digest = %s, want %s", got, digest)
	}
	if tags := c.must(crane, "ls", "--insecure", c.ref("acme/app")); !strings.Contains(tags, "1.0") || !strings.Contains(tags, "latest") {
		t.Errorf("crane ls = %q", tags)
	}
	c.must(crane, "export", "--insecure", c.ref("acme/app@"+digest), "fs.tar")
	if got := tarFile(t, filepath.Join(c.dir, "fs.tar"), "hello.txt"); got != "hello from stowhouse\n" {
		t.Errorf("exported hello.txt = %q", got)
	}

	// An immutable tag does not move; a read-only token cannot push.
	writeLayer(t, filepath.Join(c.dir, "other.tar"), "other.txt", "other\n")
	c.must(crane, "append", "--insecure", "--oci-empty-base", "-f", "layer.tar", "-t", c.ref("acme/app:v1"))
	if out, err := c.run(crane, "append", "--insecure", "--oci-empty-base", "-f", "other.tar", "-t", c.ref("acme/app:v1")); err == nil || !strings.Contains(out, "immutable") {
		t.Errorf("moving an immutable tag: %v\n%s", err, out)
	}
	reader := newOCIClients(t, n, pullTok)
	writeLayer(t, filepath.Join(reader.dir, "layer.tar"), "x.txt", "x\n")
	if out, err := reader.run(crane, "append", "--insecure", "--oci-empty-base", "-f", "layer.tar", "-t", reader.ref("acme/denied:1.0")); err == nil {
		t.Errorf("push with a read-only token succeeded:\n%s", out)
	}
	if got := strings.TrimSpace(reader.must(crane, "digest", "--insecure", reader.ref("acme/app:1.0"))); got != digest {
		t.Errorf("read-only digest = %s", got)
	}

	// oras: an artifact with a referrer, found through the referrers API.
	if err := os.WriteFile(filepath.Join(c.dir, "notes.txt"), []byte("release notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.dir, "sig.txt"), []byte("a signature\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	orasFlags := []string{"--plain-http", "--registry-config", c.cfg}
	c.must(oras, append([]string{"push", c.ref("acme/notes:1.0"), "notes.txt:text/plain", "--artifact-type", "application/vnd.e2e.notes"}, orasFlags...)...)
	c.must(oras, append([]string{"attach", c.ref("acme/notes:1.0"), "sig.txt:text/plain", "--artifact-type", "application/vnd.e2e.sig",
		"--distribution-spec", "v1.1-referrers-api"}, orasFlags...)...)
	out := c.must(oras, append([]string{"discover", c.ref("acme/notes:1.0"), "--format", "json", "--distribution-spec", "v1.1-referrers-api"}, orasFlags...)...)
	var disc struct {
		Referrers []struct {
			ArtifactType string `json:"artifactType"`
		} `json:"referrers"`
	}
	if err := json.Unmarshal([]byte(out), &disc); err != nil || len(disc.Referrers) != 1 || disc.Referrers[0].ArtifactType != "application/vnd.e2e.sig" {
		t.Errorf("oras discover = %v: %s", err, out)
	}
	c.must(oras, append([]string{"pull", c.ref("acme/notes:1.0"), "-o", "pulled"}, orasFlags...)...)
	if b, err := os.ReadFile(filepath.Join(c.dir, "pulled", "notes.txt")); err != nil || string(b) != "release notes\n" {
		t.Errorf("oras pull = %q, %v", b, err)
	}

	// helm: a chart pushed to and pulled from an OCI repository.
	chart := filepath.Join(c.dir, "hello")
	if err := os.MkdirAll(filepath.Join(chart, "templates"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(chart, "Chart.yaml"), []byte("apiVersion: v2\nname: hello\nversion: 0.1.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.must(helm, "package", chart, "-d", c.dir)
	c.must(helm, "push", filepath.Join(c.dir, "hello-0.1.0.tgz"), "oci://"+c.host+"/images/charts", "--plain-http")
	if err := os.Mkdir(filepath.Join(c.dir, "charts"), 0o750); err != nil {
		t.Fatal(err)
	}
	c.must(helm, "pull", "oci://"+c.host+"/images/charts/hello", "--version", "0.1.0", "--plain-http", "-d", filepath.Join(c.dir, "charts"))
	if _, err := os.Stat(filepath.Join(c.dir, "charts", "hello-0.1.0.tgz")); err != nil {
		t.Errorf("helm pull: %v", err)
	}

	// cosign: a key-based signature without a transparency log.
	c.must(cosign, "generate-key-pair")
	cosignFlags := []string{"--allow-http-registry", "--allow-insecure-registry"}
	c.must(cosign, append([]string{"sign", "--key", "cosign.key", "--use-signing-config=false", "--tlog-upload=false", c.ref("acme/app@" + digest)}, cosignFlags...)...)
	c.must(cosign, append([]string{"verify", "--key", "cosign.pub", "--insecure-ignore-tlog", c.ref("acme/app@" + digest)}, cosignFlags...)...)

	// crane deletes the copy.
	c.must(crane, "delete", "--insecure", c.ref("acme/copy@"+digest))
	if out, err := c.run(crane, "digest", "--insecure", c.ref("acme/copy:1.0")); err == nil {
		t.Errorf("the deleted copy is still served: %s", out)
	}

	var published, deleted int
	for _, l := range n.audit(t) {
		switch {
		case l.Action == "hosted_publish" && l.Principal == "pusher":
			published++
		case l.Action == "hosted_delete" && l.Principal == "pusher" && l.Coords == "oci:acme/copy@"+digest:
			deleted++
		}
	}
	if published < 6 || deleted != 1 {
		t.Errorf("audit: %d publishes by pusher (want 6 or more), %d deletes of the copy (want 1)", published, deleted)
	}
}
