//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// ociGroupConfig is a node with an oci group "all" of a hosted repository
// "images" (its writable member) and a proxy "hub" of a fake registry
// (%[1]q). %[2]s is the token "e2e"'s sha256; the doubled verbs are
// boot's.
const ociGroupConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: images, format: oci, type: hosted}
  - {name: hub, format: oci, type: proxy, upstream: {url: %[1]q, timeout: 300s}}
  - {name: all, format: oci, type: group, group: {members: [images, hub], writable_member: images}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[2]s, repositories: ["*"], scopes: [read, write, delete]}
`

// TestOCIGroup pushes an image with crane through an oci group and pulls
// it back through the group and its writable member, pushes an artifact
// and a referrer with oras through the group and discovers it there, pulls
// a public image the group's proxy member has, and checks that the proxy
// cannot add a tag to the internal image name.
func TestOCIGroup(t *testing.T) {
	t.Parallel()
	crane := testutil.LookClient(t, "crane")
	oras := testutil.LookClient(t, "oras")
	reg := fakeupstream.NewOCI(t)
	pub := reg.AddImage(t, "library/alpine", "3", "linux/amd64")
	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(ociGroupConfig, reg.URL, digest), 60*time.Second)
	c := newCraneEnv(t, crane, n.url, token)

	layer := filepath.Join(t.TempDir(), "layer.tar")
	writeLayer(t, layer, "hello.txt", "hello through the group\n")
	if out, err := c.run(t, "append", "--oci-empty-base", "-f", layer, "-t", c.ref("all", "acme/app:1.0")); err != nil {
		t.Fatalf("crane push through the group: %v\n%s", err, out)
	}
	viaGroup, err := c.run(t, "digest", c.ref("all", "acme/app:1.0"))
	if err != nil {
		t.Fatalf("crane digest through the group: %v\n%s", err, viaGroup)
	}
	if viaMember, err := c.run(t, "digest", c.ref("images", "acme/app:1.0")); err != nil || viaMember != viaGroup {
		t.Errorf("digest in the writable member = %q, %v; through the group %q", viaMember, err, viaGroup)
	}
	fsTar := filepath.Join(t.TempDir(), "fs.tar")
	if out, err := c.run(t, "export", c.ref("all", "acme/app@"+viaGroup), fsTar); err != nil {
		t.Fatalf("crane export through the group: %v\n%s", err, out)
	}
	if got := tarFile(t, fsTar, "hello.txt"); got != "hello through the group\n" {
		t.Errorf("pulled hello.txt = %q", got)
	}
	if out, err := c.run(t, "ls", c.ref("all", "acme/app")); err != nil || out != "1.0" {
		t.Errorf("crane ls through the group = %q, %v", out, err)
	}

	// oras: an artifact and its referrer, through the group.
	o := newOCIClients(t, n, token)
	for file, content := range map[string]string{"notes.txt": "release notes\n", "sig.txt": "a signature\n"} {
		if err := os.WriteFile(filepath.Join(o.dir, file), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	notes := o.host + "/all/acme/notes:1.0"
	orasFlags := []string{"--plain-http", "--registry-config", o.cfg}
	o.must(oras, append([]string{"push", notes, "notes.txt:text/plain", "--artifact-type", "application/vnd.e2e.notes"}, orasFlags...)...)
	o.must(oras, append([]string{"attach", notes, "sig.txt:text/plain", "--artifact-type", "application/vnd.e2e.sig",
		"--distribution-spec", "v1.1-referrers-api"}, orasFlags...)...)
	out := o.must(oras, append([]string{"discover", notes, "--format", "json", "--distribution-spec", "v1.1-referrers-api"}, orasFlags...)...)
	var disc struct {
		Referrers []struct {
			ArtifactType string `json:"artifactType"`
		} `json:"referrers"`
	}
	if err := json.Unmarshal([]byte(out), &disc); err != nil || len(disc.Referrers) != 1 || disc.Referrers[0].ArtifactType != "application/vnd.e2e.sig" {
		t.Errorf("oras discover through the group = %v: %s", err, out)
	}
	o.must(oras, append([]string{"pull", notes, "-o", "pulled"}, orasFlags...)...)
	if b, err := os.ReadFile(filepath.Join(o.dir, "pulled", "notes.txt")); err != nil || string(b) != "release notes\n" {
		t.Errorf("oras pull through the group = %q, %v", b, err)
	}

	// A public image comes from the proxy member.
	if out, err := c.run(t, "digest", c.ref("all", "library/alpine:3")); err != nil || out != pub.Index {
		t.Errorf("public image through the group = %q, %v; want %s", out, err, pub.Index)
	}
	layout := filepath.Join(t.TempDir(), "alpine")
	if out, err := c.run(t, "pull", "--format=oci", c.ref("all", "library/alpine:3"), layout); err != nil {
		t.Errorf("crane pull of the public image through the group: %v\n%s", err, out)
	}

	// The registry publishes a tag of the internal name: the group never
	// asks the proxy about it.
	reg.AddImage(t, "acme/app", "2.0", "linux/amd64")
	if out, err := c.run(t, "digest", c.ref("all", "acme/app:2.0")); err == nil {
		t.Errorf("a public tag of an internal image name was served: %s", out)
	}
	if out, err := c.run(t, "digest", c.ref("hub", "acme/app:2.0")); err != nil {
		t.Errorf("the proxy itself serves the public tag: %v\n%s", err, out)
	}
}
