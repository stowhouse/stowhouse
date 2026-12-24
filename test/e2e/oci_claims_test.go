//go:build e2e

package e2e

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// ociClaimsConfig is ociGroupConfig with a dependency-confusion rule on
// the proxy "hub" that reads the claims of the hosted repositories.
// %[1]q is the fake registry and %[2]s the token "e2e"'s sha256; the
// doubled verbs are boot's.
const ociClaimsConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: images, format: oci, type: hosted}
  - {name: hub, format: oci, type: proxy, upstream: {url: %[1]q, timeout: 300s}, policy: [confusion]}
  - {name: all, format: oci, type: group, group: {members: [images, hub], writable_member: images}}
policy:
  rules:
    - name: confusion
      type: dependency-confusion
      on_error: fail-closed
      dependency_confusion: {hosted_claims: true, similar_to_internal: "off"}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[2]s, repositories: ["*"], scopes: [read, write, delete]}
`

// TestOCINameClaims pushes an image with crane, a real client, to a name
// a public registry also holds, while the proxy of that registry has just
// served the public image and so holds a warm claim cache (ADR 0041, as
// amended): the push claims the name with its first request and the
// proxy refuses the public image on the next pull, by the rule, with no
// wait for the cache. Deleting the image leaves the name internal. The
// registry is not Docker Hub, so a claimed one-component name does not
// touch library/<name> there.
func TestOCINameClaims(t *testing.T) {
	t.Parallel()
	crane := testutil.LookClient(t, "crane")
	reg := fakeupstream.NewOCI(t)
	pub := reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	lib := reg.AddImage(t, "library/tool", "1.0", "linux/amd64")
	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(ociClaimsConfig, reg.URL, digest), 60*time.Second)
	c := newCraneEnv(t, crane, n.url, token)

	// The public image is served, through the proxy and the group: the
	// proxy's rule has loaded the claims, which hold no acme/app.
	for _, repo := range []string{"hub", "all"} {
		if out, err := c.run(t, "digest", c.ref(repo, "acme/app:1.0")); err != nil || out != pub.Index {
			t.Fatalf("public image through %s before the push = %q, %v; want %s", repo, out, err, pub.Index)
		}
	}

	layer := filepath.Join(t.TempDir(), "layer.tar")
	writeLayer(t, layer, "hello.txt", "the internal image\n")
	if out, err := c.run(t, "append", "--oci-empty-base", "-f", layer, "-t", c.ref("all", "acme/app:1.0")); err != nil {
		t.Fatalf("crane push through the group: %v\n%s", err, out)
	}
	// At once: no sleep, no retry.
	out, err := c.run(t, "digest", c.ref("hub", "acme/app:1.0"))
	if err == nil || !strings.Contains(out, "DENIED") || !strings.Contains(out, "claimed by hosted repository images") {
		t.Errorf("the proxy after the push of the name = %q, %v; want a refusal naming the claim", out, err)
	}
	internal, err := c.run(t, "digest", c.ref("all", "acme/app:1.0"))
	if err != nil || internal == pub.Index {
		t.Fatalf("the name through the group after the push = %q, %v; want the pushed image, not %s", internal, err, pub.Index)
	}
	if out, err := c.run(t, "digest", c.ref("images", "acme/app:1.0")); err != nil || out != internal {
		t.Errorf("the pushed image in the hosted repository = %q, %v; through the group %q", out, err, internal)
	}
	n.requireRefusal(t, "oci:acme/app@"+pub.Index, "confusion", "claimed by hosted repository images")

	// The image is deleted; its name stays the hosted repository's.
	if out, err := c.run(t, "delete", c.ref("images", "acme/app@"+internal)); err != nil {
		t.Fatalf("crane delete: %v\n%s", err, out)
	}
	if out, err := c.run(t, "digest", c.ref("all", "acme/app:1.0")); err == nil {
		t.Errorf("the public image of a deleted internal name was served through the group: %s", out)
	}
	if out, err := c.run(t, "digest", c.ref("hub", "acme/app:1.0")); err == nil {
		t.Errorf("the public image of a deleted internal name was served by the proxy: %s", out)
	}

	// A one-component name is claimed; library/<name> of this registry,
	// which is not Docker Hub, is another image and is still served.
	if out, err := c.run(t, "append", "--oci-empty-base", "-f", layer, "-t", c.ref("all", "tool:1.0")); err != nil {
		t.Fatalf("crane push of a one-component name: %v\n%s", err, out)
	}
	for _, repo := range []string{"hub", "all"} {
		if out, err := c.run(t, "digest", c.ref(repo, "library/tool:1.0")); err != nil || out != lib.Index {
			t.Errorf("library/tool through %s with tool claimed = %q, %v; want %s", repo, out, err, lib.Index)
		}
	}
}
