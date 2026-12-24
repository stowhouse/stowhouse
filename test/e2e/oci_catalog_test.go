//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// ociCatalogConfig is a node with two hosted oci repositories, a proxy of
// the registry %[1]q and a group of one hosted repository and the proxy.
// %[2]s is the sha256 of the token "e2e", which may do everything, %[3]s
// that of "team", which may read images/acme/* alone, and %[4]s that of
// "npm", which may read no oci repository; the doubled verbs are boot's.
const ociCatalogConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: images, format: oci, type: hosted}
  - {name: secret, format: oci, type: hosted}
  - {name: mirror, format: oci, type: proxy, upstream: {url: %[1]q, timeout: 300s}}
  - {name: all, format: oci, type: group, group: {members: [images, mirror]}}
  - {name: files, format: generic, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
    - {name: team, sha256: %[3]s, repositories: [images], scopes: [read], paths: ["acme/**"]}
    - {name: npm, sha256: %[4]s, repositories: [files], scopes: [read]}
`

// TestOCICatalog lists a node with crane: every image under the name it is
// pulled by, limited to what the token may pull.
func TestOCICatalog(t *testing.T) {
	t.Parallel()
	crane := testutil.LookClient(t, "crane")
	reg := fakeupstream.NewOCI(t)
	reg.AddImage(t, "acme/upstream", "1.0", "linux/amd64")
	reg.AddImage(t, "acme/never-pulled", "1.0", "linux/amd64")
	token, digest := newToken(t)
	team, teamDigest := newToken(t)
	npm, npmDigest := newToken(t)
	n := boot(t, fmt.Sprintf(ociCatalogConfig, reg.URL, digest, teamDigest, npmDigest), 60*time.Second)
	c := newCraneEnv(t, crane, n.url, token)

	if out, err := c.run(t, "catalog", c.host); err != nil || out != "" {
		t.Fatalf("crane catalog of an empty node = %q, %v", out, err)
	}
	layout := filepath.Join(t.TempDir(), "layout")
	if out, err := c.run(t, "pull", "--format=oci", c.ref("mirror", "acme/upstream:1.0"), layout); err != nil {
		t.Fatalf("crane pull: %v\n%s", err, out)
	}
	for _, ref := range []string{c.ref("images", "acme/app:1"), c.ref("images", "acme/web/front:1"), c.ref("images", "other:1"), c.ref("secret", "plans:1")} {
		if out, err := c.run(t, "push", layout, ref); err != nil {
			t.Fatalf("crane push %s: %v\n%s", ref, err, out)
		}
	}

	want := []string{
		"all/acme/app", "all/acme/upstream", "all/acme/web/front", "all/other",
		"images/acme/app", "images/acme/web/front", "images/other",
		"mirror/acme/upstream", "secret/plans",
	}
	out, err := c.run(t, "catalog", c.host)
	if err != nil || !slices.Equal(strings.Fields(out), want) {
		t.Fatalf("crane catalog = %q, %v; want %q", out, err, want)
	}
	// Each name pulls as listed.
	for _, name := range want {
		if out, err := c.run(t, "ls", c.host+"/"+name); err != nil || out == "" {
			t.Errorf("crane ls %s = %q, %v", name, out, err)
		}
	}
	if out, err := newCraneEnv(t, crane, n.url, team).run(t, "catalog", c.host); err != nil || out != "images/acme/app\nimages/acme/web/front" {
		t.Errorf("crane catalog with a token limited to images/acme = %q, %v", out, err)
	}
	if out, err := newCraneEnv(t, crane, n.url, npm).run(t, "catalog", c.host); err != nil || out != "" {
		t.Errorf("crane catalog with a token that reads no image = %q, %v", out, err)
	}
	if out, err := newCraneEnv(t, crane, n.url, "stw_wrong").run(t, "catalog", c.host); err == nil {
		t.Errorf("crane catalog with a wrong token = %q", out)
	}

	// Follow the Link header, as clients page.
	var paged []string
	next := "/v2/_catalog?n=2"
	for pages := 0; next != "" && pages < 10; pages++ {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, n.url+next, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var page struct {
			Repositories []string `json:"repositories"`
		}
		if err := json.Unmarshal(b, &page); err != nil || resp.StatusCode != http.StatusOK || len(page.Repositories) > 2 {
			t.Fatalf("GET %s = %d %s", next, resp.StatusCode, b)
		}
		paged = append(paged, page.Repositories...)
		next, _, _ = strings.Cut(strings.TrimPrefix(resp.Header.Get("Link"), "<"), ">")
	}
	if !slices.Equal(paged, want) {
		t.Errorf("paged catalog = %q, want %q", paged, want)
	}
}
