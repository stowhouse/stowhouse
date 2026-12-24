//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakecloud"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// ociRedirectConfig is a node that keeps its blobs in S3 (at %[1]q, bucket
// %[2]s) and redirects every blob download to it: from the hosted repository
// "images", from "hub", a proxy of the registry %[3]q, and from the group
// "all" of both. "plain" does not redirect. %[4]s is the sha256 of the token
// "e2e"; the doubled verbs are boot's. Clients reach the store at %[5]q.
const ociRedirectConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob:
    type: s3
    s3: {endpoint: %[1]q, region: us-east-1, bucket: %[2]s, path_style: true, access_key_id_env: E2E_MOVE_KEY_ID, secret_access_key_env: E2E_MOVE_SECRET}
    signed_urls: {endpoint: %[5]q, min_size: 1}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: images, format: oci, type: hosted, oci: {redirect_downloads: true}}
  - {name: plain, format: oci, type: hosted}
  - {name: hub, format: oci, type: proxy, upstream: {url: %[3]q, timeout: 300s}, oci: {redirect_downloads: true}}
  - {name: all, format: oci, type: group, group: {members: [images, hub], writable_member: images}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[4]s, repositories: ["*"], scopes: [read, write, delete]}
`

// redirectNode is a node of ociRedirectConfig with its fake S3 and registry.
type redirectNode struct {
	*node
	s3    *fakecloud.S3
	reg   *fakeupstream.OCI
	host  string
	ahead atomic.Int64 // How far the clock of S3 is ahead.
	token string
}

func newRedirectNode(t *testing.T) *redirectNode {
	t.Helper()
	n := &redirectNode{s3: fakecloud.NewS3(t), reg: fakeupstream.NewOCI(t)}
	n.s3.Now = func() time.Time { return time.Now().Add(time.Duration(n.ahead.Load())) }
	srv := httptest.NewServer(n.s3)
	t.Cleanup(srv.Close)
	token, digest := newToken(t)
	n.token = token
	// A host name, since crane and cosign follow no redirect to a private or
	// loopback IP address of another host.
	public := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	n.node = boot(t, fmt.Sprintf(ociRedirectConfig, srv.URL, n.s3.Bucket, n.reg.URL, digest, public), 60*time.Second,
		"E2E_MOVE_KEY_ID="+n.s3.AccessKeyID, "E2E_MOVE_SECRET="+n.s3.SecretAccessKey)
	n.host = strings.TrimPrefix(n.url, "http://")
	return n
}

// fetched returns how many downloads with a signed URL the store served.
func (n *redirectNode) fetched() int { return n.s3.Count("GET ", "X-Amz-Signature=") }

// check fails unless the store served want downloads since before, refused
// none, and no signature is in the node's logs.
func (n *redirectNode) check(t *testing.T, what string, before, want int) {
	t.Helper()
	if got := n.fetched() - before; got < want {
		t.Errorf("%s: %d downloads from the store, want %d or more", what, got, want)
	}
	if bad := n.s3.Refused(); len(bad) != 0 {
		t.Errorf("%s: the store refused %q", what, bad)
	}
	audit, err := os.ReadFile(n.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(audit)+n.logs.String(), "X-Amz-") {
		t.Errorf("%s: a signed URL is in the logs", what)
	}
}

// TestOCIRedirectClients: clients push and pull through repositories that
// redirect, and get every blob from the store.
func TestOCIRedirectClients(t *testing.T) {
	t.Parallel()
	n := newRedirectNode(t)
	pub := n.reg.AddImage(t, "library/alpine", "3", "linux/amd64")
	for name, client := range map[string]func(*testing.T, string) ociClient{"containerd": containerdClient, "skopeo": skopeoClient} {
		t.Run(name, func(t *testing.T) {
			c := client(t, n.token)
			img := writeTwoPlatformLayout(t, t.TempDir(), t.Name())
			if err := c.push(t, img.layout, n.host+"/all/clients/"+name+":1.0"); err != nil {
				t.Fatalf("push: %v", err)
			}
			for _, from := range []struct {
				ref, digest string
				blobs       []string
				redirects   int
			}{
				{"images/clients/" + name + ":1.0", img.index, img.blobs, 4},
				{"all/clients/" + name + "@" + img.index, img.index, img.blobs, 4},
				{"hub/library/alpine:3", pub.Index, pub.Blobs, 2},
				{"all/library/alpine:3", pub.Index, pub.Blobs, 2},
			} {
				before, dir := n.fetched(), t.TempDir()
				got, err := c.pull(t, n.host+"/"+from.ref, dir)
				if err != nil {
					t.Errorf("pull %s: %v", from.ref, err)
					continue
				}
				if got != from.digest {
					t.Errorf("pull %s resolved %s, want %s", from.ref, got, from.digest)
				}
				for _, d := range from.blobs {
					if !exists(filepath.Join(dir, "blobs", "sha256", strings.TrimPrefix(d, "sha256:"))) {
						t.Errorf("pull %s lacks %s", from.ref, d)
					}
				}
				n.check(t, "pull "+from.ref, before, from.redirects)
			}
		})
	}

	c := newOCIClients(t, n.node, n.token)
	t.Run("crane", func(t *testing.T) {
		crane := testutil.LookClient(t, "crane")
		layer := filepath.Join(c.dir, "layer.tar")
		writeLayer(t, layer, "hello.txt", "hello from the store\n")
		c.must(crane, "append", "--insecure", "--oci-empty-base", "-f", layer, "-t", c.ref("acme/app:1.0"))
		for _, ref := range []string{c.ref("acme/app:1.0"), c.host + "/all/acme/app:1.0"} {
			before, out := n.fetched(), filepath.Join(t.TempDir(), "fs.tar")
			c.must(crane, "export", "--insecure", ref, out)
			if got := tarFile(t, out, "hello.txt"); got != "hello from the store\n" {
				t.Errorf("%s: hello.txt = %q", ref, got)
			}
			n.check(t, "crane export "+ref, before, 1)
		}
		before := n.fetched()
		c.must(crane, "pull", "--insecure", c.host+"/hub/library/alpine:3", filepath.Join(t.TempDir(), "alpine.tar"))
		n.check(t, "crane pull through the proxy", before, 1)
	})
	t.Run("oras", func(t *testing.T) {
		oras := testutil.LookClient(t, "oras")
		if err := os.WriteFile(filepath.Join(c.dir, "notes.txt"), []byte("release notes\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		flags := []string{"--plain-http", "--registry-config", c.cfg}
		c.must(oras, append([]string{"push", c.ref("acme/notes:1.0"), "notes.txt:text/plain"}, flags...)...)
		before, dir := n.fetched(), t.TempDir()
		c.must(oras, append([]string{"pull", c.ref("acme/notes:1.0"), "-o", dir}, flags...)...)
		if b, err := os.ReadFile(filepath.Join(dir, "notes.txt")); err != nil || string(b) != "release notes\n" { //nolint:gosec // In the test's directory.
			t.Errorf("notes.txt = %q, %v", b, err)
		}
		n.check(t, "oras pull", before, 1)
	})
	t.Run("helm", func(t *testing.T) {
		helm := testutil.LookClient(t, "helm")
		chart := filepath.Join(c.dir, "hello")
		if err := os.MkdirAll(chart, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(chart, "Chart.yaml"), []byte("apiVersion: v2\nname: hello\nversion: 0.1.0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		c.must(helm, "package", chart, "-d", c.dir)
		c.must(helm, "push", filepath.Join(c.dir, "hello-0.1.0.tgz"), "oci://"+c.host+"/images/charts", "--plain-http")
		before, dir := n.fetched(), t.TempDir()
		c.must(helm, "pull", "oci://"+c.host+"/images/charts/hello", "--version", "0.1.0", "--plain-http", "-d", dir)
		if !exists(filepath.Join(dir, "hello-0.1.0.tgz")) {
			t.Error("helm pulled no chart")
		}
		n.check(t, "helm pull", before, 1)
	})
	if got := metric(t, n.node, "stowhouse_blob_redirects_total", `repo="images"`, `result="redirected"`); got == 0 {
		t.Error("stowhouse_blob_redirects_total was not counted")
	}
}

// TestOCIRedirectURL: what one redirect is worth: the blob it is for, by
// range too, under headers that no browser renders, until it expires.
func TestOCIRedirectURL(t *testing.T) {
	t.Parallel()
	crane := testutil.LookClient(t, "crane")
	n := newRedirectNode(t)
	c := newOCIClients(t, n.node, n.token)
	layer := filepath.Join(c.dir, "layer.tar")
	writeLayer(t, layer, "index.html", "<script>alert(1)</script>")
	want, err := os.ReadFile(layer) //nolint:gosec // Written above.
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	type answer struct {
		StatusCode int
		Header     http.Header
	}
	get := func(url, token string, hdr ...string) (answer, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.SetBasicAuth("e2e", token)
		}
		for i := 0; i < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return answer{resp.StatusCode, resp.Header}, string(b)
	}
	blobURL := func(repo string) string {
		c.must(crane, "append", "--insecure", "--oci-empty-base", "-f", layer, "-t", c.host+"/"+repo+"/acme/web:1.0")
		_, manifest := get(n.url+"/v2/"+repo+"/acme/web/manifests/1.0", n.token, "Accept", "application/vnd.oci.image.manifest.v1+json")
		_, after, ok := strings.Cut(manifest, `"layers":`)
		_, after, ok2 := strings.Cut(after, `"digest":"`)
		if !ok || !ok2 {
			t.Fatalf("manifest %s", manifest)
		}
		digest, _, _ := strings.Cut(after, `"`)
		return n.url + "/v2/" + repo + "/acme/web/blobs/" + digest
	}

	u := blobURL("images")
	resp, _ := get(u, n.token)
	to := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusTemporaryRedirect || to == "" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("GET = %d %v", resp.StatusCode, resp.Header)
	}
	if resp, _ := get(u, ""); resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("Location") != "" {
		t.Errorf("without a token = %d", resp.StatusCode)
	}
	resp, body := get(to, "")
	stored := body
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/octet-stream" || resp.Header.Get("Content-Disposition") != "attachment" {
		t.Errorf("the store answered %d %v", resp.StatusCode, resp.Header)
	}
	if resp, body := get(to, "", "Range", "bytes=1-3"); resp.StatusCode != http.StatusPartialContent || body != stored[1:4] {
		t.Errorf("a range = %d %q", resp.StatusCode, body)
	}
	if resp, _ := get(strings.Replace(to, "octet-stream", "xhtml", 1), ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("another content type = %d, want 403", resp.StatusCode)
	}
	// The store's clock decides when it ends.
	n.ahead.Store(int64(time.Hour))
	if resp, _ := get(to, ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an hour later = %d, want 403", resp.StatusCode)
	}

	resp, body = get(blobURL("plain"), n.token)
	if resp.StatusCode != http.StatusOK || body != stored {
		t.Errorf("a repository without the option = %d, %d bytes", resp.StatusCode, len(body))
	}
	if len(want) == 0 || len(stored) == 0 {
		t.Error("empty layer")
	}
}
