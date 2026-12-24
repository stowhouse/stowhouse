//go:build e2e

package e2e

import (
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

// TestOCIAttachedVEX attaches an OpenVEX document to an image with the real
// cosign and oras, and reads each back from the admin API as the image's.
func TestOCIAttachedVEX(t *testing.T) {
	t.Parallel()
	cosign, crane, oras := testutil.LookClient(t, "cosign"), testutil.LookClient(t, "crane"), testutil.LookClient(t, "oras")
	ciTok, ciDigest := newToken(t)
	viewerTok, viewerDigest := newToken(t)
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	n := bootAt(t, func(baseURL string) string {
		return fmt.Sprintf(ociSBOMConfig, baseURL, ciDigest, viewerDigest, idp.URL, idp.ClientID)
	}, 60*time.Second)
	c := newOCIClients(t, n, ciTok)
	gen := exec.CommandContext(t.Context(), cosign, "generate-key-pair") //nolint:gosec // Test runs the client under test.
	gen.Dir, gen.Env = c.dir, append([]string{"HOME=" + c.dir, "COSIGN_PASSWORD="}, testutil.LoaderEnv()...)
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("cosign generate-key-pair: %v\n%s", err, out)
	}
	for image, attach := range map[string]func(ref string){
		"attested": func(ref string) {
			c.must(cosign, "attest", "--key", "cosign.key", "--use-signing-config=false", "--tlog-upload=false", "--type", "openvex",
				"--predicate", "app.openvex.json", "--allow-http-registry", "--allow-insecure-registry", ref)
		},
		"attached": func(ref string) {
			c.must(oras, "attach", "--plain-http", "--artifact-type", "application/openvex+json", ref, "app.openvex.json")
		},
	} {
		writeLayer(t, filepath.Join(c.dir, "layer.tar"), "file.txt", image+"\n")
		c.must(crane, "append", "--insecure", "--oci-empty-base", "-f", "layer.tar", "-t", c.ref(image)+":1.0")
		digest := strings.TrimSpace(c.must(crane, "digest", "--insecure", c.ref(image)+":1.0"))
		doc := fmt.Sprintf(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://acme.example/vex","author":"Acme","timestamp":"2026-01-02T00:00:00Z","version":1,
			"statements":[{"vulnerability":{"name":"CVE-2099-0001"},"products":[{"@id":"pkg:oci/%s@%s"}],"status":"fixed"}]}`, image, digest)
		if err := os.WriteFile(filepath.Join(c.dir, "app.openvex.json"), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		attach(c.ref(image) + "@" + digest)
		target := n.url + "/api/v1/packages/images/" + image + "/" + url.PathEscape(digest) + "/vex"
		code, body := bearer(t, http.MethodGet, target, viewerTok, "")
		if code != http.StatusOK || strings.Count(body, `"document_digest"`) != 1 || !strings.Contains(body, `"vulnerability":"CVE-2099-0001"`) ||
			!strings.Contains(body, `"source":"oci-referrer"`) || !strings.Contains(body, `"created_by":"ci"`) {
			t.Errorf("%s: GET %s = %d %s\nlogs:\n%s", image, target, code, body, n.logs.String())
		}
	}
}
