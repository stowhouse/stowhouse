//go:build e2e

package e2e

import (
	"encoding/json"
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

const ociSBOMConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: images, format: oci, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ci, sha256: %[2]s, repositories: [images], scopes: [read, write]}
    - {name: viewer, sha256: %[3]s, repositories: ["*"], scopes: [viewer]}
ui:
  enabled: true
  oidc:
    issuer: %[4]q
    client_id: %[5]s
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
`

// TestOCIAttachedSBOMs attaches an SBOM to an image with the real cosign
// (attest, in both bundle formats, and attach sbom) and oras (attach), and
// pushes an index as BuildKit writes it, and reads each back from the
// admin API as the image's SBOM (#362).
func TestOCIAttachedSBOMs(t *testing.T) {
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
	doc := lodashSBOM("1.0.0", "4.17.21")
	if err := os.WriteFile(filepath.Join(c.dir, "sbom.cdx.json"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	insecure := []string{"--allow-http-registry", "--allow-insecure-registry"}
	attest := append([]string{"attest", "--key", "cosign.key", "--use-signing-config=false", "--tlog-upload=false",
		"--type", "cyclonedx", "--predicate", "sbom.cdx.json"}, insecure...)

	for image, tt := range map[string]struct {
		source string
		attach func(ref, digest string)
	}{
		"attested": {"attestation", func(ref, _ string) { c.must(cosign, append(attest, ref)...) }},
		"legacy":   {"attestation", func(ref, _ string) { c.must(cosign, append(attest, "--new-bundle-format=false", ref)...) }},
		"attached": {"oci-referrer", func(ref, _ string) {
			c.must(cosign, append(append([]string{"attach", "sbom", "--sbom", "sbom.cdx.json", "--type", "cyclonedx", "--input-format", "json"}, insecure...), ref)...)
		}},
		"oras": {"oci-referrer", func(ref, _ string) {
			c.must(oras, "attach", "--plain-http", "--artifact-type", "application/vnd.cyclonedx+json", ref, "sbom.cdx.json")
		}},
		"buildkit": {"attestation", func(ref, digest string) {
			name, _, _ := strings.Cut(ref, "@")
			statement := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://cyclonedx.org/bom","subject":[{"name":"pkg:docker/app","digest":{"sha256":%q}}],"predicate":%s}`,
				strings.TrimPrefix(digest, "sha256:"), doc)
			if err := os.WriteFile(filepath.Join(c.dir, "statement.json"), []byte(statement), 0o600); err != nil {
				t.Fatal(err)
			}
			c.must(oras, "push", "--plain-http", name+":att", "statement.json:application/vnd.in-toto+json")
			att := strings.TrimSpace(c.must(crane, "digest", "--insecure", name+":att"))
			index := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[`+
				`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":%d},`+
				`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":%d,"annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":%q},"platform":{"architecture":"unknown","os":"unknown"}}]}`,
				digest, len(c.must(crane, "manifest", "--insecure", ref)), att, len(c.must(crane, "manifest", "--insecure", name+":att")), digest)
			if err := os.WriteFile(filepath.Join(c.dir, "index.json"), []byte(index), 0o600); err != nil {
				t.Fatal(err)
			}
			c.must(oras, "manifest", "push", "--plain-http", name+":multi", "index.json")
		}},
	} {
		writeLayer(t, filepath.Join(c.dir, "layer.tar"), "file.txt", image+"\n")
		c.must(crane, "append", "--insecure", "--oci-empty-base", "-f", "layer.tar", "-t", c.ref(image)+":1.0")
		digest := strings.TrimSpace(c.must(crane, "digest", "--insecure", c.ref(image)+":1.0"))
		tt.attach(c.ref(image)+"@"+digest, digest)

		target := n.url + "/api/v1/packages/images/" + image + "/" + url.PathEscape(digest) + "/sbom"
		code, body := bearer(t, http.MethodGet, target, viewerTok, "")
		var got struct {
			SBOMs []struct {
				Source     string `json:"source"`
				Components []struct {
					Name string `json:"name"`
				} `json:"components"`
			} `json:"sboms"`
		}
		if err := json.Unmarshal([]byte(body), &got); code != http.StatusOK || err != nil {
			t.Errorf("%s: GET %s = %d, %v\n%s", image, target, code, err, body)
			continue
		}
		if len(got.SBOMs) != 1 || got.SBOMs[0].Source != tt.source || !strings.Contains(body, "lodash") {
			t.Errorf("%s: SBOMs of the image = %s\nlogs:\n%s", image, body, n.logs.String())
		}
	}
}
