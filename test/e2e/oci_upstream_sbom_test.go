//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// ociUpstreamSBOMConfig proxies one registry twice, "hub" indexing the SBOMs
// attached to its images and "plain" not, both under a rule that refuses a
// GPL component and lets an image without an SBOM through with a warning, and
// a third time as "strict", which refuses an image without one.
const ociUpstreamSBOMConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: %[4]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: hub, format: oci, type: proxy, upstream: {url: %[1]q}, oci: {index_upstream_sboms: true}, policy: [no-gpl]}
  - {name: plain, format: oci, type: proxy, upstream: {url: %[1]q}}
  - {name: strict, format: oci, type: proxy, upstream: {url: %[1]q}, oci: {index_upstream_sboms: true}, policy: [known]}
policy:
  decision_cache_ttl: 1s
  rules:
    - {name: no-gpl, type: licence, licence: {deny: [GPL-3.0-only], on_unknown: warn, sources: [sbom], sbom_components: true}}
    - {name: known, type: licence, licence: {deny: [GPL-3.0-only], on_unknown: deny, sources: [sbom], sbom_components: true}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ci, sha256: %[2]s, repositories: ["*"], scopes: [read]}
    - {name: viewer, sha256: %[3]s, repositories: ["*"], scopes: [viewer]}
ui:
  enabled: true
  oidc:
    issuer: %[5]q
    client_id: %[6]s
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
`

// TestOCIUpstreamSBOM pulls images with BuildKit's SBOM attestations through a
// proxy with crane: the pull is served, the SBOM appears for the platform's
// manifest, and it then refuses the image whose SBOM lists what a rule
// denies, while an image that needs an SBOM is not let through by it (#449).
func TestOCIUpstreamSBOM(t *testing.T) {
	t.Parallel()
	crane := testutil.LookClient(t, "crane")
	reg := fakeupstream.NewOCI(t)
	image := func(tag, licence string) (digest string) {
		img := reg.AddImage(t, "acme/app", tag, "linux/amd64")
		digest = img.Manifests[0]
		doc := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://spdx.dev/Document","subject":[{"name":"pkg:docker/acme/app","digest":{"sha256":%q}}],`+
			`"predicate":{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"app","packages":[{"SPDXID":"SPDXRef-a","name":"left-pad","versionInfo":"1.0.0","licenseDeclared":%q}]}}`,
			strings.TrimPrefix(digest, "sha256:"), licence)
		reg.Attest(t, "acme/app", tag, img, digest, fakeupstream.OCIStatement{PredicateType: "https://spdx.dev/Document", Statement: []byte(doc)})
		return digest
	}
	mit, gpl := image("mit", "MIT"), image("gpl", "GPL-3.0-only")

	ciTok, ciDigest := newToken(t)
	viewerTok, viewerDigest := newToken(t)
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	n := bootAt(t, func(baseURL string) string {
		return fmt.Sprintf(ociUpstreamSBOMConfig, reg.URL, ciDigest, viewerDigest, baseURL, idp.URL, idp.ClientID)
	}, 60*time.Second)
	c := newOCIClients(t, n, ciTok)
	pull := func(repo, tag string) (string, error) {
		return c.run(crane, "pull", "--insecure", "--platform", "linux/amd64", c.host+"/"+repo+"/acme/app:"+tag, filepath.Join(t.TempDir(), "image.tar"))
	}
	sources := func(repo, digest string) []string {
		code, body := bearer(t, http.MethodGet, n.url+"/api/v1/packages/"+repo+"/"+url.PathEscape("acme/app")+"/"+url.PathEscape(digest)+"/sbom", viewerTok, "")
		var got struct {
			SBOMs []struct {
				Source string `json:"source"`
			} `json:"sboms"`
		}
		if err := json.Unmarshal([]byte(body), &got); code != http.StatusOK || err != nil {
			t.Fatalf("SBOMs of %s = %d, %v\n%s", digest, code, err, body)
		}
		var out []string
		for _, s := range got.SBOMs {
			out = append(out, s.Source)
		}
		return out
	}

	if out, err := pull("plain", "mit"); err != nil {
		t.Fatalf("pull without the setting: %v\n%s", err, out)
	}
	if out, err := pull("strict", "mit"); err == nil {
		t.Fatalf("an image without an SBOM was let through:\n%s", out)
	}
	for tag, digest := range map[string]string{"mit": mit, "gpl": gpl} {
		if out, err := pull("hub", tag); err != nil {
			t.Fatalf("first pull of %s: %v\n%s", tag, err, out)
		}
		deadline := time.Now().Add(30 * time.Second)
		for len(sources("hub", digest)) == 0 {
			if time.Now().After(deadline) {
				t.Fatalf("no SBOM of %s was indexed\n%s", tag, n.logs.String())
			}
			time.Sleep(100 * time.Millisecond)
		}
		if got := sources("hub", digest); len(got) != 1 || got[0] != "oci-upstream" {
			t.Errorf("SBOMs of %s = %q", tag, got)
		}
	}

	time.Sleep(2 * time.Second) // Past decision_cache_ttl.
	if out, err := pull("hub", "gpl"); err == nil || !strings.Contains(out, "GPL-3.0-only") {
		t.Errorf("the image with a denied component: %v\n%s", err, out)
	}
	if out, err := pull("hub", "mit"); err != nil {
		t.Errorf("the other image: %v\n%s", err, out)
	}
	if out, err := pull("strict", "mit"); err == nil {
		t.Errorf("an SBOM from upstream let an image through that needs one:\n%s", out)
	}
	if got := metric(t, n, "stowhouse_upstream_sbom_lookups_total", `repo="hub"`, `result="indexed"`); got != 2 {
		t.Errorf("%v look-ups indexed something, want 2", got)
	}
}
