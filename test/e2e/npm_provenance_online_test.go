//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// npmOnlineProvenanceConfig is a node with an npm proxy of
// registry.npmjs.org and a hosted npm repository whose provenance rule
// trusts only the workflow that publishes @sigstore/protobuf-specs. The
// trusted root is refreshed from sigstore's public-good TUF repository,
// the root that npm verifies against too. "e2e" (%[1]s) may read and
// write both. The doubled verbs are boot's.
const npmOnlineProvenanceConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
supply_chain:
  sigstore: {tuf_refresh: true}
repositories:
  - name: npmjs
    format: npm
    type: proxy
    upstream: {url: "https://registry.npmjs.org", timeout: 120s}
  - {name: npmprod, format: npm, type: hosted, policy: [sigstore-release]}
policy:
  rules:
    - name: sigstore-release
      type: provenance
      on_error: fail-closed
      provenance:
        identities:
          - issuer: https://token.actions.githubusercontent.com
            subject: ` + onlineSignedWorkflow + `@refs/tags/release/typescript/v` + onlineSignedVersion + `
        source_repositories: [https://github.com/sigstore/protobuf-specs]
        builder_ids: [` + onlineSignedWorkflow + `]
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[1]s, repositories: [npmjs, npmprod], scopes: [read, write]}
`

// The package the online provenance test uses: no dependencies, no
// publishConfig (which would override --registry or ask npm to generate
// provenance), and published from GitHub Actions with a public-good SLSA
// provenance bundle.
const (
	onlineSignedName     = "@sigstore/protobuf-specs"
	onlineSignedVersion  = "0.5.1"
	onlineSignedTarball  = "sigstore-protobuf-specs-" + onlineSignedVersion + ".tgz"
	onlineSignedWorkflow = "https://github.com/sigstore/protobuf-specs/.github/workflows/typescript-publish.yml"
)

// TestNPMProvenanceOnline runs the two real-client provenance checks that
// need the network (ADR 0034): npm audit signatures through an npm proxy
// of registry.npmjs.org, which reads the registry's signing keys from the
// proxy's /-/npm/v1/keys and the attestations from the url the proxy
// rewrote, and npm publish --provenance-file into a hosted repository
// whose provenance rule refuses the same tarball without it. npm verifies
// both against the public-good root, which it fetches over TUF, so npm
// gets the runner's egress proxy settings. It runs only with
// STOWHOUSE_E2E_ONLINE=1 (the weekly CI job).
func TestNPMProvenanceOnline(t *testing.T) {
	if os.Getenv(onlineEnv) != "1" {
		t.Skipf("%s is not 1", onlineEnv)
	}
	npm := testutil.LookClient(t, "npm")
	env := egressEnv()
	tok, digest := newToken(t)
	n := boot(t, fmt.Sprintf(npmOnlineProvenanceConfig, digest), 5*time.Minute)
	proxy := n.url + "/repository/npmjs"
	prod := n.url + "/repository/npmprod"

	t.Run("npm audit signatures through the proxy", func(t *testing.T) {
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{
			"name": "consumer", "version": "1.0.0", "private": true,
			"dependencies": map[string]any{onlineSignedName: onlineSignedVersion},
		})
		if out, err := npmRunEnv(t, npm, dir, proxy, tok, env, "install"); err != nil {
			t.Fatalf("npm install: %v\n%s", err, out)
		}
		out, err := npmRunEnv(t, npm, dir, proxy, tok, env, "audit", "signatures")
		if err != nil {
			t.Fatalf("npm audit signatures: %v\n%s", err, out)
		}
		for _, want := range []string{"1 package has a verified registry signature", "1 package has a verified attestation"} {
			if !strings.Contains(out, want) {
				t.Errorf("npm audit signatures: no %q in\n%s", want, out)
			}
		}
		if n.accessLine(t, func(p string) bool { return p == "/repository/npmjs/-/npm/v1/keys" }) == nil {
			t.Errorf("npm did not read the keys through the proxy")
		}
		if n.accessLine(t, func(p string) bool { return strings.HasPrefix(p, "/repository/npmjs/-/npm/v1/attestations/") }) == nil {
			t.Errorf("npm did not read the attestations through the proxy")
		}
	})

	t.Run("npm publish --provenance-file", func(t *testing.T) {
		// The tarball and its SLSA bundle come through the proxy: the bundle
		// npm verifies is the one stowhouse parsed and wrote again.
		dir := t.TempDir()
		if out, err := npmRunEnv(t, npm, dir, proxy, tok, env, "pack", onlineSignedName+"@"+onlineSignedVersion); err != nil {
			t.Fatalf("npm pack: %v\n%s", err, out)
		}
		tgz := filepath.Join(dir, onlineSignedTarball)
		code, body, err := tokenGet(t, proxy+"/-/npm/v1/attestations/"+strings.Replace(onlineSignedName, "/", "%2f", 1)+"@"+onlineSignedVersion, tok)
		if err != nil || code != http.StatusOK {
			t.Fatalf("GET attestations through the proxy = %d %v %s", code, err, body)
		}
		var doc struct {
			Attestations []struct {
				PredicateType string          `json:"predicateType"`
				Bundle        json.RawMessage `json:"bundle"`
			} `json:"attestations"`
		}
		if err := json.Unmarshal([]byte(body), &doc); err != nil {
			t.Fatalf("attestations %s: %v", body, err)
		}
		bundle := filepath.Join(dir, "provenance.sigstore.json")
		for _, a := range doc.Attestations {
			if a.PredicateType == "https://slsa.dev/provenance/v1" {
				if err := os.WriteFile(bundle, a.Bundle, 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		if !exists(bundle) {
			t.Fatalf("no SLSA provenance among the attestations: %s", body)
		}

		out, err := npmRunEnv(t, npm, dir, prod, tok, env, "publish", tgz)
		if err == nil || !strings.Contains(out, "refused by policy rule sigstore-release") {
			t.Errorf("npm publish without provenance: %v\n%s", err, out)
		}
		if out, err := npmRunEnv(t, npm, dir, prod, tok, env, "publish", tgz, "--provenance-file", bundle); err != nil {
			t.Fatalf("npm publish --provenance-file: %v\n%s", err, out)
		}
		out, err = npmRunEnv(t, npm, dir, prod, tok, env, "view", onlineSignedName+"@"+onlineSignedVersion, "dist.attestations", "--json")
		if err != nil {
			t.Fatalf("npm view: %v\n%s", err, out)
		}
		attURL := prod + "/-/npm/v1/attestations/" + strings.Replace(onlineSignedName, "/", "%2f", 1) + "@" + onlineSignedVersion
		if !strings.Contains(out, attURL) || !strings.Contains(out, "https://slsa.dev/provenance/v1") {
			t.Errorf("npm view dist.attestations = %s, want url %s", out, attURL)
		}
	})

	n.stop(t)
}

// egressEnv is the runner's egress proxy and CA settings, which a client
// that reaches the internet itself needs behind an outbound proxy. npmRun
// leaves them out because every other npm request goes to the node on loopback.
func egressEnv() []string {
	var env []string
	for _, k := range []string{"http_proxy", "https_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "NODE_EXTRA_CA_CERTS"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}
