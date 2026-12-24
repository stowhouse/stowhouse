//go:build e2e

package e2e

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // npm's dist.shasum in a hand-built publish body.
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// provenanceConfig is a node trusting a fake sigstore (%[1]s, its
// trusted_root.json) with two hosted npm repositories: npmstaging has no
// rule, npmprod enforces a provenance rule trusting the acme release
// workflow. "publisher" (%[2]s) may read and write both. The doubled verbs
// are boot's.
const provenanceConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
supply_chain:
  sigstore: {trusted_root_file: %[1]q}
repositories:
  - {name: npmstaging, format: npm, type: hosted}
  - {name: npmprod, format: npm, type: hosted, policy: [prod-provenance]}
policy:
  rules:
    - name: prod-provenance
      type: provenance
      on_error: fail-closed
      provenance:
        identities: [{issuer: %[3]q, subject: %[4]q}]
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[2]s, repositories: [npmstaging, npmprod], scopes: [read, write]}
`

// TestProvenanceNPM checks the provenance rule and the attestation upload
// with the real npm client: a publish without provenance to a repository
// enforcing the rule is refused with the rule's reason in npm's output,
// and a bundle over the SHA-512 of a tarball npm published to staging is
// accepted for that version.
func TestProvenanceNPM(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	fs, err := fakesigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	root, err := fs.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	rootFile := filepath.Join(t.TempDir(), "trusted_root.json")
	if err := os.WriteFile(rootFile, root, 0o600); err != nil {
		t.Fatal(err)
	}
	release := fakesigstore.GitHubWorkflow("acme/app", ".github/workflows/release.yml", "refs/heads/main")
	tok, digest := newToken(t)
	n := boot(t, fmt.Sprintf(provenanceConfig, rootFile, digest, release.Issuer, release.Subject), 60*time.Second)
	const name = "@e2e/signed"

	out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.0.0"), n.url+"/repository/npmprod", tok, "publish")
	if err == nil || !strings.Contains(out, "refused by policy rule prod-provenance") || !strings.Contains(out, "no provenance attestation covers") {
		t.Errorf("npm publish to npmprod without provenance: %v\n%s", err, out)
	}

	staging := n.url + "/repository/npmstaging"
	if out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.0.0"), staging, tok, "publish"); err != nil {
		t.Fatalf("npm publish to npmstaging: %v\n%s", err, out)
	}
	doc := npmHostedPackument(t, staging, tok, name)
	versions, _ := doc["versions"].(map[string]any)
	v, _ := versions["1.0.0"].(map[string]any)
	dist, _ := v["dist"].(map[string]any)
	integrity, _ := dist["integrity"].(string)
	sum, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(integrity, "sha512-"))
	if err != nil || len(sum) != 64 {
		t.Fatalf("dist.integrity %q: %v", integrity, err)
	}
	bundle, err := fs.Attest(release, fakesigstore.Statement(fakesigstore.SLSAProvenanceV1, nil,
		fakesigstore.Subject{Name: "pkg:npm/%40e2e/signed@1.0.0", Digest: map[string]string{"sha512": hex.EncodeToString(sum)}}), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	target := n.url + "/api/v1/hosted/npmstaging/attestations/" + strings.Replace(name, "/", "%2F", 1) + "/1.0.0"
	if code, body := putBundle(t, target, tok, bundle); code != http.StatusCreated || !strings.Contains(body, `"artifact_digests":["sha512:`+hex.EncodeToString(sum)+`"]`) {
		t.Errorf("PUT attestation = %d %s", code, body)
	}
	if code, body := putBundle(t, target, "", bundle); code != http.StatusUnauthorized {
		t.Errorf("anonymous PUT attestation = %d %s", code, body)
	}

	// The attestation belongs to the bytes: npm packs the same package to
	// the same tarball, whose SHA-512 the bundle covers, so the publish to
	// npmprod the rule refused before is now allowed.
	if out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.0.0"), n.url+"/repository/npmprod", tok, "publish"); err != nil {
		t.Errorf("npm publish to npmprod with an attestation: %v\n%s", err, out)
	}

	var refused, attested bool
	for _, l := range n.audit(t) {
		refused = refused || (l.Action == "hosted_refuse" && l.Repo == "npmprod" && strings.Contains(l.Reason, "prod-provenance"))
		attested = attested || (l.Action == "hosted_attestation" && l.Coords == "npm:"+name+"@1.0.0" && l.Principal == "publisher")
	}
	if !refused || !attested {
		t.Errorf("audit: refusal by prod-provenance %v, attestation upload %v", refused, attested)
	}
}

// TestProvenanceNPMPublishBundle publishes a version with its provenance
// bundle in the "<pkg>-<version>.sigstore" attachment, as npm publish
// --provenance and --provenance-file send it, to the repository whose
// rule asks for provenance, then reads dist.attestations with npm view,
// installs the version with npm, and fetches the attestations endpoint
// the packument points at.
//
// The body is built here rather than by npm publish --provenance-file:
// npm verifies a provenance file against the public-good sigstore trust
// root it fetches over TUF before it sends anything, so neither a fake
// sigstore's bundle nor an offline run can get past it. Everything after
// the publish is the real client.
func TestProvenanceNPMPublishBundle(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	fs, err := fakesigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	root, err := fs.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	rootFile := filepath.Join(t.TempDir(), "trusted_root.json")
	if err := os.WriteFile(rootFile, root, 0o600); err != nil {
		t.Fatal(err)
	}
	release := fakesigstore.GitHubWorkflow("acme/app", ".github/workflows/release.yml", "refs/heads/main")
	tok, digest := newToken(t)
	n := boot(t, fmt.Sprintf(provenanceConfig, rootFile, digest, release.Issuer, release.Subject), 60*time.Second)
	const name, version = "@e2e/attested", "1.0.0"
	prod := n.url + "/repository/npmprod"

	pkg := npmHostedPackage(t, name, version)
	if out, err := npmRun(t, npm, pkg, prod, tok, "pack"); err != nil {
		t.Fatalf("npm pack: %v\n%s", err, out)
	}
	tgz, err := os.ReadFile(filepath.Join(pkg, "e2e-attested-1.0.0.tgz"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha512.Sum512(tgz)
	bundle, err := fs.Attest(release, fakesigstore.Statement(fakesigstore.SLSAProvenanceV1, nil,
		fakesigstore.Subject{Name: "pkg:npm/%40e2e/attested@1.0.0", Digest: map[string]string{"sha512": hex.EncodeToString(sum[:])}}), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if code, body := putPublish(t, prod+"/@e2e%2fattested", tok, npmPublishBody(name, version, tgz, bundle)); code != http.StatusCreated {
		t.Fatalf("publish with a provenance bundle = %d %s", code, body)
	}

	out, err := npmRun(t, npm, t.TempDir(), prod, tok, "view", name+"@"+version, "dist.attestations", "--json")
	if err != nil {
		t.Fatalf("npm view: %v\n%s", err, out)
	}
	attURL := prod + "/-/npm/v1/attestations/@e2e%2fattested@1.0.0"
	if !strings.Contains(out, attURL) || !strings.Contains(out, fakesigstore.SLSAProvenanceV1) {
		t.Errorf("npm view dist.attestations = %s, want url %s", out, attURL)
	}
	if got := npmHostedInstall(t, npm, prod, tok, name, version); got != version {
		t.Errorf("npm install from npmprod = %q", got)
	}
	code, body, err := tokenGet(t, attURL, tok)
	if err != nil || code != http.StatusOK {
		t.Fatalf("GET %s = %d %v %s", attURL, code, err, body)
	}
	var doc struct {
		Attestations []struct {
			PredicateType string          `json:"predicateType"`
			Bundle        json.RawMessage `json:"bundle"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil || len(doc.Attestations) != 1 || doc.Attestations[0].PredicateType != fakesigstore.SLSAProvenanceV1 {
		t.Errorf("attestations = %s, %v", body, err)
	}
}

// npmPublishBody is the body npm publish sends for name@version with
// tarball tgz and, when bundle is set, its provenance attachment, whose
// data is the bundle JSON itself.
func npmPublishBody(name, version string, tgz, bundle []byte) []byte {
	s1 := sha1.Sum(tgz) //nolint:gosec // npm's dist.shasum.
	s512 := sha512.Sum512(tgz)
	base := name[strings.LastIndexByte(name, '/')+1:]
	atts := map[string]any{name + "-" + version + ".tgz": map[string]any{
		"content_type": "application/octet-stream", "data": base64.StdEncoding.EncodeToString(tgz), "length": len(tgz),
	}}
	if bundle != nil {
		atts[name+"-"+version+".sigstore"] = map[string]any{
			"content_type": "application/vnd.dev.sigstore.bundle.v0.3+json", "data": string(bundle), "length": len(bundle),
		}
	}
	b, _ := json.Marshal(map[string]any{
		"_id": name, "name": name, "dist-tags": map[string]string{"latest": version},
		"versions": map[string]any{version: map[string]any{
			"name": name, "version": version, "main": "index.js", "license": "MIT", "_id": name + "@" + version,
			"dist": map[string]any{
				"shasum": hex.EncodeToString(s1[:]), "integrity": "sha512-" + base64.StdEncoding.EncodeToString(s512[:]),
				"tarball": "http://registry.example/" + name + "/-/" + base + "-" + version + ".tgz",
			},
		}},
		"_attachments": atts,
	})
	return b
}

// putPublish PUTs a publish body to target with token.
func putPublish(t *testing.T, target, token string, body []byte) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, target, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// putBundle PUTs a bundle to target with token (none when "").
func putBundle(t *testing.T, target, token string, bundle []byte) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, target, bytes.NewReader(bundle))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}
