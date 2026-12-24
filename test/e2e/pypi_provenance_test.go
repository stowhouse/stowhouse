//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// pypiProvenanceConfig is a node trusting a fake sigstore (%[1]s, its
// trusted_root.json) with a hosted PyPI repository whose provenance rule
// trusts the acme release workflow (%[3]s, %[4]s). "publisher" (%[2]s)
// may read and write it. The doubled verbs are boot's.
const pypiProvenanceConfig = `version: 1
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
  - {name: pyprod, format: pypi, type: hosted, policy: [prod-provenance]}
policy:
  rules:
    - name: prod-provenance
      type: provenance
      on_error: fail-closed
      provenance:
        identities: [{issuer: %[3]q, subject: %[4]q}]
        source_repositories: ["https://github.com/acme/app"]
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[2]s, repositories: [pyprod], scopes: [read, write]}
`

// TestProvenancePyPI publishes with uv publish to a repository whose rule
// asks for a PEP 740 attestation by the release workflow: refused without
// one, accepted with the "<file>.publish.attestation" files uv publish
// uploads beside each distribution (as pypa/gh-action-pypi-publish writes
// them), then served through the Integrity API the project page points at
// and installed with uv.
func TestProvenancePyPI(t *testing.T) {
	t.Parallel()
	uv := testutil.LookClient(t, "uv")
	python := testutil.LookClient(t, "python3")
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
	release := fakesigstore.GitHubWorkflow("acme/app", ".github/workflows/release.yml", "refs/tags/v1.0.0")
	tok, digest := newToken(t)
	n := boot(t, fmt.Sprintf(pypiProvenanceConfig, rootFile, digest, release.Issuer, release.Subject), 60*time.Second)
	repo := n.url + "/repository/pyprod"

	proj := writeProject(t, "stw-attested", "1.0.0")
	if out, err := uvRun(t, uv, proj, "build", "--no-cache"); err != nil {
		t.Fatalf("uv build: %v\n%s", err, out)
	}
	// uv publish uploads the attestations it finds beside the files it
	// publishes when it globs them itself.
	publish := []string{"publish", "--publish-url", repo + "/legacy/", "--no-cache", "--username", "__token__", "--password", tok}
	out, err := uvRun(t, uv, proj, publish...)
	if err == nil || !strings.Contains(out, "403") {
		t.Fatalf("uv publish without attestations: err %v, want a 403 failure\n%s", err, out)
	}

	dists, err := filepath.Glob(filepath.Join(proj, "dist", "stw_attested-*"))
	if err != nil || len(dists) != 2 {
		t.Fatalf("dists %v %v", dists, err)
	}
	for _, d := range dists {
		content, err := os.ReadFile(d) //nolint:gosec // The test's own build output.
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(content)
		bundle, err := fs.Attest(release, fakesigstore.Statement("https://docs.pypi.org/attestations/publish/v1", nil,
			fakesigstore.Subject{Name: filepath.Base(d), Digest: map[string]string{"sha256": hex.EncodeToString(sum[:])}}), fakesigstore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(d+".publish.attestation", pep740Attestation(t, bundle), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := uvRun(t, uv, proj, publish...); err != nil {
		t.Fatalf("uv publish with attestations: %v\n%s", err, out)
	}

	code, body, err := tokenGetAccept(t, repo+"/simple/stw-attested/", tok, "application/vnd.pypi.simple.v1+json")
	if err != nil || code != http.StatusOK {
		t.Fatalf("project page = %d %v %s", code, err, body)
	}
	var page struct {
		Files []struct {
			Filename   string `json:"filename"`
			Provenance string `json:"provenance"`
		} `json:"files"`
	}
	if err := json.Unmarshal([]byte(body), &page); err != nil || len(page.Files) != 2 {
		t.Fatalf("page = %s, %v", body, err)
	}
	for _, f := range page.Files {
		if !strings.HasPrefix(f.Provenance, repo+"/integrity/stw-attested/1.0.0/") {
			t.Errorf("%s provenance = %q", f.Filename, f.Provenance)
			continue
		}
		code, body, err := tokenGet(t, f.Provenance, tok)
		if err != nil || code != http.StatusOK {
			t.Errorf("GET %s = %d %v %s", f.Provenance, code, err, body)
			continue
		}
		// Compared by field: a Postgres store keeps the publisher as
		// jsonb, which does not keep its keys' order.
		var doc struct {
			Bundles []struct {
				Publisher    map[string]any    `json:"publisher"`
				Attestations []json.RawMessage `json:"attestations"`
			} `json:"attestation_bundles"`
		}
		want := map[string]any{"kind": "GitHub", "repository": "acme/app", "workflow": "release.yml"}
		if err := json.Unmarshal([]byte(body), &doc); err != nil || len(doc.Bundles) != 1 ||
			!maps.Equal(doc.Bundles[0].Publisher, want) || len(doc.Bundles[0].Attestations) != 1 {
			t.Errorf("GET %s = %s (%v); want one bundle of one attestation published by %v", f.Provenance, body, err, want)
		}
	}

	target := t.TempDir()
	if out, err := uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--python", python,
		"--target", target, "--index-url", withToken(t, repo+"/simple/", tok), "stw-attested"); err != nil {
		t.Fatalf("uv pip install: %v\n%s", err, out)
	}
	if !exists(filepath.Join(target, "stw_attested-1.0.0.dist-info")) {
		t.Error("stw-attested not installed")
	}
	var refused, published int
	for _, l := range n.audit(t) {
		if l.Repo != "pyprod" {
			continue
		}
		switch {
		case l.Action == "hosted_refuse" && strings.Contains(l.Reason, "prod-provenance"):
			refused++
		case l.Action == "hosted_publish":
			published++
		}
	}
	if refused == 0 || published != 2 {
		t.Errorf("audit: %d refusals by prod-provenance, %d publishes", refused, published)
	}
}

// pep740Attestation is a sigstore DSSE bundle as a PEP 740 attestation
// object, as pypi-attestations converts it.
func pep740Attestation(t *testing.T, bundle []byte) []byte {
	t.Helper()
	var b struct {
		VerificationMaterial struct {
			Certificate struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificate"`
			TlogEntries []json.RawMessage `json:"tlogEntries"`
		} `json:"verificationMaterial"`
		DSSEEnvelope struct {
			Payload    string `json:"payload"`
			Signatures []struct {
				Sig string `json:"sig"`
			} `json:"signatures"`
		} `json:"dsseEnvelope"`
	}
	if err := json.Unmarshal(bundle, &b); err != nil || len(b.DSSEEnvelope.Signatures) != 1 {
		t.Fatalf("bundle: %v", err)
	}
	out, err := json.Marshal(map[string]any{
		"version": 1,
		"verification_material": map[string]any{
			"certificate": b.VerificationMaterial.Certificate.RawBytes, "transparency_entries": b.VerificationMaterial.TlogEntries,
		},
		"envelope": map[string]any{"statement": b.DSSEEnvelope.Payload, "signature": b.DSSEEnvelope.Signatures[0].Sig},
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// tokenGetAccept GETs target with token and an Accept header.
func tokenGetAccept(t *testing.T, target, token, accept string) (int, string, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Accept", accept)
	req.SetBasicAuth("__token__", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	var b strings.Builder
	_, err = io.Copy(&b, resp.Body)
	return resp.StatusCode, b.String(), err
}
