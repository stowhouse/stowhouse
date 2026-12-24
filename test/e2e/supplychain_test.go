//go:build e2e

package e2e

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// supplyChainConfig is the M4 exit test's node: "only provenance-verified
// packages reach prod". Each format has a hosted staging repository with
// no rule, a hosted prod repository whose rules judge every publish,
// promotion and read, and a group in front of prod that deployments read
// through:
//
//   - prod-provenance (provenance, fail-closed) trusts the acme release
//     workflow's keyless identity (%[4]q, %[5]q) and the release cosign
//     key (%[6]s, PEM indented for the block scalar), and counts SLSA v1
//     provenance and PyPI publish attestations.
//   - prod-signature (signature, fail-closed) trusts the same key; prod-oci
//     enforces it before prod-provenance.
//   - no-internal-names (wasm, fail-closed) runs examples/policy-plugin
//     (%[8]q, sha256 %[9]s) denying @acme/internal-* whatever its
//     provenance: names that exist only inside never reach prod. prod-npm
//     enforces it before prod-provenance (ADR 0033).
//
// The node trusts the fake sigstore's root %[1]q. "ci" (%[2]s) writes
// staging, "promoter" (%[3]s) reads staging and writes prod (promotion and
// direct publishes), "deployer" (%[7]s) only reads the prod groups. The
// doubled verbs are boot's.
const supplyChainConfig = `version: 1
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
  - {name: staging-npm, format: npm, type: hosted}
  - {name: staging-pypi, format: pypi, type: hosted}
  - {name: staging-oci, format: oci, type: hosted}
  - {name: prod-npm, format: npm, type: hosted, policy: [no-internal-names, prod-provenance]}
  - {name: prod-pypi, format: pypi, type: hosted, policy: [prod-provenance]}
  - {name: prod-oci, format: oci, type: hosted, policy: [prod-signature, prod-provenance]}
  - {name: prod, format: npm, type: group, group: {members: [prod-npm]}}
  - {name: prod-py, format: pypi, type: group, group: {members: [prod-pypi]}}
  - {name: prod-images, format: oci, type: group, group: {members: [prod-oci]}}
policy:
  rules:
    - name: prod-provenance
      type: provenance
      on_error: fail-closed
      provenance:
        identities: [{issuer: %[4]q, subject: %[5]q}]
        keys:
          - |
%[6]s
        predicate_types: ["https://slsa.dev/provenance/v1", "https://docs.pypi.org/attestations/publish/v1"]
    - name: prod-signature
      type: signature
      on_error: fail-closed
      signature:
        keys:
          - |
%[6]s
    - name: no-internal-names
      type: wasm
      on_error: fail-closed
      wasm:
        module: %[8]q
        sha256: %[9]s
        config: {deny: ["@acme/internal-*"]}
        timeout: 5s
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ci, sha256: %[2]s, repositories: [staging-npm, staging-pypi, staging-oci], scopes: [read, write]}
    - {name: promoter, sha256: %[3]s, repositories: [staging-npm, staging-pypi, staging-oci, prod-npm, prod-pypi, prod-oci], scopes: [read, write]}
    - {name: deployer, sha256: %[7]s, repositories: [prod, prod-py, prod-images], scopes: [read]}
`

// supplyChain is the exit test's world: the node (restartable on the same
// metadata and blobs), the fake sigstore and its identities, the cosign
// keys, and the tokens.
type supplyChain struct {
	n                         *node
	shared                    *sharedNode
	sigstore                  *fakesigstore.Sigstore
	release, attacker         fakesigstore.Identity
	keyRef, pubRef, otherKey  string
	indentedPub               string
	ciTok, promTok, deployTok string
	ciDigest, promDigest      string
	deployDigest              string
	plugin, pluginSHA256      string
}

// config is supplyChainConfig trusting rootFile.
func (s *supplyChain) config(rootFile string) string {
	return fmt.Sprintf(supplyChainConfig, rootFile, s.ciDigest, s.promDigest, s.release.Issuer, s.release.Subject, s.indentedPub, s.deployDigest,
		s.plugin, s.pluginSHA256)
}

// TestSupplyChain is the M4 exit test: a policy of "only
// provenance-verified packages reach prod", end to end, with the real npm,
// uv, crane, oras and cosign clients and a fake sigstore (no network).
//
//  1. CI publishes to staging: a version with a provenance attestation by
//     the release workflow, one without, one whose bundle is over other
//     bytes, and one signed by an attacker's identity under the same CA;
//     for OCI a signed and attested image, an unsigned one, a signed but
//     unattested one and one signed by another key.
//  2. npm and PyPI versions and OCI images are promoted over the
//     promotions API: only the verified one reaches prod; the others are
//     refused with the rule and a specific reason, each in the audit log.
//     An image is promoted with its referrers, which prod's rules judge it
//     by (ADR 0035, PROMO-3), and prod's rules judge every pull as well.
//  3. A direct npm publish to prod without provenance is refused. A WASM
//     policy plugin on prod-npm refuses @acme/internal-tool at both the
//     promote stage (though its provenance verifies) and the publish
//     stage.
//  4. Deployments read through the prod groups and get only what was
//     verified.
//  5. The trusted root is rotated to one without the CA (a restart on the
//     same store): the version that passed is now refused at download.
func TestSupplyChain(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	uv := testutil.LookClient(t, "uv")
	python := testutil.LookClient(t, "python3")
	cosign := testutil.LookClient(t, "cosign")
	crane := testutil.LookClient(t, "crane")
	oras := testutil.LookClient(t, "oras")

	s := &supplyChain{
		release:  fakesigstore.GitHubWorkflow("acme/app", ".github/workflows/release.yml", "refs/heads/main"),
		attacker: fakesigstore.GitHubWorkflow("mallory/app", ".github/workflows/release.yml", "refs/heads/main"),
	}
	var err error
	if s.sigstore, err = fakesigstore.New(); err != nil {
		t.Fatal(err)
	}
	keys := t.TempDir()
	s.keyRef, s.pubRef = cosignKeyPair(t, cosign, keys, "release")
	s.otherKey, _ = cosignKeyPair(t, cosign, keys, "other")
	pub, err := os.ReadFile(s.pubRef)
	if err != nil {
		t.Fatal(err)
	}
	s.indentedPub = "            " + strings.ReplaceAll(strings.TrimSpace(string(pub)), "\n", "\n            ")
	s.ciTok, s.ciDigest = newToken(t)
	s.promTok, s.promDigest = newToken(t)
	s.deployTok, s.deployDigest = newToken(t)
	s.plugin, s.pluginSHA256 = buildPolicyPlugin(t)
	root, err := s.sigstore.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	s.shared = newSharedNode(t)
	s.n = s.shared.start(t, s.config(writeFile(t, "trusted_root.json", root)))

	t.Run("npm", s.npm(npm))
	t.Run("pypi", s.pypi(uv, python))
	t.Run("oci", s.oci(cosign, crane, oras))
	if t.Failed() {
		return
	}
	t.Run("rotation", s.rotation(npm, uv, python))
}

// npm runs the npm half: publish to staging, promote, publish directly to
// prod, install from the prod group.
func (s *supplyChain) npm(npm string) func(*testing.T) {
	return func(t *testing.T) {
		const name = "@acme/lib"
		n := s.n
		staging := n.url + "/repository/staging-npm"
		attest := func(version string, id fakesigstore.Identity, sha512hex string) []byte {
			t.Helper()
			b, err := s.sigstore.Attest(id, fakesigstore.Statement(fakesigstore.SLSAProvenanceV1, nil,
				fakesigstore.Subject{Name: "pkg:npm/%40acme/lib@" + version, Digest: map[string]string{"sha512": sha512hex}}), fakesigstore.Options{})
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		upload := func(version string, bundle []byte) (int, string) {
			t.Helper()
			return putBundle(t, n.url+"/api/v1/hosted/staging-npm/attestations/@acme%2Flib/"+version, s.ciTok, bundle)
		}
		publish := func(version string) string {
			t.Helper()
			if out, err := npmRun(t, npm, npmHostedPackage(t, name, version), staging, s.ciTok, "publish"); err != nil {
				t.Fatalf("npm publish %s@%s to staging: %v\n%s", name, version, err, out)
			}
			return npmIntegrity(t, staging, s.ciTok, name, version)
		}

		// 1.0.0: built and attested by the release workflow.
		good := publish("1.0.0")
		if code, body := upload("1.0.0", attest("1.0.0", s.release, good)); code != http.StatusCreated {
			t.Fatalf("attestation of 1.0.0 = %d %s", code, body)
		}
		// 1.0.1: no provenance at all.
		publish("1.0.1")
		// 1.0.2: a bundle over other bytes never gets in, neither as the
		// publish's provenance attachment nor uploaded afterwards.
		other := sha512.Sum512([]byte("not the tarball"))
		pkg := npmHostedPackage(t, name, "1.0.2")
		if out, err := npmRun(t, npm, pkg, staging, s.ciTok, "pack"); err != nil {
			t.Fatalf("npm pack: %v\n%s", err, out)
		}
		tgz, err := os.ReadFile(filepath.Join(pkg, "acme-lib-1.0.2.tgz"))
		if err != nil {
			t.Fatal(err)
		}
		mismatched := attest("1.0.2", s.release, hex.EncodeToString(other[:]))
		code, body := putPublish(t, staging+"/@acme%2flib", s.ciTok, npmPublishBody(name, "1.0.2", tgz, mismatched))
		if code != http.StatusUnprocessableEntity || !strings.Contains(body, "not a sigstore signature over the tarball") {
			t.Errorf("publish of 1.0.2 with a bundle over other bytes = %d %s; want 422", code, body)
		}
		requireAudit(t, n, "hosted_refuse", "staging-npm", "npm:"+name+"@1.0.2", "", "not a sigstore signature over the tarball")
		publish("1.0.2")
		if code, body := upload("1.0.2", mismatched); code != http.StatusUnprocessableEntity || !strings.Contains(body, "covers no file") {
			t.Errorf("upload of a bundle over other bytes for 1.0.2 = %d %s; want 422", code, body)
		}
		// 1.0.3: attested over the right bytes, by the wrong workflow,
		// under the same CA: staging stores it, its signer is the rule's
		// business.
		if code, body := upload("1.0.3", attest("1.0.3", s.attacker, publish("1.0.3"))); code != http.StatusCreated {
			t.Fatalf("attestation of 1.0.3 = %d %s", code, body)
		}

		promote := func(version string) (int, map[string]any) {
			t.Helper()
			return promotePost(t, n.url, s.promTok, `{"from":"staging-npm","to":"prod-npm","package":"`+name+`","version":"`+version+`"}`)
		}
		if code, body := promote("1.0.0"); code != http.StatusCreated {
			t.Fatalf("promote 1.0.0 = %d %v", code, body)
		}
		requireAudit(t, n, "promote", "prod-npm", "npm:"+name+"@1.0.0", "", "from staging-npm")
		for _, tc := range []struct{ version, reason string }{
			{"1.0.1", "no provenance attestation covers"},
			{"1.0.2", "no provenance attestation covers"},
			{"1.0.3", `expected SAN value "` + s.release.Subject + `"`},
		} {
			code, body := promote(tc.version)
			reason, _ := body["reason"].(string)
			if code != http.StatusUnprocessableEntity || body["rule"] != "prod-provenance" || !strings.Contains(reason, tc.reason) {
				t.Errorf("promote %s = %d %v; want 422 by prod-provenance, reason containing %q", tc.version, code, body, tc.reason)
			}
			requireAudit(t, n, "promote_refuse", "prod-npm", "npm:"+name+"@"+tc.version, "prod-provenance", tc.reason)
		}

		// A direct publish to prod is judged as a promotion is.
		out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.0.4"), n.url+"/repository/prod-npm", s.promTok, "publish")
		if err == nil || !strings.Contains(out, "403") || !strings.Contains(out, "refused by policy rule prod-provenance") ||
			!strings.Contains(out, "no provenance attestation covers") {
			t.Errorf("npm publish of 1.0.4 to prod-npm without provenance: %v\n%s", err, out)
		}
		requireAudit(t, n, "hosted_refuse", "prod-npm", "npm:"+name+"@1.0.4", "", "prod-provenance")

		s.internalNames(t, npm)

		// Deployments see 1.0.0 and nothing else.
		group := n.url + "/repository/prod"
		if got := npmHostedInstall(t, npm, group, s.deployTok, name, "^1.0.0"); got != "1.0.0" {
			t.Errorf("npm install %s@^1.0.0 through prod = %q, want 1.0.0", name, got)
		}
		doc := npmHostedPackument(t, group, s.deployTok, name)
		if versions, _ := doc["versions"].(map[string]any); len(versions) != 1 || versions["1.0.0"] == nil {
			t.Errorf("versions of %s through prod = %v, want only 1.0.0", name, versions)
		}
	}
}

// internalNames shows the WASM policy plugin on prod-npm judging real
// requests at two stages: a version of @acme/internal-tool with valid
// provenance by the release workflow is refused promotion by the plugin
// alone (the provenance rule would allow it), and npm publish of the name
// straight to prod is refused at the publish stage, both naming the
// plugin's rule.
func (s *supplyChain) internalNames(t *testing.T, npm string) {
	t.Helper()
	const name, rule = "@acme/internal-tool", "no-internal-names"
	n := s.n
	staging := n.url + "/repository/staging-npm"
	if out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.0.0"), staging, s.ciTok, "publish"); err != nil {
		t.Fatalf("npm publish %s@1.0.0 to staging: %v\n%s", name, err, out)
	}
	bundle, err := s.sigstore.Attest(s.release, fakesigstore.Statement(fakesigstore.SLSAProvenanceV1, nil,
		fakesigstore.Subject{Name: "pkg:npm/%40acme/internal-tool@1.0.0", Digest: map[string]string{"sha512": npmIntegrity(t, staging, s.ciTok, name, "1.0.0")}}),
		fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if code, body := putBundle(t, n.url+"/api/v1/hosted/staging-npm/attestations/@acme%2Finternal-tool/1.0.0", s.ciTok, bundle); code != http.StatusCreated {
		t.Fatalf("attestation of %s@1.0.0 = %d %s", name, code, body)
	}

	// The promote stage.
	code, body := promotePost(t, n.url, s.promTok, `{"from":"staging-npm","to":"prod-npm","package":"`+name+`","version":"1.0.0"}`)
	const why = `name @acme/internal-tool matches denied pattern "@acme/internal-*"`
	if reason, _ := body["reason"].(string); code != http.StatusUnprocessableEntity || body["rule"] != rule || !strings.Contains(reason, why) {
		t.Errorf("promote %s@1.0.0 = %d %v; want 422 by %s, reason containing %q", name, code, body, rule, why)
	}
	requireAudit(t, n, "promote_refuse", "prod-npm", "npm:"+name+"@1.0.0", rule, why)

	// The publish stage, through the real client.
	out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.0.1"), n.url+"/repository/prod-npm", s.promTok, "publish")
	if err == nil || !strings.Contains(out, "403") || !strings.Contains(out, "refused by policy rule "+rule) || !strings.Contains(out, "matches denied pattern") {
		t.Errorf("npm publish of %s@1.0.1 to prod-npm: %v\n%s", name, err, out)
	}
	requireAudit(t, n, "hosted_refuse", "prod-npm", "npm:"+name+"@1.0.1", rule, "matches denied pattern")
}

// buildPolicyPlugin builds examples/policy-plugin with the standard Go
// toolchain, as the operations guide tells an operator to, and returns
// the module's path and SHA-256.
func buildPolicyPlugin(t *testing.T) (path, sum string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "deny-names.wasm")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-buildmode=c-shared", "-o", path, ".")
	cmd.Dir = filepath.Join("..", "..", "examples", "policy-plugin")
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0", "GOFLAGS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build examples/policy-plugin: %v\n%s", err, out)
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: path is in t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b)
	return path, hex.EncodeToString(h[:])
}

// pypi runs the PyPI half, as npm, with PEP 740 attestations uploaded by
// uv publish beside each wheel.
func (s *supplyChain) pypi(uv, python string) func(*testing.T) {
	return func(t *testing.T) {
		n := s.n
		staging := n.url + "/repository/staging-pypi"
		build := func(version string) string {
			t.Helper()
			dir := writeProject(t, "acme-lib", version)
			if out, err := uvRun(t, uv, dir, "build", "--wheel", "--no-cache"); err != nil {
				t.Fatalf("uv build %s: %v\n%s", version, err, out)
			}
			return filepath.Join(dir, "dist", "acme_lib-"+version+"-py3-none-any.whl")
		}
		attestation := func(id fakesigstore.Identity, subject, wheel string) []byte {
			t.Helper()
			content, err := os.ReadFile(wheel) //nolint:gosec // The test's own build output.
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(content)
			b, err := s.sigstore.Attest(id, fakesigstore.Statement("https://docs.pypi.org/attestations/publish/v1", nil,
				fakesigstore.Subject{Name: subject, Digest: map[string]string{"sha256": hex.EncodeToString(sum[:])}}), fakesigstore.Options{})
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		// uv publish uploads the attestations beside the files it globs
		// itself (dist/*), not beside files named on its command line.
		publish := func(wheel string) {
			t.Helper()
			if out, err := uvRun(t, uv, filepath.Dir(filepath.Dir(wheel)), "publish", "--publish-url", staging+"/legacy/", "--no-cache",
				"--username", "__token__", "--password", s.ciTok); err != nil {
				t.Fatalf("uv publish %s: %v\n%s", filepath.Base(wheel), err, out)
			}
		}
		withAttestation := func(wheel string, id fakesigstore.Identity) {
			t.Helper()
			if err := os.WriteFile(wheel+".publish.attestation", pep740Attestation(t, attestation(id, filepath.Base(wheel), wheel)), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		// 1.0.0: attested by the release workflow, uploaded by uv publish.
		good := build("1.0.0")
		withAttestation(good, s.release)
		publish(good)
		// 1.0.1: no attestation.
		publish(build("1.0.1"))
		// 1.0.2: an attestation over the wheel's digest that names another
		// file, uploaded after the publish.
		mismatched := build("1.0.2")
		publish(mismatched)
		if code, body := putBundle(t, n.url+"/api/v1/hosted/staging-pypi/attestations/acme-lib/1.0.2", s.ciTok,
			attestation(s.release, "acme_lib-0.9.0-py3-none-any.whl", mismatched)); code != http.StatusCreated {
			t.Fatalf("attestation of 1.0.2 = %d %s", code, body)
		}
		// 1.0.3: attested by the attacker's workflow.
		attacked := build("1.0.3")
		withAttestation(attacked, s.attacker)
		publish(attacked)

		promote := func(version string) (int, map[string]any) {
			t.Helper()
			return promotePost(t, n.url, s.promTok, `{"from":"staging-pypi","to":"prod-pypi","package":"acme-lib","version":"`+version+`"}`)
		}
		if code, body := promote("1.0.0"); code != http.StatusCreated {
			t.Fatalf("promote 1.0.0 = %d %v", code, body)
		}
		// The promotion is recorded under the release, 1.0.0 being "1".
		requireAudit(t, n, "promote", "prod-pypi", "pypi:acme-lib@1", "", "from staging-pypi")
		for _, tc := range []struct{ version, reason string }{
			{"1.0.1", "no provenance attestation covers"},
			{"1.0.2", `does not name "acme_lib-1.0.2-py3-none-any.whl"`},
			{"1.0.3", `expected SAN value "` + s.release.Subject + `"`},
		} {
			code, body := promote(tc.version)
			reason, _ := body["reason"].(string)
			if code != http.StatusUnprocessableEntity || body["rule"] != "prod-provenance" || !strings.Contains(reason, tc.reason) {
				t.Errorf("promote %s = %d %v; want 422 by prod-provenance, reason containing %q", tc.version, code, body, tc.reason)
			}
			requireAudit(t, n, "promote_refuse", "prod-pypi", "pypi:acme-lib@"+tc.version, "prod-provenance", tc.reason)
		}

		target := t.TempDir()
		out, err := uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--python", python, "--target", target,
			"--index-url", withToken(t, n.url+"/repository/prod-py/simple/", s.deployTok), "acme-lib")
		if err != nil || !exists(filepath.Join(target, "acme_lib-1.0.0.dist-info")) {
			t.Errorf("uv pip install acme-lib through prod-py: %v\n%s", err, out)
		}
		code, page, err := tokenGet(t, n.url+"/repository/prod-py/simple/acme-lib/", s.deployTok)
		if err != nil || code != http.StatusOK || !strings.Contains(page, "acme_lib-1.0.0-") ||
			strings.Contains(page, "acme_lib-1.0.1-") || strings.Contains(page, "acme_lib-1.0.2-") || strings.Contains(page, "acme_lib-1.0.3-") {
			t.Errorf("prod-py simple page = %d %v\n%s\nwant only 1.0.0", code, err, page)
		}
	}
}

// oci runs the OCI half: images signed and attested in staging are
// promoted into prod-oci over the promotions API, which judges each image
// by prod's rules with the signatures and attestations it brings and
// copies them with it. Only the verified image reaches prod, where
// cosign verifies it, through the prod-images group too.
func (s *supplyChain) oci(cosign, crane, oras string) func(*testing.T) {
	return func(t *testing.T) {
		n := s.n
		ci := newOCIClients(t, n, s.ciTok)
		cosignFlags := []string{"--allow-http-registry", "--allow-insecure-registry"}
		sign := func(key, ref string) {
			t.Helper()
			ci.must(cosign, append([]string{"sign", "--key", key, "--use-signing-config=false", "--tlog-upload=false"}, append(cosignFlags, ref)...)...)
		}
		if err := os.WriteFile(filepath.Join(ci.dir, "predicate.json"), []byte(slsaPredicate), 0o600); err != nil {
			t.Fatal(err)
		}
		attest := func(ref string) {
			t.Helper()
			ci.must(cosign, append([]string{"attest", "--key", s.keyRef, "--use-signing-config=false", "--tlog-upload=false",
				"--type", "slsaprovenance1", "--predicate", "predicate.json"}, append(cosignFlags, ref)...)...)
		}
		push := func(tag string) (string, string) {
			t.Helper()
			writeLayer(t, filepath.Join(ci.dir, "layer.tar"), "app.txt", "app "+tag+"\n")
			ref := ci.host + "/staging-oci/app:" + tag
			ci.must(crane, "append", "--insecure", "--oci-empty-base", "-f", "layer.tar", "-t", ref)
			d := strings.TrimSpace(ci.must(crane, "digest", "--insecure", ref))
			return d, ci.host + "/staging-oci/app@" + d
		}

		good, goodRef := push("1.0") // signed and attested
		sign(s.keyRef, goodRef)
		attest(goodRef)
		unsigned, _ := push("1.1")
		unattested, unattestedRef := push("1.2") // signed, no provenance
		sign(s.keyRef, unattestedRef)
		forged, forgedRef := push("1.3") // signed by a key prod does not trust
		sign(s.otherKey, forgedRef)

		promote := func(tag string) (int, map[string]any) {
			t.Helper()
			return promotePost(t, n.url, s.promTok, `{"from":"staging-oci","to":"prod-oci","package":"app","version":"`+tag+`"}`)
		}
		if code, body := promote("1.0"); code != http.StatusCreated {
			t.Fatalf("promote app:1.0 = %d %v", code, body)
		}
		requireAudit(t, n, "promote", "prod-oci", "oci:app@"+good, "", "from staging-oci")
		for _, tc := range []struct{ tag, digest, rule, reason string }{
			{"1.1", unsigned, "prod-signature", "no signature covers"},
			{"1.2", unattested, "prod-provenance", "no provenance attestation of"},
			{"1.3", forged, "prod-signature", "no policy key verifies the bundle"},
		} {
			code, body := promote(tc.tag)
			reason, _ := body["reason"].(string)
			if code != http.StatusUnprocessableEntity || body["rule"] != tc.rule || body["stage"] != "promote" || !strings.Contains(reason, tc.reason) {
				t.Errorf("promote app:%s = %d %v; want 422 by %s at the promote stage, reason containing %q", tc.tag, code, body, tc.rule, tc.reason)
			}
			requireAudit(t, n, "promote_refuse", "prod-oci", "oci:app@"+tc.digest, tc.rule, tc.reason)
		}

		// The promoted image and its evidence are in prod; the refused
		// ones are not there at all.
		deploy := newOCIClients(t, n, s.deployTok)
		if out, err := deploy.run(crane, "manifest", "--insecure", deploy.host+"/prod-images/app:1.0"); err != nil {
			t.Errorf("pull of the signed and attested app:1.0 through prod-images: %v\n%s", err, out)
		}
		refs := deploy.must(oras, "discover", "--plain-http", "--registry-config", deploy.cfg, "--format", "go-template",
			"--template", "{{range .referrers}}{{.digest}} {{end}}", deploy.host+"/prod-images/app@"+good)
		if len(strings.Fields(refs)) < 2 {
			t.Errorf("referrers of app@%s in prod = %q, want the signature and the attestation", good, refs)
		}
		deploy.must(cosign, append([]string{"verify", "--key", s.pubRef, "--insecure-ignore-tlog"}, append(cosignFlags, deploy.host+"/prod-images/app@"+good)...)...)
		deploy.must(cosign, append([]string{"verify-attestation", "--key", s.pubRef, "--insecure-ignore-tlog", "--type", "slsaprovenance1"},
			append(cosignFlags, deploy.host+"/prod-images/app@"+good)...)...)
		for _, tag := range []string{"1.1", "1.2", "1.3"} {
			out, err := deploy.run(crane, "manifest", "--insecure", deploy.host+"/prod-images/app:"+tag)
			if err == nil || (!strings.Contains(out, "MANIFEST_UNKNOWN") && !strings.Contains(out, "404")) {
				t.Errorf("pull of the refused app:%s through prod-images: %v\n%s\nwant not found", tag, err, out)
			}
		}
	}
}

// rotation restarts the node on the same store with a trusted root that
// does not hold the fake sigstore's CA: the npm and PyPI versions that
// passed are now refused at download, so the rule holds after promotion,
// not only at it.
func (s *supplyChain) rotation(npm, uv, python string) func(*testing.T) {
	return func(t *testing.T) {
		other, err := fakesigstore.New()
		if err != nil {
			t.Fatal(err)
		}
		root, err := other.TrustedRootJSON()
		if err != nil {
			t.Fatal(err)
		}
		s.n.stop(t)
		n := s.shared.start(t, s.config(writeFile(t, "rotated_root.json", root)))
		group := n.url + "/repository/prod"
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "consumer", "version": "1.0.0", "private": true,
			"dependencies": map[string]string{"@acme/lib": "1.0.0"}})
		if out, err := npmRun(t, npm, dir, group, s.deployTok, "install", "--no-audit", "--no-fund"); err == nil || !strings.Contains(out, "403") {
			t.Errorf("npm install @acme/lib@1.0.0 after the rotation: %v, want a 403\n%s", err, out)
		}
		requireAudit(t, n, "", "", "npm:@acme/lib@1.0.0", "prod-provenance", "sigstore bundle not verified")

		out, err := uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--python", python, "--target", t.TempDir(),
			"--index-url", withToken(t, n.url+"/repository/prod-py/simple/", s.deployTok), "acme-lib==1.0.0")
		if err == nil || !strings.Contains(out, "403") {
			t.Errorf("uv pip install acme-lib==1.0.0 after the rotation: %v, want a 403\n%s", err, out)
		}
		requireAudit(t, n, "", "", "pypi:acme-lib@1.0.0", "prod-provenance", "sigstore bundle not verified")
	}
}

// requireAudit checks the audit log has a line for coords that action
// ("" any refusal: a decision other than allow, or a *_refuse action) in
// repo ("" any) records, by rule ("" any), with a reason containing
// reason.
func requireAudit(t *testing.T, n *node, action, repo, coords, rule, reason string) {
	t.Helper()
	var seen []auditLine
	for _, l := range n.audit(t) {
		if l.Coords != coords {
			continue
		}
		seen = append(seen, l)
		refusal := (l.Decision != "" && l.Decision != "allow") || strings.HasSuffix(l.Action, "_refuse")
		if (action == "" && !refusal) || (action != "" && l.Action != action) || (repo != "" && l.Repo != repo) {
			continue
		}
		if (rule == "" || l.Rule == rule || strings.Contains(l.Reason, rule)) && strings.Contains(l.Reason, reason) {
			t.Logf("audit: %s %s in %s by rule %q: %s", l.Action, coords, l.Repo, l.Rule, l.Reason)
			return
		}
	}
	t.Errorf("audit log has no %q line for %s in %q by rule %q with a reason containing %q; lines for it: %+v", action, coords, repo, rule, reason, seen)
}

// npmIntegrity returns the SHA-512 of name@version's tarball in registry,
// hex, from its dist.integrity.
func npmIntegrity(t *testing.T, registry, token, name, version string) string {
	t.Helper()
	doc := npmHostedPackument(t, registry, token, name)
	versions, _ := doc["versions"].(map[string]any)
	v, _ := versions[version].(map[string]any)
	dist, _ := v["dist"].(map[string]any)
	integrity, _ := dist["integrity"].(string)
	sum, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(integrity, "sha512-"))
	if err != nil || len(sum) != sha512.Size {
		t.Fatalf("%s@%s dist.integrity %q: %v", name, version, integrity, err)
	}
	return hex.EncodeToString(sum)
}

// cosignKeyPair generates a cosign key pair with an empty password in dir
// under name and returns the private and public key files.
func cosignKeyPair(t *testing.T, cosign, dir, name string) (key, pub string) {
	t.Helper()
	sub := filepath.Join(dir, name)
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	gen := exec.CommandContext(t.Context(), cosign, "generate-key-pair") //nolint:gosec // Test runs the client under test.
	gen.Dir, gen.Env = sub, append([]string{"HOME=" + sub, "COSIGN_PASSWORD="}, testutil.LoaderEnv()...)
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("cosign generate-key-pair: %v\n%s", err, out)
	}
	return filepath.Join(sub, "cosign.key"), filepath.Join(sub, "cosign.pub")
}

// writeFile writes content to name in a new temporary directory and
// returns its path.
func writeFile(t *testing.T, name string, content []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// sharedNode starts nodes, one after another, on one metadata store (a
// Postgres schema, or an in-memory store) and one blob directory, as a
// restarted deployment keeps its database and storage.
type sharedNode struct {
	dir, blobs, schema, dsn string
	store                   *testutil.Store
	starts                  int
}

func newSharedNode(t *testing.T) *sharedNode {
	t.Helper()
	dir := t.TempDir()
	s := &sharedNode{dir: dir, blobs: filepath.Join(dir, "blobs"), schema: "e2e_" + randHex(6), dsn: os.Getenv(dsnEnv)}
	if s.dsn != "" {
		dropSchemaAtCleanup(t, s.dsn, s.schema)
	} else {
		t.Logf("%s unset: running the server in-process on an in-memory metadata store", dsnEnv)
		s.store = testutil.NewStore()
	}
	return s
}

// start boots a node from cfgYAML (boot's verbs) on the shared store, with
// an audit log of its own.
func (s *sharedNode) start(t *testing.T, cfgYAML string) *node {
	t.Helper()
	s.starts++
	auditPath := filepath.Join(s.dir, fmt.Sprintf("audit-%d.log", s.starts))
	cfgPath := filepath.Join(s.dir, fmt.Sprintf("stowhouse-%d.yaml", s.starts))
	if err := os.WriteFile(cfgPath, fmt.Appendf(nil, cfgYAML, s.blobs, auditPath, s.schema), 0o600); err != nil { //nolint:gosec // G703: cfgPath is in t.TempDir.
		t.Fatal(err)
	}
	var n *node
	if s.dsn != "" {
		n = bootBinary(t, cfgPath, s.dsn, freeAddr(t))
	} else {
		n = bootInProcess(t, cfgPath, s.store, "127.0.0.1:0")
	}
	n.auditPath, n.cfgPath = auditPath, cfgPath
	waitReady(t, n, 60*time.Second)
	return n
}
