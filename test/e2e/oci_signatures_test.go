//go:build e2e

package e2e

import (
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// ociStagingConfig is the node CI publishes to: a hosted oci repository,
// staging, with no rule, readable anonymously (the second node proxies
// it). "pusher" (%[1]s) may read and write it. The doubled verbs are
// boot's.
const ociStagingConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: staging, format: oci, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  anonymous_read: true
  tokens:
    - {name: pusher, sha256: %[1]s, repositories: [staging], scopes: [read, write, delete]}
`

// ociProdConfig is the node deployments pull from: two oci proxies of
// staging (%[1]s, its URL), "signed" enforcing a signature rule and
// "attested" a provenance rule, both trusting the cosign key %[2]s (PEM,
// indented for the block scalar) and nothing else, and a hosted
// repository, "locked", enforcing the signature rule. "puller" (%[3]s)
// may read all three and "pusher" (%[4]s) write locked.
//
// Three more hosted repositories enforce the rules with a signing_grace
// (ADR 0034, SIG-7), so that an image can be signed where it is enforced:
// "graced" the signature rule, "graced-both" it and the provenance rule,
// both with ten minutes, and "brief" the signature rule with one second.
// "pusher" and "second" (%[5]s) may write them and "puller" read them.
const ociProdConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: signed, format: oci, type: proxy, upstream: {url: %[1]q, metadata_ttl: 1s}, policy: [signed]}
  - {name: attested, format: oci, type: proxy, upstream: {url: %[1]q, metadata_ttl: 1s}, policy: [attested]}
  - {name: locked, format: oci, type: hosted, policy: [signed]}
  - {name: graced, format: oci, type: hosted, policy: [graced]}
  - {name: graced-both, format: oci, type: hosted, policy: [graced, graced-attested]}
  - {name: brief, format: oci, type: hosted, policy: [brief]}
policy:
  rules:
    - name: signed
      type: signature
      on_error: fail-closed
      signature:
        keys:
          - |
%[2]s
    - name: attested
      type: provenance
      on_error: fail-closed
      provenance:
        keys:
          - |
%[2]s
    - name: graced
      type: signature
      on_error: fail-closed
      signature:
        signing_grace: 10m
        keys:
          - |
%[2]s
    - name: graced-attested
      type: provenance
      on_error: fail-closed
      provenance:
        signing_grace: 10m
        keys:
          - |
%[2]s
    - name: brief
      type: signature
      on_error: fail-closed
      signature:
        signing_grace: 1s
        keys:
          - |
%[2]s
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: puller, sha256: %[3]s, repositories: [signed, attested, locked, graced, graced-both, brief], scopes: [read]}
    - {name: pusher, sha256: %[4]s, repositories: [locked, graced, graced-both, brief], scopes: [read, write]}
    - {name: second, sha256: %[5]s, repositories: [graced, graced-both, brief], scopes: [read, write]}
`

// slsaPredicate is the SLSA v1 provenance predicate cosign attest signs.
const slsaPredicate = `{"buildDefinition":{"buildType":"https://example.com/e2e","externalParameters":{}},"runDetails":{"builder":{"id":"https://example.com/e2e-builder"}}}`

// TestOCISignatures signs and attests images with the real cosign, with a
// key and no transparency log (keyless needs Fulcio and Rekor online), and
// checks the signature and provenance rules judge them at pull:
//
//   - CI pushes to a staging repository with no rule and signs there: a
//     sigstore bundle as a referrer (cosign's default), a legacy signature
//     under sha256-<hex>.sig (--new-bundle-format=false), a SLSA
//     provenance attestation, and a multi-platform index signed alone.
//   - A second node proxies staging. Its "signed" proxy serves the signed
//     images and refuses the unsigned one with the rule's reason; a
//     platform manifest pulled by digest is covered by its index's
//     signature; cosign verify and verify-attestation pass through it.
//     Its "attested" proxy serves only the attested image.
//   - A hosted repository enforcing the signature rule accepts the push of
//     an unsigned image and refuses its pull.
//   - With signing_grace on the rules, the principal that pushed an image
//     signs and attests it in the enforcing repository itself (cosign
//     sign, as a bundle and under the legacy tag, and cosign attest), and
//     copies a signed image in with oras copy -r; meanwhile every other
//     principal is refused the image, and after the grace its pusher is
//     too.
func TestOCISignatures(t *testing.T) {
	t.Parallel()
	cosign := testutil.LookClient(t, "cosign")
	crane := testutil.LookClient(t, "crane")
	keys := t.TempDir()
	gen := exec.CommandContext(t.Context(), cosign, "generate-key-pair") //nolint:gosec // Test runs the client under test.
	gen.Dir, gen.Env = keys, append([]string{"HOME=" + keys, "COSIGN_PASSWORD="}, testutil.LoaderEnv()...)
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("cosign generate-key-pair: %v\n%s", err, out)
	}
	pub, err := os.ReadFile(filepath.Join(keys, "cosign.pub")) //nolint:gosec // Test file.
	if err != nil {
		t.Fatal(err)
	}
	keyRef := filepath.Join(keys, "cosign.key")
	pubRef := filepath.Join(keys, "cosign.pub")

	pushTok, pushDigest := newToken(t)
	staging := boot(t, fmt.Sprintf(ociStagingConfig, pushDigest), 60*time.Second)
	pullTok, pullDigest := newToken(t)
	indented := "            " + strings.ReplaceAll(strings.TrimSpace(string(pub)), "\n", "\n            ")
	secondTok, secondDigest := newToken(t)
	prod := boot(t, fmt.Sprintf(ociProdConfig, staging.url, indented, pullDigest, pushDigest, secondDigest), 60*time.Second)

	ci := newOCIClients(t, staging, pushTok)
	cosignFlags := []string{"--allow-http-registry", "--allow-insecure-registry"}
	sign := func(ref string, extra ...string) {
		t.Helper()
		ci.must(cosign, append(append([]string{"sign", "--key", keyRef, "--use-signing-config=false", "--tlog-upload=false"}, extra...), append(cosignFlags, ref)...)...)
	}
	push := func(image, content string) string {
		t.Helper()
		writeLayer(t, filepath.Join(ci.dir, "layer.tar"), "file.txt", content)
		ref := ci.host + "/staging/" + image + ":1.0"
		ci.must(crane, "append", "--insecure", "--oci-empty-base", "-f", "layer.tar", "-t", ref)
		return strings.TrimSpace(ci.must(crane, "digest", "--insecure", ref))
	}

	signed := push("signed", "signed\n")
	sign(ci.host + "/staging/signed@" + signed)
	legacy := push("legacy", "legacy\n")
	sign(ci.host+"/staging/legacy@"+legacy, "--new-bundle-format=false")
	unsigned := push("unsigned", "unsigned\n")
	attested := push("attested", "attested\n")
	if err := os.WriteFile(filepath.Join(ci.dir, "predicate.json"), []byte(slsaPredicate), 0o600); err != nil {
		t.Fatal(err)
	}
	ci.must(cosign, append([]string{"attest", "--key", keyRef, "--use-signing-config=false", "--tlog-upload=false",
		"--type", "slsaprovenance1", "--predicate", "predicate.json"}, append(cosignFlags, ci.host+"/staging/attested@"+attested)...)...)
	// A multi-platform index of two images, signed as cosign signs a tag:
	// the index alone.
	amd := push("multi-amd64", "amd64\n")
	arm := push("multi-arm64", "arm64\n")
	ci.must(crane, "copy", "--insecure", ci.host+"/staging/multi-amd64@"+amd, ci.host+"/staging/multi:amd64")
	ci.must(crane, "copy", "--insecure", ci.host+"/staging/multi-arm64@"+arm, ci.host+"/staging/multi:arm64")
	ci.must(crane, "index", "append", "--insecure", "-m", ci.host+"/staging/multi:amd64", "-m", ci.host+"/staging/multi:arm64", "-t", ci.host+"/staging/multi:1.0")
	index := strings.TrimSpace(ci.must(crane, "digest", "--insecure", ci.host+"/staging/multi:1.0"))
	sign(ci.host + "/staging/multi@" + index)

	deploy := newOCIClients(t, prod, pullTok)
	ref := func(repo, image, digest string) string {
		return deploy.host + "/" + repo + "/staging/" + image + "@" + digest
	}
	// Asking policy first (ADR 0091), with nothing cached: the signatures
	// are fetched to be judged, and the answers are those of the pulls below.
	for _, img := range []struct{ name, digest, want string }{
		{"signed", signed, "allowed"}, {"legacy", legacy, "allowed"}, {"multi", index, "allowed"}, {"unsigned", unsigned, "refused"},
	} {
		if got := evaluateOne(t, prod, pullTok, "signed", "oci:staging/"+img.name+"@"+img.digest); got.Outcome != img.want {
			t.Errorf("policy evaluation of %s: %+v, want %s", img.name, got, img.want)
		}
	}
	// The index's platform manifests are pulled by digest after it, as a
	// client pulls them: its signature covers them.
	for _, img := range []struct{ name, digest string }{{"signed", signed}, {"legacy", legacy}, {"multi", index}, {"multi", amd}, {"multi", arm}} {
		if out, err := deploy.run(crane, "manifest", "--insecure", ref("signed", img.name, img.digest)); err != nil {
			t.Errorf("pull of the signed %s@%s: %v\n%s", img.name, img.digest, err, out)
		}
	}
	if out, err := deploy.run(crane, "manifest", "--insecure", ref("signed", "unsigned", unsigned)); err == nil || !strings.Contains(out, "refused by stowhouse policy rule signed") {
		t.Errorf("pull of the unsigned image: %v\n%s", err, out)
	}
	prod.requireRefusal(t, "oci:staging/unsigned@"+unsigned, "signed", "no signature covers")
	deploy.must(cosign, append([]string{"verify", "--key", pubRef, "--insecure-ignore-tlog"}, append(cosignFlags, ref("signed", "signed", signed))...)...)

	// The provenance rule wants the attestation, not a signature.
	if out, err := deploy.run(crane, "manifest", "--insecure", ref("attested", "attested", attested)); err != nil {
		t.Errorf("pull of the attested image: %v\n%s", err, out)
	}
	if out, err := deploy.run(crane, "manifest", "--insecure", ref("attested", "signed", signed)); err == nil || !strings.Contains(out, "refused by stowhouse policy rule attested") {
		t.Errorf("pull of an image signed but not attested: %v\n%s", err, out)
	}
	deploy.must(cosign, append([]string{"verify-attestation", "--key", pubRef, "--insecure-ignore-tlog", "--type", "slsaprovenance1"},
		append(cosignFlags, ref("attested", "attested", attested))...)...)

	// A hosted repository enforcing the rule takes the push of an unsigned
	// image and refuses its pull, to cosign too, which reads the manifest
	// to sign it: images are signed where they are built and copied in
	// with their signatures.
	pusher := newOCIClients(t, prod, pushTok)
	writeLayer(t, filepath.Join(pusher.dir, "layer.tar"), "file.txt", "locked\n")
	out := pusher.must(crane, "append", "--insecure", "--oci-empty-base", "-f", "layer.tar", "-t", pusher.host+"/locked/app:1.0")
	lockedDigest := strings.TrimSpace(out[strings.LastIndex(out, "@")+1:])
	if out, err := deploy.run(crane, "manifest", "--insecure", deploy.host+"/locked/app@"+lockedDigest); err == nil || !strings.Contains(out, "refused by stowhouse policy rule signed") {
		t.Errorf("pull of an unsigned hosted image: %v\n%s", err, out)
	}
	if out, err := pusher.run(cosign, append([]string{"sign", "--key", keyRef, "--use-signing-config=false", "--tlog-upload=false"},
		append(cosignFlags, pusher.host+"/locked/app@"+lockedDigest)...)...); err == nil {
		t.Errorf("cosign signed an image the rule refuses to read:\n%s", out)
	}
	oras := testutil.LookClient(t, "oras")
	writeJSON(t, pusher.cfg, map[string]any{"auths": map[string]any{
		pusher.host: map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte("ci:" + pushTok))},
		ci.host:     map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte("ci:" + pushTok))},
	}})
	// oras copy -r reads the image back after its push, before its
	// signature: crane copies the image, then each referrer by digest.
	sigs := pusher.must(oras, "discover", "--plain-http", "--registry-config", pusher.cfg, "--format", "go-template",
		"--template", "{{range .referrers}}{{.digest}} {{end}}", ci.host+"/staging/signed@"+signed)
	pusher.must(crane, "cp", "--insecure", ci.host+"/staging/signed@"+signed, pusher.host+"/locked/copied:1.0")
	if out, err := deploy.run(crane, "manifest", "--insecure", deploy.host+"/locked/copied@"+signed); err == nil {
		t.Errorf("pull of a copied image before its signature: %s", out)
	}
	for _, s := range strings.Fields(sigs) {
		pusher.must(crane, "cp", "--insecure", ci.host+"/staging/signed@"+s, pusher.host+"/locked/copied@"+s)
	}
	if out, err := deploy.run(crane, "manifest", "--insecure", deploy.host+"/locked/copied@"+signed); err != nil {
		t.Errorf("pull of a signed image copied with its signature: %v\n%s", err, out)
	}
	deploy.must(cosign, append([]string{"verify", "--key", pubRef, "--insecure-ignore-tlog"}, append(cosignFlags, deploy.host+"/locked/copied@"+signed)...)...)

	// With signing_grace the pusher signs in the enforcing repository
	// itself. cosign reads the manifest it signs and oras copy -r reads
	// the image back before it pushes its referrers: both reads are the
	// pusher's, inside the grace. Nobody else reads the image meanwhile.
	second := newOCIClients(t, prod, secondTok)
	signKey := []string{"--key", keyRef, "--use-signing-config=false", "--tlog-upload=false"}
	verify := []string{"verify", "--key", pubRef, "--insecure-ignore-tlog"}
	pushTo := func(repo, image, content string) string {
		t.Helper()
		writeLayer(t, filepath.Join(pusher.dir, "layer.tar"), "file.txt", content)
		out := pusher.must(crane, "append", "--insecure", "--oci-empty-base", "-f", "layer.tar", "-t", pusher.host+"/"+repo+"/"+image+":1.0")
		return strings.TrimSpace(out[strings.LastIndex(out, "@")+1:])
	}
	refusedTo := func(c *ociClients, who, ref, rule string) {
		t.Helper()
		if out, err := c.run(crane, "manifest", "--insecure", ref); err == nil || !strings.Contains(out, "refused by stowhouse policy rule "+rule) {
			t.Errorf("pull by %s of %s: %v\n%s", who, ref, err, out)
		}
	}
	servedTo := func(c *ociClients, who, ref string) {
		t.Helper()
		if out, err := c.run(crane, "manifest", "--insecure", ref); err != nil {
			t.Errorf("pull by %s of %s: %v\n%s", who, ref, err, out)
		}
	}
	for _, tc := range []struct {
		image string
		extra []string
	}{{"bundle", nil}, {"legacy", []string{"--new-bundle-format=false"}}} {
		d := pushTo("graced", tc.image, tc.image+" in graced\n")
		ref := pusher.host + "/graced/" + tc.image + "@" + d
		refusedTo(deploy, "a reader in the grace", ref, "graced")
		refusedTo(second, "another writer in the grace", ref, "graced")
		if out, err := second.run(cosign, append(append([]string{"sign"}, signKey...), append(append(tc.extra, cosignFlags...), ref)...)...); err == nil {
			t.Errorf("cosign signed an image another principal pushed:\n%s", out)
		}
		refusedTo(deploy, "a reader after another principal's cosign sign", ref, "graced")
		pusher.must(cosign, append(append([]string{"sign"}, signKey...), append(append(tc.extra, cosignFlags...), ref)...)...)
		servedTo(deploy, "a reader once signed", ref)
		deploy.must(cosign, append(verify, append(cosignFlags, ref)...)...)
	}
	// Under both rules: cosign attest follows cosign sign, and reads the
	// manifest while the provenance rule still refuses it.
	both := pushTo("graced-both", "app", "signed and attested in place\n")
	bothRef := pusher.host + "/graced-both/app@" + both
	pusher.must(cosign, append(append([]string{"sign"}, signKey...), append(cosignFlags, bothRef)...)...)
	refusedTo(deploy, "a reader of an image signed, not yet attested", bothRef, "graced-attested")
	if err := os.WriteFile(filepath.Join(pusher.dir, "predicate.json"), []byte(slsaPredicate), 0o600); err != nil {
		t.Fatal(err)
	}
	pusher.must(cosign, append(append([]string{"attest"}, signKey...),
		append([]string{"--type", "slsaprovenance1", "--predicate", "predicate.json"}, append(cosignFlags, bothRef)...)...)...)
	servedTo(deploy, "a reader once signed and attested", bothRef)
	deploy.must(cosign, append(verify, append(cosignFlags, bothRef)...)...)
	deploy.must(cosign, append([]string{"verify-attestation", "--key", pubRef, "--insecure-ignore-tlog", "--type", "slsaprovenance1"}, append(cosignFlags, bothRef)...)...)

	// oras copy -r of a signed image, in one command, by tag and by
	// digest.
	for _, to := range []string{"graced/copied:1.0", "graced/copied-by-digest@" + signed} {
		pusher.must(oras, "copy", "-r", "--from-plain-http", "--to-plain-http", "--from-registry-config", pusher.cfg, "--to-registry-config", pusher.cfg,
			ci.host+"/staging/signed@"+signed, pusher.host+"/"+to)
		image, _, _ := strings.Cut(strings.TrimPrefix(to, "graced/"), ":")
		image, _, _ = strings.Cut(image, "@")
		ref := deploy.host + "/graced/" + image + "@" + signed
		servedTo(deploy, "a reader of an image copied with its signature", ref)
		deploy.must(cosign, append(verify, append(cosignFlags, ref)...)...)
	}

	// After the grace everyone is refused, the pusher too: cosign cannot
	// read what it would sign.
	late := pushTo("brief", "app", "pushed and left unsigned\n")
	lateRef := pusher.host + "/brief/app@" + late
	time.Sleep(1100 * time.Millisecond)
	refusedTo(pusher, "the pusher after the grace", lateRef, "brief")
	refusedTo(deploy, "a reader after the grace", lateRef, "brief")
	if out, err := pusher.run(cosign, append(append([]string{"sign"}, signKey...), append(cosignFlags, lateRef)...)...); err == nil {
		t.Errorf("cosign signed after the grace:\n%s", out)
	}
}
