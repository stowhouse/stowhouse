//go:build e2e

package e2e

import (
	"encoding/base64"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakenotation"
)

// notationProdConfig is the node deployments pull from: two oci proxies
// of staging (%[1]s, its URL) and a hosted repository. "signed" and
// "locked" enforce a signature rule whose notation trust policy trusts
// the signing certificate %[2]s (PEM, indented for the block scalar)
// under its subject and nothing else; "stamped" enforces the same with
// the timestamp authority's root %[3]s besides, so that it serves only
// signatures the authority countersigned. "puller" (%[4]s) may read all
// three and the group "all" of locked and signed, and "pusher" (%[5]s)
// write locked.
const notationProdConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: signed, format: oci, type: proxy, upstream: {url: %[1]q, metadata_ttl: 1s}, policy: [notary]}
  - {name: stamped, format: oci, type: proxy, upstream: {url: %[1]q, metadata_ttl: 1s}, policy: [notary-stamped]}
  - {name: locked, format: oci, type: hosted, policy: [notary]}
  - {name: all, format: oci, type: group, group: {members: [locked, signed]}}
policy:
  rules:
    - name: notary
      type: signature
      on_error: fail-closed
      signature:
        notation:
          ca_certificates:
            - |
%[2]s
          trusted_identities: ["x509.subject: C=US, ST=WA, O=Notary, CN=e2e"]
    - name: notary-stamped
      type: signature
      on_error: fail-closed
      signature:
        notation:
          ca_certificates:
            - |
%[2]s
          tsa_certificates:
            - |
%[3]s
          trusted_identities: ["x509.subject: C=US, ST=WA, O=Notary, CN=e2e"]
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: puller, sha256: %[4]s, repositories: [signed, stamped, locked, all], scopes: [read]}
    - {name: pusher, sha256: %[5]s, repositories: [locked], scopes: [read, write]}
`

// notationTrustPolicy is the verifying client's own trust policy: the
// trust store "e2e" and the signing certificate's subject, for every
// repository.
const notationTrustPolicy = `{"version":"1.0","trustPolicies":[{"name":"e2e","registryScopes":["*"],
"signatureVerification":{"level":"strict"},"trustStores":["ca:e2e"],
"trustedIdentities":["x509.subject: C=US, ST=WA, O=Notary, CN=e2e"]}]}`

// TestOCINotation signs images with the real notation (SIG-8, ADR 0056)
// and checks that a signature rule with a notation trust policy judges
// them at pull:
//
//   - CI pushes to a staging repository with no rule and signs there with
//     `notation sign`: a JWS envelope stored through the referrers tag
//     schema (notation's default), a COSE envelope through the referrers
//     API, a multi-platform index signed alone, a signature with an
//     RFC 3161 timestamp, and one by a certificate the rule does not
//     trust.
//   - A second node proxies staging. Its "signed" proxy serves the signed
//     images and refuses the unsigned one and the one signed by the other
//     certificate with the rule's reason; `notation verify` passes
//     through it. Its "stamped" proxy, whose rule has the timestamp
//     authority's certificate, serves only the timestamped signature.
//   - A hosted repository enforcing the rule refuses a copied image until
//     its signature is copied after it.
func TestOCINotation(t *testing.T) {
	t.Parallel()
	notation := testutil.LookClient(t, "notation")
	crane := testutil.LookClient(t, "crane")

	tsa, err := fakenotation.NewTSA()
	if err != nil {
		t.Fatal(err)
	}
	tsaSrv := httptest.NewServer(tsa)
	t.Cleanup(tsaSrv.Close)

	pushTok, pushDigest := newToken(t)
	staging := boot(t, fmt.Sprintf(ociStagingConfig, pushDigest), 60*time.Second)
	ci := newOCIClients(t, staging, pushTok)
	// notation keeps its keys, trust store and trust policy under
	// XDG_CONFIG_HOME, and reads the registry credentials from its
	// environment.
	notationEnv := func(c *ociClients, token string) string {
		cfg := filepath.Join(filepath.Dir(filepath.Dir(c.cfg)), "config")
		c.env = append(c.env, "XDG_CONFIG_HOME="+cfg, "NOTATION_USERNAME=ci", "NOTATION_PASSWORD="+token)
		return filepath.Join(cfg, "notation")
	}
	ciCfg := notationEnv(ci, pushTok)
	ci.must(notation, "cert", "generate-test", "--default", "e2e")
	cert, err := os.ReadFile(filepath.Join(ciCfg, "localkeys", "e2e.crt")) //nolint:gosec // Test file.
	if err != nil {
		t.Fatal(err)
	}
	indent := func(pem string) string {
		const pad = "              "
		return pad + strings.ReplaceAll(strings.TrimSpace(pem), "\n", "\n"+pad)
	}
	tsaRoot := filepath.Join(ci.dir, "tsa-root.crt")
	if err := os.WriteFile(tsaRoot, []byte(tsa.Root.PEM()), 0o600); err != nil {
		t.Fatal(err)
	}

	pullTok, pullDigest := newToken(t)
	prod := boot(t, fmt.Sprintf(notationProdConfig, staging.url, indent(string(cert)), indent(tsa.Root.PEM()), pullDigest, pushDigest), 60*time.Second)

	sign := func(ref string, extra ...string) {
		t.Helper()
		ci.must(notation, append(append([]string{"sign", "--insecure-registry"}, extra...), ref)...)
	}
	push := func(image, content string) string {
		t.Helper()
		writeLayer(t, filepath.Join(ci.dir, "layer.tar"), "file.txt", content)
		ref := ci.host + "/staging/" + image + ":1.0"
		ci.must(crane, "append", "--insecure", "--oci-empty-base", "-f", "layer.tar", "-t", ref)
		return strings.TrimSpace(ci.must(crane, "digest", "--insecure", ref))
	}
	stagingRef := func(image, digest string) string { return ci.host + "/staging/" + image + "@" + digest }

	jws := push("jws", "jws\n")
	sign(stagingRef("jws", jws))
	cose := push("cose", "cose\n")
	sign(stagingRef("cose", cose), "--signature-format", "cose", "--force-referrers-tag=false")
	unsigned := push("unsigned", "unsigned\n")
	stamped := push("stamped", "stamped\n")
	sign(stagingRef("stamped", stamped), "--timestamp-url", tsaSrv.URL, "--timestamp-root-cert", tsaRoot)
	// A multi-platform index of two images, signed as notation signs a
	// tag: the index alone.
	amd := push("multi-amd64", "amd64\n")
	arm := push("multi-arm64", "arm64\n")
	ci.must(crane, "copy", "--insecure", stagingRef("multi-amd64", amd), ci.host+"/staging/multi:amd64")
	ci.must(crane, "copy", "--insecure", stagingRef("multi-arm64", arm), ci.host+"/staging/multi:arm64")
	ci.must(crane, "index", "append", "--insecure", "-m", ci.host+"/staging/multi:amd64", "-m", ci.host+"/staging/multi:arm64", "-t", ci.host+"/staging/multi:1.0")
	index := strings.TrimSpace(ci.must(crane, "digest", "--insecure", ci.host+"/staging/multi:1.0"))
	sign(stagingRef("multi", index))
	// An image signed with a certificate the rule does not trust.
	ci.must(notation, "cert", "generate-test", "someone-else")
	foreign := push("foreign", "foreign\n")
	sign(stagingRef("foreign", foreign), "--key", "someone-else")

	deploy := newOCIClients(t, prod, pullTok)
	deployCfg := notationEnv(deploy, pullTok)
	ref := func(repo, image, digest string) string {
		return deploy.host + "/" + repo + "/staging/" + image + "@" + digest
	}
	// The index's platform manifests are pulled by digest after it, as a
	// client pulls them: its signature covers them.
	for _, img := range []struct{ name, digest string }{{"jws", jws}, {"cose", cose}, {"stamped", stamped}, {"multi", index}, {"multi", amd}, {"multi", arm}} {
		if out, err := deploy.run(crane, "manifest", "--insecure", ref("signed", img.name, img.digest)); err != nil {
			t.Errorf("pull of the signed %s@%s: %v\n%s", img.name, img.digest, err, out)
		}
	}
	if out, err := deploy.run(crane, "manifest", "--insecure", ref("signed", "unsigned", unsigned)); err == nil || !strings.Contains(out, "refused by stowhouse policy rule notary") {
		t.Errorf("pull of the unsigned image: %v\n%s", err, out)
	}
	prod.requireRefusal(t, "oci:staging/unsigned@"+unsigned, "notary", "no signature covers")
	if out, err := deploy.run(crane, "manifest", "--insecure", ref("signed", "foreign", foreign)); err == nil || !strings.Contains(out, "refused by stowhouse policy rule notary") {
		t.Errorf("pull of the image signed by another certificate: %v\n%s", err, out)
	}
	prod.requireRefusal(t, "oci:staging/foreign@"+foreign, "notary", "does not contain any trusted certificate")

	// notation verify through the proxy, with the client's own trust
	// policy and trust store: it reads the image's descriptor, its
	// referrers and the signature manifests and blobs.
	if err := os.MkdirAll(deployCfg, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deployCfg, "trustpolicy.json"), []byte(notationTrustPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(deploy.dir, "e2e.crt")
	if err := os.WriteFile(certFile, cert, 0o600); err != nil { //nolint:gosec // Test file.
		t.Fatal(err)
	}
	deploy.must(notation, "cert", "add", "--type", "ca", "--store", "e2e", certFile)
	for _, img := range []struct{ name, digest string }{{"jws", jws}, {"cose", cose}, {"multi", index}} {
		deploy.must(notation, "verify", "--insecure-registry", ref("signed", img.name, img.digest))
	}
	if out, err := deploy.run(notation, "verify", "--insecure-registry", ref("signed", "unsigned", unsigned)); err == nil {
		t.Errorf("notation verified an image the rule refuses to serve:\n%s", out)
	}

	// The rule with a timestamp authority serves the countersigned
	// signature and refuses one without a timestamp.
	if out, err := deploy.run(crane, "manifest", "--insecure", ref("stamped", "stamped", stamped)); err != nil {
		t.Errorf("pull of the timestamped image: %v\n%s", err, out)
	}
	if out, err := deploy.run(crane, "manifest", "--insecure", ref("stamped", "jws", jws)); err == nil || !strings.Contains(out, "refused by stowhouse policy rule notary-stamped") {
		t.Errorf("pull of an image signed without a timestamp: %v\n%s", err, out)
	}
	prod.requireRefusal(t, "oci:staging/jws@"+jws, "notary-stamped", "no timestamp countersignature")

	// A hosted repository enforcing the rule: an image copied in is
	// refused until its signature follows it.
	pusher := newOCIClients(t, prod, pushTok)
	oras := testutil.LookClient(t, "oras")
	auth := base64.StdEncoding.EncodeToString([]byte("ci:" + pushTok))
	writeJSON(t, pusher.cfg, map[string]any{"auths": map[string]any{
		pusher.host: map[string]string{"auth": auth},
		ci.host:     map[string]string{"auth": auth},
	}})
	sigs := pusher.must(oras, "discover", "--plain-http", "--registry-config", pusher.cfg, "--format", "go-template",
		"--template", "{{range .referrers}}{{.digest}} {{end}}", stagingRef("cose", cose))
	if len(strings.Fields(sigs)) != 1 {
		t.Fatalf("referrers of the signed image in staging = %q, want its signature", sigs)
	}
	pusher.must(crane, "cp", "--insecure", stagingRef("cose", cose), pusher.host+"/locked/copied:1.0")
	if out, err := deploy.run(crane, "manifest", "--insecure", deploy.host+"/locked/copied@"+cose); err == nil || !strings.Contains(out, "refused by stowhouse policy rule notary") {
		t.Errorf("pull of a copied image before its signature: %v\n%s", err, out)
	}
	// notation reads the image before it signs it (a HEAD), and the rule
	// refuses that read: an image is signed in staging, not here.
	notationEnv(pusher, pushTok)
	if err := os.CopyFS(filepath.Join(filepath.Dir(filepath.Dir(pusher.cfg)), "config"), os.DirFS(filepath.Dir(ciCfg))); err != nil {
		t.Fatal(err)
	}
	if out, err := pusher.run(notation, "sign", "--insecure-registry", pusher.host+"/locked/copied@"+cose); err == nil || !strings.Contains(out, "403") {
		t.Errorf("notation sign in the enforcing repository: %v\n%s", err, out)
	}
	for _, s := range strings.Fields(sigs) {
		pusher.must(crane, "cp", "--insecure", stagingRef("cose", s), pusher.host+"/locked/copied@"+s)
	}
	if out, err := deploy.run(crane, "manifest", "--insecure", deploy.host+"/locked/copied@"+cose); err != nil {
		t.Errorf("pull of a signed image copied with its signature: %v\n%s", err, out)
	}
	deploy.must(notation, "verify", "--insecure-registry", deploy.host+"/locked/copied@"+cose)
	// And through a group: of the hosted member's image, and of one only
	// the proxy member has.
	deploy.must(notation, "verify", "--insecure-registry", deploy.host+"/all/copied@"+cose)
	deploy.must(notation, "verify", "--insecure-registry", deploy.host+"/all/staging/jws@"+jws)
}
