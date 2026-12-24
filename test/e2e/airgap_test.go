//go:build e2e

package e2e

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/server"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// airgapConfig is a node with hosted npm, PyPI and OCI repositories and
// no upstream of any kind: the air-gapped side has nothing to fetch from.
// "rw" reads and writes every repository; %[1]s is its sha256 and the
// doubled verbs are boot's.
const airgapConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npmhosted, format: npm, type: hosted}
  - {name: pyhosted, format: pypi, type: hosted}
  - {name: images, format: oci, type: hosted}
osv: {enabled: false}
access: {enabled: true}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: rw, sha256: %[1]s, repositories: ["*"], scopes: [read, write]}
`

// airgapNode is a booted node and the means to run export and import
// against its database and blob store: the stowhouse binary when the
// nodes run on Postgres, the bundle package on the in-process store
// otherwise (another process cannot reach that store).
type airgapNode struct {
	*node
	store *testutil.Store // nil on Postgres
	bin   string
}

func bootAirgap(t *testing.T, cfgYAML string) *airgapNode {
	t.Helper()
	dsn := os.Getenv(dsnEnv)
	if dsn != "" {
		n := boot(t, cfgYAML, 60*time.Second)
		return &airgapNode{node: n, bin: buildStowhouse(t)}
	}
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.log")
	cfgPath := filepath.Join(dir, "stowhouse.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(cfgYAML, filepath.Join(dir, "blobs"), auditPath, "unused")), 0o600); err != nil {
		t.Fatal(err)
	}
	store := testutil.NewStore()
	n := bootInProcess(t, cfgPath, store, "127.0.0.1:0")
	n.auditPath, n.cfgPath = auditPath, cfgPath
	waitReady(t, n, 60*time.Second)
	return &airgapNode{node: n, store: store}
}

// blobs opens the node's blob store as the CLI does.
func (a *airgapNode) blobs(t *testing.T, cfg *config.Config) *blob.FS {
	t.Helper()
	fs, err := blob.NewFS(t.Context(), cfg.Storage.Blob.FS.Path)
	if err != nil {
		t.Fatal(err)
	}
	fs.SetPinner(server.StorePinner(a.store, cfg.GC.PinTTL.Std()))
	t.Cleanup(func() { _ = fs.Close() })
	return fs
}

// export writes a signed bundle of every repository to path.
func (a *airgapNode) export(t *testing.T, path string, key ed25519.PrivateKey) {
	t.Helper()
	if a.store == nil {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		setenv(t, "STOWHOUSE_E2E_BUNDLE_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
		a.cli(t, "export", "-config", a.cfgPath, "-out", path, "-signing-key-env", "STOWHOUSE_E2E_BUNDLE_KEY")
		return
	}
	cfg, err := config.Load(a.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // Test path.
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := bundle.Export(t.Context(), f, bundle.ExportOptions{Store: a.store, Blobs: a.blobs(t, cfg),
		Repositories: cfg.Repositories, Signers: []ed25519.PrivateKey{key}, Version: "e2e"}); err != nil {
		t.Fatalf("export: %v", err)
	}
}

// importBundle imports path, trusting pubFile's key, and returns what the
// import printed (the CLI) or its report.
func (a *airgapNode) importBundle(t *testing.T, path, pubFile string, pub ed25519.PublicKey) string {
	t.Helper()
	if a.store == nil {
		return a.cli(t, "import", "-config", a.cfgPath, "-trusted-key", pubFile, path)
	}
	cfg, err := config.Load(a.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	bs := a.blobs(t, cfg)
	f, err := os.Open(path) //nolint:gosec // Test path.
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	roots, err := sigstore.Load(cfg.SupplyChain.Sigstore, nil)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := bundle.Import(t.Context(), f, bundle.ImportOptions{Store: a.store, Blobs: bs, Config: cfg,
		TrustedKeys: []ed25519.PublicKey{pub}, Actor: "e2e", TempDir: t.TempDir(),
		Engines: bundle.PolicyEngines(a.store, provenance.NewFacts(a.store, bs, roots))})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	var b strings.Builder
	for k, c := range rep.Counts {
		fmt.Fprintf(&b, "%s: %d written, %d identical, %d refused\n", k, c.Written, c.Identical, c.Refused)
	}
	return b.String()
}

// cli runs the stowhouse binary against the node's database.
func (a *airgapNode) cli(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), a.bin, args...) //nolint:gosec // Test binary.
	cmd.Env = append(os.Environ(), nodeDSNEnv+"="+os.Getenv(dsnEnv))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("stowhouse %s: %v\n%s", args[0], err, out)
	}
	return string(out)
}

// TestAirGap publishes an npm package with npm, a wheel and an sdist with
// uv and an image with crane to a connected node, exports a signed bundle
// of it, imports the bundle into a second node that has no upstream at
// all, and installs everything from the second node with npm, uv, pip and
// crane (ADR 0039).
func TestAirGap(t *testing.T) {
	t.Parallel()
	npmBin := testutil.LookClient(t, "npm")
	uv := testutil.LookClient(t, "uv")
	python := testutil.LookClient(t, "python3")
	crane := testutil.LookClient(t, "crane")

	tokA, digA := newToken(t)
	tokB, digB := newToken(t)
	a := bootAirgap(t, fmt.Sprintf(airgapConfig, digA))
	b := bootAirgap(t, fmt.Sprintf(airgapConfig, digB))

	// Connected side: publish with the real clients.
	const npmName = "@airgap/hello"
	if out, err := npmRun(t, npmBin, npmHostedPackage(t, npmName, "1.0.0"), a.url+"/repository/npmhosted", tokA, "publish"); err != nil {
		t.Fatalf("npm publish: %v\n%s", err, out)
	}
	proj := writeProject(t, "stw-airgap-lib", "0.1.0")
	if out, err := uvRun(t, uv, proj, "build", "--no-cache"); err != nil {
		t.Fatalf("uv build: %v\n%s", err, out)
	}
	dists, _ := filepath.Glob(filepath.Join(proj, "dist", "*"))
	if out, err := uvRun(t, uv, proj, append([]string{"publish", "--publish-url", a.url + "/repository/pyhosted/legacy/", "--no-cache",
		"--username", "__token__", "--password", tokA}, dists...)...); err != nil {
		t.Fatalf("uv publish: %v\n%s", err, out)
	}
	ca := newOCIClients(t, a.node, tokA)
	writeLayer(t, filepath.Join(ca.dir, "layer.tar"), "hello.txt", "hello from the connected side\n")
	ca.must(crane, "append", "--insecure", "--oci-empty-base", "-f", "layer.tar", "-t", ca.ref("airgap/app:1.0"))
	digest := strings.TrimSpace(ca.must(crane, "digest", "--insecure", ca.ref("airgap/app:1.0")))

	// Carry the bundle across.
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pder, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubFile := filepath.Join(t.TempDir(), "bundle.pub")
	if err := os.WriteFile(pubFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pder}), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "airgap.tar")
	a.export(t, path, priv)
	out := b.importBundle(t, path, pubFile, pub)
	t.Logf("import:\n%s", out)
	if !strings.Contains(out, "hosted_version: 2 written") || !strings.Contains(out, "oci_manifest: 1 written") {
		t.Errorf("import counts:\n%s", out)
	}
	// A second import of the same bundle writes nothing.
	if again := b.importBundle(t, path, pubFile, pub); strings.Contains(again, "hosted_version: 1 written") || strings.Contains(again, "hosted_version: 2 written") {
		t.Errorf("repeat import wrote again:\n%s", again)
	}

	// Air-gapped side: install with the real clients.
	if got := npmHostedInstall(t, npmBin, b.url+"/repository/npmhosted", tokB, npmName, "1.0.0"); got != "1.0.0" {
		t.Errorf("npm installed %s", got)
	}
	index := withToken(t, b.url+"/repository/pyhosted/simple/", tokB)
	target := t.TempDir()
	if out, err := uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--python", python, "--target", target,
		"--index-url", index, "stw-airgap-lib==0.1.0"); err != nil || !exists(filepath.Join(target, "stw_airgap_lib-0.1.0.dist-info")) {
		t.Errorf("uv pip install: %v\n%s", err, out)
	}
	venv := filepath.Join(t.TempDir(), "venv")
	if out, err := uvRun(t, python, t.TempDir(), "-m", "venv", venv); err != nil {
		t.Fatalf("python3 -m venv: %v\n%s", err, out)
	}
	if out, err := pipRun(t, filepath.Join(venv, "bin", "pip"), "install", "--no-cache-dir", "--only-binary", ":all:",
		"--index-url", index, "stw-airgap-lib==0.1.0"); err != nil {
		t.Errorf("pip install: %v\n%s", err, out)
	}
	cb := newOCIClients(t, b.node, tokB)
	if got := strings.TrimSpace(cb.must(crane, "digest", "--insecure", cb.ref("airgap/app:1.0"))); got != digest {
		t.Errorf("crane digest on the air-gapped node = %s, want %s", got, digest)
	}
	cb.must(crane, "export", "--insecure", cb.ref("airgap/app@"+digest), "fs.tar")
	if got := tarFile(t, filepath.Join(cb.dir, "fs.tar"), "hello.txt"); got != "hello from the connected side\n" {
		t.Errorf("pulled layer = %q", got)
	}
}
