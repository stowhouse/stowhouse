//go:build e2e

package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// replSourceConfig is the source of replication: hosted npm, PyPI and
// OCI repositories, the feed served (replication.source), a token "rw"
// that publishes and deletes (%[1]s its sha256) and a token "replica"
// that may only replicate (%[2]s). %[3]s..%[5]s are the blob directory,
// the audit log and the Postgres schema.
const replSourceConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %[3]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %[5]s}
replication: {source: true}
repositories:
  - {name: npmhosted, format: npm, type: hosted}
  - {name: pyhosted, format: pypi, type: hosted}
  - {name: images, format: oci, type: hosted}
osv: {enabled: false}
audit: {output: %[4]q}
auth:
  tokens:
    - {name: rw, sha256: %[1]s, repositories: ["*"], scopes: [read, write, delete]}
    - {name: replica, sha256: %[2]s, repositories: [npmhosted, pyhosted, images], scopes: [replicate]}
`

// replTargetConfig is the target: the same repositories, each pulling
// from the source at %[1]s with the token in replTokenEnv, and a licence
// rule on npm that refuses GPL; token "reader" (%[2]s) reads everything.
// %[3]s..%[5]s are as replSourceConfig's.
const replTargetConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %[3]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %[5]s}
policy:
  rules:
    - {name: no-gpl, type: licence, licence: {deny: [GPL-3.0-only]}}
repositories:
  - name: npmhosted
    format: npm
    type: hosted
    policy: [no-gpl]
    replication: {source_url: %[1]q, token_env: ` + replTokenEnv + `, interval: 200ms}
  - name: pyhosted
    format: pypi
    type: hosted
    replication: {source_url: %[1]q, token_env: ` + replTokenEnv + `, interval: 200ms}
  - name: images
    format: oci
    type: hosted
    replication: {source_url: %[1]q, token_env: ` + replTokenEnv + `, interval: 200ms}
osv: {enabled: false}
audit: {output: %[4]q}
auth:
  tokens:
    - {name: reader, sha256: %[2]s, repositories: ["*"], scopes: [read]}
`

// replFedSourceConfig is a source whose only replicate grant is a
// federation rule (ADR 0045 section 6, ADR 0023): the projected service
// account token of stowhouse:replica from the issuer at %[2]s may
// replicate npmhosted; token "rw" (%[1]s its sha256) publishes and
// deletes. %[3]s..%[5]s are as replSourceConfig's.
const replFedSourceConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %[3]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %[5]s}
replication: {source: true}
repositories:
  - {name: npmhosted, format: npm, type: hosted}
osv: {enabled: false}
audit: {output: %[4]q}
auth:
  tokens:
    - {name: rw, sha256: %[1]s, repositories: ["*"], scopes: [read, write, delete]}
  federation:
    - name: replica
      issuer: %[2]q
      audience: stowhouse-source
      claims: {sub: "system:serviceaccount:stowhouse:replica"}
      repositories: [npmhosted]
      scopes: [replicate]
`

// replFedTargetConfig is a target that holds no source secret: it sends
// the workload identity token in the file %[2]s to the source at %[1]s.
// Token "reader" (%[3]s) reads; %[4]s..%[6]s are the blob directory, the
// audit log and the Postgres schema.
const replFedTargetConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %[4]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %[6]s}
repositories:
  - name: npmhosted
    format: npm
    type: hosted
    replication: {source_url: %[1]q, token_file: %[2]q, interval: 200ms}
osv: {enabled: false}
audit: {output: %[5]q}
auth:
  tokens:
    - {name: reader, sha256: %[3]s, repositories: ["*"], scopes: [read]}
`

// replTokenEnv holds the replica's source token on the target.
const replTokenEnv = "STOWHOUSE_E2E_REPLICA_TOKEN" //nolint:gosec // The name of a variable, not a credential.

// replNode is a node that can be stopped and booted again on the same
// metadata (the same Postgres schema, or the same in-memory store) and
// blob directory.
type replNode struct {
	*node
	cfgPath string
	store   *testutil.Store // nil on Postgres
	dsn     string
}

// bootRepl writes cfg (format with args, then the blob directory, the
// audit log and a fresh schema) and boots it.
func bootRepl(t *testing.T, cfg string, args ...any) *replNode {
	t.Helper()
	dir := t.TempDir()
	schema := "e2e_" + randHex(6)
	cfgPath := filepath.Join(dir, "stowhouse.yaml")
	args = append(args, filepath.Join(dir, "blobs"), filepath.Join(dir, "audit.log"), schema)
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(cfg, args...)), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &replNode{cfgPath: cfgPath, dsn: os.Getenv(dsnEnv)}
	if r.dsn != "" {
		dropSchemaAtCleanup(t, r.dsn, schema)
	} else {
		r.store = testutil.NewStore()
	}
	r.start(t)
	r.auditPath = filepath.Join(dir, "audit.log")
	return r
}

// start boots the node on its configuration and metadata.
func (r *replNode) start(t *testing.T) {
	t.Helper()
	if r.store == nil {
		r.node = bootBinary(t, r.cfgPath, r.dsn, freeAddr(t))
	} else {
		r.node = bootInProcess(t, r.cfgPath, r.store, "127.0.0.1:0")
	}
	r.node.cfgPath = r.cfgPath
	waitReady(t, r.node, 60*time.Second)
}

// restart stops the node and boots it again.
func (r *replNode) restart(t *testing.T) {
	t.Helper()
	audit := r.auditPath
	r.stop(t)
	r.start(t)
	r.auditPath = audit
}

// eventually polls ok until it holds or a minute has passed.
func eventually(t *testing.T, what string, n *node, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within a minute\nlogs:\n%s", what, n.logs.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// npmVersions returns the versions of name a registry serves to token,
// or nil when it serves no packument.
func npmVersions(t *testing.T, registry, token, name string) map[string]any {
	t.Helper()
	code, body, err := tokenGet(t, registry+"/"+strings.Replace(name, "/", "%2f", 1), token)
	if err != nil || code != http.StatusOK {
		return nil
	}
	var doc struct {
		Versions map[string]any `json:"versions"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Versions
}

// metric returns the value of the sample of metric name on n whose
// labels include every one of labels (as `key="value"`), or -1.
func metric(t *testing.T, n *node, name string, labels ...string) float64 {
	t.Helper()
	code, body, err := get(t.Context(), n.url+"/metrics")
	if err != nil || code != http.StatusOK {
		t.Fatalf("GET /metrics: %d %v", code, err)
	}
	sc := bufio.NewScanner(strings.NewReader(body))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		series, v, ok := strings.Cut(sc.Text(), " ")
		if !ok || !strings.HasPrefix(series, name+"{") {
			continue
		}
		all := true
		for _, l := range labels {
			all = all && strings.Contains(series, l)
		}
		if all {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				t.Fatal(err)
			}
			return f
		}
	}
	return -1
}

// TestReplication runs a source and a target installation (ADR 0045):
// npm, uv and crane publish an npm package, a Python distribution and an
// image the source's cosign attestation covers; the target pulls them
// with a replicate-scope token and serves them to npm, uv, crane and
// cosign; a version the target's licence rule refuses is recorded as a
// refusal and not served; an unpublish on the source removes the version
// on the target; and a restarted target resumes from its cursor.
func TestReplication(t *testing.T) {
	t.Parallel()
	npmBin := testutil.LookClient(t, "npm")
	uv := testutil.LookClient(t, "uv")
	python := testutil.LookClient(t, "python3")
	crane := testutil.LookClient(t, "crane")
	cosign := testutil.LookClient(t, "cosign")

	rwTok, rwDig := newToken(t)
	replTok, replDig := newToken(t)
	readTok, readDig := newToken(t)
	src := bootRepl(t, replSourceConfig, rwDig, replDig)

	// The source: publish with the real clients.
	const hello, gpl = "@repl/hello", "@repl/gpl"
	srcNPM := src.url + "/repository/npmhosted"
	for _, v := range []string{"1.0.0", "1.1.0"} {
		if out, err := npmRun(t, npmBin, npmHostedPackage(t, hello, v), srcNPM, rwTok, "publish"); err != nil {
			t.Fatalf("npm publish %s: %v\n%s", v, err, out)
		}
	}
	gplDir := npmHostedPackage(t, gpl, "1.0.0")
	writeJSON(t, filepath.Join(gplDir, "package.json"), map[string]any{"name": gpl, "version": "1.0.0", "main": "index.js", "license": "GPL-3.0-only"})
	if out, err := npmRun(t, npmBin, gplDir, srcNPM, rwTok, "publish"); err != nil {
		t.Fatalf("npm publish %s: %v\n%s", gpl, err, out)
	}
	proj := writeProject(t, "stw-repl-lib", "0.1.0")
	if out, err := uvRun(t, uv, proj, "build", "--no-cache"); err != nil {
		t.Fatalf("uv build: %v\n%s", err, out)
	}
	dists, _ := filepath.Glob(filepath.Join(proj, "dist", "*"))
	if out, err := uvRun(t, uv, proj, append([]string{"publish", "--publish-url", src.url + "/repository/pyhosted/legacy/", "--no-cache",
		"--username", "__token__", "--password", rwTok}, dists...)...); err != nil {
		t.Fatalf("uv publish: %v\n%s", err, out)
	}
	ci := newOCIClients(t, src.node, rwTok)
	writeLayer(t, filepath.Join(ci.dir, "layer.tar"), "replicated.txt", "hello from the source\n")
	ci.must(crane, "append", "--insecure", "--oci-empty-base", "-f", "layer.tar", "-t", ci.ref("repl/app:1.0"))
	digest := strings.TrimSpace(ci.must(crane, "digest", "--insecure", ci.ref("repl/app:1.0")))
	keys := t.TempDir()
	gen := exec.CommandContext(t.Context(), cosign, "generate-key-pair") //nolint:gosec // Test runs the client under test.
	gen.Dir, gen.Env = keys, append([]string{"HOME=" + keys, "COSIGN_PASSWORD="}, testutil.LoaderEnv()...)
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("cosign generate-key-pair: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(ci.dir, "predicate.json"), []byte(slsaPredicate), 0o600); err != nil {
		t.Fatal(err)
	}
	cosignFlags := []string{"--allow-http-registry", "--allow-insecure-registry"}
	ci.must(cosign, append([]string{"attest", "--key", filepath.Join(keys, "cosign.key"), "--use-signing-config=false", "--tlog-upload=false",
		"--type", "slsaprovenance1", "--predicate", "predicate.json"}, append(cosignFlags, ci.ref("repl/app@"+digest))...)...)

	// The target pulls all of it.
	setenv(t, replTokenEnv, replTok)
	tgt := bootRepl(t, replTargetConfig, src.url, readDig)
	tgtNPM := tgt.url + "/repository/npmhosted"
	eventually(t, "npm replicated", tgt.node, func() bool { return npmVersions(t, tgtNPM, readTok, hello)["1.1.0"] != nil })
	if got := npmHostedInstall(t, npmBin, tgtNPM, readTok, hello, "1.0.0"); got != "1.0.0" {
		t.Errorf("npm installed %s from the target", got)
	}
	index := withToken(t, tgt.url+"/repository/pyhosted/simple/", readTok)
	eventually(t, "PyPI replicated", tgt.node, func() bool {
		code, _, _ := tokenGet(t, tgt.url+"/repository/pyhosted/simple/stw-repl-lib/", readTok)
		return code == http.StatusOK
	})
	target := t.TempDir()
	if out, err := uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--python", python, "--target", target,
		"--index-url", index, "stw-repl-lib==0.1.0"); err != nil || !exists(filepath.Join(target, "stw_repl_lib-0.1.0.dist-info")) {
		t.Errorf("uv pip install from the target: %v\n%s", err, out)
	}
	deploy := newOCIClients(t, tgt.node, readTok)
	eventually(t, "image replicated", tgt.node, func() bool {
		out, err := deploy.run(crane, "digest", "--insecure", deploy.ref("repl/app:1.0"))
		return err == nil && strings.TrimSpace(out) == digest
	})
	deploy.must(crane, "export", "--insecure", deploy.ref("repl/app@"+digest), "fs.tar")
	if got := tarFile(t, filepath.Join(deploy.dir, "fs.tar"), "replicated.txt"); got != "hello from the source\n" {
		t.Errorf("pulled layer = %q", got)
	}
	eventually(t, "attestation replicated", tgt.node, func() bool {
		_, err := deploy.run(cosign, append([]string{"verify-attestation", "--key", filepath.Join(keys, "cosign.pub"), "--insecure-ignore-tlog",
			"--type", "slsaprovenance1"}, append(cosignFlags, deploy.ref("repl/app@"+digest))...)...)
		return err == nil
	})

	// The target's rule refuses the GPL version: refused, recorded for
	// retry, audited, and not served.
	eventually(t, "refusal recorded", tgt.node, func() bool {
		return metric(t, tgt.node, "stowhouse_replication_retry_records", `repo="npmhosted"`) > 0
	})
	if v := npmVersions(t, tgtNPM, readTok, gpl); v["1.0.0"] != nil {
		t.Errorf("the target serves the refused version: %v", v)
	}
	refused := false
	for _, l := range tgt.audit(t) {
		refused = refused || (l.Action == "import_refuse" && strings.Contains(l.Reason, "no-gpl"))
	}
	if !refused {
		t.Error("the target's audit log has no import_refuse by no-gpl")
	}

	// A delete on the source reaches the target.
	if out, err := npmRun(t, npmBin, t.TempDir(), srcNPM, rwTok, "unpublish", hello+"@1.1.0"); err != nil {
		t.Fatalf("npm unpublish: %v\n%s", err, out)
	}
	eventually(t, "unpublish replicated", tgt.node, func() bool {
		vs := npmVersions(t, tgtNPM, readTok, hello)
		return vs["1.1.0"] == nil && vs["1.0.0"] != nil
	})

	// A restarted target resumes from its cursor: it applies the version
	// published while it was down, and only the pages after its cursor.
	before := metric(t, tgt.node, "stowhouse_replication_records_total", `repo="npmhosted"`, `op="put"`)
	tgt.stop(t)
	if out, err := npmRun(t, npmBin, npmHostedPackage(t, hello, "1.2.0"), srcNPM, rwTok, "publish"); err != nil {
		t.Fatalf("npm publish 1.2.0: %v\n%s", err, out)
	}
	tgt.restart(t)
	eventually(t, "replicated after the restart", tgt.node, func() bool { return npmVersions(t, tgt.url+"/repository/npmhosted", readTok, hello)["1.2.0"] != nil })
	// The target counts a page's records after it has applied the page, so
	// the version can be served before the counter has its first increment
	// since the restart; the series does not exist until then, and metric
	// reads that as -1.
	eventually(t, "records counted after the restart", tgt.node, func() bool {
		return metric(t, tgt.node, "stowhouse_replication_records_total", `repo="npmhosted"`, `op="put"`) > 0
	})
	after := metric(t, tgt.node, "stowhouse_replication_records_total", `repo="npmhosted"`, `op="put"`)
	if after <= 0 || after >= before {
		t.Errorf("records applied after the restart %v, before it %v: the target did not resume from its cursor", after, before)
	}
	if vs := npmVersions(t, tgt.url+"/repository/npmhosted", readTok, hello); vs["1.1.0"] != nil {
		t.Errorf("the deleted version came back after the restart: %v", vs)
	}
}

// TestReplicationFederation runs ADR 0045's recommended setup: the target
// holds no source secret, only a token_file with a Kubernetes-shaped
// workload identity token, and the source maps that identity to replicate
// with a federation rule. npm publishes on the source, the target
// replicates, an unpublish on the source reaches the target after the
// token in the file has been replaced, as the kubelet replaces a projected
// one; another service account's token is refused the feed.
func TestReplicationFederation(t *testing.T) {
	t.Parallel()
	npmBin := testutil.LookClient(t, "npm")
	k8s := testutil.NewOIDCProvider(t, "unused", false)
	k8s.RotateKey(testutil.AlgES256)
	mint := func(serviceAccount string) string {
		return k8s.MintWorkloadToken("stowhouse-source", testutil.KubernetesClaims("stowhouse", serviceAccount))
	}

	rwTok, rwDig := newToken(t)
	readTok, readDig := newToken(t)
	src := bootRepl(t, replFedSourceConfig, rwDig, k8s.URL)
	feed := src.url + "/api/v1/replication/npmhosted/feed"
	if code, body := bearer(t, http.MethodGet, feed, mint("intruder"), ""); code != http.StatusForbidden && code != http.StatusUnauthorized {
		t.Errorf("feed with another service account's token: %d %s, want 401 or 403", code, body)
	}

	const hello = "@repl/fed"
	srcNPM := src.url + "/repository/npmhosted"
	for _, v := range []string{"1.0.0", "1.1.0"} {
		if out, err := npmRun(t, npmBin, npmHostedPackage(t, hello, v), srcNPM, rwTok, "publish"); err != nil {
			t.Fatalf("npm publish %s: %v\n%s", v, err, out)
		}
	}

	tokenFile := filepath.Join(t.TempDir(), "token")
	writeToken := func() {
		t.Helper()
		if err := os.WriteFile(tokenFile, []byte(mint("replica")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeToken()
	tgt := bootRepl(t, replFedTargetConfig, src.url, tokenFile, readDig)
	tgtNPM := tgt.url + "/repository/npmhosted"
	eventually(t, "npm replicated", tgt.node, func() bool { return npmVersions(t, tgtNPM, readTok, hello)["1.1.0"] != nil })
	if got := npmHostedInstall(t, npmBin, tgtNPM, readTok, hello, "1.0.0"); got != "1.0.0" {
		t.Errorf("npm installed %s from the target", got)
	}

	writeToken()
	if out, err := npmRun(t, npmBin, t.TempDir(), srcNPM, rwTok, "unpublish", hello+"@1.1.0"); err != nil {
		t.Fatalf("npm unpublish: %v\n%s", err, out)
	}
	eventually(t, "unpublish replicated", tgt.node, func() bool {
		vs := npmVersions(t, tgtNPM, readTok, hello)
		return vs["1.1.0"] == nil && vs["1.0.0"] != nil
	})
}
