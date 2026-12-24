//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/migrate"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// migrateConfig is a node with no repository of its own and runtime
// repositories on: every repository of the test is created by the
// migration.
const migrateConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
runtime_repositories: {enabled: true, poll_interval: 1s}
osv: {enabled: false}
access: {enabled: true}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ro, sha256: %[1]s, repositories: ["*"], scopes: [read]}
`

// migrateFrom runs `stowhouse migrate` against the node's database, or the
// package on the in-process store, and returns what it printed.
func (a *airgapNode) migrateFrom(t *testing.T, product string, src *fakeupstream.Legacy, apply bool) string {
	t.Helper()
	if a.store == nil {
		args := []string{"migrate", product, "-config", a.cfgPath, "-url", src.URL, "-user-env", "STOWHOUSE_E2E_MIGRATE_USER", "-password-env", "STOWHOUSE_E2E_MIGRATE_PASS"}
		if apply {
			args = append(args, "-apply")
		}
		return a.cli(t, args...)
	}
	cfg, err := config.Load(a.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	bs := a.blobs(t, cfg)
	roots, err := sigstore.Load(cfg.SupplyChain.Sigstore, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := migrate.NewClient(migrate.ClientOptions{URL: src.URL, Credentials: migrate.Credentials{Username: "admin", Password: "e2e-pass"}})
	if err != nil {
		t.Fatal(err)
	}
	source := migrate.NewNexus(c)
	if product == "artifactory" {
		source = migrate.NewArtifactory(c)
	}
	rep, err := migrate.Run(t.Context(), migrate.Options{Source: source, Client: c, Store: a.store, Blobs: bs, Config: cfg, Apply: apply,
		PinTTL: cfg.GC.PinTTL.Std(), Engines: bundle.PolicyEngines(a.store, provenance.NewFacts(a.store, bs, roots))})
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	var b strings.Builder
	for _, r := range rep.Repositories {
		if r.Content != nil {
			fmt.Fprintf(&b, "%s: %d already held, %d copied\n", r.Target, r.Content.Held, r.Content.Copied)
		}
	}
	for _, i := range rep.Items {
		fmt.Fprintf(&b, "%+v\n", i)
	}
	return b.String()
}

// TestMigrate moves hosted repositories out of a fake Nexus and a fake
// Artifactory into a running node, which serves them to npm, uv, go and
// crane without a restart, and repeats the run to find everything held
// (ADR 0074).
func TestMigrate(t *testing.T) {
	setenv(t, "STOWHOUSE_E2E_MIGRATE_USER", "admin")
	setenv(t, "STOWHOUSE_E2E_MIGRATE_PASS", "e2e-pass")
	for _, product := range []string{"nexus", "artifactory"} {
		t.Run(product, func(t *testing.T) { testMigrate(t, product) })
	}
}

func testMigrate(t *testing.T, product string) {
	src, hosted, raw := fakeupstream.NewArtifactory(t), "local", "generic"
	if product == "nexus" {
		src, hosted, raw = fakeupstream.NewNexus(t), "hosted", "raw"
	}
	src.RequireAuth("admin", "e2e-pass", false)
	at := time.Date(2024, 2, 3, 4, 5, 6, 0, time.UTC)
	for name, format := range map[string]string{"npm-old": "npm", "py-old": "pypi", "go-old": "go", "images-old": "docker", "files-old": raw} {
		src.AddRepo(name, format, hosted, nil)
	}
	npm := fakeupstream.NewNPM(t)
	npm.Add(t, "stw-migrated", "1.0.0", nil, at)
	npm.Add(t, "stw-migrated", "1.1.0", nil, at.Add(time.Hour))
	src.PutNPM(t, "npm-old", npm)
	pypi := fakeupstream.NewPyPI(t)
	pypi.Add(t, "stw-migrated", "0.1.0", nil, at)
	src.PutPyPI(t, "py-old", pypi)
	mods := fakeupstream.NewGo(t)
	mods.Add(t, "migrated.example/lib", "v1.0.0", map[string]string{"lib.go": "package lib\n"}, at)
	src.PutGo(t, "go-old", mods)
	images := fakeupstream.NewOCI(t)
	img := images.AddImage(t, "team/app", "1.0", "linux/amd64", "linux/arm64")
	src.PutOCI(t, "images-old", images)
	blob := bytes.Repeat([]byte("0123456789abcdef"), 1<<16)
	src.Put(t, "files-old", fakeupstream.LegacyFile{Path: "tools/big.bin", Body: blob, Modified: at, By: "ci"})

	tok, dig := newToken(t)
	n := bootAirgap(t, fmt.Sprintf(migrateConfig, dig))
	n.migrateFrom(t, product, src, false)
	if code, _, err := tokenGet(t, n.url+"/repository/npm-old/stw-migrated", tok); err != nil || code != http.StatusNotFound {
		t.Fatalf("the plan changed the node: %d %v", code, err)
	}
	t.Logf("applied:\n%s", n.migrateFrom(t, product, src, true))

	// The running node takes the new repositories within a poll.
	deadline := time.Now().Add(30 * time.Second)
	for {
		code, body, err := tokenGet(t, n.url+"/repository/files-old/tools/big.bin", tok)
		if err == nil && code == http.StatusOK {
			if body != string(blob) {
				t.Error("the migrated file differs")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the node does not serve the migrated repository: %d %v", code, err)
		}
		time.Sleep(200 * time.Millisecond)
	}

	t.Run("npm", func(t *testing.T) {
		bin := testutil.LookClient(t, "npm")
		if got := npmHostedInstall(t, bin, n.url+"/repository/npm-old", tok, "stw-migrated", "latest"); got != "1.1.0" {
			t.Errorf("npm installed %s, want the source's latest", got)
		}
	})
	t.Run("uv", func(t *testing.T) {
		bin, python := testutil.LookClient(t, "uv"), testutil.LookClient(t, "python3")
		target := t.TempDir()
		if out, err := uvRun(t, bin, t.TempDir(), "pip", "install", "--no-cache", "--python", python, "--target", target,
			"--index-url", withToken(t, n.url+"/repository/py-old/simple/", tok), "stw-migrated==0.1.0"); err != nil || !exists(filepath.Join(target, "stw_migrated-0.1.0.dist-info")) {
			t.Errorf("uv pip install: %v\n%s", err, out)
		}
	})
	t.Run("crane", func(t *testing.T) {
		bin := testutil.LookClient(t, "crane")
		c := newOCIClients(t, n.node, tok)
		ref := strings.Replace(c.ref("team/app:1.0"), "/images/", "/images-old/", 1)
		if got := strings.TrimSpace(c.must(bin, "digest", "--insecure", ref)); got != img.Index {
			t.Errorf("crane digest = %s, want %s", got, img.Index)
		}
		c.must(bin, "validate", "--insecure", "--remote", ref)
	})
	t.Run("go", func(t *testing.T) {
		e := newGoEnv(t, testutil.LookClient(t, "go"), tlsFront(t, n.url), "off", tok)
		e.proxy = strings.TrimSuffix(e.proxy, "/go") + "/go-old"
		if out, err := e.run(t, t.TempDir(), "mod", "download", "-json", "migrated.example/lib@v1.0.0"); err != nil || !strings.Contains(out, `"Sum": "h1:`) {
			t.Errorf("go mod download: %v\n%s", err, out)
		}
	})
	again := n.migrateFrom(t, product, src, true)
	if strings.Contains(again, " 1 copied") || strings.Contains(again, " 2 copied") || !strings.Contains(again, "2 already held, 0 copied") {
		t.Errorf("a repeat copied again:\n%s", again)
	}
}

// besideConfig is docs/migration.md's first stage: a proxy of the old
// server, with its credentials, and the hosted repository its versions are
// promoted into. %[2]s is the old server's repository URL.
const besideConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: npm-old-proxy
    format: npm
    type: proxy
    upstream:
      url: %[2]q
      credentials: {username_env: STOWHOUSE_E2E_MIGRATE_USER, password_env: STOWHOUSE_E2E_MIGRATE_PASS}
  - {name: npm-prod, format: npm, type: hosted, hosted: {deployment: read_only}}
osv: {enabled: false}
access: {enabled: true}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: rw, sha256: %[1]s, repositories: ["*"], scopes: [read, write]}
`

// TestMigrateBeside runs stowhouse in front of the old server and promotes
// what was pulled through it (docs/migration.md, stage 1).
func TestMigrateBeside(t *testing.T) {
	setenv(t, "STOWHOUSE_E2E_MIGRATE_USER", "admin")
	setenv(t, "STOWHOUSE_E2E_MIGRATE_PASS", "e2e-pass")
	src := fakeupstream.NewNexus(t)
	src.RequireAuth("admin", "e2e-pass", false)
	src.AddRepo("npm-old", "npm", "hosted", nil)
	npm := fakeupstream.NewNPM(t)
	npm.Add(t, "stw-beside", "1.0.0", nil, time.Date(2024, 2, 3, 4, 5, 6, 0, time.UTC))
	src.PutNPM(t, "npm-old", npm)
	tok, dig := newToken(t)
	n := bootAirgap(t, fmt.Sprintf(besideConfig, dig, src.URL+"/repository/npm-old"))
	bin := testutil.LookClient(t, "npm")
	if got := npmHostedInstall(t, bin, n.url+"/repository/npm-old-proxy", tok, "stw-beside", "1.0.0"); got != "1.0.0" {
		t.Fatalf("npm installed %s through the proxy", got)
	}
	if code, body := promotePost(t, n.url, tok, `{"from":"npm-old-proxy","to":"npm-prod","package":"stw-beside","version":"1.0.0","dist_tags":true}`); code != http.StatusCreated {
		t.Fatalf("promotion: %d %v", code, body)
	}
	if got := npmHostedInstall(t, bin, n.url+"/repository/npm-prod", tok, "stw-beside", "latest"); got != "1.0.0" {
		t.Errorf("npm installed %s from prod", got)
	}
}
