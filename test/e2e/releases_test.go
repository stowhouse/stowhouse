//go:build e2e

package e2e

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

const releaseKeyEnv = "STOWHOUSE_E2E_RELEASE_KEY"

const releasesConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm-dev, format: npm, type: hosted}
  - {name: npm-prod, format: npm, type: hosted, hosted: {deployment: read_only}}
  - {name: npm-strict, format: npm, type: hosted, policy: [no-other]}
  - {name: images-dev, format: oci, type: hosted}
  - {name: images-prod, format: oci, type: hosted, hosted: {deployment: read_only}}
  - {name: files-dev, format: generic, type: hosted}
  - {name: files-prod, format: generic, type: hosted, hosted: {deployment: read_only}}
policy:
  rules:
    - {name: no-other, type: licence, packages: ["@e2e/other"], licence: {deny: [MIT], on_unknown: deny}}
osv: {enabled: false}
releases: {signing_key_envs: [` + releaseKeyEnv + `]}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: pipeline, sha256: %[1]s, repositories: ["*"], scopes: [read, write, delete]}
    - {name: installer, sha256: %[2]s, repositories: [npm-prod, images-prod, files-prod], scopes: [read]}
`

// TestReleases makes a release of two npm packages, an image and a file,
// verifies its manifest without the server, and promotes it: none of it while
// a rule refuses one version, all of it otherwise, for real clients to use.
func TestReleases(t *testing.T) {
	npm, crane := testutil.LookClient(t, "npm"), testutil.LookClient(t, "crane")
	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat("r", ed25519.SeedSize)))
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	setenv(t, releaseKeyEnv, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "release.pub"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), 0o600); err != nil {
		t.Fatal(err)
	}
	pipeline, pipelineSum := newToken(t)
	installer, installerSum := newToken(t)
	n := boot(t, fmt.Sprintf(releasesConfig, pipelineSum, installerSum), 60*time.Second, releaseKeyEnv+"="+os.Getenv(releaseKeyEnv))
	bin := buildStowhouse(t)
	stow := func(want int, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // The binary under test.
		cmd.Dir, cmd.Env = dir, []string{"STOWHOUSE_URL=" + n.url, "STOWHOUSE_TOKEN=" + pipeline}
		out, _ := cmd.CombinedOutput()
		if got := cmd.ProcessState.ExitCode(); got != want {
			t.Fatalf("stowhouse %s: exit %d, want %d\n%s", strings.Join(args, " "), got, want, out)
		}
		return string(out)
	}
	get := func(token, path string) int {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, n.url+path, nil) //nolint:gosec // Test server.
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req) //nolint:gosec // Test server.
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	for _, name := range []string{"@e2e/web", "@e2e/other"} {
		if out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.0.0"), n.url+"/repository/npm-dev", pipeline, "publish"); err != nil {
			t.Fatalf("npm publish: %v\n%s", err, out)
		}
	}
	var layer bytes.Buffer
	tw := tar.NewWriter(&layer)
	if err := tw.WriteHeader(&tar.Header{Name: "app", Mode: 0o755, Size: 3}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte("app"))
	_ = tw.Close()
	if err := os.WriteFile(filepath.Join(dir, "layer.tar"), layer.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	push := newCraneEnv(t, crane, n.url, pipeline)
	if out, err := push.run(t, "append", "-f", filepath.Join(dir, "layer.tar"), "-t", push.ref("images-dev", "e2e/web:1.0")); err != nil {
		t.Fatalf("crane append: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	stow(0, "artifact", "put", "notes.txt", "files-dev/web/notes.txt")

	create := []string{"release", "create", "-file", "files-dev/web/notes.txt", "e2e/web", "1.0", "npm-dev/@e2e/web@1.0.0", "npm-dev/@e2e/other@1.0.0", "images-dev/e2e/web@1.0"}
	if out := stow(0, create...); strings.Count(out, "present ") != 4 || !strings.Contains(out, ", signed") {
		t.Errorf("create = %s", out)
	}
	stow(0, create...) // The same again is no error.
	stow(1, "release", "create", "e2e/web", "1.0", "npm-dev/@e2e/web@1.0.0")
	stow(0, "release", "manifest", "e2e/web", "1.0")
	if out := stow(0, "release", "verify", "-trusted-key", "release.pub", "-url", "http://127.0.0.1:1", "release.json"); !strings.Contains(out, "npm-dev/@e2e/other@1.0.0") {
		t.Errorf("verify = %s", out)
	}

	// One version is refused: nothing is promoted, not the image either.
	rest := []string{"images-dev=images-prod", "files-dev=files-prod"}
	if out := stow(1, append([]string{"release", "promote", "e2e/web", "1.0", "npm-dev=npm-strict"}, rest...)...); !strings.Contains(out, "no-other") || !strings.Contains(out, "nothing was promoted") {
		t.Errorf("refused promotion = %s", out)
	}
	for _, path := range []string{"/repository/npm-strict/@e2e%2Fweb", "/v2/images-prod/e2e/web/manifests/1.0", "/repository/files-prod/web/notes.txt"} {
		if code := get(pipeline, path); code != http.StatusNotFound {
			t.Errorf("after the refusal %s = %d", path, code)
		}
	}
	promote := append([]string{"release", "promote", "e2e/web", "1.0", "npm-dev=npm-prod"}, rest...)
	if out := stow(0, promote...); strings.Count(out, "promoted ") != 4 {
		t.Errorf("promotion = %s", out)
	}
	if out := stow(0, promote...); strings.Count(out, "unchanged ") != 4 {
		t.Errorf("promoted again = %s", out)
	}

	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, "package.json"), []byte(`{"name":"consumer","version":"1.0.0","private":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := npmRun(t, npm, project, n.url+"/repository/npm-prod", installer, "install", "@e2e/web@1.0.0", "@e2e/other@1.0.0"); err != nil {
		t.Fatalf("npm install: %v\n%s", err, out)
	}
	pull := newCraneEnv(t, crane, n.url, installer)
	from, err := push.run(t, "digest", push.ref("images-dev", "e2e/web:1.0"))
	if err != nil {
		t.Fatal(from, err)
	}
	if to, err := pull.run(t, "digest", pull.ref("images-prod", "e2e/web:1.0")); err != nil || to != from {
		t.Errorf("the image in the target = %s, %v, want %s", to, err, from)
	}
	if out, err := pull.run(t, "pull", pull.ref("images-prod", "e2e/web:1.0"), filepath.Join(dir, "image.tar")); err != nil {
		t.Errorf("crane pull: %v\n%s", err, out)
	}
	if code := get(installer, "/repository/files-prod/web/notes.txt"); code != http.StatusOK {
		t.Errorf("the file in the target = %d", code)
	}

	// The release does not keep what it names, and says that it is gone.
	stow(0, "artifact", "rm", "files-dev/web/notes.txt")
	if out := stow(0, "release", "show", "e2e/web", "1.0"); !strings.Contains(out, "gone ") || !strings.Contains(out, "npm-prod") {
		t.Errorf("show = %s", out)
	}
	if out := stow(1, promote...); !strings.Contains(out, "notes.txt") {
		t.Errorf("promoted with a file gone = %s", out)
	}
	audited, err := os.ReadFile(n.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if log := string(audited); strings.Count(log, `"release_create"`) != 3 || strings.Count(log, `"release_promote"`) != 3 {
		t.Errorf("want one event for each repository of the release and each target:\n%s", log)
	}
}
