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

// npmHostedConfig is a node with one hosted npm repository and three
// tokens: "publisher" may read and write it (npm reads the packument
// before it publishes or changes it; write does not imply read),
// "installer" may only read it, and "maintainer" may also delete
// (unpublish). %[1]s..%[3]s are their sha256s; the doubled verbs are
// boot's.
const npmHostedConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npmhosted, format: npm, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[1]s, repositories: [npmhosted], scopes: [read, write]}
    - {name: installer, sha256: %[2]s, repositories: [npmhosted], scopes: [read]}
    - {name: maintainer, sha256: %[3]s, repositories: [npmhosted], scopes: [read, write, delete]}
`

// npmHostedPackage writes a package directory for name@version.
func npmHostedPackage(t *testing.T, name, version string) string {
	t.Helper()
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{
		"name": name, "version": version, "main": "index.js", "license": "MIT",
		"description": "stowhouse hosted e2e",
	})
	if err := os.WriteFile(filepath.Join(dir, "index.js"), []byte(fmt.Sprintf("module.exports = %q;\n", version)), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// npmHostedInstall installs name@spec into a clean project with token and
// returns the version installed.
func npmHostedInstall(t *testing.T, npm, registry, token, name, spec string) string {
	t.Helper()
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{
		"name": "consumer", "version": "1.0.0", "private": true,
		"dependencies": map[string]any{name: spec},
	})
	if out, err := npmRun(t, npm, dir, registry, token, "install"); err != nil {
		t.Fatalf("npm install %s@%s: %v\n%s", name, spec, err, out)
	}
	return npmVersion(t, dir, name)
}

// npmHostedPackument GETs name's full packument.
func npmHostedPackument(t *testing.T, registry, token, name string) map[string]any {
	t.Helper()
	code, body, err := tokenGet(t, registry+"/"+strings.Replace(name, "/", "%2f", 1)+"?write=true", token)
	if err != nil || code != http.StatusOK {
		t.Fatalf("GET packument %s: %d %v %s", name, code, err, body)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// TestHostedNPM publishes a scoped package with npm publish to a hosted
// repository, installs it with npm from clean projects, and drives npm
// dist-tag, npm deprecate and npm unpublish against it.
func TestHostedNPM(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	pubTok, pubDigest := newToken(t)
	instTok, instDigest := newToken(t)
	maintTok, maintDigest := newToken(t)
	n := boot(t, fmt.Sprintf(npmHostedConfig, pubDigest, instDigest, maintDigest), 60*time.Second)
	registry := n.url + "/repository/npmhosted"
	const name = "@e2e/hello"

	for _, v := range []string{"1.0.0", "1.1.0"} {
		if out, err := npmRun(t, npm, npmHostedPackage(t, name, v), registry, pubTok, "publish"); err != nil {
			t.Fatalf("npm publish %s@%s: %v\n%s", name, v, err, out)
		}
	}
	if got := npmHostedInstall(t, npm, registry, instTok, name, "^1.0.0"); got != "1.1.0" {
		t.Errorf("installed %s, want 1.1.0", got)
	}

	// Publishing over a version, or without write, fails.
	out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.1.0"), registry, pubTok, "publish")
	if err == nil || !strings.Contains(out, "cannot publish over the previously published versions") {
		t.Errorf("republish: %v\n%s", err, out)
	}
	if out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.2.0"), registry, instTok, "publish"); err == nil {
		t.Errorf("publish with a read-only token succeeded:\n%s", out)
	}

	// npm dist-tag.
	if out, err := npmRun(t, npm, t.TempDir(), registry, pubTok, "dist-tag", "add", name+"@1.0.0", "stable"); err != nil {
		t.Fatalf("npm dist-tag add: %v\n%s", err, out)
	}
	out, err = npmRun(t, npm, t.TempDir(), registry, instTok, "dist-tag", "ls", name)
	if err != nil || !strings.Contains(out, "stable: 1.0.0") || !strings.Contains(out, "latest: 1.1.0") {
		t.Errorf("npm dist-tag ls: %v\n%s", err, out)
	}
	if got := npmHostedInstall(t, npm, registry, instTok, name, "stable"); got != "1.0.0" {
		t.Errorf("installed %s@stable = %s, want 1.0.0", name, got)
	}

	// npm dist-tag rm takes a tag away again, and not without write.
	if out, err := npmRun(t, npm, t.TempDir(), registry, pubTok, "dist-tag", "add", name+"@1.0.0", "old"); err != nil {
		t.Fatalf("npm dist-tag add old: %v\n%s", err, out)
	}
	if out, err := npmRun(t, npm, t.TempDir(), registry, instTok, "dist-tag", "rm", name, "old"); err == nil {
		t.Errorf("dist-tag rm with a read-only token succeeded:\n%s", out)
	}
	if out, err := npmRun(t, npm, t.TempDir(), registry, pubTok, "dist-tag", "rm", name, "old"); err != nil {
		t.Fatalf("npm dist-tag rm: %v\n%s", err, out)
	}
	out, err = npmRun(t, npm, t.TempDir(), registry, instTok, "dist-tag", "ls", name)
	if err != nil || strings.Contains(out, "old:") || !strings.Contains(out, "stable: 1.0.0") {
		t.Errorf("npm dist-tag ls after rm: %v\n%s", err, out)
	}

	// npm deprecate.
	if out, err := npmRun(t, npm, t.TempDir(), registry, pubTok, "deprecate", name+"@1.0.0", "use 1.1.0"); err != nil {
		t.Fatalf("npm deprecate: %v\n%s", err, out)
	}
	doc := npmHostedPackument(t, registry, instTok, name)
	versions, _ := doc["versions"].(map[string]any)
	if v, _ := versions["1.0.0"].(map[string]any); v["deprecated"] != "use 1.1.0" {
		t.Errorf("1.0.0 after npm deprecate: %v", v)
	}

	// npm unpublish of one version needs delete.
	if out, err := npmRun(t, npm, t.TempDir(), registry, pubTok, "unpublish", name+"@1.1.0"); err == nil {
		t.Errorf("unpublish without the delete scope succeeded:\n%s", out)
	}
	if out, err := npmRun(t, npm, t.TempDir(), registry, maintTok, "unpublish", name+"@1.1.0"); err != nil {
		t.Fatalf("npm unpublish: %v\n%s", err, out)
	}
	doc = npmHostedPackument(t, registry, instTok, name)
	versions, _ = doc["versions"].(map[string]any)
	tags, _ := doc["dist-tags"].(map[string]any)
	if _, ok := versions["1.1.0"]; ok || tags["latest"] != "1.0.0" {
		t.Errorf("after unpublish: versions %v dist-tags %v", versions, tags)
	}
	if got := npmHostedInstall(t, npm, registry, instTok, name, "^1.0.0"); got != "1.0.0" {
		t.Errorf("installed %s after unpublish, want 1.0.0", got)
	}

	var published, deleted int
	for _, l := range n.audit(t) {
		switch {
		case l.Action == "hosted_publish" && l.Principal == "publisher":
			published++
		case l.Action == "hosted_delete" && l.Principal == "maintainer" && l.Coords == "npm:"+name+"@1.1.0":
			deleted++
		}
	}
	if published != 2 || deleted != 1 {
		t.Errorf("audit: %d publishes by publisher (want 2), %d deletes of 1.1.0 by maintainer (want 1)", published, deleted)
	}
}
