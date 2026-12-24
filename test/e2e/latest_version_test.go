//go:build e2e

package e2e

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// latestConfig is a node with a hosted npm repository, one more that serves
// no version before it is a week old, and a hosted PyPI one, a token that
// publishes to all and one that reads some packages of them.
const latestConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npmhosted, format: npm, type: hosted}
  - {name: npmwaiting, format: npm, type: hosted, policy: [min-age]}
  - {name: pyhosted, format: pypi, type: hosted}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 7d}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[1]s, repositories: [npmhosted, npmwaiting, pyhosted], scopes: [read, write]}
    - {name: installer, sha256: %[2]s, repositories: [npmhosted, npmwaiting, pyhosted], scopes: [read], paths: ["@e2e/*", "stw-*"]}
`

// TestLatestVersion publishes with real npm and uv, and curl alone finds
// and downloads the newest version with the token CI installs with: by
// version and not by date, without a prerelease until it is asked for,
// one file of several by a pattern, and with the client's own refusal of
// a version policy refuses.
func TestLatestVersion(t *testing.T) {
	t.Parallel()
	npm, uv, curl := testutil.LookClient(t, "npm"), testutil.LookClient(t, "uv"), testutil.LookClient(t, "curl")
	pub, pubSum := newToken(t)
	inst, instSum := newToken(t)
	n := boot(t, fmt.Sprintf(latestConfig, pubSum, instSum), 60*time.Second)
	header := filepath.Join(t.TempDir(), "header")
	if err := os.WriteFile(header, []byte("Authorization: Bearer "+inst+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	publish := func(repo, name, version string, args ...string) {
		t.Helper()
		if out, err := npmRun(t, npm, npmHostedPackage(t, name, version), n.url+"/repository/"+repo, pub, append([]string{"publish"}, args...)...); err != nil {
			t.Fatalf("npm publish %s@%s: %v\n%s", name, version, err, out)
		}
	}
	// get returns the status and the body curl ends at, without the
	// environment's proxy.
	get := func(repo, name, rest string) (string, []byte) {
		t.Helper()
		out := filepath.Join(t.TempDir(), "out")
		cmd := exec.CommandContext(t.Context(), curl, "-sSL", "--noproxy", "*", "-H", "@"+header, "-o", out, "-w", "%{http_code}", //nolint:gosec // Test runs the curl found on PATH.
			n.url+"/api/v1/hosted/"+repo+"/packages/"+url.PathEscape(name)+"/latest"+rest)
		code, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("curl %s of %s: %v\n%s", rest, name, err, code)
		}
		b, err := os.ReadFile(out) //nolint:gosec // Written above.
		if err != nil {
			t.Fatal(err)
		}
		return string(code), b
	}
	type latest struct {
		Version string
		Files   []struct{ Name, SHA256 string }
	}
	find := func(repo, name, query string) latest {
		t.Helper()
		var v latest
		code, body := get(repo, name, query)
		if err := json.Unmarshal(body, &v); err != nil || code != "200" {
			t.Fatalf("latest of %s%s = %s %s, %v", name, query, code, body, err)
		}
		return v
	}

	const tool = "@e2e/tool"
	publish("npmhosted", tool, "1.10.0")
	publish("npmhosted", tool, "1.9.0", "--tag", "maintenance")
	publish("npmhosted", tool, "2.0.0-rc.1", "--tag", "next")
	for query, want := range map[string]string{"": "1.10.0", "?prefix=1.9": "1.9.0", "?prerelease=true": "2.0.0-rc.1"} {
		v := find("npmhosted", tool, query)
		if v.Version != want || len(v.Files) != 1 {
			t.Errorf("latest%s = %+v, want %s", query, v, want)
			continue
		}
		code, tarball := get("npmhosted", tool, "/download"+query)
		sum := sha256.Sum256(tarball)
		if code != "200" || hex.EncodeToString(sum[:]) != v.Files[0].SHA256 || packedVersion(t, tarball) != want {
			t.Errorf("download%s = %s, %d bytes with sha256 %x; want %s's %s", query, code, len(tarball), sum, want, v.Files[0].SHA256)
		}
	}

	// Policy judges the download: curl is told what npm is.
	publish("npmwaiting", tool, "1.0.0")
	if v := find("npmwaiting", tool, ""); v.Version != "1.0.0" {
		t.Errorf("latest = %+v, want 1.0.0", v)
	}
	if code, body := get("npmwaiting", tool, "/download"); code != "403" || !strings.Contains(string(body), "min-age") {
		t.Errorf("download of a refused version = %s %s", code, body)
	}

	// A package outside the token's paths is answered as a missing one is.
	publish("npmhosted", "internal-secret", "1.0.0")
	_, held := get("npmhosted", "internal-secret", "")
	code, none := get("npmhosted", "internal-nothing", "")
	if code != "403" || string(none) != strings.ReplaceAll(string(held), "secret", "nothing") {
		t.Errorf("a package the token may not read = %s, a missing one = %s %s", held, code, none)
	}

	// A PyPI release is a wheel and an sdist.
	for _, version := range []string{"0.10.0", "0.9.0"} {
		dir := writeProject(t, "stw-latest-lib", version)
		if out, err := uvRun(t, uv, dir, "build", "--no-cache"); err != nil {
			t.Fatalf("uv build: %v\n%s", err, out)
		}
		if out, err := uvRun(t, uv, dir, "publish", "--publish-url", n.url+"/repository/pyhosted/legacy/", "--token", pub); err != nil {
			t.Fatalf("uv publish %s: %v\n%s", version, err, out)
		}
	}
	const wheel, sdist = "stw_latest_lib-0.10.0-py3-none-any.whl", "stw_latest_lib-0.10.0.tar.gz"
	if code, body := get("pyhosted", "Stw_Latest.Lib", "/download"); code != "400" || !strings.Contains(string(body), wheel+", "+sdist) {
		t.Errorf("download without file= = %s %s, want 400 naming both", code, body)
	}
	code, body := get("pyhosted", "Stw_Latest.Lib", "/download?file=*.whl")
	sum := sha256.Sum256(body)
	if v := find("pyhosted", "stw-latest-lib", "?file=*.whl"); code != "200" || len(v.Files) != 1 || v.Files[0].Name != wheel || v.Files[0].SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("download of the wheel = %s with sha256 %x, listed %+v", code, sum, v)
	}
}

// packedVersion is the version in the package.json of an npm tarball.
func packedVersion(t *testing.T, tarball []byte) string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(tarball))
	if err != nil {
		t.Errorf("not a tarball: %v: %.200s", err, tarball)
		return ""
	}
	for tr := tar.NewReader(gz); ; {
		h, err := tr.Next()
		if err != nil {
			t.Errorf("no package.json: %v", err)
			return ""
		}
		if h.Name != "package/package.json" {
			continue
		}
		var p struct{ Version string }
		b, err := io.ReadAll(tr)
		if err == nil {
			err = json.Unmarshal(b, &p)
		}
		if err != nil {
			t.Error(err)
		}
		return p.Version
	}
}
