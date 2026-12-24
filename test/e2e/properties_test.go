//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

const propertiesConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: staging, format: npm, type: hosted}
  - {name: prod, format: npm, type: hosted, hosted: {deployment: read_only}}
  - {name: files, format: generic, type: hosted, hosted: {deployment: allow_redeploy}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: pipeline, sha256: %[1]s, repositories: [staging, prod, files], scopes: [read, write]}
    - {name: installer, sha256: %[2]s, repositories: [staging, prod, files], scopes: [read]}
`

// TestCustomProperties is a pipeline that publishes with real npm and
// describes what it published with curl: another token reads that and cannot
// change it, a promotion takes it along, and a file's properties go when its
// content is replaced.
func TestCustomProperties(t *testing.T) {
	t.Parallel()
	npm, curl := testutil.LookClient(t, "npm"), testutil.LookClient(t, "curl")
	pipeline, pipelineSum := newToken(t)
	installer, installerSum := newToken(t)
	n := boot(t, fmt.Sprintf(propertiesConfig, pipelineSum, installerSum), 60*time.Second)
	call := func(token, method, path, body string) (string, string) {
		t.Helper()
		dir := t.TempDir()
		header, out := filepath.Join(dir, "header"), filepath.Join(dir, "out")
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		args := []string{"-sS", "--noproxy", "*", "-X", method, "-H", "@" + header, "-o", out, "-w", "%{http_code}"}
		if body != "" {
			args = append(args, "-H", "Content-Type: application/json", "--data-binary", body)
		}
		code, err := exec.CommandContext(t.Context(), curl, append(args, n.url+path)...).CombinedOutput() //nolint:gosec // Test runs the curl found on PATH.
		if err != nil {
			t.Fatalf("curl %s %s: %v\n%s", method, path, err, code)
		}
		b, err := os.ReadFile(out) //nolint:gosec // Written above.
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return string(code), string(b)
	}
	want := func(what, path string, want map[string]string) {
		t.Helper()
		var got struct{ Properties map[string]string }
		code, body := call(installer, "GET", path, "")
		if err := json.Unmarshal([]byte(body), &got); code != "200" || err != nil || !maps.Equal(got.Properties, want) {
			t.Errorf("%s: %s %s, %v; want %v", what, code, body, err, want)
		}
	}
	do := func(what, token, method, path, body, status string) {
		t.Helper()
		if code, b := call(token, method, path, body); code != status {
			t.Fatalf("%s = %s %s, want %s", what, code, b, status)
		}
	}

	const name = "@e2e/described"
	if out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.0.0"), n.url+"/repository/staging", pipeline, "publish"); err != nil {
		t.Fatalf("npm publish: %v\n%s", err, out)
	}
	version := func(repo string) string {
		return "/api/v1/hosted/" + repo + "/packages/" + url.PathEscape(name) + "/versions/1.0.0/properties"
	}
	want("published", version("staging"), nil)
	do("set", pipeline, "PATCH", version("staging"), `{"build.number":"4711","vcs.commit":"0f343b0","draft":"yes"}`, "200")
	do("change and remove", pipeline, "PATCH", version("staging"), `{"build.number":"4712","draft":null}`, "200")
	described := map[string]string{"build.number": "4712", "vcs.commit": "0f343b0"}
	want("changed", version("staging"), described)
	do("a reader's change", installer, "PATCH", version("staging"), `{"approved":"true"}`, "403")
	do("a bad key", pipeline, "PATCH", version("staging"), `{"a key":"x"}`, "400")

	do("promote", pipeline, "POST", "/api/v1/promotions", `{"from":"staging","to":"prod","package":"`+name+`","version":"1.0.0"}`, "201")
	want("promoted", version("prod"), described)
	do("a change in a read-only repository", pipeline, "PATCH", version("prod"), `{"a":"b"}`, "405")
	want("in staging still", version("staging"), described)

	const file = "/api/v1/hosted/files/properties/tools/app.bin"
	do("upload", pipeline, "PUT", "/repository/files/tools/app.bin", "one", "201")
	do("describe the file", pipeline, "PATCH", file, `{"ticket":"OPS-12"}`, "200")
	want("a file", file, map[string]string{"ticket": "OPS-12"})
	do("replace", pipeline, "PUT", "/repository/files/tools/app.bin", "two", "200")
	want("other content", file, nil)

	audited, err := os.ReadFile(n.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if log := string(audited); strings.Count(log, `"hosted_properties"`) != 3 || strings.Contains(log, "OPS-12") {
		t.Errorf("want 3 changes audited, without their values:\n%s", log)
	}
}
