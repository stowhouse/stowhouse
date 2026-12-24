//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

const buildsConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: staging, format: npm, type: hosted, retention: {keep_last: 1, protect: {builds: 5}}}
  - {name: prod, format: npm, type: hosted, hosted: {deployment: read_only}}
  - {name: files, format: generic, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: pipeline, sha256: %[1]s, repositories: [staging, prod, files], scopes: [read, write]}
    - {name: installer, sha256: %[2]s, repositories: [prod], scopes: [read]}
    - {name: other, sha256: %[3]s, repositories: [staging, files], scopes: [read, write], paths: ["@other/**"]}
    - {name: cleaner, sha256: %[4]s, repositories: [staging, files], scopes: [read, delete]}
`

// TestBuildRecords is a pipeline that publishes two packages with real npm
// and a file with curl, records them as one build and promotes the build in
// one call, after which another token installs both from the target. Another
// team neither sees the build nor takes its name, and the record outlives a
// deleted version.
func TestBuildRecords(t *testing.T) {
	t.Parallel()
	npm, curl := testutil.LookClient(t, "npm"), testutil.LookClient(t, "curl")
	pipeline, pipelineSum := newToken(t)
	installer, installerSum := newToken(t)
	other, otherSum := newToken(t)
	cleaner, cleanerSum := newToken(t)
	n := boot(t, fmt.Sprintf(buildsConfig, pipelineSum, installerSum, otherSum, cleanerSum), 60*time.Second)
	do := func(what, token, method, path, body, status string) string {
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
		if string(code) != status {
			t.Fatalf("%s = %s %s, want %s", what, code, b, status)
		}
		return string(b)
	}
	publish := func(name, version string) {
		t.Helper()
		if out, err := npmRun(t, npm, npmHostedPackage(t, name, version), n.url+"/repository/staging", pipeline, "publish"); err != nil {
			t.Fatalf("npm publish: %v\n%s", err, out)
		}
	}
	ref := func(name, version string) string {
		return `{"repository":"staging","package":"` + name + `","version":"` + version + `"}`
	}
	doc := func(revision string, artifacts ...string) string {
		return `{"started_at":"2026-12-01T10:00:00Z","url":"https://ci.example/runs/1432","revision":"` + revision + `","artifacts":[` + strings.Join(artifacts, ",") + `]}`
	}
	publish("@e2e/web", "1.0.0")
	publish("@e2e/web-types", "1.0.0")
	do("upload", pipeline, "PUT", "/repository/files/web/notes.txt", "notes", "201")

	const build = "/api/v1/builds/e2e%2Fweb/1432"
	first := doc("0f343b0", ref("@e2e/web", "1.0.0"), ref("@e2e/web-types", "1.0.0"), `{"repository":"files","path":"web/notes.txt"}`)
	do("a version not published", pipeline, "PUT", build, doc("0f343b0", ref("@e2e/web", "9.0.0")), "404")
	do("record", pipeline, "PUT", build, first, "201")
	do("record again", pipeline, "PUT", build, first, "200")
	do("change the record", pipeline, "PUT", build, doc("fffffff", ref("@e2e/web", "1.0.0")), "409")
	do("another team reads", other, "GET", build, "", "404")
	do("another team records", other, "PUT", "/api/v1/builds/e2e%2Fweb/1433", first, "403")
	if got := do("read", pipeline, "GET", build, "", "200"); strings.Count(got, `"state":"present"`) != 3 || strings.Count(got, `"sha256"`) != 3 {
		t.Errorf("build = %s", got)
	}

	promotion := `{"promotions":[{"from":"staging","to":"prod"}],"skip":["files"]}`
	if got := do("promote", pipeline, "POST", build+"/promotions", promotion, "200"); strings.Count(got, `"status":"promoted"`) != 2 {
		t.Errorf("promotion = %s", got)
	}
	do("promote again", pipeline, "POST", build+"/promotions", promotion, "200")
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, "package.json"), []byte(`{"name":"consumer","version":"1.0.0","private":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := npmRun(t, npm, project, n.url+"/repository/prod", installer, "install", "@e2e/web@1.0.0", "@e2e/web-types@1.0.0"); err != nil {
		t.Fatalf("npm install: %v\n%s", err, out)
	}

	// A second build of one package, compared with the first.
	publish("@e2e/web", "1.1.0")
	do("record the next", pipeline, "PUT", "/api/v1/builds/e2e%2Fweb/1433", doc("1a2b3c4", ref("@e2e/web", "1.1.0"), ref("@e2e/web-types", "1.0.0")), "201")
	var diff struct {
		Added, Removed []any
		Changed        []struct {
			From, To struct{ Package, Version string }
		}
		Unchanged int
	}
	if err := json.Unmarshal([]byte(do("diff", pipeline, "GET", "/api/v1/builds/e2e%2Fweb/1433/diff?from=1432", "", "200")), &diff); err != nil ||
		len(diff.Changed) != 1 || diff.Changed[0].To.Version != "1.1.0" || diff.Unchanged != 1 || len(diff.Removed) != 1 || len(diff.Added) != 0 {
		t.Errorf("diff = %+v, %v", diff, err)
	}
	of := func(repo string) string {
		return "/api/v1/builds?" + url.Values{"repository": {repo}, "package": {"@e2e/web"}, "version": {"1.0.0"}}.Encode()
	}
	for _, repo := range []string{"staging", "prod"} {
		if got := do("builds of a version", pipeline, "GET", of(repo), "", "200"); !strings.Contains(got, `"number":"1432"`) || strings.Contains(got, `"number":"1433"`) {
			t.Errorf("builds of @e2e/web 1.0.0 in %s = %s", repo, got)
		}
	}
	if got := do("builds of what the installer reads", installer, "GET", of("prod"), "", "200"); strings.Contains(got, "1432") {
		t.Errorf("a token for prod alone is told of the build in staging: %s", got)
	}

	do("delete a file", cleaner, "DELETE", "/repository/files/web/notes.txt", "", "204")
	if got := do("read after the delete", pipeline, "GET", build, "", "200"); strings.Count(got, `"state":"present"`) != 2 || strings.Count(got, `"state":"gone"`) != 1 {
		t.Errorf("after the delete = %s", got)
	}
	do("delete the record without the right", pipeline, "DELETE", build, "", "403")
	do("delete the record", cleaner, "DELETE", build, "", "204")
	do("read the deleted record", pipeline, "GET", build, "", "404")

	audited, err := os.ReadFile(n.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if log := string(audited); strings.Count(log, `"build_record"`) != 5 || strings.Count(log, `"build_delete"`) != 3 {
		t.Errorf("want 5 artifacts recorded and 3 deleted in the audit log:\n%s", log)
	}
}
