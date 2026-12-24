//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// promoteConfig is a node with npm and PyPI staging repositories, a
// read-only prod repository per format that only promotion fills, and an
// npm repository whose min-age rule refuses anything published today.
// Tokens: "publisher" writes staging, "promoter" reads staging and
// writes prod, "mover" may also delete from staging, "installer" reads
// prod. %[1]s..%[4]s are their sha256s; the doubled verbs are boot's.
const promoteConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm-staging, format: npm, type: hosted}
  - {name: npm-prod, format: npm, type: hosted, hosted: {deployment: read_only}}
  - {name: npm-aged, format: npm, type: hosted, policy: [week]}
  - {name: py-staging, format: pypi, type: hosted}
  - {name: py-prod, format: pypi, type: hosted, hosted: {deployment: read_only}}
policy:
  rules:
    - {name: week, type: min-age, min_age: 7d}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[1]s, repositories: [npm-staging, py-staging], scopes: [read, write]}
    - {name: promoter, sha256: %[2]s, repositories: [npm-staging, npm-prod, npm-aged, py-staging, py-prod], scopes: [read, write]}
    - {name: mover, sha256: %[3]s, repositories: [npm-staging, npm-prod], scopes: [read, write, delete]}
    - {name: installer, sha256: %[4]s, repositories: [npm-prod, py-prod], scopes: [read]}
`

// promotePost POSTs a promotion with token and returns the status and
// the decoded body.
func promotePost(t *testing.T, base, token, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+"/api/v1/promotions", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("promotion response %q: %v", b, err)
	}
	return resp.StatusCode, out
}

// TestPromotion publishes with npm publish and uv publish to staging,
// promotes into read-only prod repositories over the promotions API, and
// installs from prod with npm and uv: prod serves exactly what was
// promoted, nothing a client published there, and a version the target's
// policy refuses never reaches it.
func TestPromotion(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	uv := testutil.LookClient(t, "uv")
	python := testutil.LookClient(t, "python3")
	pubTok, pubDigest := newToken(t)
	promTok, promDigest := newToken(t)
	moveTok, moveDigest := newToken(t)
	instTok, instDigest := newToken(t)
	n := boot(t, fmt.Sprintf(promoteConfig, pubDigest, promDigest, moveDigest, instDigest), 60*time.Second)
	staging, prod := n.url+"/repository/npm-staging", n.url+"/repository/npm-prod"
	const name = "@e2e/promoted"

	for _, v := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		if out, err := npmRun(t, npm, npmHostedPackage(t, name, v), staging, pubTok, "publish"); err != nil {
			t.Fatalf("npm publish %s@%s: %v\n%s", name, v, err, out)
		}
	}
	// prod is read-only to clients.
	if out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.2.0"), prod, promTok, "publish"); err == nil {
		t.Fatalf("npm publish to read-only prod succeeded:\n%s", out)
	}

	t.Run("promote", func(t *testing.T) {
		code, body := promotePost(t, n.url, promTok, `{"from":"npm-staging","to":"npm-prod","package":"`+name+`","version":"1.0.0"}`)
		if code != http.StatusCreated || body["promoted_by"] != "promoter" {
			t.Fatalf("promote = %d %v", code, body)
		}
		if got := npmHostedInstall(t, npm, prod, instTok, name, "^1.0.0"); got != "1.0.0" {
			t.Errorf("installed %s from prod, want 1.0.0", got)
		}
		doc := npmHostedPackument(t, prod, instTok, name)
		if versions, _ := doc["versions"].(map[string]any); len(versions) != 1 {
			t.Errorf("prod versions = %v, want only 1.0.0", versions)
		}
		// The same promotion again: prod does not redeploy.
		if code, body := promotePost(t, n.url, promTok, `{"from":"npm-staging","to":"npm-prod","package":"`+name+`","version":"1.0.0"}`); code != http.StatusConflict {
			t.Errorf("promote again = %d %v", code, body)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		// The target's min-age rule judges the promotion.
		code, body := promotePost(t, n.url, promTok, `{"from":"npm-staging","to":"npm-aged","package":"`+name+`","version":"1.1.0"}`)
		if code != http.StatusUnprocessableEntity || body["rule"] != "week" || body["stage"] != "promote" {
			t.Errorf("min-age = %d %v", code, body)
		}
		// Reading prod is not writing it.
		if code, _ := promotePost(t, n.url, instTok, `{"from":"npm-staging","to":"npm-prod","package":"`+name+`","version":"1.1.0"}`); code != http.StatusForbidden {
			t.Errorf("installer promote = %d", code)
		}
		// A move needs delete on the source.
		if code, _ := promotePost(t, n.url, promTok, `{"from":"npm-staging","to":"npm-prod","package":"`+name+`","version":"1.1.0","move":true}`); code != http.StatusForbidden {
			t.Errorf("move without delete = %d", code)
		}
	})

	t.Run("move", func(t *testing.T) {
		code, body := promotePost(t, n.url, moveTok, `{"from":"npm-staging","to":"npm-prod","package":"`+name+`","version":"2.0.0","move":true}`)
		if code != http.StatusCreated || body["move"] != true {
			t.Fatalf("move = %d %v", code, body)
		}
		if got := npmHostedInstall(t, npm, prod, instTok, name, "^2.0.0"); got != "2.0.0" {
			t.Errorf("installed %s from prod after the move, want 2.0.0", got)
		}
		doc := npmHostedPackument(t, staging, pubTok, name)
		if versions, _ := doc["versions"].(map[string]any); versions["2.0.0"] != nil || versions["1.1.0"] == nil {
			t.Errorf("staging versions after the move = %v", versions)
		}
	})

	t.Run("pypi", func(t *testing.T) {
		dir := writeProject(t, "stw-promoted", "1.0.0")
		if out, err := uvRun(t, uv, dir, "build", "--no-cache"); err != nil {
			t.Fatalf("uv build: %v\n%s", err, out)
		}
		var dists []string
		for _, pat := range []string{"*.whl", "*.tar.gz"} {
			got, err := filepath.Glob(filepath.Join(dir, "dist", pat))
			if err != nil || len(got) != 1 {
				t.Fatalf("dist %s = %v, %v", pat, got, err)
			}
			dists = append(dists, got...)
		}
		if out, err := uvRun(t, uv, dir, append([]string{"publish", "--publish-url", n.url + "/repository/py-staging/legacy/", "--no-cache",
			"--username", "__token__", "--password", pubTok}, dists...)...); err != nil {
			t.Fatalf("uv publish: %v\n%s", err, out)
		}
		// The project and version spelled as a user would.
		code, body := promotePost(t, n.url, promTok, `{"from":"py-staging","to":"py-prod","package":"STW_Promoted","version":"1.0"}`)
		if code != http.StatusCreated || body["package"] != "stw-promoted" {
			t.Fatalf("promote = %d %v", code, body)
		}
		if files, _ := body["files"].([]any); len(files) != 2 {
			t.Errorf("promoted files = %v, want the wheel and the sdist", body["files"])
		}
		target := t.TempDir()
		out, err := uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--python", python, "--target", target,
			"--index-url", withToken(t, n.url+"/repository/py-prod/simple/", instTok), "stw-promoted==1.0.0")
		if err != nil || !exists(filepath.Join(target, "stw_promoted-1.0.0.dist-info")) {
			t.Fatalf("uv pip install from prod: %v\n%s", err, out)
		}
	})

	// Every promotion is audited in both repositories, every refusal in
	// the target.
	var promoted, refused int
	for _, l := range n.audit(t) {
		switch l.Action {
		case "promote":
			promoted++
		case "promote_refuse":
			refused++
		}
	}
	if promoted != 6 || refused != 4 {
		t.Errorf("audit: %d promote events (want 6: three promotions, two repositories each), %d refusals (want 4)", promoted, refused)
	}
}
