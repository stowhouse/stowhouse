//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// downloadsConfig has a short flush interval, so that counts show soon.
// %[1]q base URL, %[2]s a writer's and %[3]s a viewer's token sha256.
const downloadsConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm-int, format: npm, type: hosted}
  - {name: npm-all, format: npm, type: group, group: {members: [npm-int]}}
  - {name: files, format: generic, type: hosted}
  - {name: images, format: oci, type: hosted}
access: {flush_interval: 1s}
ui: {enabled: true, local_users: {enabled: true}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ci, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
    - {name: viewer, sha256: %[3]s, repositories: ["*"], scopes: [viewer]}
`

// TestDownloadCounts installs a package with npm, through a group too,
// fetches a file with curl and pulls an image with crane, on two replicas,
// and reads the counts of both from the API of one (ADR 0081).
func TestDownloadCounts(t *testing.T) {
	t.Parallel()
	npm, curl, crane := testutil.LookClient(t, "npm"), testutil.LookClient(t, "curl"), testutil.LookClient(t, "crane")
	ci, ciDigest := newToken(t)
	viewer, viewerDigest := newToken(t)
	a, b := uiNodes(t, func(baseURL string) string { return fmt.Sprintf(downloadsConfig, baseURL, ciDigest, viewerDigest) })

	const pkg = "e2e-counted"
	for _, v := range []string{"1.0.0", "2.0.0"} {
		if out, err := npmRun(t, npm, npmHostedPackage(t, pkg, v), a.url+"/repository/npm-int", ci, "publish"); err != nil {
			t.Fatalf("npm publish: %v\n%s", err, out)
		}
	}
	npmHostedInstall(t, npm, a.url+"/repository/npm-int", ci, pkg, "1.0.0")
	npmHostedInstall(t, npm, b.url+"/repository/npm-int", ci, pkg, "1.0.0")
	npmHostedInstall(t, npm, b.url+"/repository/npm-all", ci, pkg, "1.0.0")

	run := func(args ...string) {
		t.Helper()
		args = append([]string{"-fsS", "-o", filepath.Join(t.TempDir(), "out"), "-H", "Authorization: Bearer " + ci}, args...)
		if out, err := exec.CommandContext(t.Context(), curl, args...).CombinedOutput(); err != nil { //nolint:gosec // Test runs the client under test.
			t.Fatalf("curl: %v\n%s", err, out)
		}
	}
	src := filepath.Join(t.TempDir(), "tool.bin")
	if err := os.WriteFile(src, []byte("a tool"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("-T", src, a.url+"/repository/files/dist/tool.bin")
	run(a.url + "/repository/files/dist/tool.bin")
	run(b.url + "/repository/files/dist/tool.bin")
	run("--head", a.url+"/repository/files/dist/tool.bin")

	c := newOCIClients(t, a, ci)
	writeLayer(t, filepath.Join(c.dir, "layer.tar"), "file.txt", "counted\n")
	c.must(crane, "append", "--insecure", "--oci-empty-base", "-f", "layer.tar", "-t", c.ref("app")+":1.0")
	digest := strings.TrimSpace(c.must(crane, "digest", "--insecure", c.ref("app")+":1.0")) // a HEAD
	c.must(crane, "pull", "--insecure", c.ref("app")+":1.0", "app.tar")

	type version struct {
		Version        string
		Path           string
		Downloads      *int64
		LastDownloaded *time.Time `json:"last_downloaded"`
	}
	type listing struct {
		Since    *time.Time `json:"downloads_since"`
		Versions []version
		Files    []version
	}
	list := func(path string) listing {
		t.Helper()
		code, body := bearer(t, http.MethodGet, a.url+"/api/v1/"+path, viewer, "")
		var l listing
		if err := json.Unmarshal([]byte(body), &l); code != http.StatusOK || err != nil {
			t.Fatalf("GET %s = %d %v: %s", path, code, err, body)
		}
		if l.Since == nil {
			t.Errorf("%s does not say since when downloads are counted", path)
		}
		return l
	}
	// Each listing's counts, by version or path; -1 for none given.
	counts := func(vs []version) map[string]int64 {
		out := map[string]int64{}
		for _, v := range vs {
			n := int64(-1)
			if v.Downloads != nil {
				n = *v.Downloads
			}
			if (n > 0) != (v.LastDownloaded != nil) {
				t.Errorf("%+v: a last download without a count, or none with one", v)
			}
			out[v.Version+v.Path] = n
		}
		return out
	}
	want := fmt.Sprint(map[string]int64{"1.0.0": 3, "2.0.0": 0}, map[string]int64{"dist/tool.bin": 2}, map[string]int64{digest: 1})
	var got string
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		got = fmt.Sprint(counts(list("hosted/npm-int/packages/"+pkg+"/versions").Versions), counts(list("hosted/files/files").Files),
			counts(list("repositories/images/downloads?package="+url.QueryEscape("app")).Versions))
		if got == want {
			break
		}
	}
	if got != want {
		t.Fatalf("counts = %s, want %s", got, want)
	}
	// Nothing more is on its way: the next flushes add nothing.
	time.Sleep(2500 * time.Millisecond)
	if n := counts(list("hosted/npm-int/packages/" + pkg + "/versions").Versions); n["1.0.0"] != 3 {
		t.Errorf("npm counts two flushes later = %v", n)
	}
}
