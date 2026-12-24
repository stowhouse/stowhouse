//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// foldersConfig is a node with hosted repositories of formats that store
// files at other paths than clients ask for, formatted as uploadConfig:
// %[4]s and %[5]s are the sha256 of a token that publishes and of one that
// reads the paths team-a/** alone.
const foldersConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: files, format: generic, type: hosted}
  - {name: npm, format: npm, type: hosted}
  - {name: py, format: pypi, type: hosted}
  - {name: crates, format: cargo, type: hosted}
  - {name: mods, format: go, type: hosted}
  - {name: jars, format: maven, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ci, sha256: %[4]s, repositories: ["*"], scopes: [read, write]}
    - {name: team-a, sha256: %[5]s, repositories: [files], scopes: [read], paths: ["team-a/**"]}
ui:
  enabled: true
  oidc:
    issuer: %[2]q
    client_id: %[3]s
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
    viewer_groups: [stowhouse-viewers]
`

var (
	folderLink = regexp.MustCompile(`<a class="filename" href="([^"]+)">`)
	fileRow    = regexp.MustCompile(`(?s)<span class="filename">([^<]*)</span></th>.*?<code title="sha256:([0-9a-f]{64})">.*?<a href="(/repository/[^"]+)">Download`)
	nextPage   = regexp.MustCompile(`<a href="([^"]+)" rel="next">Next page</a>`)
)

// TestUIFolders publishes with real clients and then browses each repository
// as a person does, from the root into every folder, one entry a page, and
// downloads every file at the link its row has (ADR 0103).
func TestUIFolders(t *testing.T) {
	t.Parallel()
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	token, digest := newToken(t)
	limited, limitedDigest := newToken(t)
	a, b := uiNodes(t, func(baseURL string) string {
		return fmt.Sprintf(foldersConfig, baseURL, idp.URL, idp.ClientID, digest, limitedDigest)
	})
	viewer := signInUI(t, idp, b, "victor", "stowhouse-viewers")

	// browse returns the names of the files found, by folder, and how many
	// folders were opened.
	browse := func(t *testing.T, repo string) ([]string, int) {
		t.Helper()
		var files []string
		todo := []string{"/ui/hosted/" + repo + "/files?dir=&limit=1"}
		opened := 0
		for ; len(todo) > 0; todo = todo[1:] {
			u, err := url.Parse(todo[0])
			if err != nil || opened > 200 {
				t.Fatalf("%d folders, %q: %v", opened, todo[0], err)
			}
			p := viewer.do(t, http.MethodGet, todo[0], "", "", nil)
			if p.code != http.StatusOK {
				t.Fatalf("%s = %d\n%s", todo[0], p.code, p.body)
			}
			if !u.Query().Has("after") {
				opened++
			}
			for _, m := range folderLink.FindAllStringSubmatch(p.body, -1) {
				todo = append(todo, html.UnescapeString(m[1])+"&limit=1")
			}
			for _, m := range fileRow.FindAllStringSubmatch(p.body, -1) {
				files = append(files, u.Query().Get("dir")+html.UnescapeString(m[1]))
				code, body := bearer(t, http.MethodGet, b.url+html.UnescapeString(m[3]), token, "")
				if sum := sha256.Sum256([]byte(body)); code != http.StatusOK || hex.EncodeToString(sum[:]) != m[2] {
					t.Errorf("%s: download of %s = %d with sha256 %x, want %s", repo, m[3], code, sum, m[2])
				}
			}
			if m := nextPage.FindStringSubmatch(p.body); m != nil {
				todo = append(todo, html.UnescapeString(m[1]))
			}
		}
		slices.Sort(files)
		return files, opened
	}

	t.Run("generic, curl", func(t *testing.T) {
		curl := testutil.LookClient(t, "curl")
		for _, p := range []string{"readme.txt", "team-a/one.bin", "team-a/v1/two.bin", "team-b-secret/three.bin", "odd/50%25/a%26b=c%23d%3F.txt", "odd/%25%32%46/x+y.txt", "odd/%C3%BC/%C3%A9.txt"} {
			cmd := exec.CommandContext(t.Context(), curl, "-sSf", "--noproxy", "*", "-u", "ci:"+token, "-X", "PUT", "--data-binary", "content of "+p, a.url+"/repository/files/"+p) //nolint:gosec // Test client.
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("curl: %v\n%s", err, out)
			}
		}
		want := []string{"odd/%2F/x+y.txt", "odd/50%/a&b=c#d?.txt", "odd/ü/é.txt", "readme.txt", "team-a/one.bin", "team-a/v1/two.bin", "team-b-secret/three.bin"}
		if files, opened := browse(t, "files"); !slices.Equal(files, want) || opened != 8 {
			t.Errorf("browsed %q in %d folders, want %q in 8", files, opened, want)
		}
	})
	t.Run("a token limited to paths", func(t *testing.T) {
		for _, p := range []string{"/api/v1/hosted/files/tree", "/api/v1/hosted/files/tree?path=team-a"} {
			if code, body := bearer(t, http.MethodGet, b.url+p, limited, ""); code != http.StatusForbidden || strings.Contains(body, "team-") {
				t.Errorf("%s = %d %s, want 403", p, code, body)
			}
		}
		if code, body := bearer(t, http.MethodGet, b.url+"/repository/files/", limited, ""); code != http.StatusOK || !strings.Contains(body, "team-a/") || strings.Contains(body, "secret") || strings.Contains(body, "readme") {
			t.Errorf("the repository's own listing = %d %s, want team-a/ alone", code, body)
		}
	})
	t.Run("npm", func(t *testing.T) {
		npm := testutil.LookClient(t, "npm")
		for _, v := range []string{"1.0.0", "1.1.0"} {
			if out, err := npmRun(t, npm, npmHostedPackage(t, "@e2e/tool", v), a.url+"/repository/npm", token, "publish"); err != nil {
				t.Fatalf("npm publish: %v\n%s", err, out)
			}
		}
		if files, _ := browse(t, "npm"); !slices.Equal(files, []string{"@e2e/tool/-/tool-1.0.0.tgz", "@e2e/tool/-/tool-1.1.0.tgz"}) {
			t.Errorf("browsed %q", files)
		}
	})
	t.Run("pypi, uv", func(t *testing.T) {
		uv := testutil.LookClient(t, "uv")
		dir := writeProject(t, "stw-folder-lib", "0.1.0")
		if out, err := uvRun(t, uv, dir, "build", "--no-cache"); err != nil {
			t.Fatalf("uv build: %v\n%s", err, out)
		}
		if out, err := uvRun(t, uv, dir, "publish", "--publish-url", a.url+"/repository/py/legacy/", "--token", token); err != nil {
			t.Fatalf("uv publish: %v\n%s", err, out)
		}
		if files, _ := browse(t, "py"); len(files) != 2 {
			t.Errorf("browsed %q, want a wheel and an sdist", files)
		}
	})
	t.Run("cargo", func(t *testing.T) {
		testutil.LookClient(t, "cargo")
		c := hostedCargoEnv(t, tlsFront(t, a.url), "crates", token)
		if out, err := c.run(t, cargoCrate(t, "stw-folder", "0.1.0", "", "", "pub fn v() {}\n"), "publish", "--registry", "stowhouse", "--allow-dirty"); err != nil {
			t.Fatalf("cargo publish: %v\n%s", err, out)
		}
		if files, _ := browse(t, "crates"); len(files) != 1 {
			t.Errorf("browsed %q, want one crate", files)
		}
	})
	t.Run("go and maven", func(t *testing.T) {
		zip := goModuleZip(t, "example.com/Internal/m", "v1.0.0", map[string]string{"go.mod": "module example.com/Internal/m\n", "m.go": "package m\n"})
		for path, body := range map[string]string{
			"mods/example.com/!internal/m/@v/v1.0.0.zip": string(zip),
			"jars/com/acme/app/1.0/app-1.0.jar":          string(emptyJar(t)),
			"jars/com/acme/app/1.0/app-1.0.pom":          string(hostedPOM("app", "1.0", "jar")),
		} {
			if code, out := bearer(t, http.MethodPut, a.url+"/repository/"+path, token, body); code/100 != 2 {
				t.Fatalf("PUT %s = %d %s", path, code, out)
			}
		}
		if files, _ := browse(t, "mods"); !slices.Contains(files, "example.com/!internal/m/@v/v1.0.0.zip") {
			t.Errorf("browsed %q", files)
		}
		if files, _ := browse(t, "jars"); !slices.Equal(files, []string{"com/acme/app/1.0/app-1.0.jar", "com/acme/app/1.0/app-1.0.pom"}) {
			t.Errorf("browsed %q", files)
		}
	})
	t.Run("the API", func(t *testing.T) {
		p := viewer.do(t, http.MethodGet, "/api/v1/hosted/files/tree?path=team-a", "", "", nil)
		var out struct {
			Folders []struct {
				Path      string
				FileCount int `json:"file_count"`
			}
			Files []struct{ Path string }
		}
		if err := json.Unmarshal([]byte(p.body), &out); err != nil || p.code != http.StatusOK || len(out.Folders) != 1 || out.Folders[0].Path != "team-a/v1/" ||
			out.Folders[0].FileCount != 1 || len(out.Files) != 1 || out.Files[0].Path != "team-a/one.bin" {
			t.Errorf("team-a = %d %s, %v", p.code, p.body, err)
		}
	})
}
