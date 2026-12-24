//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// mcpConfig is a node with an npm proxy that refuses versions under a week
// old, the admin API and the MCP endpoint.
const mcpConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm, format: npm, type: proxy, upstream: {url: %[2]q, artifact_hosts: []}, policy: [min-age]}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 7d}
osv: {enabled: false}
mcp: {enabled: true}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: agent, sha256: %[3]s, repositories: ["*"], scopes: [read, viewer]}
    - {name: reader, sha256: %[4]s, repositories: ["*"], scopes: [read]}
ui: {enabled: true, local_users: {enabled: true}}
`

// mcpAnswer is what testdata/mcp-client prints.
type mcpAnswer struct {
	Error        string
	Server       struct{ Name string }
	Instructions string
	Tools        []struct{ Name string }
	Results      []struct {
		IsError bool
		Data    map[string]any
		Text    string
	}
}

type mcpToolCall struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

// mcpClient returns the directory of the pinned MCP clients, which `make
// tools-mcp` installs.
func mcpClient(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(fakeupstream.RepoRoot(t), "test", "e2e", "testdata", "mcp-client")
	if _, err := os.Stat(filepath.Join(dir, "node_modules")); err != nil {
		if os.Getenv(testutil.RequireClientsEnv) == "1" {
			t.Fatalf("the MCP clients are not installed (make tools-mcp) and %s=1", testutil.RequireClientsEnv)
		}
		t.Skip("the MCP clients are not installed: make tools-mcp")
	}
	return dir
}

// TestMCP has the two official MCP clients, one for each generation of the
// protocol, ask a node over HTTP and through `stowhouse mcp`: the version
// they are told is refused is refused to npm, and the one they are told to
// take instead installs.
func TestMCP(t *testing.T) {
	t.Parallel()
	node, npm := testutil.LookClient(t, "node"), testutil.LookClient(t, "npm")
	dir := mcpClient(t)
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	reg := fakeupstream.NewNPM(t)
	reg.Add(t, "e2e-lib", "1.0.0", nil, old)
	reg.Add(t, "e2e-lib", "1.1.0", nil, old)
	reg.Add(t, "e2e-lib", "1.2.0", nil, time.Now())
	token, sum := newToken(t)
	reader, readerSum := newToken(t)
	n := bootAt(t, func(base string) string { return fmt.Sprintf(mcpConfig, base, reg.URL, sum, readerSum) }, 60*time.Second)
	bin := buildStowhouse(t)

	ask := func(t *testing.T, token, sdk string, overHTTP bool, calls ...mcpToolCall) mcpAnswer {
		t.Helper()
		in, err := json.Marshal(calls)
		if err != nil {
			t.Fatal(err)
		}
		args := []string{"client.mjs", sdk, "stdio", bin, "mcp", "-url", n.url}
		if overHTTP {
			args = []string{"client.mjs", sdk, "http", n.url + "/mcp"}
		}
		cmd := exec.CommandContext(t.Context(), node, args...) //nolint:gosec // The test's own client.
		cmd.Dir, cmd.Stdin = dir, strings.NewReader(string(in))
		cmd.Env = append(testutil.LoaderEnv(), "PATH="+os.Getenv("PATH"), "HOME="+t.TempDir(), "STOWHOUSE_TOKEN="+token)
		var stderr strings.Builder
		cmd.Stderr = &stderr
		b, err := cmd.Output()
		if err != nil {
			t.Fatalf("the client: %v\n%s", err, stderr.String())
		}
		var out mcpAnswer
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatalf("%s: %v", b, err)
		}
		return out
	}
	refused := map[string]any{"repository": "npm", "coordinates": "npm:e2e-lib@1.2.0", "fetch": true}
	calls := []mcpToolCall{
		{"evaluate_versions", map[string]any{"repository": "npm", "coordinates": []string{"npm:e2e-lib@1.2.0"}, "fetch": true}},
		{"find_allowed_version", refused},
		{"search_packages", map[string]any{"query": "e2e-lib"}},
		{"get_version_details", map[string]any{"repository": "npm", "coordinates": "npm:e2e-lib@1.1.0"}},
		{"get_client_config", map[string]any{"repository": "npm"}},
		{"get_client_config", map[string]any{"repository": "nope"}},
	}
	instead := ""
	for _, sdk := range []string{"1", "2"} {
		for _, overHTTP := range []bool{true, false} {
			t.Run(fmt.Sprintf("sdk %s, http %v", sdk, overHTTP), func(t *testing.T) {
				got := ask(t, token, sdk, overHTTP, calls...)
				if got.Error != "" || got.Server.Name != "stowhouse" || !strings.Contains(got.Instructions, "find_allowed_version") || len(got.Tools) != 5 || len(got.Results) != len(calls) {
					t.Fatalf("the client got %+v", got)
				}
				for i, r := range got.Results {
					if r.IsError != (i == len(calls)-1) || strings.Contains(r.Text, token) {
						t.Errorf("%s: %v %s", calls[i].Name, r.IsError, r.Text)
					}
				}
				if s := got.Results[0].Text; !strings.Contains(s, `"outcome":"refused"`) || !strings.Contains(s, `"rule":"min-age"`) {
					t.Errorf("evaluated as %s", s)
				}
				if instead, _ = got.Results[1].Data["nearest"].(string); instead != "npm:e2e-lib@1.1.0" && instead != "1.1.0" {
					t.Errorf("nearest %q: %s", instead, got.Results[1].Text)
				}
				if s := got.Results[4].Text; !strings.Contains(s, n.url+"/repository/npm") {
					t.Errorf("client configuration %s", s)
				}
				if got := ask(t, "stw_nobody", sdk, overHTTP, calls[0]); got.Error == "" && !got.Results[0].IsError {
					t.Errorf("an unknown token got %+v", got)
				}
				// A read token evaluates, and may not search.
				got = ask(t, reader, sdk, overHTTP, calls[0], calls[2])
				if got.Error != "" || len(got.Results) != 2 || got.Results[0].IsError || !got.Results[1].IsError {
					t.Errorf("a read token got %+v", got)
				}
			})
		}
	}

	project := t.TempDir()
	writeJSON(t, filepath.Join(project, "package.json"), map[string]any{"name": "project", "version": "1.0.0", "private": true})
	install := func(version string) (string, error) {
		return npmRun(t, npm, project, n.url+"/repository/npm", token, "install", "e2e-lib@"+version)
	}
	if out, err := install("1.2.0"); err == nil {
		t.Errorf("npm installed the refused version:\n%s", out)
	}
	version := instead[strings.LastIndex(instead, "@")+1:]
	if out, err := install(version); err != nil || npmVersion(t, project, "e2e-lib") != version {
		t.Errorf("npm install of the version found: %v\n%s", err, out)
	}
	n.stop(t)
}
