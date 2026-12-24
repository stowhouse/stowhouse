package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/mcp"
)

// callTool calls a tool over POST /mcp, and returns the HTTP status, whether
// the tool failed, and its text.
func (r *running) callTool(t *testing.T, token, name, args string, hdr ...string) (status int, failed bool, text string) {
	t.Helper()
	hdr = append(hdr, "Content-Type", "application/json", "Mcp-Protocol-Version", mcp.Version20251125)
	if token != "" {
		hdr = append(hdr, bearer(token)...)
	}
	status, body := r.send(t, http.MethodPost, mcp.Path, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, name, args), hdr...)
	var out struct {
		Result struct {
			IsError bool
			Content []struct{ Text string }
		}
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("%s = %d %s", name, status, body)
	}
	if len(out.Result.Content) == 0 {
		return status, true, body
	}
	return status, out.Result.IsError, out.Result.Content[0].Text
}

const (
	tokenMCPRead    = "stw_mcp-read"    //nolint:gosec // Test token.
	tokenMCPLimited = "stw_mcp-limited" //nolint:gosec // Test token.
	tokenMCPViewer  = "stw_mcp-viewer"  //nolint:gosec // Test token.
)

func startMCP(t *testing.T, burst int, change func(*config.Config)) *running {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(rateLimitConfig, t.TempDir(), burst, fmt.Sprintf(
		"    - {name: mcp-read, sha256: %s, repositories: [\"*\"], scopes: [read, write]}\n"+
			"    - {name: mcp-limited, sha256: %s, repositories: [npm-b], scopes: [read]}\n"+
			"    - {name: mcp-viewer, sha256: %s, repositories: [\"*\"], scopes: [viewer]}\n",
		auth.Hash(tokenMCPRead), auth.Hash(tokenMCPLimited), auth.Hash(tokenMCPViewer)))))
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(cfg)
	}
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)
	return r
}

// Every tool may do what its caller's token may over the API, no more and no
// less.
func TestMCPRights(t *testing.T) {
	r := startMCP(t, 100000, nil)
	const evaluate, find = `{"repository":"npm","coordinates":["npm:left-pad@1.0.0"]}`, `{"repository":"npm","coordinates":"npm:left-pad@1.0.0"}`
	for _, tc := range []struct {
		tool, args string
		// What fails, by token: "" succeeds.
		read, limited, viewer string
	}{
		{"evaluate_versions", evaluate, "", "npm", "may not"},
		{"find_allowed_version", find, "", "npm", "may not"},
		{"search_packages", `{"query":"left"}`, "may not", "may not", ""},
		{"get_version_details", find, "may not", "may not", ""},
		{"get_client_config", `{"repository":"npm"}`, "may not", "may not", ""},
	} {
		for token, want := range map[string]string{tokenMCPRead: tc.read, tokenMCPLimited: tc.limited, tokenMCPViewer: tc.viewer} {
			status, failed, text := r.callTool(t, token, tc.tool, tc.args)
			if status != http.StatusOK || failed != (want != "") || !strings.Contains(text, want) {
				t.Errorf("%s as %s = %d %v %.300s; want %q", tc.tool, token, status, failed, text, want)
			}
			if strings.Contains(text, token) {
				t.Errorf("%s repeats the token", tc.tool)
			}
		}
	}
	if status, _, _ := r.callTool(t, "", "evaluate_versions", evaluate); status != http.StatusUnauthorized {
		t.Errorf("without a token = %d", status)
	}
	if status, _, _ := r.callTool(t, tokenMCPRead, "evaluate_versions", evaluate, "Origin", "https://evil.example"); status != http.StatusForbidden {
		t.Errorf("from another site = %d", status)
	}
	for _, m := range []string{http.MethodGet, http.MethodDelete} {
		if resp, _ := r.do(t, m, mcp.Path, bearer(tokenMCPRead)...); resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s = %d", m, resp.StatusCode)
		}
	}
	log := r.logs.String()
	if !strings.Contains(log, "mcp tool called") || !strings.Contains(log, "mcp-read") || strings.Contains(log, tokenMCPRead) {
		t.Errorf("log: %.2000s", log)
	}
}

// Without the switch there is no endpoint; without the web UI's the tools
// that ask the admin API say so.
func TestMCPSwitches(t *testing.T) {
	r := startMCP(t, 100000, func(c *config.Config) { c.MCP.Enabled = false })
	if status, body := r.send(t, http.MethodPost, mcp.Path, `{}`, append(bearer(tokenMCPRead), "Content-Type", "application/json")...); status != http.StatusNotFound {
		t.Errorf("disabled = %d %s", status, body)
	}
	r = startMCP(t, 100000, func(c *config.Config) { c.UI = config.Default().UI })
	if _, failed, text := r.callTool(t, tokenMCPViewer, "search_packages", `{"query":"a"}`); !failed || !strings.Contains(text, "ui.enabled") {
		t.Errorf("search = %v %s", failed, text)
	}
	if _, failed, text := r.callTool(t, tokenMCPRead, "evaluate_versions", `{"repository":"npm","coordinates":["npm:a@1.0.0"]}`); failed {
		t.Errorf("evaluate = %s", text)
	}
}

// A call counts once against its token's limit, whatever it asks inside.
func TestMCPRateLimit(t *testing.T) {
	r := startMCP(t, 3, nil)
	for i := range 3 {
		if status, failed, text := r.callTool(t, tokenMCPViewer, "get_version_details", `{"repository":"npm","coordinates":"npm:a@1.0.0"}`); status != http.StatusOK || failed {
			t.Fatalf("call %d = %d %s", i, status, text)
		}
	}
	if status, _, text := r.callTool(t, tokenMCPViewer, "get_version_details", `{"repository":"npm","coordinates":"npm:a@1.0.0"}`); status != http.StatusTooManyRequests {
		t.Errorf("over the limit = %d %s", status, text)
	}
}
