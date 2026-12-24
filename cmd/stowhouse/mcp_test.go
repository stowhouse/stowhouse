package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runMCP(stdin string, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(append([]string{"mcp"}, args...), strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

const mcpInit = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}` + "\n"

// mcpCall is the session of one call of evaluate_versions.
func mcpCall(args string) string {
	return mcpInit + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"evaluate_versions","arguments":` + args + "}}\n"
}

func TestMCP(t *testing.T) {
	url, asked := explainServer(t)
	t.Setenv("STOWHOUSE_TOKEN", explainToken)
	code, out, errOut := runMCP(mcpCall(`{"repository":"npm","coordinates":["npm:refused@1.0.0"]}`), "-url", url)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if code != 0 || len(lines) != 2 || !strings.Contains(lines[1], `"outcome":"refused"`) || strings.Contains(out, "\x1b") || asked.Load() != 1 {
		t.Fatalf("= %d %s %s", code, out, errOut)
	}
	for _, l := range lines {
		if !json.Valid([]byte(l)) {
			t.Errorf("stdout has %q", l)
		}
	}
	// What the server refuses is the tool's answer, and no line has the token.
	t.Setenv("STOWHOUSE_TOKEN", "stw_another")
	code, out, errOut = runMCP(mcpCall(`{"repository":"npm","coordinates":["npm:a@1.0.0"]}`), "-url", url)
	if code != 0 || !strings.Contains(out, `"isError":true`) || !strings.Contains(out, "send a token") || strings.Contains(out+errOut, "stw_another") {
		t.Errorf("another token = %d %s %s", code, out, errOut)
	}
}

func TestMCPLockfile(t *testing.T) {
	url, asked := explainServer(t)
	t.Setenv("STOWHOUSE_TOKEN", explainToken)
	outside := filepath.Join(t.TempDir(), "go.sum")
	dir := t.TempDir()
	const sum = "example.com/a v1.0.0 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n"
	for _, name := range []string{outside, filepath.Join(dir, "go.sum"), filepath.Join(dir, "secret.env")} {
		if err := os.WriteFile(name, []byte(sum), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "link"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link", "go.sum")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	call := func(path string, flags ...string) string {
		b, _ := json.Marshal(map[string]any{"repository": "go", "lockfile": map[string]string{"path": path}})
		code, out, errOut := runMCP(mcpCall(string(b)), append([]string{"-url", url}, flags...)...)
		if code != 0 {
			t.Fatalf("%s = %d %s", path, code, errOut)
		}
		return out
	}
	if out := call("go.sum", "-lockfiles"); !strings.Contains(out, "example.com/a@v1.0.0") || asked.Load() != 1 {
		t.Errorf("a lockfile = %s", out)
	}
	if out := call("go.sum"); !strings.Contains(out, "cannot read files") {
		t.Errorf("without -lockfiles = %s", out)
	}
	for _, path := range []string{outside, "../go.sum", "link/go.sum", "secret.env", "nope/go.sum"} {
		if out := call(path, "-lockfiles"); !strings.Contains(out, `"isError":true`) || strings.Contains(out, "example.com/a") {
			t.Errorf("%s = %s", path, out)
		}
	}
	if asked.Load() != 1 {
		t.Errorf("the server was asked %d times", asked.Load())
	}
}

func TestMCPUsage(t *testing.T) {
	t.Setenv("STOWHOUSE_TOKEN", "")
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{nil, 2, "-url is needed"},
		{[]string{"-url", "https://a.example", "x"}, 2, "nothing but flags"},
		{[]string{"-url", "http://a.example"}, 2, "plain http"},
		{[]string{"-url", "https://u:p@a.example"}, 2, "no user"},
		{[]string{"-url", "https://a.example", "-token-env", "A", "-token-file", "b"}, 2, "exclude"},
		{[]string{"-url", "https://a.example"}, 1, "STOWHOUSE_TOKEN is empty"},
	} {
		if code, out, errOut := runMCP("", tc.args...); code != tc.code || !strings.Contains(errOut, tc.want) || out != "" {
			t.Errorf("%v = %d %q %q", tc.args, code, out, errOut)
		}
	}
}
