package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/clientconfig"
	"github.com/stowhouse/stowhouse/internal/profile"
	"github.com/stowhouse/stowhouse/internal/sandboxsetup"
)

const (
	sandboxToken   = "stw_sandbox_test"    //nolint:gosec // Test token.
	sandboxIDToken = "eyJ.workload.id"     //nolint:gosec // Test token.
	exchangedToken = "stwx_exchanged.test" //nolint:gosec // Test token.
)

// sandboxServer answers the profile "agents", and "part", of which the token
// may not read everything, and exchanges sandboxIDToken.
func sandboxServer(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		known := bearer == sandboxToken || bearer == exchangedToken
		name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/profiles/"), "/client-config")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == auth.ExchangePath && bearer == sandboxIDToken:
			fmt.Fprintf(w, `{"token":%q}`, exchangedToken)
		case !known:
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"send a token","code":"unauthenticated"}`)
		case name != "agents" && name != "part":
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"no such profile","code":"not_found"}`)
		default:
			_ = json.NewEncoder(w).Encode(profile.ClientConfig{Profile: name, URL: "https://stow.example.com", Complete: name == "agents",
				Repositories: []profile.Repository{
					{Repository: "npm", Format: "npm", Files: []string{".npmrc"}},
					{Repository: "deb\x1b[2J", Format: "apt", Files: []string{}, Snippets: []clientconfig.Snippet{{Title: "Sources", Where: "/etc/apt"}}},
				},
				Files: []clientconfig.File{{Path: ".npmrc", Text: "_authToken=" + clientconfig.TokenPlaceholder + "\n"}}})
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestSandboxSetup(t *testing.T) {
	if sandboxOS != "linux" {
		sandboxOS = "linux"
		t.Cleanup(func() { sandboxOS = "" })
	}
	url := sandboxServer(t)
	idFile := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(idFile, []byte(sandboxIDToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, token, npmrc string // npmrc is what is there before.
		args               []string
		code               int
		out, err           string
		// want is .npmrc afterwards, "" for none.
		want string
	}{
		{name: "written", token: sandboxToken, args: []string{"-profile", "agents"}, out: "create: ~/.npmrc", want: "_authToken=" + sandboxToken + "\n"},
		{name: "by hand, printable", token: sandboxToken, args: []string{"-profile", "agents"}, out: "not configured: apt (repository deb\uFFFD[2J), by hand: Sources (/etc/apt)", want: "_authToken=" + sandboxToken + "\n"},
		{name: "exchanged", args: []string{"-profile", "agents", "-id-token-file", idFile}, want: "_authToken=" + exchangedToken + "\n"},
		{name: "dry run", token: sandboxToken, args: []string{"-profile", "agents", "-dry-run"}, out: "nothing was written"},
		{name: "in the way", token: sandboxToken, npmrc: "mine\n", args: []string{"-profile", "agents"}, code: 1, err: "~/.npmrc is there", want: "mine\n"},
		{name: "dry run, in the way", token: sandboxToken, npmrc: "mine\n", args: []string{"-profile", "agents", "-dry-run"}, code: 1, out: "conflict: ~/.npmrc", want: "mine\n"},
		{name: "moved aside", token: sandboxToken, npmrc: "mine\n", args: []string{"-profile", "agents", "-move-aside"}, want: "_authToken=" + sandboxToken + "\n"},
		{name: "environment only", token: sandboxToken, npmrc: "mine\n", args: []string{"-profile", "agents", "-env-only"}, out: "create: ~/" + sandboxsetup.EnvFile, want: "mine\n"},
		{name: "incomplete", token: sandboxToken, args: []string{"-profile", "part"}, code: 1, err: "-allow-incomplete"},
		{name: "incomplete, allowed", token: sandboxToken, args: []string{"-profile", "part", "-allow-incomplete"}, err: "not configured", want: "_authToken=" + sandboxToken + "\n"},
		{name: "no such profile", token: sandboxToken, args: []string{"-profile", "nope"}, code: 1, err: "no such profile"},
		{name: "no token", args: []string{"-profile", "agents"}, code: 1, err: "there is no token"},
		{name: "a refused token", token: "stw_other", args: []string{"-profile", "agents"}, code: 1, err: "401"},
		{name: "a token to quote", token: `stw"quote`, args: []string{"-profile", "agents"}, code: 1, err: "character"},
		{name: "no profile", token: sandboxToken, code: 2, err: "-profile"},
		{name: "an argument", token: sandboxToken, args: []string{"-profile", "agents", "x"}, code: 2, err: "no arguments"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			npmrc := filepath.Join(home, ".npmrc")
			if tc.npmrc != "" {
				if err := os.WriteFile(npmrc, []byte(tc.npmrc), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("STOWHOUSE_TOKEN", tc.token)
			var stdout, stderr bytes.Buffer
			code := run(append([]string{"sandbox", "setup", "-url", url, "-home", home}, tc.args...), strings.NewReader(""), &stdout, &stderr)
			if code != tc.code || !strings.Contains(stdout.String(), tc.out) || !strings.Contains(stderr.String(), tc.err) {
				t.Errorf("exit %d\nstdout: %s\nstderr: %s", code, &stdout, &stderr)
			}
			for _, secret := range []string{tc.token, sandboxIDToken, exchangedToken} {
				if secret != "" && strings.Contains(stdout.String()+stderr.String(), secret) {
					t.Errorf("a token is printed\n%s%s", &stdout, &stderr)
				}
			}
			got, err := os.ReadFile(npmrc) //nolint:gosec // Test temp dir.
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Errorf(".npmrc is %q, want %q", got, tc.want)
			}
			if entries, _ := os.ReadDir(home); tc.code != 0 && tc.npmrc == "" && len(entries) > 0 {
				t.Errorf("a failure left %v", entries)
			}
		})
	}
}
