package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

const artifactToken = "stw_artifact_test" //nolint:gosec // Test token.

// artifactServer has a generic repository "files" of two files, one of them
// under a name with an escape sequence, a search and promotions. It returns
// what it was asked, by method and path.
func artifactServer(t *testing.T) (url string, asked func() []string) {
	t.Helper()
	var mu sync.Mutex
	var log []string
	sum := sha256.Sum256([]byte("content"))
	digest := hex.EncodeToString(sum[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		log = append(log, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		if a := r.Header.Get("Authorization"); a != "Bearer "+artifactToken {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf("no token, but %d bytes", len(a))})
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v1/hosted/files/"):
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":"repository files is generic"}`)
		case r.URL.Path == "/repository/files/":
			fmt.Fprintf(w, `{"path":"","entries":[{"name":"a","path":"a","size":7,"sha256":%q},{"name":"b\u001b[2J","path":"b\u001b[2J","size":7,"sha256":%q}]}`, digest, digest)
		case r.URL.Path == "/repository/files/a" && r.Method == http.MethodPut:
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "refused by policy rule signed-only: no signature")
		case r.URL.Path == "/repository/files/a":
			w.Header().Set("X-Checksum-Sha256", digest)
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			fmt.Fprint(w, "content")
		case r.URL.Path == "/api/v1/search/assets":
			fmt.Fprintf(w, `{"assets":[{"repository":"files","format":"generic","name":"a","path":"a","size":7,"sha256":%q}],"next":"n"}`, digest)
		case r.URL.Path == "/api/v1/promotions":
			var p struct{ From, To, Package, Version string }
			_ = json.NewDecoder(r.Body).Decode(&p)
			if p.Package == "bad" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				fmt.Fprint(w, `{"error":"refused by policy rule no-mit of repository prod: licence MIT","code":"refused"}`)
				return
			}
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"id":1,"from":%q,"to":%q,"package":%q,"version":%q,"files":[{"path":"x"}]}`, p.From, p.To, p.Package, p.Version)
		case r.URL.Path == "/api/v1/promotions/files":
			var p struct {
				From, To, Path string
				ToPath         string `json:"to_path"`
				Move           bool
			}
			_ = json.NewDecoder(r.Body).Decode(&p)
			switch p.Path {
			case "rc/":
				fmt.Fprintf(w, `{"promoted":1,"unchanged":1,"files":[{"path":"rc/a","to_path":"v1/a","status":"promoted","dry_run_findings":["no-mit"]},{"path":"rc/b","to_path":"v1/b","status":"unchanged"}],"move":%t}`, p.Move)
			case "part/":
				w.WriteHeader(http.StatusConflict)
				fmt.Fprint(w, `{"error":"promoted in part, 1 of 3 files: the quota","code":"conflict","promoted":1,"files":[{"path":"part/a","to_path":"part/a","status":"promoted"},{"path":"part/b","to_path":"part/b","status":"failed","error":"the quota\u001b"},{"path":"part/c","to_path":"part/c","status":"not_attempted"}]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprintf(w, `{"error":"no file %s","code":"not_found","files":[{"path":%q,"to_path":%q,"status":"failed","error":"no file"}]}`, p.Path, p.Path, p.ToPath)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(log) }
}

func runArtifact(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(append([]string{"artifact"}, args...), strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestArtifact(t *testing.T) {
	url, asked := artifactServer(t)
	t.Setenv("STOWHOUSE_URL", url)
	t.Setenv("STOWHOUSE_TOKEN", artifactToken)
	t.Setenv("STOWHOUSE_TEST_EMPTY", "")
	t.Setenv("STOWHOUSE_TEST_OTHER", "stw_wrong_value")
	dir := t.TempDir()
	local := filepath.Join(dir, "a")
	writeFile(t, local, "content")
	writeFile(t, filepath.Join(dir, "token"), artifactToken+"\n")
	for _, tc := range []struct {
		name   string
		args   []string
		stdin  string
		code   int
		stdout string
		stderr string
	}{
		{"no command", nil, "", 2, "", "usage:"},
		{"another command", []string{"copy"}, "", 2, "", "unknown artifact command"},
		{"help", []string{"help"}, "", 0, "usage:", ""},
		{"no arguments", []string{"get"}, "", 2, "", "0 arguments"},
		{"no url", []string{"ls", "-url", "", "files"}, "", 2, "", "STOWHOUSE_URL"},
		{"a password in the url", []string{"ls", "-url", "https://u:p@x.example", "files"}, "", 2, "", "takes no user"},
		{"too parallel", []string{"get", "-parallel", "99", "files/a"}, "", 2, "", "-parallel is 1 to 32"},
		{"a bad spec", []string{"rm", "files//a"}, "", 2, "", "empty segment"},
		{"a pattern to delete", []string{"rm", "files/*"}, "", 2, "", "give -recursive"},
		{"two tokens", []string{"ls", "-token-env", "STOWHOUSE_TOKEN", "-token-file", "x", "files"}, "", 2, "", "exclude each other"},
		{"an empty token", []string{"ls", "-token-env", "STOWHOUSE_TEST_EMPTY", "files"}, "", 1, "", "holds no token"},
		{"a wrong token", []string{"ls", "-token-env", "STOWHOUSE_TEST_OTHER", "files"}, "", 1, "", "answered 401"},
		{"plain http", []string{"ls", "-url", "http://x.example", "files"}, "", 1, "", "-allow-plain-http"},
		{"ls", []string{"ls", "files"}, "", 0, "  files/a\n", ""},
		{"an escape sequence", []string{"ls", "files/*"}, "", 0, "files/b\uFFFD[2J\n", ""},
		{"ls -json", []string{"ls", "files", "-json"}, "", 0, `"path": "a"`, ""},
		{"nothing there", []string{"ls", "files/none"}, "", 1, "", "answered 404"},
		{"a token on stdin", []string{"get", "-token-file", "-", "-dry-run", "files/a"}, artifactToken + "\n", 0, "planned files/a", ""},
		{"a token file", []string{"rm", "files/a", "-token-file", filepath.Join(dir, "token"), "-dry-run"}, "", 0, "1 planned, nothing was changed", ""},
		{"rm", []string{"rm", "files/a"}, "", 0, "deleted files/a\n1 deleted\n", ""},
		{"a refusal", []string{"put", local, "files/"}, "", 1, "1 failed", "refused by policy rule signed-only: no signature"},
		{"search", []string{"search", "a", "-limit", "1"}, "", 0, "files/a  generic:a\n", "only the first 1 are shown"},
		{"search for nothing", []string{"search", "-format", "npm"}, "", 2, "", "search needs"},
		{"promote", []string{"promote", "-from", "s", "-to", "p", "@acme/x@1.0", "bad@2"}, "", 1, "promoted @acme/x@1.0 from s to p (1 files)\n", "bad@2: the server answered 422: refused by policy rule no-mit"},
		{"promote without a version", []string{"promote", "-from", "s", "-to", "p", "@acme/x"}, "", 2, "", "not PACKAGE@VERSION"},
		{"promote a version to a path", []string{"promote", "-to-path", "b", "-from", "s", "-to", "p", "x@1"}, "", 2, "", "-to-path is for -files"},
		{"promote a folder", []string{"promote", "-files", "-from", "s", "-to", "p", "-to-path", "v1/", "rc/"}, "", 0, "promoted s/rc/a to p/v1/a\n  a dry-run rule would refuse it: no-mit\nunchanged s/rc/b to p/v1/b\n1 promoted, 1 unchanged\n", ""},
		{"move a folder", []string{"promote", "-files", "-move", "-from", "s", "-to", "p", "rc/"}, "", 0, "moved s/rc/a to p/v1/a\n", ""},
		{"promote a folder in part", []string{"promote", "-files", "-from", "s", "-to", "p", "part/"}, "", 1, "promoted s/part/a to p/part/a\n1 promoted, 0 unchanged\n", "stowhouse: part/b: the quota\uFFFD\nstowhouse: part/: the server answered 409: promoted in part"},
		{"promote files as JSON", []string{"promote", "-files", "-json", "-from", "s", "-to", "p", "part/", "gone"}, "", 1, `"status": "not_attempted"`, "gone: the server answered 404: no file gone"},
		{"promote a pattern", []string{"promote", "-files", "-from", "s", "-to", "p", "rc/*"}, "", 2, "", "patterns are not promoted"},
		{"promote a whole repository", []string{"promote", "-files", "-from", "s", "-to", "p", "/"}, "", 2, "", "is not the path"},
		{"promote two paths to one", []string{"promote", "-files", "-to-path", "x", "-from", "s", "-to", "p", "a", "b"}, "", 2, "", "one PATH at a time"},
		{"promote files with dist-tags", []string{"promote", "-files", "-dist-tags", "-from", "s", "-to", "p", "a"}, "", 2, "", "-dist-tags is for npm"},
	} {
		code, out, errOut := runArtifact(t, tc.stdin, tc.args...)
		if code != tc.code || !strings.Contains(out, tc.stdout) || !strings.Contains(errOut, tc.stderr) || tc.stderr == "" && errOut != "" {
			t.Errorf("%s: exit %d, want %d\nstdout %q, want %q\nstderr %q, want %q", tc.name, code, tc.code, out, tc.stdout, errOut, tc.stderr)
		}
		if strings.Contains(out+errOut, artifactToken) || strings.Contains(out+errOut, "stw_wrong_value") || strings.ContainsRune(out+errOut, '\x1b') {
			t.Errorf("%s: the output shows the token or an escape sequence: %q%q", tc.name, out, errOut)
		}
	}
	deletes := 0
	for _, a := range asked() {
		if strings.HasPrefix(a, http.MethodDelete) {
			deletes++
		}
	}
	if deletes != 1 {
		t.Errorf("%d deletions, want the one asked for: flags after the arguments must count", deletes)
	}

	out := filepath.Join(dir, "out")
	code, stdout, stderr := runArtifact(t, "", "get", "-json", "-out", out, "files/*")
	var rep struct {
		Summary map[string]int
		Files   []struct{ Status, Path, Error string }
	}
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("%v: %s%s", err, stdout, stderr)
	}
	if code != 1 || rep.Summary["downloaded"] != 1 || rep.Summary["failed"] != 1 || len(rep.Files) != 2 || !strings.Contains(stderr, "control character") {
		t.Errorf("exit %d, %+v, %s", code, rep, stderr)
	}
	if b, err := os.ReadFile(filepath.Join(out, "a")); err != nil || string(b) != "content" {
		t.Errorf("%q, %v", b, err)
	}
}

// TestArtifactAnonymous: without a token the server is asked without one.
func TestArtifactAnonymous(t *testing.T) {
	url, _ := artifactServer(t)
	t.Setenv("STOWHOUSE_URL", "")
	t.Setenv("STOWHOUSE_TOKEN", "")
	if code, _, stderr := runArtifact(t, "", "ls", "-url", url, "files"); code != 1 || !strings.Contains(stderr, "no token, but 0 bytes") {
		t.Errorf("exit %d, %s", code, stderr)
	}
}
