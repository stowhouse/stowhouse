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
	"sync/atomic"
	"testing"

	"github.com/stowhouse/stowhouse/internal/evaluate"
)

const explainToken = "stw_explain_test" //nolint:gosec // Test token.

// explainServer answers evaluations: a version is what its package's name
// says ("refused-x"), else allowed. asked counts the requests.
func explainServer(t *testing.T) (url string, asked *atomic.Int64) {
	t.Helper()
	asked = &atomic.Int64{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/base"+evaluate.Path || r.Header.Get("Authorization") != "Bearer "+explainToken {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"send a token that may read the repository","code":"unauthenticated"}`)
			return
		}
		var req struct {
			Repo        string
			Coordinates []string
			Fetch       bool
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		if limit := map[bool]int{false: evaluate.MaxItems, true: evaluate.MaxFetchItems}[req.Fetch]; len(req.Coordinates) > limit {
			t.Errorf("%d coordinates in one request", len(req.Coordinates))
		}
		out := evaluate.Response{Repo: req.Repo, Fetch: req.Fetch}
		for _, c := range req.Coordinates {
			x := evaluate.Result{Coordinates: c, Outcome: evaluate.Allowed, Reason: "allowed", Rules: []evaluate.Rule{{Name: "age", Outcome: "allow", Enforced: true, Reason: "old"}}}
			for _, o := range []evaluate.Outcome{evaluate.Refused, evaluate.Unknown, evaluate.NotFound} {
				if strings.Contains(c, ":"+string(o)) {
					x.Outcome, x.Reason, x.Rule = o, "because \x1b[2J", ""
				}
			}
			switch {
			case x.Outcome == evaluate.Refused:
				x.Rule = "age"
			case strings.Contains(c, ":approved"):
				x.Approvals = []string{"sec-1"}
				x.Rules[0].Approval, x.Rules[0].Outcome, x.Rules[0].Enforced = "sec-1", "deny", false
			case strings.Contains(c, ":waived"):
				x.Waivers, x.Rules[0].Waivers = []string{"sec-2"}, []string{"sec-2"}
			case strings.Contains(c, ":limited"):
				// As a token that may not read every repository is told.
				x.Rules[0].Outcome, x.Rules[0].Enforced = "deny", false
			case strings.Contains(c, ":stale"):
				x.Stale = true
			case strings.Contains(c, ":dry"):
				x.DryRunFindings = []string{"age"}
				x.Rules[0].DryRun, x.Rules[0].Outcome, x.Rules[0].Enforced = true, "deny", false
			}
			out.Results = append(out.Results, x)
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/base", asked
}

func runPolicy(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(append([]string{"policy"}, args...), strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestPolicyExplain(t *testing.T) {
	url, asked := explainServer(t)
	t.Setenv("STOWHOUSE_TOKEN", explainToken)
	base := []string{"explain", "-url", url, "-repo", "npm"}
	for _, tc := range []struct {
		name  string
		args  []string
		stdin string
		code  int
		out   []string
	}{
		{"allowed", []string{"npm:a@1"}, "", 0, []string{"npm:a@1: allowed\n  rule age: allow: old\n", "1 allowed"}},
		{"refused", []string{"npm:a@1", "npm:refused@1", "npm:unknown@1", "npm:not_found@1"}, "", exitRefused,
			[]string{"npm:refused@1: refused by age\n  because �[2J\n", "npm:not_found@1: not found\n", "4 evaluated in npm: 1 allowed, 1 refused, 1 unknown, 1 not found"}},
		{"not found", []string{"npm:not_found@1", "npm:unknown@1"}, "", 1, nil},
		{"unknown", []string{"npm:a@1", "npm:unknown@1"}, "", exitUnknown, []string{"npm:unknown@1: unknown"}},
		{"unknown allowed", []string{"-allow-unknown", "npm:unknown@1"}, "", 0, nil},
		{"approved and dry run", []string{"npm:approved@1", "npm:dry@1"}, "", 0,
			[]string{"npm:approved@1: allowed\n  rule age: deny (approved by sec-1): old\n", "npm:dry@1: allowed\n  rule age: deny (dry run): old\n"}},
		{"waived", []string{"npm:waived@1", "npm:a@1"}, "", 0, []string{"npm:waived@1: allowed\n  rule age: allow (waived by sec-2): old\n2 evaluated"}},
		{"approved, for a limited token", []string{"npm:a@1", "npm:limited@1"}, "", 0, []string{"npm:limited@1: allowed\n  rule age: deny (approved): old\n"}},
		{"stale", []string{"npm:stale@1"}, "", 0, []string{"judged by metadata past its TTL"}},
		{"several stale", []string{"npm:a@1", "npm:stale@1", "npm:stale@2"}, "", 0, []string{"2 allowed by metadata past its TTL; -fetch has it refreshed\n", "3 evaluated"}},
		{"stdin", []string{"-"}, "npm:a@1\n\n npm:refused@2\n", exitRefused, []string{"2 evaluated"}},
		{"skip", []string{"-skip", "@acme/*", "npm:@acme/x@1", "npm:a@1", "npm:a@1"}, "", 0, []string{"npm:@acme/x@1: skipped: matches -skip @acme/*", "1 evaluated"}},
	} {
		code, out, errOut := runPolicy(t, tc.stdin, append(append([]string{}, base...), tc.args...)...)
		if code != tc.code {
			t.Errorf("%s: exit %d, want %d: %s%s", tc.name, code, tc.code, out, errOut)
		}
		for _, w := range tc.out {
			if !strings.Contains(out, w) {
				t.Errorf("%s: output lacks %q:\n%s", tc.name, w, out)
			}
		}
	}

	// A lockfile of more packages than one request takes, and one skipped.
	lock := filepath.Join(t.TempDir(), "package-lock.json")
	var b strings.Builder
	b.WriteString(`{"lockfileVersion":3,"packages":{"":{},"node_modules/x":{"version":"1.0.0","resolved":"git+ssh://git@github.com/x/x.git#1"}`)
	for i := range 120 {
		fmt.Fprintf(&b, `,"node_modules/a%d":{"version":"1.0.0","resolved":"%s/repository/npm/a%d/-/a%d-1.0.0.tgz"}`, i, url, i, i)
	}
	b.WriteString(`}}`)
	writeFile(t, lock, b.String())
	asked.Store(0)
	code, out, errOut := runPolicy(t, "", append(base, "-fetch", "-json", "-lockfile", lock)...)
	var rep struct {
		Fetch   bool
		Summary map[string]int
		Results []evaluate.Result
		Skipped []struct{ Lockfile, Name, Reason string }
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("%v: %s%s", err, out, errOut)
	}
	if code != 0 || !rep.Fetch || rep.Summary["allowed"] != 120 || len(rep.Results) != 120 || len(rep.Skipped) != 1 ||
		rep.Skipped[0].Name != "x" || rep.Skipped[0].Lockfile != lock || rep.Skipped[0].Reason != "from git at github.com" {
		t.Errorf("lockfile: exit %d, %+v", code, rep)
	}
	if n := asked.Load(); n != 3 {
		t.Errorf("%d requests for 120 versions, want 3", n)
	}
}

// TestPolicyExplainNothingAsked: a lockfile none of whose packages was asked
// about is not one whose packages are allowed.
func TestPolicyExplainNothingAsked(t *testing.T) {
	url, asked := explainServer(t)
	t.Setenv("STOWHOUSE_TOKEN", explainToken)
	dir := t.TempDir()
	lock := func(name, packages string) string {
		p := filepath.Join(dir, name, "package-lock.json")
		if err := os.Mkdir(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, p, `{"lockfileVersion":3,"packages":{"":{}`+packages+`}}`)
		return p
	}
	elsewhere := lock("elsewhere", `,"node_modules/a":{"version":"1.0.0","resolved":"https://npm.example.com/a/-/a-1.0.0.tgz"}`)
	public := lock("public", `,"node_modules/a":{"version":"1.0.0"}`)
	empty := lock("empty", "")
	for _, tc := range []struct {
		name string
		args []string
		code int
		warn bool
	}{
		{"all skipped", []string{"-lockfile", elsewhere}, exitUnknown, true},
		{"all skipped, as JSON", []string{"-json", "-lockfile", elsewhere}, exitUnknown, true},
		{"all skipped, unknown allowed", []string{"-allow-unknown", "-lockfile", elsewhere}, 0, true},
		{"one is asked about", []string{"-lockfile", elsewhere, "npm:b@1"}, 0, false},
		{"left out on request", []string{"-skip", "a", "-lockfile", public}, 0, false},
		{"nothing to install", []string{"-lockfile", empty}, 0, false},
	} {
		code, out, errOut := runPolicy(t, "", append([]string{"explain", "-url", url, "-repo", "npm"}, tc.args...)...)
		if code != tc.code || strings.Contains(errOut, "nothing was evaluated") != tc.warn {
			t.Errorf("%s: exit %d, want %d: %s%s", tc.name, code, tc.code, out, errOut)
		}
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("%d requests, want 1", n)
	}
}

func TestPolicyExplainErrors(t *testing.T) {
	url, asked := explainServer(t)
	t.Setenv("STOWHOUSE_TOKEN", explainToken)
	t.Setenv("STOWHOUSE_TEST_OTHER", "stw_wrong_value")
	t.Setenv("STOWHOUSE_TEST_EMPTY", "")
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "token"), explainToken+"\n")
	writeFile(t, filepath.Join(dir, "two"), explainToken+"\nmore\n")
	writeFile(t, filepath.Join(dir, "yarn.lock"), "")
	writeFile(t, filepath.Join(dir, "go.sum"), "bad\n")
	ok := []string{"explain", "-url", url, "-repo", "npm"}
	with := func(a ...string) []string { return append(append([]string{}, ok...), a...) }
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"no command", nil, 2, "usage:"},
		{"another command", []string{"test"}, 2, "unknown policy command"},
		{"nothing asked", ok, 2, "are needed"},
		{"no url", []string{"explain", "-repo", "npm", "npm:a@1"}, 2, "are needed"},
		{"a password in the url", []string{"explain", "-url", "https://u:p@x.example", "-repo", "npm", "npm:a@1"}, 2, "takes no user"},
		{"another scheme", []string{"explain", "-url", "ftp://x.example", "-repo", "npm", "npm:a@1"}, 2, "not an http"},
		{"plain http to another machine", []string{"explain", "-url", "http://x.example", "-repo", "npm", "npm:a@1"}, 2, "-allow-plain-http"},
		{"plain http allowed", []string{"explain", "-url", "http://x.example", "-allow-plain-http", "-token-env", "STOWHOUSE_TEST_EMPTY", "-repo", "npm", "npm:a@1"}, 1, "is empty"},
		{"two tokens", with("-token-env", "STOWHOUSE_TOKEN", "-token-file", "x", "npm:a@1"), 2, "exclude each other"},
		{"a bad pattern", with("-skip", "a//b", "npm:a@1"), 2, "-skip"},
		{"a bad format", with("-lockfile-format", "yarn", "npm:a@1"), 2, "unknown -lockfile-format"},
		{"bad coordinates", with("npm:a"), 1, "no version"},
		{"an empty token", with("-token-env", "STOWHOUSE_TEST_EMPTY", "npm:a@1"), 1, "is empty"},
		{"a token file of two lines", with("-token-file", filepath.Join(dir, "two"), "npm:a@1"), 1, "holds no token"},
		{"no token file", with("-token-file", filepath.Join(dir, "none"), "npm:a@1"), 1, "no such file"},
		{"a wrong token", with("-token-env", "STOWHOUSE_TEST_OTHER", "npm:a@1"), 1, "answered 401: send a token"},
		{"a lockfile not read", with("-lockfile", filepath.Join(dir, "yarn.lock")), 1, "-lockfile-format says"},
		{"a bad lockfile", with("-lockfile", filepath.Join(dir, "go.sum")), 1, "line 1"},
	} {
		code, out, errOut := runPolicy(t, "", tc.args...)
		if code != tc.code || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: exit %d, %q, want %d with %q", tc.name, code, errOut, tc.code, tc.want)
		}
		if strings.Contains(out+errOut, explainToken) || strings.Contains(out+errOut, "stw_wrong_value") {
			t.Errorf("%s: the output shows the token", tc.name)
		}
	}
	if code, _, errOut := runPolicy(t, "", with("-token-file", filepath.Join(dir, "token"), "npm:a@1")...); code != 0 {
		t.Errorf("a token file: exit %d, %s", code, errOut)
	}
	if n := asked.Load(); n != 2 {
		t.Errorf("%d requests, want 2: one with the wrong token, one with the token file", n)
	}
}

// TestPolicyExplainServer: a busy server is asked again, a redirect is not
// followed with the token, and an answer to another question is an error.
func TestPolicyExplainServer(t *testing.T) {
	t.Setenv("STOWHOUSE_TOKEN", explainToken)
	var tries, elsewhere atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/busy") && tries.Add(1) == 1:
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
		case strings.HasPrefix(r.URL.Path, "/busy"):
			_ = json.NewEncoder(w).Encode(evaluate.Response{Results: []evaluate.Result{{Coordinates: "npm:a@1", Outcome: evaluate.Allowed}}})
		case strings.HasPrefix(r.URL.Path, "/moved"):
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
		default:
			fmt.Fprint(w, `{"results":[]}`)
		}
	}))
	defer srv.Close()
	for path, want := range map[string]struct {
		code int
		text string
	}{"/busy": {0, ""}, "/moved": {1, "answered 307"}, "/short": {1, "not one to the question"}} {
		code, _, errOut := runPolicy(t, "", "explain", "-url", srv.URL+path, "-repo", "npm", "npm:a@1")
		if code != want.code || !strings.Contains(errOut, want.text) {
			t.Errorf("%s: exit %d, %q", path, code, errOut)
		}
	}
	if elsewhere.Load() != 0 {
		t.Error("the token was sent to where a redirect points")
	}
}
