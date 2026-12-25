package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestTrashCommands runs each trash command against a server that answers
// as the admin API does.
func TestTrashCommands(t *testing.T) {
	const entry = `{"id":7,"repository":"npm","kind":"version","package":"@acme/lib","version":"1.0.0","deleted_at":"2026-12-24T10:00:00Z",` +
		`"deleted_by":"alice","cause":"admin","expires_at":"2027-01-07T10:00:00Z","files":1,"size":120`
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer stw_x" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		call := r.Method + " " + r.URL.EscapedPath()
		asked = append(asked, call+"?"+r.URL.RawQuery)
		switch call {
		case "GET /api/v1/trash":
			if r.URL.Query().Get("before") != "" {
				fmt.Fprint(w, `{"entries":[{"id":3,"repository":"files","kind":"file","package":"dist/a.txt","deleted_at":"2026-12-23T10:00:00Z","deleted_by":"system","cause":"retention","expires_at":"2027-01-06T10:00:00Z","files":1,"size":5}]}`)
				return
			}
			fmt.Fprint(w, `{"entries":[`+entry+`}],"next_before":7}`)
		case "GET /api/v1/trash/npm/7":
			fmt.Fprint(w, entry+`,"contents":{"version_deleted":true,"files":[{"path":"@acme/lib/-/lib-1.0.0.tgz","size":120,"sha256":"ab"}],"dist_tags":["latest"]}}`)
		case "POST /api/v1/trash/npm/7/restore":
			fmt.Fprint(w, `{"restored":`+entry+`},"skipped_dist_tags":["latest"]}`)
		case "POST /api/v1/trash/npm/8/restore":
			w.WriteHeader(http.StatusConflict)
			fmt.Fprint(w, `{"error":"hosted repository npm: @acme/lib version 2.0.0 already exists","code":"exists"}`)
		case "DELETE /api/v1/trash/npm/7":
			fmt.Fprint(w, `{"purged":`+entry+`}}`)
		case "DELETE /api/v1/trash/npm":
			fmt.Fprint(w, `{"repository":"npm","purged":4,"size":900}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"no such trash entry in that repository","code":"not_found"}`)
		}
	}))
	defer srv.Close()
	t.Setenv("STOWHOUSE_URL", srv.URL)
	t.Setenv("STOWHOUSE_TOKEN", "stw_x")
	run := func(want int, args ...string) (stdout, stderr string) {
		t.Helper()
		code, stdout, stderr := runCLI(t, "", append([]string{"trash"}, args...)...)
		if code != want {
			t.Errorf("trash %v = %d, want %d\n%s%s", args, code, want, stdout, stderr)
		}
		return stdout, stderr
	}

	out, _ := run(0, "ls", "-repo", "npm", "-cause", "admin", "-deleted-by", "alice", "-since", "2026-12-01")
	if !strings.Contains(out, "7  npm/@acme/lib@1.0.0  1 files, 120 bytes, deleted 2026-12-24T10:00:00Z by alice (admin), purged 2027-01-07T10:00:00Z") ||
		!strings.Contains(out, "3  files/dist/a.txt") {
		t.Errorf("ls printed %s", out)
	}
	if q := asked[0]; !strings.Contains(q, "repo=npm") || !strings.Contains(q, "cause=admin") || !strings.Contains(q, "deleted_by=alice") || !strings.Contains(q, "since=2026-12-01") {
		t.Errorf("ls asked %s", q)
	}
	if out, stderr := run(0, "ls", "-limit", "1"); strings.Contains(out, "dist/a.txt") || !strings.Contains(stderr, "there are more") {
		t.Errorf("ls -limit 1 printed %s%s", out, stderr)
	}
	if out, _ := run(0, "ls", "-json"); !strings.Contains(out, `"deleted_by": "alice"`) || !strings.Contains(out, `"more": false`) {
		t.Errorf("ls -json printed %s", out)
	}
	if out, _ := run(0, "show", "npm", "7"); !strings.Contains(out, "@acme/lib/-/lib-1.0.0.tgz  120 bytes  sha256:ab") || !strings.Contains(out, "dist-tag latest") {
		t.Errorf("show printed %s", out)
	}
	if out, _ := run(0, "restore", "npm", "7"); !strings.Contains(out, "restored npm/@acme/lib@1.0.0 (1 files, 120 bytes)") ||
		!strings.Contains(out, "dist-tag latest exists again and was left as it is") {
		t.Errorf("restore printed %s", out)
	}
	if out, stderr := run(1, "restore", "npm", "8"); out != "" || !strings.Contains(stderr, "already exists") {
		t.Errorf("a refused restore printed %s%s", out, stderr)
	}
	if out, _ := run(0, "purge", "npm", "7"); !strings.Contains(out, "purged npm/@acme/lib@1.0.0") {
		t.Errorf("purge printed %s", out)
	}
	if _, stderr := run(1, "purge", "npm", "99"); !strings.Contains(stderr, "no such trash entry") {
		t.Errorf("purge of a missing entry printed %s", stderr)
	}

	// Emptying says -yes, or asks nothing of the server.
	before := len(asked)
	if _, stderr := run(2, "empty", "npm"); !strings.Contains(stderr, "-yes") || len(asked) != before {
		t.Errorf("empty without -yes printed %s and asked %v", stderr, asked[before:])
	}
	if out, _ := run(0, "empty", "-yes", "npm"); !strings.Contains(out, "purged 4 entries of npm (900 bytes)") {
		t.Errorf("empty printed %s", out)
	}
	before = len(asked)
	for _, args := range [][]string{{}, {"nope"}, {"ls", "npm"}, {"ls", "-limit", "0"}, {"show", "npm"}, {"restore", "npm", "x"}, {"purge", "npm", "0"}, {"purge", "npm", "-3"}, {"empty"}} {
		run(2, args...)
	}
	if len(asked) != before {
		t.Errorf("a usage error asked the server: %v", asked[before:])
	}
}
