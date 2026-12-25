package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestReplicationPushAndStatus runs the two commands of `stowhouse
// replication` that ask a running server against one that answers as the
// admin API does: what push sends and prints, that a target which was not
// told or has not caught up is a failure, that a wait is asked for in
// requests the server accepts, and what status prints.
func TestReplicationPushAndStatus(t *testing.T) {
	type sent struct {
		Repositories []string `json:"repositories"`
		WaitSeconds  float64  `json:"wait_seconds"`
	}
	var pushes []sent
	answer := `{"results":[{"target":"eu","repository":"npm","head":41,"caught":true,"repositories":[{"repository":"npm-mirror","cursor":41,"state":"current"}]}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer stw_x" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v1/replication/push":
			var s sent
			b, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(b, &s); err != nil {
				t.Errorf("push sent %s", b)
			}
			pushes = append(pushes, s)
			if len(s.Repositories) == 1 && s.Repositories[0] == "none" {
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"error":"no replication target is notified of repository none","code":"not_found"}`)
				return
			}
			fmt.Fprint(w, answer)
		case "GET /api/v1/replication/status":
			fmt.Fprint(w, `{"targets":[{"repository":"npm-mirror","source_url":"https://hq.example","source_repo":"npm","started":true,"cursor":40,"source_head":41,"behind":1,`+
				`"lag_seconds":62.4,"failing":true,"last_error":"dial tcp: refused","notified":true,"interval_seconds":3600}],"notify":[{"name":"eu","repositories":["npm","pypi"]}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	t.Setenv("STOWHOUSE_URL", srv.URL)
	t.Setenv("STOWHOUSE_TOKEN", "stw_x")
	run := func(want int, args ...string) (stdout, stderr string) {
		t.Helper()
		code, stdout, stderr := runCLI(t, "", append([]string{"replication"}, args...)...)
		if code != want {
			t.Errorf("replication %v = %d, want %d\n%s%s", args, code, want, stdout, stderr)
		}
		return stdout, stderr
	}

	if out, _ := run(0, "push", "npm"); !strings.Contains(out, "eu  npm  head 41  caught up: npm-mirror at 41 (current)") {
		t.Errorf("push printed %s", out)
	}
	if len(pushes) != 1 || len(pushes[0].Repositories) != 1 || pushes[0].Repositories[0] != "npm" || pushes[0].WaitSeconds != 0 {
		t.Errorf("push sent %+v", pushes)
	}
	if out, _ := run(0, "push", "-json"); !strings.Contains(out, `"target": "eu"`) || !strings.Contains(out, `"cursor": 41`) {
		t.Errorf("push -json printed %s", out)
	}
	if _, stderr := run(1, "push", "none"); !strings.Contains(stderr, "no replication target is notified of repository none") {
		t.Errorf("push of a repository nobody is told of said %s", stderr)
	}
	if _, stderr := run(2, "push", "-wait", "-1s"); !strings.Contains(stderr, "-wait") {
		t.Errorf("a negative wait said %s", stderr)
	}

	// A target that is behind: no failure without -wait, one with it, and
	// the wait is sent as one the server accepts.
	answer = `{"results":[{"target":"eu","repository":"npm","head":41,"caught":false,"repositories":[{"repository":"npm-mirror","cursor":40,"state":"pulling"}]},` +
		`{"target":"ap","repository":"npm","head":41,"caught":false,"repositories":[],"error":"the request failed"}]}`
	if out, stderr := run(1, "push"); !strings.Contains(out, "eu  npm  head 41  behind: npm-mirror at 40 (pulling)") ||
		!strings.Contains(out, "ap  npm  head 41  not told: the request failed") || !strings.Contains(stderr, "not every target was told") {
		t.Errorf("push to a target that is down printed %s%s", out, stderr)
	}
	pushes = nil
	if _, stderr := run(1, "push", "-wait", "30ms"); !strings.Contains(stderr, "not every target has caught up") {
		t.Errorf("push -wait said %s", stderr)
	}
	if len(pushes) == 0 || pushes[0].WaitSeconds <= 0 || pushes[0].WaitSeconds > 0.03 {
		t.Errorf("push -wait sent %+v", pushes)
	}

	out, _ := run(0, "status")
	if !strings.Contains(out, "npm-mirror  from npm of https://hq.example  cursor 40, 1 behind, lag 1m2s; pulls every 1h0m0s and when notified; the last round failed: dial tcp: refused") ||
		!strings.Contains(out, "notifies eu of npm, pypi") {
		t.Errorf("status printed %s", out)
	}
	if out, _ := run(0, "status", "-json"); !strings.Contains(out, `"source_head": 41`) {
		t.Errorf("status -json printed %s", out)
	}
	run(2, "status", "npm")
	// The commands on the database are still there.
	if _, stderr := run(2, "reseed"); !strings.Contains(stderr, "replication push") {
		t.Errorf("reseed without a configuration said %s", stderr)
	}
}
