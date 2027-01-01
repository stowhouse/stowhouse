//go:build e2e

package e2e

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// jobsConfig is backupConfig with garbage collection on, as a dry run.
var jobsConfig = strings.Replace(backupConfig, "gc: {", "gc: {enabled: true, mode: dry-run, ", 1)

// curlAPI is one request with the real curl, the token on its standard
// input. It returns the status and the body.
func curlAPI(t *testing.T, token, method, target string) (code, body string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "curl", "-sS", "-X", method, "-H", "@-", "-w", "\n%{http_code}", target) //nolint:gosec // Test runs the client under test.
	cmd.Stdin = strings.NewReader("Authorization: Bearer " + token + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("curl %s %s: %v\n%s", method, target, err, out)
	}
	i := strings.LastIndexByte(string(out), '\n')
	return string(out[i+1:]), string(out[:i])
}

// TestBackgroundJobs runs two replicas on one database: a job an
// administrator starts with curl on one is on record at the other, garbage
// collection stays the dry run its configuration says, a disabled job is
// refused, and the record outlives a restart.
func TestBackgroundJobs(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not on PATH")
	}
	rw, rwDig := newToken(t)
	admin, adminDig := newToken(t)
	in := newInstall(t, jobsConfig, rwDig, adminDig, "")
	in.putFile(t, rw, "a.txt", "content")
	second := bootBinary(t, in.cfgPath, in.dsn(), freeAddr(t))
	waitReady(t, second, 60*time.Second)

	type job struct {
		ID       string
		Enabled  bool
		Running  *bool
		Runnable bool
		Reason   string
		Mode     *string
		LastRun  *struct {
			Trigger, Outcome string
			FinishedAt       *time.Time `json:"finished_at"`
		} `json:"last_run"`
	}
	list := func(url string) map[string]job {
		t.Helper()
		code, body := curlAPI(t, admin, "GET", url+"/api/v1/jobs")
		var v struct{ Jobs []job }
		if err := json.Unmarshal([]byte(body), &v); code != "200" || err != nil {
			t.Fatalf("list = %s %s", code, body)
		}
		out := map[string]job{}
		for _, j := range v.Jobs {
			out[j.ID] = j
		}
		return out
	}
	start := func(url, token, id, wantCode, want string) {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			code, body := curlAPI(t, token, "POST", url+"/api/v1/jobs/"+id+"/run")
			// A replica also runs its jobs on their schedule, the first time
			// at a random moment after it started. Wait for such a run to end.
			if code == "409" && strings.Contains(body, `"code":"busy"`) && time.Now().Before(deadline) {
				continue
			}
			if code != wantCode || !strings.Contains(body, want) {
				t.Errorf("run %s = %s %s, want %s with %q", id, code, body, wantCode, want)
			}
			return
		}
	}
	waitRun := func(url, id string) job {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			j := list(url)[id]
			if j.LastRun != nil && j.LastRun.Trigger == "api" && j.LastRun.FinishedAt != nil {
				return j
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s is not on record at the other replica: %+v", id, j)
			}
		}
	}

	if j := list(second.url)["session-gc"]; !j.Enabled || !j.Runnable || j.LastRun != nil {
		t.Errorf("before a run: %+v", j)
	}
	for _, id := range []string{"session-gc", "blob-gc", "usage-reconcile", "oci-upload-sweep"} {
		start(in.url, admin, id, "202", id)
		if j := waitRun(second.url, id); j.LastRun.Outcome != "succeeded" {
			t.Errorf("%s = %+v", id, j.LastRun)
		}
	}
	if j := list(in.url)["blob-gc"]; j.Mode == nil || *j.Mode != "dry-run" {
		t.Errorf("blob-gc = %+v", j)
	}
	if n := in.exec(t, `UPDATE gc_runs SET mode = mode WHERE mode = 'dry-run' AND trigger = 'api' AND NOT forced`); n != 1 {
		t.Errorf("%d unforced dry runs are in the history, want 1", n)
	}
	if n := in.exec(t, `UPDATE audit_log SET action = action WHERE action = 'job_run'`); n != 4 {
		t.Errorf("%d job_run events, want 4", n)
	}

	start(in.url, admin, "retention", "409", "retention.enabled is false")
	start(in.url, admin, "nope", "404", "no such background job")
	start(in.url, rw, "session-gc", "403", "forbidden")
	if n := in.exec(t, `UPDATE audit_log SET action = action WHERE action = 'job_run'`); n != 4 {
		t.Errorf("a refused run was audited: %d events", n)
	}

	in.stop(t)
	in.start(t)
	if j := list(in.url)["session-gc"]; j.LastRun == nil || j.LastRun.Outcome != "succeeded" {
		t.Errorf("after a restart: %+v", j)
	}
}
