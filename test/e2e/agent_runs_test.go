//go:build e2e

package e2e

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// agentRunsConfig lets the tokens of backupConfig make agent runs.
var agentRunsConfig = strings.Replace(backupConfig, "\nauth:\n", "\nauth:\n  agent_runs: {enabled: true}\n", 1)

// curlJSON is curlAPI with a JSON body, from a file.
func curlJSON(t *testing.T, token, target, body string) (code, answer string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "curl", "-sS", "-H", "@-", "-H", "Content-Type: application/json", "-d", body, "-w", "\n%{http_code}", target) //nolint:gosec // Test runs the client under test.
	cmd.Stdin = strings.NewReader("Authorization: Bearer " + token + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("curl %s: %v\n%s", target, err, out)
	}
	i := strings.LastIndexByte(string(out), '\n')
	return string(out[i+1:]), string(out[:i])
}

// TestAgentRuns: on two replicas, npm publishes and installs with the token of
// an agent run that curl made; the audit log and the access log name the run,
// the export lists what it installed, and a revoke on one replica ends it on
// both and leaves its parent and another run alone (ADR 0134).
func TestAgentRuns(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not on PATH")
	}
	rw, rwDig := newToken(t)
	admin, adminDig := newToken(t)
	in := newInstall(t, agentRunsConfig, rwDig, adminDig, "")
	// npm uses the replica that server.base_url names, curl the other one.
	first, second := bootBinary(t, in.cfgPath, in.dsn(), freeAddr(t)), in.node
	waitReady(t, first, 60*time.Second)

	type agentRun struct {
		ID     int64
		Token  string
		Active bool
	}
	mint := func(runID, scopes string) agentRun {
		t.Helper()
		code, body := curlJSON(t, rw, first.url+"/api/v1/agent-runs",
			fmt.Sprintf(`{"agent_name":"fix-bot","run_id":%q,"repositories":["npmhosted"],"scopes":%s,"expires_in":"10m"}`, runID, scopes))
		var r agentRun
		if code != "201" || json.Unmarshal([]byte(body), &r) != nil || r.Token == "" {
			t.Fatalf("create a run: %s %s", code, body)
		}
		return r
	}
	run, other := mint("ci/4711", `["read","write"]`), mint("ci/4712", `["read"]`)
	registry := second.url + "/repository/npmhosted"
	const pkg = "e2e-agent"
	dir := npmHostedPackage(t, pkg, "1.0.0")
	if out, err := npmRun(t, npm, dir, registry, other.Token, "publish"); err == nil || !strings.Contains(out, "E403") {
		t.Errorf("npm publish with a run that only reads: %v\n%s", err, out)
	}
	if out, err := npmRun(t, npm, dir, registry, run.Token, "publish"); err != nil {
		t.Fatalf("npm publish: %v\n%s", err, out)
	}
	if v := npmHostedInstall(t, npm, registry, run.Token, pkg, "1.0.0"); v != "1.0.0" {
		t.Errorf("npm install gave %q", v)
	}
	if v := npmHostedInstall(t, npm, registry, rw, pkg, "1.0.0"); v != "1.0.0" {
		t.Errorf("npm install with the parent gave %q", v)
	}
	if out, err := npmRun(t, npm, dir, registry, run.Token, "unpublish", pkg+"@1.0.0", "--force"); err == nil || !strings.Contains(out, "E403") {
		t.Errorf("npm unpublish with a run that may not delete: %v\n%s", err, out)
	}
	if code, body := curlAPI(t, run.Token, "GET", first.url+"/repository/files/x"); code != "403" {
		t.Errorf("another repository: %s %s", code, body)
	}

	// What the run did, as an export. Rows are written shortly after the answer.
	export := func(query string) [][]string {
		t.Helper()
		code, body := curlAPI(t, admin, "GET", first.url+"/api/v1/audit?format=csv&"+query)
		rows, err := csv.NewReader(strings.NewReader(body)).ReadAll()
		if code != "200" || err != nil || len(rows) == 0 {
			t.Fatalf("export: %s %v\n%s", code, err, body)
		}
		return rows
	}
	column := func(rows [][]string, name string) (out []string) {
		i := slices.Index(rows[0], name)
		for _, r := range rows[1:] {
			out = append(out, r[i])
		}
		return out
	}
	byRun := fmt.Sprintf("agent_run=%d", run.ID)
	var rows [][]string
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		rows = export(byRun)
		actions := column(rows, "action")
		if slices.Contains(actions, "serve") && slices.Contains(actions, "hosted_publish") && slices.Contains(actions, "hosted_refuse") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the run's events: %q", rows)
		}
	}
	for i, id := range column(rows, "run_id") {
		if id != "ci/4711" || column(rows, "agent_name")[i] != "fix-bot" || column(rows, "principal")[i] != "rw" {
			t.Errorf("event %q", rows[i+1])
		}
	}
	installed := export(byRun + "&action=serve")
	if got := column(installed, "package"); !slices.Equal(got, []string{pkg}) {
		t.Errorf("installed %q, want only %s, once", got, pkg)
	}
	if second.logs.WaitLine(t, 10*time.Second, func(l map[string]any) bool {
		path, _ := l["path"].(string)
		return strings.HasSuffix(path, ".tgz") && l["principal"] == "rw" && l["run_id"] == "ci/4711" && l["agent_run"] == float64(run.ID)
	}) == nil {
		t.Error("the access log does not name the run")
	}

	// The revoke, on the replica the run did not use.
	status := func(n *node, tok string) int {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, n.url+"/repository/npmhosted/"+pkg, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	if c := status(first, run.Token); c != http.StatusOK {
		t.Errorf("before the revoke: %d", c)
	}
	if code, body := curlAPI(t, rw, "DELETE", fmt.Sprintf("%s/api/v1/agent-runs/%d", first.url, run.ID)); code != "200" || !strings.Contains(body, `"active":false`) {
		t.Fatalf("revoke: %s %s", code, body)
	}
	if c := status(first, run.Token); c != http.StatusUnauthorized {
		t.Errorf("after the revoke, where it was made: %d", c)
	}
	for deadline := time.Now().Add(20 * time.Second); status(second, run.Token) != http.StatusUnauthorized; time.Sleep(500 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the other replica still accepts a revoked run")
		}
	}
	for what, tok := range map[string]string{"another run": other.Token, "the parent": rw} {
		if c := status(second, tok); c != http.StatusOK {
			t.Errorf("%s after the revoke: %d", what, c)
		}
	}
	var list struct {
		Runs []agentRun `json:"agent_runs"`
	}
	if code, body := curlAPI(t, rw, "GET", second.url+"/api/v1/agent-runs?active=true&agent_name=fix-bot"); code != "200" ||
		json.Unmarshal([]byte(body), &list) != nil || len(list.Runs) != 1 || list.Runs[0].ID != other.ID {
		t.Errorf("active runs: %s %s", code, body)
	}

	log, err := os.ReadFile(in.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if all := string(log) + first.logs.String() + second.logs.String(); strings.Contains(all, run.Token) || strings.Contains(all, other.Token) {
		t.Error("a log has the token of a run")
	}
}
