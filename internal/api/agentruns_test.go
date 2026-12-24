package api_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

type agentRunReply struct {
	ID                   int64
	Token, Principal     string
	Owner                int64
	Repositories, Scopes []string
	Active               bool
	RevokedBy            string          `json:"revoked_by"`
	AgentName            string          `json:"agent_name"`
	RunID                string          `json:"run_id"`
	ExpiresAt            string          `json:"expires_at"`
	CreatedAt            string          `json:"created_at"`
	NextBefore           int64           `json:"next_before"`
	AgentRuns            []agentRunReply `json:"agent_runs"`
}

func (e *env) agentRun(t *testing.T, tok string, req map[string]any) agentRunReply {
	t.Helper()
	body := map[string]any{"agent_name": "bot", "run_id": "run-1"}
	for k, v := range req {
		body[k] = v
	}
	r := e.do(t, http.MethodPost, "/api/v1/agent-runs", bearer(tok), body)
	var out agentRunReply
	if expect(t, "create agent run", r, http.StatusCreated, ""); decode(t, r, &out) != nil || !strings.HasPrefix(out.Token, auth.RunTokenPrefix) ||
		r.Header.Get("Location") != fmt.Sprintf("/api/v1/agent-runs/%d", out.ID) {
		t.Fatalf("create agent run = %s %v", r.Body, r.Header)
	}
	return out
}

func (e *env) agentRuns(t *testing.T, h map[string]string, query string) (ids []int64, next int64) {
	t.Helper()
	r := e.do(t, http.MethodGet, "/api/v1/agent-runs"+query, h, nil)
	var out agentRunReply
	if expect(t, "list"+query, r, http.StatusOK, ""); decode(t, r, &out) != nil || strings.Contains(string(r.Body), "token") {
		t.Fatalf("list = %s", r.Body)
	}
	for _, run := range out.AgentRuns {
		ids = append(ids, run.ID)
	}
	return ids, out.NextBefore
}

const hostedFiles = "  - {name: files, format: generic, type: hosted}\n"

// TestAgentRun: a run publishes and pulls as its parent, every event carries
// its labels and is found by them, and a revoke ends it at once.
func TestAgentRun(t *testing.T) {
	e := newEnvEdit(t, true, func(c string) string { return c + hostedFiles })
	run := e.agentRun(t, tokenAdmin, map[string]any{"scopes": []string{"read", "write"}, "repositories": []string{"files"}, "expires_in": "10m"})
	if run.Principal != "automation" || !run.Active || !slices.Equal(run.Repositories, []string{"files"}) {
		t.Errorf("run %+v", run)
	}
	if r := e.do(t, http.MethodPut, "/repository/files/a.txt", bearer(run.Token), "hello"); r.StatusCode != http.StatusCreated {
		t.Errorf("publish = %d %s", r.StatusCode, r.Body)
	}
	if r := e.do(t, http.MethodGet, "/repository/files/a.txt", bearer(run.Token), nil); r.StatusCode != http.StatusOK || string(r.Body) != "hello" {
		t.Errorf("pull = %d %s", r.StatusCode, r.Body)
	}
	if r := e.do(t, http.MethodDelete, "/repository/files/a.txt", bearer(run.Token), nil); r.StatusCode != http.StatusForbidden {
		t.Errorf("delete without the scope = %d", r.StatusCode)
	}
	if r := e.do(t, http.MethodGet, "/repository/files/a.txt", admin(), nil); r.StatusCode != http.StatusOK {
		t.Errorf("pull with the parent = %d %s", r.StatusCode, r.Body)
	}

	e.auditEvents(t) // Flushes the queued rows.
	for _, q := range []string{fmt.Sprintf("agent_run=%d", run.ID), "agent_name=bot", "run_id=run-1", "agent_name=bot&run_id=run-1&principal=automation&repo=files"} {
		var page struct {
			Events []struct {
				Action    string
				AgentRun  int64  `json:"agent_run"`
				AgentName string `json:"agent_name"`
				RunID     string `json:"run_id"`
			}
		}
		r := e.do(t, http.MethodGet, "/api/v1/audit?"+q, admin(), nil)
		if err := decode(t, r, &page); err != nil || len(page.Events) < 2 {
			t.Fatalf("audit?%s = %s", q, r.Body)
		}
		actions := map[string]int{}
		for _, ev := range page.Events {
			actions[ev.Action]++
			if ev.AgentRun != run.ID || ev.AgentName != "bot" || ev.RunID != "run-1" {
				t.Errorf("audit?%s has %+v", q, ev)
			}
		}
		if actions[meta.ActionServe] != 1 || actions[meta.ActionHostedPublish] != 1 {
			t.Errorf("audit?%s: %v, want one serve and one publish", q, actions)
		}
		if rows := csvRows(t, e.do(t, http.MethodGet, "/api/v1/audit?format=csv&"+q, admin(), nil)); len(rows) != len(page.Events)+1 ||
			!slices.Equal(rows[1][14:], []string{fmt.Sprint(run.ID), "bot", "run-1"}) {
			t.Errorf("csv %s: %q", q, rows)
		}
	}
	for _, q := range []string{"agent_run=999", "agent_name=other", "run_id=run-2", "agent_name=bot&run_id=run-2"} {
		if r := e.do(t, http.MethodGet, "/api/v1/audit?"+q, admin(), nil); !strings.Contains(string(r.Body), `"events":[]`) {
			t.Errorf("audit?%s = %s", q, r.Body)
		}
	}
	for _, q := range []string{"agent_run=x", "agent_run=0", "agent_run=-1"} {
		expect(t, q, e.do(t, http.MethodGet, "/api/v1/audit?"+q, admin(), nil), http.StatusBadRequest, "agent_run")
	}

	at := fmt.Sprintf("/api/v1/agent-runs/%d", run.ID)
	for range 2 { // It is idempotent.
		r := e.do(t, http.MethodDelete, at, admin(), nil)
		var out agentRunReply
		if expect(t, "revoke", r, http.StatusOK, ""); decode(t, r, &out) != nil || out.Active || out.RevokedBy != "automation" {
			t.Errorf("revoke = %s", r.Body)
		}
	}
	if r := e.do(t, http.MethodGet, "/repository/files/a.txt", bearer(run.Token), nil); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("pull after the revoke = %d", r.StatusCode)
	}
	made, ended := 0, 0
	for _, ev := range e.auditEvents(t) {
		switch ev.Action {
		case meta.ActionAgentRunCreate:
			made++
			if !strings.Contains(ev.Reason, "agent_name=bot run_id=run-1 for=automation repositories=files scopes=read,write") {
				t.Errorf("reason %q", ev.Reason)
			}
		case meta.ActionAgentRunRevoke:
			ended++
		}
	}
	if made != 1 || ended != 1 {
		t.Errorf("%d created and %d revoked in the audit log", made, ended)
	}
	if log := e.auditLog.String(); strings.Contains(log, run.Token) || strings.Contains(log, auth.Hash(run.Token)) || !strings.Contains(log, `"agent_name":"bot","run_id":"run-1"`) {
		t.Error("the audit log has the token or its digest, or no labels")
	}
}

// TestAgentRunRequests: what a run may be made with, and by whom.
func TestAgentRunRequests(t *testing.T) {
	e := newEnvEdit(t, true, func(c string) string {
		c = strings.Replace(c, "agent_runs: {enabled: true}", "agent_runs: {enabled: true, max_lifetime: 2h, max_active: 2}", 1)
		return c + hostedFiles
	})
	label := func(k, v string) map[string]any {
		m := map[string]any{"agent_name": "bot", "run_id": "1"}
		m[k] = v
		return m
	}
	more := func(k string, v any) map[string]any {
		return map[string]any{"agent_name": "bot", "run_id": "1", k: v}
	}
	for _, tt := range []struct {
		body  any
		code  int
		field string
	}{
		{map[string]any{"run_id": "1"}, 400, "agent_name"},
		{map[string]any{"agent_name": "bot"}, 400, "run_id"},
		{label("agent_name", "=1+1"), 400, "agent_name"},
		{label("agent_name", "-bot"), 400, "agent_name"},
		{label("agent_name", "a b"), 400, "agent_name"},
		{label("agent_name", "<b>"), 400, "agent_name"},
		{label("agent_name", "bot\nadmin"), 400, "agent_name"},
		{label("agent_name", "böt"), 400, "agent_name"},
		{label("agent_name", strings.Repeat("a", meta.MaxAgentName+1)), 400, "agent_name"},
		{label("run_id", "@x"), 400, "run_id"},
		{label("run_id", "a,b"), 400, "run_id"},
		{label("run_id", strings.Repeat("1", meta.MaxAgentRunID+1)), 400, "run_id"},
		{more("scopes", []string{}), 400, "scopes"},
		{more("scopes", []string{"read", "admin"}), 400, "scopes[1]"},
		{more("scopes", []string{"viewer"}), 400, "scopes[0]"},
		{more("scopes", []string{"write"}), 403, ""},
		{more("repositories", []string{}), 400, "repositories"},
		{more("repositories", []string{"npm", "npm"}), 400, "repositories[1]"},
		{more("paths", []string{"a//b"}), 400, "paths[0]"},
		{more("paths", slices.Repeat([]string{"a"}, 101)), 400, "paths"},
		{more("expires_in", "3h"), 400, "expires_in"},
		{more("expires_in", "30s"), 400, "expires_in"},
		{more("expires_in", "never"), 400, "expires_in"},
		{more("allowed_cidrs", []string{"10.0.0.0/8"}), 400, ""},
		{`{"agent_name":"bot","run_id":"1"} {}`, 400, ""},
		{"nonsense", 400, ""},
		{strings.Repeat(" ", 65<<10), 413, ""},
	} {
		h := with(bearer(tokenRead), "Content-Type", "application/json")
		expect(t, fmt.Sprint(tt.body), e.do(t, http.MethodPost, "/api/v1/agent-runs", h, tt.body), tt.code, tt.field)
	}
	ok := label("run_id", "1")
	expect(t, "a form", e.do(t, http.MethodPost, "/api/v1/agent-runs", with(bearer(tokenRead), "Content-Type", "text/plain"), "{}"), 415, "")
	expect(t, "nobody", e.do(t, http.MethodPost, "/api/v1/agent-runs", nil, ok), 401, "")
	expect(t, "an unknown token", e.do(t, http.MethodPost, "/api/v1/agent-runs", bearer("stw_unknown"), ok), 401, "")
	sc, csrf := e.signIn(t, "ada", "admins")
	expect(t, "a session", e.do(t, http.MethodPost, "/api/v1/agent-runs", e.writeHeaders(csrf), ok, sc), 401, "")
	// A viewer token holds nothing a run could have.
	expect(t, "a viewer token", e.do(t, http.MethodPost, "/api/v1/agent-runs", bearer(tokenViewer), ok), 403, "")

	run := e.agentRun(t, tokenRead, nil)
	for _, op := range []string{"GET /api/v1/agent-runs", "GET /api/v1/agent-runs/1", "DELETE /api/v1/agent-runs/1", "POST /api/v1/agent-runs",
		"GET /api/v1/me", "GET /api/v1/audit", "GET /api/v1/tokens"} {
		method, path, _ := strings.Cut(op, " ")
		var body any
		if method == http.MethodPost {
			body = ok
		}
		expect(t, op+" with a run's token", e.do(t, method, path, bearer(run.Token), body), 403, "")
	}
	e.agentRun(t, tokenRead, nil)
	r := e.do(t, http.MethodPost, "/api/v1/agent-runs", bearer(tokenRead), ok)
	if expect(t, "a third", r, 429, ""); r.Header.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	// The limit is each token's own, and a revoke makes room.
	e.agentRun(t, tokenAdmin, nil)
	expect(t, "revoke", e.do(t, http.MethodDelete, fmt.Sprintf("/api/v1/agent-runs/%d", run.ID), bearer(tokenRead), nil), 200, "")
	e.agentRun(t, tokenRead, nil)
}

// TestAgentRunsOfOthers: runs are seen by who sees the token that made them,
// and by that token; they are revoked by who revokes it, and by that token.
func TestAgentRunsOfOthers(t *testing.T) {
	e := newRolesEnv(t)
	bob, eve := e.member(t, "bob", meta.UserRoleNone, "npm reader"), e.member(t, "eve", meta.UserRoleNone, "npm reader")
	secret := func(c caller, name string) string {
		r := e.as(t, c, http.MethodPost, "/api/v1/tokens", map[string]any{"name": name, "repositories": []string{"npm"}})
		var out struct{ Token string }
		if expect(t, "token", r, http.StatusCreated, ""); decode(t, r, &out) != nil {
			t.Fatalf("%s", r.Body)
		}
		return out.Token
	}
	bobs, bobs2, eves := secret(bob, "bob-1"), secret(bob, "bob-2"), secret(eve, "eve-1")
	b1, b2 := e.agentRun(t, bobs, map[string]any{"run_id": "b1"}), e.agentRun(t, bobs2, map[string]any{"run_id": "b2"})
	e1, ci := e.agentRun(t, eves, map[string]any{"run_id": "e1"}), e.agentRun(t, tokenRead, map[string]any{"run_id": "ci", "agent_name": "other"})
	if b1.Owner != bob.id {
		t.Errorf("owner %d, want %d", b1.Owner, bob.id)
	}
	asSession := func(c caller, q string) []int64 {
		r := e.as(t, c, http.MethodGet, "/api/v1/agent-runs"+q, nil)
		var out agentRunReply
		if expect(t, "list", r, http.StatusOK, ""); decode(t, r, &out) != nil {
			t.Fatalf("%s", r.Body)
		}
		var ids []int64
		for _, run := range out.AgentRuns {
			ids = append(ids, run.ID)
		}
		return ids
	}
	list := func(tok, q string) []int64 { ids, _ := e.agentRuns(t, bearer(tok), q); return ids }
	for what, tt := range map[string]struct{ got, want []int64 }{
		"bob":           {asSession(bob, ""), []int64{b2.ID, b1.ID}},
		"eve":           {asSession(eve, ""), []int64{e1.ID}},
		"bob's token":   {list(bobs, ""), []int64{b1.ID}},
		"another token": {list(tokenRead, ""), []int64{ci.ID}},
		"admin":         {list(tokenAdmin, ""), []int64{ci.ID, e1.ID, b2.ID, b1.ID}},
		"viewer":        {list(tokenViewer, ""), []int64{ci.ID, e1.ID, b2.ID, b1.ID}},
		"by run":        {list(tokenAdmin, "?run_id=b2"), []int64{b2.ID}},
		"by agent":      {list(tokenAdmin, "?agent_name=bot"), []int64{e1.ID, b2.ID, b1.ID}},
	} {
		if !slices.Equal(tt.got, tt.want) {
			t.Errorf("%s sees %v, want %v", what, tt.got, tt.want)
		}
	}
	if ids, next := e.agentRuns(t, admin(), "?limit=3"); len(ids) != 3 || next != ids[2] {
		t.Errorf("first page %v, next %d", ids, next)
	} else if ids, next = e.agentRuns(t, admin(), fmt.Sprintf("?limit=3&before=%d", next)); !slices.Equal(ids, []int64{b1.ID}) || next != 0 {
		t.Errorf("second page %v, next %d", ids, next)
	}
	for q, field := range map[string]string{"limit=0": "limit", "limit=201": "limit", "before=x": "before", "active=maybe": "active", "run_id=a%20b": "run_id",
		"run_id=a&run_id=b": "run_id", "x=1": ""} {
		expect(t, q, e.do(t, http.MethodGet, "/api/v1/agent-runs?"+q, admin(), nil), http.StatusBadRequest, field)
	}

	// npm logout names the principal's token to revoke, which is the parent.
	r := e.do(t, http.MethodDelete, "/repository/npm/-/user/token/"+b1.Token, bearer(b1.Token), nil)
	if r.StatusCode != http.StatusForbidden || !strings.Contains(string(r.Body), "agent run") {
		t.Errorf("npm logout = %d %s", r.StatusCode, r.Body)
	}
	if ids := list(bobs, ""); len(ids) != 1 {
		t.Error("npm logout with a run ended its parent")
	}

	at := func(r agentRunReply) string { return fmt.Sprintf("/api/v1/agent-runs/%d", r.ID) }
	expect(t, "eve revokes bob's", e.as(t, eve, http.MethodDelete, at(b1), nil), http.StatusNotFound, "")
	expect(t, "another token of bob's", e.do(t, http.MethodDelete, at(b1), bearer(bobs2), nil), http.StatusNotFound, "")
	expect(t, "a viewer token", e.do(t, http.MethodDelete, at(b1), bearer(tokenViewer), nil), http.StatusForbidden, "")
	expect(t, "nobody", e.do(t, http.MethodDelete, at(b1), nil, nil), http.StatusUnauthorized, "")
	expect(t, "bob without CSRF", e.do(t, http.MethodDelete, at(b1), nil, nil, bob.cookie), http.StatusForbidden, "")
	if !slices.Equal(list(tokenAdmin, "?active=true"), []int64{ci.ID, e1.ID, b2.ID, b1.ID}) {
		t.Error("a refused revoke ended a run")
	}
	expect(t, "bob", e.as(t, bob, http.MethodDelete, at(b1), nil), http.StatusOK, "")
	expect(t, "the token that made it", e.do(t, http.MethodDelete, at(b2), bearer(bobs2), nil), http.StatusOK, "")
	expect(t, "an admin", e.do(t, http.MethodDelete, at(e1), admin(), nil), http.StatusOK, "")
	if got := list(tokenAdmin, "?active=true"); !slices.Equal(got, []int64{ci.ID}) {
		t.Errorf("active %v, want only %d", got, ci.ID)
	}
}

// TestAgentRunsOff: without auth.agent_runs there is nothing to call.
func TestAgentRunsOff(t *testing.T) {
	e := newEnvEdit(t, false, func(c string) string { return strings.Replace(c, "  agent_runs: {enabled: true}\n", "", 1) })
	if r := e.do(t, http.MethodPost, "/api/v1/agent-runs", admin(), map[string]any{"agent_name": "a", "run_id": "1"}); r.StatusCode != http.StatusNotFound {
		t.Errorf("create = %d %s", r.StatusCode, r.Body)
	}
}

// TestAgentRunHidden: who may read a repository and not its audit log sees a
// decision there without the run that asked, as without its principal.
func TestAgentRunHidden(t *testing.T) {
	e := newRolesEnv(t)
	e.appendAudit(t, meta.AuditEvent{Repo: "npm", Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "left", Version: "1.0.0"}, Decision: "deny",
		Rule: "week", Reason: "too new", Principal: "zz-ci", AgentRun: 77, AgentName: "zz-bot", RunID: "zz-run"})
	const path = "/api/v1/repositories/npm/versions?package=left"
	if r := e.do(t, http.MethodGet, path, admin(), nil); !strings.Contains(string(r.Body), `"agent_name":"zz-bot","run_id":"zz-run"`) {
		t.Fatalf("an admin is not told: %d %s", r.StatusCode, r.Body)
	}
	r := e.as(t, e.member(t, "bob", meta.UserRoleNone, "npm reader"), http.MethodGet, path, nil)
	if s := string(r.Body); r.StatusCode != http.StatusOK || !strings.Contains(s, "too new") || strings.Contains(s, "zz-") || strings.Contains(s, "agent_run") {
		t.Errorf("a reader: %d %s", r.StatusCode, s)
	}
}
