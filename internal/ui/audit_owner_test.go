package ui_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestAuditPageOwner: the audit page shows the owner beside the name of a
// token a user owns, and nothing more for an event without one.
func TestAuditPageOwner(t *testing.T) {
	e := newEnv(t, true)
	viewer, _ := e.signIn(t, "victor", "viewers")
	for _, ev := range []meta.AuditEvent{{Principal: "ci"}, {Principal: "ada-laptop", OwnerUserID: 7}} {
		ev.Time, ev.Repo, ev.Action = time.Now(), "npm", meta.ActionServe
		ev.Coordinates = coord.Coordinates{Ecosystem: "npm", Name: "left", Version: "1.0.0"}
		if _, err := e.store.AppendAudit(t.Context(), ev); err != nil {
			t.Fatal(err)
		}
	}
	r := e.get(t, "/ui/audit", viewer)
	expect(t, "audit", r, http.StatusOK, `<td>ada-laptop <span class="muted">owner 7</span></td>`, "<td>ci</td>")
	if n := strings.Count(r.body, "owner "); n != 1 {
		t.Errorf("%d owners shown, want 1", n)
	}
}

// TestAuditPageAgentRun: an event of an agent run has its labels, which lead
// to the events of that run, also for a reader of one repository's log.
func TestAuditPageAgentRun(t *testing.T) {
	e := newEnv(t, true)
	viewer, _ := e.signIn(t, "victor", "viewers")
	for i, ev := range []meta.AuditEvent{{Principal: "ci"}, {Principal: "ci", AgentRun: 3, AgentName: "bot", RunID: "ci/42"}} {
		ev.Time, ev.Repo, ev.Action = time.Now(), "npm", meta.ActionServe
		ev.Coordinates = coord.Coordinates{Ecosystem: "npm", Name: []string{"left", "right"}[i], Version: "1.0.0"}
		if _, err := e.store.AppendAudit(t.Context(), ev); err != nil {
			t.Fatal(err)
		}
	}
	r := e.get(t, "/ui/audit", viewer)
	expect(t, "audit", r, http.StatusOK, `<td>ci <a href="/ui/audit?agent_run=3" title="Events of this agent run">bot ci/42</a></td>`, "<td>ci</td>")
	for _, q := range []string{"agent_run=3", "agent_name=bot&repo=npm", "run_id=ci/42"} {
		r := e.get(t, "/ui/audit?"+q, viewer)
		if expect(t, q, r, http.StatusOK, "bot ci/42", ">right</a>", `format=csv`); strings.Contains(r.body, ">left</a>") {
			t.Errorf("%s shows the event of no run", q)
		}
	}
	if r := e.get(t, "/ui/audit?agent_name=bot&repo=npm", viewer); !strings.Contains(r.body, `href="/ui/audit?agent_run=3&amp;repo=npm"`) || !strings.Contains(r.body, `name="agent_name" value="bot"`) {
		t.Errorf("the link leaves the repository, or the form forgets the filter: %s", r.body)
	}
	expect(t, "no number", e.get(t, "/ui/audit?agent_run=x", viewer), http.StatusBadRequest)
}

// TestAuditPageUserEvent: an event of no repository, such as a sign-in,
// links to none.
func TestAuditPageUserEvent(t *testing.T) {
	e := newEnv(t, true)
	viewer, _ := e.signIn(t, "victor", "viewers")
	if _, err := e.store.AppendAudit(t.Context(), meta.AuditEvent{Time: time.Now(), Action: meta.ActionUserSignInRefuse, Principal: "anonymous",
		Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemUser, Name: "local:root"}, Reason: "local sign-in: wrong password"}); err != nil {
		t.Fatal(err)
	}
	r := e.get(t, "/ui/audit", viewer)
	expect(t, "audit", r, http.StatusOK, `<td class="pkg">local:root</td>`, "local sign-in: wrong password")
	if strings.Contains(r.body, `href="/ui/repositories/"`) || strings.Contains(r.body, "/ui/repositories//") {
		t.Error("the page links to a repository without a name")
	}
}
