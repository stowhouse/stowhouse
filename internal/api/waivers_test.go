package api_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
)

type waiverReply struct {
	ID, Reason     string
	Expires        time.Time
	KnownExploited bool `json:"known_exploited"`
}

func waive(t *testing.T, e *env, id string, edit map[string]any) {
	t.Helper()
	b := map[string]any{"id": id, "repository": "*", "package": "@acme/widget", "advisory": "ghsa-AAAA-bbbb-cccc", "reason": "=not called", "expires_in": "72h"}
	for k, v := range edit {
		b[k] = v
	}
	expect(t, "waive", e.do(t, http.MethodPost, "/api/v1/approvals", admin(), b), http.StatusCreated, `"rules":[],"advisory":"`)
}

// TestWaiverAPI: a waiver is made as an approval with an advisory and
// without rules, by who may make one.
func TestWaiverAPI(t *testing.T) {
	e := newEnv(t, true)
	const base = "/api/v1/approvals"
	body := map[string]any{"id": "sec-1", "repository": "npm", "package": "lodash", "advisory": "CVE-2024-1", "reason": "r", "expires_in": "72h"}
	expectCode(t, "viewer", e.do(t, http.MethodPost, base, viewerToken(), body), http.StatusForbidden, api.CodeForbidden)
	with := func(k string, v any) map[string]any {
		b := map[string]any{k: v}
		for k, v := range body {
			if _, ok := b[k]; !ok {
				b[k] = v
			}
		}
		return b
	}
	for field, b := range map[string]map[string]any{"rules": with("rules", []string{"min-age"}), "advisory": with("advisory", "CVE 1"), "reason": with("reason", ""), "expires": with("expires_in", "")} {
		expect(t, field, e.do(t, http.MethodPost, base, admin(), b), http.StatusBadRequest, field)
	}
	expect(t, "create", e.do(t, http.MethodPost, base, admin(), body), http.StatusCreated, `"advisory":"CVE-2024-1"`)
	expect(t, "change", e.do(t, http.MethodPut, base+"/sec-1", admin(), with("known_exploited", true)), http.StatusOK, `"known_exploited":true`)
	expect(t, "list", e.do(t, http.MethodGet, base, viewerToken(), nil), http.StatusOK, `"rules":[],"advisory":"CVE-2024-1","known_exploited":true`)
	expect(t, "revoke", e.do(t, http.MethodPost, base+"/sec-1/revoke", admin(), nil), http.StatusOK, `"state":"revoked"`)
	if err := e.srv.Audit().Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	events, err := e.store.ListAudit(t.Context(), meta.AuditFilter{Name: "sec-1"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ev := range events {
		got = append(got, ev.Action+" "+ev.Principal)
		if ev.Rule != "" || !strings.Contains(ev.Reason, "waiver sec-1 of CVE-2024-1 for lodash (every version)") {
			t.Errorf("event = %+v", ev)
		}
	}
	if want := []string{"approval_add automation", "approval_change automation", "approval_revoke automation"}; !slices.Equal(got, want) {
		t.Errorf("audited %q, want %q", got, want)
	}
}

// TestWaivedFindings: the listing, the CSV export and the SARIF log say which
// findings are waived, by the waiver that holds, and a waived one is no
// longer shown as blocked.
func TestWaivedFindings(t *testing.T) {
	e, _ := vulnEnv(t)
	c := coord.Coordinates{Ecosystem: "npm", Name: "@acme/widget", Version: "1.0.0"}
	if _, err := e.store.AppendAudit(t.Context(), meta.AuditEvent{Time: time.Now(), Repo: "npm-int", Action: meta.ActionDecision, Coordinates: c, Decision: "deny", Rule: "no-high"}); err != nil {
		t.Fatal(err)
	}
	type reply struct {
		Findings []struct {
			ID     string
			Gate   struct{ Status string }
			Waiver *waiverReply
		}
	}
	list := func() (rep reply) {
		t.Helper()
		if err := decode(t, e.do(t, http.MethodGet, "/api/v1/vulnerabilities", viewerToken(), nil), &rep); err != nil || len(rep.Findings) != 4 {
			t.Fatalf("findings = %+v, %v", rep, err)
		}
		return rep
	}
	for _, f := range list().Findings {
		if f.Waiver != nil || (f.Gate.Status == "blocked") != (f.ID == "CVE-2024-0001") {
			t.Errorf("before = %+v", f)
		}
	}
	waive(t, e, "elsewhere", map[string]any{"repository": "npm", "expires_in": "200h"})
	waive(t, e, "other-version", map[string]any{"versions": []string{"2.0.0"}})
	waive(t, e, "sec-1", nil)
	for _, f := range list().Findings {
		if waived := f.ID == "CVE-2024-0001"; (f.Waiver != nil) != waived || f.Gate.Status != "open" ||
			waived && (f.Waiver.ID != "sec-1" || f.Waiver.Reason != "=not called" || time.Until(f.Waiver.Expires) < 71*time.Hour) {
			t.Errorf("waived = %+v", f)
		}
	}
	rows := csvRows(t, e.do(t, http.MethodGet, "/api/v1/vulnerabilities?format=csv", viewerToken(), nil))
	// The waiver's columns are followed by those of VEX and, last, the
	// four only a secret has (ADR 0140).
	n := len(rows[0]) - 4
	for _, r := range rows[1:] {
		if want := []string{"true", "sec-1", "'=not called"}; r[11] == "CVE-2024-0001" && (!slices.Equal(r[n-7:n-4], want) || r[n-4] == "") {
			t.Errorf("CSV row %q, want %q", r, want)
		} else if r[11] != "CVE-2024-0001" && !slices.Equal(r[n-7:], []string{"false", "", "", "", "", "", "", "vulnerability", "", "", ""}) {
			t.Errorf("CSV row %q", r)
		}
	}
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID       string `json:"ruleId"`
				Suppressions []struct {
					Kind, Status, Justification string
					Properties                  map[string]any
				}
			}
		}
	}
	r := e.do(t, http.MethodGet, "/api/v1/vulnerabilities.sarif", viewerToken(), nil)
	if err := json.Unmarshal(r.Body, &log); err != nil || len(log.Runs[0].Results) != 4 {
		t.Fatalf("SARIF = %s, %v", r.Body, err)
	}
	for _, res := range log.Runs[0].Results {
		s := res.Suppressions
		if s == nil || (len(s) == 1) != (res.RuleID == "CVE-2024-0001") {
			t.Errorf("suppressions of %s = %+v", res.RuleID, s)
		}
		if len(s) == 1 && (s[0].Kind != "external" || s[0].Status != "accepted" || s[0].Justification != "=not called" || s[0].Properties["waiver"] != "sec-1") {
			t.Errorf("suppression = %+v", s[0])
		}
	}
	expect(t, "revoke", e.do(t, http.MethodPost, "/api/v1/approvals/sec-1/revoke", admin(), nil), http.StatusOK, "")
	if f := list().Findings[0]; f.Waiver != nil || f.Gate.Status != "blocked" {
		t.Errorf("after the revocation = %+v", f)
	}

	// Who reads single repositories is told the waiver, not why.
	waive(t, e, "sec-2", nil)
	id := session.Identity{Principal: "bob", Role: oidc.RoleNone, Via: session.ViaSession, UserID: 1, RepositoryRoles: map[string]meta.RepositoryRole{"npm-int": meta.RepositoryReader}}
	page, err := e.srv.API().Vulnerabilities(t.Context(), id, api.FindingQuery{Advisory: "CVE-2024-0001"})
	if err != nil || len(page.Findings) != 2 {
		t.Fatalf("limited = %+v, %v", page, err)
	}
	if w := page.Findings[0].Waiver; w == nil || w.ID != "sec-2" || w.Reason != "" {
		t.Errorf("a limited caller's waiver = %+v", w)
	}
}

// TestWaivedProxiedFindings: so do the listing and the export of the proxied
// versions, and a waiver that does not accept known exploitation is not
// shown for a finding KEV lists.
func TestWaivedProxiedFindings(t *testing.T) {
	e := riskEnv(t)
	waived := func(want ...string) {
		t.Helper()
		var got struct {
			Versions []struct {
				Findings []struct {
					ID     string
					Waiver *waiverReply
				}
			}
		}
		if err := decode(t, e.do(t, http.MethodGet, "/api/v1/vulnerabilities/proxied", viewerToken(), nil), &got); err != nil || len(got.Versions) != 1 {
			t.Fatalf("proxied = %+v, %v", got, err)
		}
		ids := []string{}
		for _, f := range got.Versions[0].Findings {
			if f.Waiver != nil {
				ids = append(ids, f.ID+" "+f.Waiver.ID)
			}
		}
		if !slices.Equal(ids, want) {
			t.Errorf("waived %q, want %q", ids, want)
		}
		rows := csvRows(t, e.do(t, http.MethodGet, "/api/v1/vulnerabilities/proxied?format=csv", viewerToken(), nil))
		ids = []string{}
		for _, r := range rows[1:] {
			if n := len(r); r[n-4] == "true" {
				ids = append(ids, r[5]+" "+r[n-3])
			}
		}
		if !slices.Equal(ids, want) {
			t.Errorf("CSV: waived %q, want %q", ids, want)
		}
	}
	waive(t, e, "new", map[string]any{"package": "widget", "advisory": "GHSA-dddd-eeee-ffff"})
	waive(t, e, "listed", map[string]any{"package": "widget", "advisory": "CVE-2024-0001"})
	waived("GHSA-dddd-eeee-ffff new")
	waive(t, e, "accepted", map[string]any{"package": "widget", "advisory": "CVE-2024-0001", "known_exploited": true})
	waived("GHSA-dddd-eeee-ffff new", "GHSA-aaaa-bbbb-cccc accepted")
}
