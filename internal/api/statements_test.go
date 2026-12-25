package api_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
)

// TestVEXStatements: a document is listed with its version whoever sent it;
// only once a vulnerability rule names the sender do its statements show with
// the findings and in the exports, and open the gate.
func TestVEXStatements(t *testing.T) {
	e, _ := vulnEnv(t)
	c := coord.Coordinates{Ecosystem: "npm", Name: "@acme/widget", Version: "1.0.0"}
	if _, err := e.store.AppendAudit(t.Context(), meta.AuditEvent{Time: time.Now(), Repo: "npm-int", Action: meta.ActionDecision, Coordinates: c, Decision: "deny", Rule: "no-high"}); err != nil {
		t.Fatal(err)
	}
	const upload, read = "/api/v1/hosted/npm-int/vex/%40acme%2Fwidget/1.0.0", "/api/v1/packages/npm-int/%40acme%2Fwidget/1.0.0/vex"
	doc := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://acme.example/vex","author":"Acme","timestamp":"2026-01-02T00:00:00Z","version":1,"statements":[
		{"vulnerability":{"name":"GHSA-aaaa-bbbb-cccc"},"products":[{"@id":"pkg:npm/%40acme/widget@1.0.0","subcomponents":[{"@id":"pkg:npm/lodash@4.17.20"}]}],
			"status":"not_affected","justification":"vulnerable_code_not_in_execute_path","impact_statement":"=never called"},
		{"vulnerability":{"name":"CVE-2024-0003"},"products":[{"@id":"pkg:npm/%40acme/widget@1.0.0"}],"status":"affected","action_statement":"Upgrade debug"}]}`
	expect(t, "upload", e.do(t, http.MethodPut, upload, with(admin(), "Content-Type", "application/openvex+json"), doc), http.StatusCreated, `"created_by":"automation"`)

	type listing struct {
		Documents []struct {
			Counts     bool
			File       string
			CreatedBy  string `json:"created_by"`
			Statements []meta.VEXStatement
		}
	}
	documents := func() (l listing) {
		t.Helper()
		r := e.do(t, http.MethodGet, read, viewerToken(), nil)
		if err := decode(t, r, &l); err != nil || len(l.Documents) != 1 || len(l.Documents[0].Statements) != 2 || l.Documents[0].File != "@acme/widget/-/widget-1.0.0.tgz" {
			t.Fatalf("documents = %d %s, %v", r.StatusCode, r.Body, err)
		}
		return l
	}
	type finding struct {
		ID   string
		Gate struct{ Status string }
		VEX  *struct {
			Status, Justification, Detail string
			StatedBy                      string `json:"stated_by"`
		}
	}
	findings := func() (rep struct{ Findings []finding }) {
		t.Helper()
		if err := decode(t, e.do(t, http.MethodGet, "/api/v1/vulnerabilities", viewerToken(), nil), &rep); err != nil || len(rep.Findings) != 4 {
			t.Fatalf("findings = %+v, %v", rep, err)
		}
		return rep
	}
	if d := documents().Documents[0]; d.Counts || d.CreatedBy != "automation" {
		t.Errorf("untrusted document = %+v", d)
	}
	for _, f := range findings().Findings {
		if f.VEX != nil || (f.Gate.Status == "blocked") != (f.ID == "CVE-2024-0001") {
			t.Errorf("by default %+v", f)
		}
	}
	const export = "/api/v1/vulnerabilities.vex?repo=npm-int"
	expectCode(t, "nothing that counts", e.do(t, http.MethodGet, export, viewerToken(), nil), http.StatusNotFound, api.CodeNotFound)

	expect(t, "trust", e.do(t, http.MethodPut, "/api/v1/rules/no-high", with(admin(), "If-Match", e.do(t, http.MethodGet, "/api/v1/rules/no-high", admin(), nil).Header.Get("ETag")), map[string]any{"type": "vulnerability",
		"vulnerability": map[string]any{"max_severity": "medium", "ignore": []string{"CVE-2024-0002"}, "on_unscanned": "allow", "vex_from": []string{"automation"}}}), http.StatusOK, "")
	if !documents().Documents[0].Counts {
		t.Error("the document of a trusted sender does not count")
	}
	for _, f := range findings().Findings {
		status, detail := "", ""
		if f.VEX != nil {
			status, detail = f.VEX.Status, f.VEX.Detail
		}
		want := map[string][2]string{"CVE-2024-0001": {"not_affected", "=never called"}, "CVE-2024-0003": {"affected", "Upgrade debug"}}[f.ID]
		if status != want[0] || detail != want[1] || f.Gate.Status != "open" || f.VEX != nil && f.VEX.StatedBy != "automation" {
			t.Errorf("trusted: %+v", f)
		}
	}
	rows := csvRows(t, e.do(t, http.MethodGet, "/api/v1/vulnerabilities?format=csv", viewerToken(), nil))
	if r := rows[1]; !slices.Equal(r[len(r)-7:], []string{"not_affected", "vulnerable_code_not_in_execute_path", "'=never called", "vulnerability", "", "", ""}) {
		t.Errorf("CSV row %q", r)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID       string `json:"ruleId"`
				Suppressions []struct{ Kind, Status, Justification string }
			}
		}
	}
	if err := json.Unmarshal(e.do(t, http.MethodGet, "/api/v1/vulnerabilities.sarif", viewerToken(), nil).Body, &log); err != nil {
		t.Fatal(err)
	}
	for _, res := range log.Runs[0].Results {
		if s := res.Suppressions; (len(s) == 1) != (res.RuleID == "CVE-2024-0001") ||
			len(s) == 1 && s[0].Justification != "not_affected vulnerable_code_not_in_execute_path =never called" {
			t.Errorf("suppressions of %s = %+v", res.RuleID, s)
		}
	}

	// The export repeats them, and what the waiver of a finding that is
	// affected adds.
	d := e.vex(t, "?repo=npm-int")
	if len(d.Statements) != 2 || d.Statements[0].Status != "not_affected" || d.Statements[1].Status != "affected" || d.Statements[1].Action != "Upgrade debug" ||
		!strings.HasPrefix(d.Statements[0].StatusNotes, "Stated by the VEX document sha256:") {
		t.Errorf("export = %+v", d)
	}
	waive(t, e, "both", nil)
	waive(t, e, "low", map[string]any{"advisory": "CVE-2024-0003"})
	d = e.vex(t, "?repo=npm-int")
	if len(d.Statements) != 2 || d.Statements[0].Status != "not_affected" || !strings.Contains(d.Statements[1].Action, "(waiver low)") {
		t.Errorf("export with waivers = %+v", d)
	}

	// Who reads single repositories is told what is stated, not by whom.
	bob := session.Identity{Principal: "bob", Role: oidc.RoleNone, Via: session.ViaSession, UserID: 1, RepositoryRoles: map[string]meta.RepositoryRole{"npm-int": meta.RepositoryReader}}
	page, err := e.srv.API().Vulnerabilities(t.Context(), bob, api.FindingQuery{Advisory: "CVE-2024-0001"})
	if err != nil || page.Findings[0].VEX == nil || page.Findings[0].VEX.By != "" {
		t.Errorf("limited = %+v, %v", page.Findings, err)
	}
	docs, err := e.srv.API().VersionVEX(t.Context(), bob, "npm-int", c.Name, c.Version)
	if err != nil || len(docs) != 1 || docs[0].CreatedBy != "" {
		t.Errorf("limited documents = %+v, %v", docs, err)
	}

	// A document about bytes another repository holds is not this one's.
	if _, _, err := e.store.PutVEX(t.Context(), meta.VEXDocument{Coordinates: c, ArtifactDigest: blob.Sum([]byte("elsewhere")), Format: meta.VEXFormatOpenVEX,
		SpecVersion: "0.2.0", DocumentDigest: blob.Sum([]byte("d")), DocumentSize: 1, Source: meta.VEXSourceUpload, CreatedAt: time.Now(), CreatedBy: "automation",
		Statements: []meta.VEXStatement{{Vulnerability: "CVE-1", Status: meta.VEXFixed}}}); err != nil {
		t.Fatal(err)
	}
	documents()
	expect(t, "create group", e.do(t, http.MethodPost, "/api/v1/repositories", admin(), map[string]any{"name": "every", "format": "npm", "type": "group", "group": map[string]any{"members": []string{"npm-int"}}}), http.StatusCreated, "")
	expect(t, "a group", e.do(t, http.MethodGet, "/api/v1/packages/every/lodash/1.0.0/vex", viewerToken(), nil), http.StatusBadRequest, "repo")
	expect(t, "no such repository", e.do(t, http.MethodGet, "/api/v1/packages/nope/lodash/1.0.0/vex", viewerToken(), nil), http.StatusNotFound, "")
}
