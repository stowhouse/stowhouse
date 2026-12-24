package ui_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestApprovalsPage adds, changes and revokes a policy approval through
// the forms as an admin, shows a viewer the list without controls and
// refuses a viewer's posts, and lists the configuration file's approvals
// read-only beside the runtime ones.
func TestApprovalsPage(t *testing.T) {
	e := newEnvConfig(t, true, nil, func(c *config.Config) {
		c.Policy.Approvals = []config.Approval{{ID: "from-file", Repository: "*", Package: "left-pad", Rules: []string{"min-age"},
			Reason: "set in the file", Expires: time.Now().Add(time.Hour)}}
	})
	ctx := t.Context()
	const list, create = "/ui/approvals", "/ui/approvals/new"

	viewer, vcsrf := e.signIn(t, "victor", "viewers")
	r := e.get(t, list, viewer)
	expect(t, "viewer page", r, http.StatusOK, "Policy approvals", "No active approvals in the database.", "from-file", "set in the file", `href="/ui/held-names"`)
	if strings.Contains(r.body, create) {
		t.Error("a viewer is offered the new approval form")
	}
	expect(t, "viewer form", e.get(t, create, viewer), http.StatusForbidden)
	form := url.Values{"id": {"sec-1"}, "repository": {"npm"}, "ecosystem": {"npm"}, "package": {"@acme/*"},
		"versions": {"1.0.0, 2.0.0"}, "rules": {"min-age"}, "reason": {"lockfile pins it"}, "expires": {"14d"}}
	post := func(path string, f url.Values, csrf string, c *http.Cookie) reply {
		t.Helper()
		v := url.Values{"csrf": {csrf}}
		for k, vs := range f {
			v[k] = vs
		}
		return e.post(t, path, v, c)
	}
	expect(t, "viewer create", post(create, form, vcsrf, viewer), http.StatusForbidden)

	adminC, csrf := e.signIn(t, "alice", "admins")
	expect(t, "held names tab", e.get(t, "/ui/held-names", adminC), http.StatusOK, `href="/ui/approvals"`)
	expect(t, "admin page", e.get(t, list, adminC), http.StatusOK, create)
	expect(t, "form", e.get(t, create, adminC), http.StatusOK, "New approval", `name="expires" value="14d"`)
	expect(t, "prefilled form", e.get(t, create+"?repository=npm&ecosystem=npm&package=left-pad&version=1.3.0&rule=min-age", adminC),
		http.StatusOK, `name="package" value="left-pad"`, `name="versions" value="1.3.0"`, `name="rules" value="min-age"`)

	// Problems are shown next to their fields, with the values kept.
	bad := url.Values{"id": {"Bad Id"}, "repository": {"npm"}, "package": {"@acme/*"}, "rules": {""}, "reason": {""}, "expires": {"soon"}}
	expect(t, "unparsable expiry", post(create, bad, csrf, adminC), http.StatusBadRequest, "Not saved.", "must be a duration such as 14d", `value="Bad Id"`)
	bad.Set("expires", "14d")
	expect(t, "invalid fields", post(create, bad, csrf, adminC), http.StatusBadRequest, "Not saved.", `id="id-error"`, `id="rules-error"`, `id="reason-error"`)
	bad = url.Values{}
	for k, v := range form {
		bad[k] = v
	}
	bad.Set("expires", "2020-01-01")
	expect(t, "past expiry", post(create, bad, csrf, adminC), http.StatusBadRequest, `id="expires-error"`, "is not after now")

	r = post(create, form, csrf, adminC)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != list+"?done=added" {
		t.Fatalf("create = %d %s %s", r.code, r.header.Get("Location"), r.body)
	}
	expect(t, "added", e.get(t, r.header.Get("Location"), adminC), http.StatusOK, "Approval added.", "sec-1", "@acme/*", "1.0.0", "2.0.0",
		"lockfile pins it", "/ui/approvals/sec-1/edit", "/ui/approvals/sec-1/revoke", "from-file")
	expect(t, "taken id", post(create, form, csrf, adminC), http.StatusConflict, "Not saved.", `id="id-error"`, "already exists")
	fromFile := url.Values{}
	for k, v := range form {
		fromFile[k] = v
	}
	fromFile.Set("id", "from-file")
	expect(t, "the file's id", post(create, fromFile, csrf, adminC), http.StatusConflict, `id="id-error"`)

	// Edit: the id is fixed, the content replaced.
	const edit = "/ui/approvals/sec-1/edit"
	expect(t, "viewer edit form", e.get(t, edit, viewer), http.StatusForbidden)
	expect(t, "edit form", e.get(t, edit, adminC), http.StatusOK, "Edit approval sec-1", `value="sec-1" readonly`, `value="1.0.0 2.0.0"`, "lockfile pins it")
	changed := url.Values{}
	for k, v := range form {
		changed[k] = v
	}
	changed.Set("id", "other")
	changed.Set("versions", "3.0.0")
	changed.Set("reason", "a newer pin")
	expect(t, "viewer edit", post(edit, changed, vcsrf, viewer), http.StatusForbidden)
	if r := post(edit, changed, csrf, adminC); r.code != http.StatusSeeOther || r.header.Get("Location") != list+"?done=changed" {
		t.Fatalf("edit = %d %s %s", r.code, r.header.Get("Location"), r.body)
	}
	a, err := e.store.GetPolicyApproval(ctx, "sec-1")
	if err != nil || len(a.Versions) != 1 || a.Versions[0] != "3.0.0" || a.Reason != "a newer pin" || a.UpdatedBy != "alice" || a.CreatedBy != "alice" {
		t.Fatalf("stored after the edit = %+v, %v", a, err)
	}
	if _, err := e.store.GetPolicyApproval(ctx, "other"); err == nil {
		t.Error("an edit created an approval under the id of its form")
	}
	expect(t, "edit of a missing approval", e.get(t, "/ui/approvals/none/edit", adminC), http.StatusNotFound)
	expect(t, "post to a missing approval", post("/ui/approvals/none/edit", changed, csrf, adminC), http.StatusNotFound)

	// Revoke, with a note.
	const revoke = "/ui/approvals/sec-1/revoke"
	expect(t, "viewer revoke", post(revoke, nil, vcsrf, viewer), http.StatusForbidden)
	if r := post(revoke, url.Values{"note": {"fixed upstream"}}, csrf, adminC); r.code != http.StatusSeeOther || r.header.Get("Location") != list+"?done=revoked" {
		t.Fatalf("revoke = %d %s %s", r.code, r.header.Get("Location"), r.body)
	}
	expect(t, "no active", e.get(t, list+"?done=revoked", adminC), http.StatusOK, "Approval revoked.", "No active approvals in the database.")
	r = e.get(t, list+"?state=revoked", adminC)
	expect(t, "revoked", r, http.StatusOK, "sec-1", "fixed upstream", "a newer pin")
	if strings.Contains(r.body, revoke) || strings.Contains(r.body, edit) || strings.Contains(r.body, "from-file") {
		t.Error("a revoked approval is offered for change, or the file's approval is listed as revoked")
	}
	expect(t, "edit a revoked approval", e.get(t, edit, adminC), http.StatusConflict, "is revoked")
	expect(t, "post to a revoked approval", post(edit, changed, csrf, adminC), http.StatusConflict, "revoked")
	expect(t, "revoke a missing approval", post("/ui/approvals/none/revoke", nil, csrf, adminC), http.StatusNotFound)
	expect(t, "bad state", e.get(t, list+"?state=maybe", adminC), http.StatusBadRequest)
	if a, err := e.store.GetPolicyApproval(ctx, "sec-1"); err != nil || a.RevokedBy != "alice" || a.RevokeNote != "fixed upstream" {
		t.Errorf("stored = %+v, %v", a, err)
	}

	// An expired approval is listed as such and can be extended.
	if _, err := e.store.CreatePolicyApproval(ctx, meta.PolicyApprovalSpec{ID: "old", Repo: "npm", Package: "x", Rules: []string{"min-age"},
		Reason: "was needed", Expires: time.Now().Add(-time.Hour), Actor: "bob", Time: time.Now().Add(-2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	expect(t, "expired", e.get(t, list+"?state=expired", adminC), http.StatusOK, "old", "was needed", "Extend")
	expect(t, "all", e.get(t, list+"?state=all", adminC), http.StatusOK, "old", "sec-1", "from-file")
}

// TestWaiverPages: a finding links to the form that waives it, prefilled; the
// waiver made there is listed with its advisory and shown with the findings
// it covers, on both pages; and a viewer is offered none of it.
func TestWaiverPages(t *testing.T) {
	e, _, _ := vulnEnv(t)
	const list, create, findings = "/ui/approvals", "/ui/approvals/new", "/ui/vulnerabilities"
	viewer, _ := e.signIn(t, "victor", "viewers")
	if r := e.get(t, findings, viewer); strings.Contains(r.body, create) {
		t.Error("a viewer is offered to waive a finding")
	}
	adminC, csrf := e.signIn(t, "alice", "admins")
	link := create + "?repository=npm-int&amp;ecosystem=npm&amp;package=left-pad&amp;version=1.3.0&amp;advisory=CVE-2024-0001"
	expect(t, "findings", e.get(t, findings, adminC), http.StatusOK, link)
	expect(t, "prefilled form", e.get(t, strings.ReplaceAll(link, "&amp;", "&"), adminC), http.StatusOK, `name="advisory" value="CVE-2024-0001"`, `name="versions" value="1.3.0"`, `name="rules" value=""`)

	form := url.Values{"csrf": {csrf}, "id": {"sec-1"}, "repository": {"npm-int"}, "ecosystem": {"npm"}, "package": {"left-pad"}, "versions": {""},
		"advisory": {"CVE 1"}, "reason": {"not called"}, "expires": {"14d"}}
	expect(t, "malformed advisory", e.post(t, create, form, adminC), http.StatusBadRequest, "Not saved.", `id="advisory-error"`, `value="CVE 1"`)
	form.Set("advisory", "CVE-2024-0001")
	form.Set("rules", "no-high")
	expect(t, "with a rule", e.post(t, create, form, adminC), http.StatusBadRequest, `id="rules-error"`)
	form.Set("rules", "")
	form.Set("known_exploited", "true")
	if r := e.post(t, create, form, adminC); r.code != http.StatusSeeOther {
		t.Fatalf("create = %d %s", r.code, r.body)
	}
	if a, err := e.store.GetPolicyApproval(t.Context(), "sec-1"); err != nil || a.Advisory != "CVE-2024-0001" || !a.KnownExploited || len(a.Rules) != 0 {
		t.Fatalf("stored = %+v, %v", a, err)
	}
	expect(t, "list", e.get(t, list, viewer), http.StatusOK, `href="/ui/vulnerabilities?advisory=CVE-2024-0001"`, "waiver, known exploited or not")
	expect(t, "edit form", e.get(t, list+"/sec-1/edit", adminC), http.StatusOK, `name="advisory" value="CVE-2024-0001"`, `name="known_exploited" value="true" checked`)
	r := e.get(t, findings, adminC)
	expect(t, "waived", r, http.StatusOK, ">Waived</span>", "by sec-1", "advisory=CVE-2024-0002\"")
	if strings.Contains(r.body, link) || strings.Count(r.body, ">Blocked</span>") != 1 {
		t.Error("a waived finding is shown as blocked or offered for a waiver")
	}
	// The VEX document is of one repository, and only of what is waived.
	const vex = "/api/v1/vulnerabilities.vex?"
	expect(t, "one repository", e.get(t, "/ui/vulnerabilities?repo=npm-int&package=left-pad", adminC), http.StatusOK, `href="`+vex+`package=left-pad&amp;repo=npm-int" download>Export VEX</a>`)
	for _, q := range []string{"", "?repo=npm-int&advisory=CVE-2024-0002"} {
		if r := e.get(t, "/ui/vulnerabilities"+q, adminC); r.code != http.StatusOK || strings.Contains(r.body, vex) {
			t.Errorf("findings%s = %d and offers a VEX document", q, r.code)
		}
	}
}
