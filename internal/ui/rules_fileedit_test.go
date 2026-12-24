package ui_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
)

// TestFileRuleEdit proposes edits of the file rule cooldown through its
// edit page: the form is the file rule's, a valid edit comes back as the
// file's YAML with its diff and as a download, an invalid one with its
// field errors, and nothing is stored, applied or audited.
func TestFileRuleEdit(t *testing.T) {
	e := newEnv(t, true)
	adminC, csrf := e.signIn(t, "alice", "admins")
	// A runtime oci remote naming cooldown: OSV has no data for oci, so
	// the rule cannot turn osv-malicious without breaking it.
	r := e.post(t, "/ui/remotes/new", url.Values{"csrf": {csrf}, "format": {"oci"}, "name": {"hub"}, "url": {publicUpstream}, "policy": {"cooldown"}}, adminC)
	if r.code != http.StatusSeeOther {
		t.Fatalf("create remote = %d\n%s", r.code, r.body)
	}
	before, err := e.srv.Admin().ListRules(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	auditBefore := e.audit.String()

	form := e.get(t, "/ui/rules/cooldown/edit", adminC)
	expect(t, "file rule edit form", form, http.StatusOK, "Edit cooldown", `action="/ui/rules/cooldown/edit"`,
		`<option value="min-age" selected>`, `<option value="wasm">`, `value="72h"`, `value="fail-closed" checked`,
		"the file wins", "updated and rolled out", "Show the YAML")
	if strings.Contains(form.body, `name="version"`) {
		t.Error("the file rule form carries a version")
	}

	valid := url.Values{"csrf": {csrf}, "type": {"min-age"}, "min_age": {"7d"}, "on_error": {"fail-open"}, "dry_run": {"on"}}
	for _, tc := range []struct {
		what string
		form url.Values
		code int
		want []string
	}{
		{"valid edit", valid, http.StatusOK, []string{"Edit cooldown in the file", "not saved or applied", "updated and rolled out",
			"policy:\n  rules:\n    - name: cooldown\n      type: min-age\n      min_age: 168h0m0s\n      on_error: fail-open\n      dry_run: true\n",
			`<span class="diff-del">- `, `<span class="diff-add">&#43; `, "min_age: 72h", "on_error: fail-closed",
			`name="download" value="yaml"`, `name="revise" value="form"`, "Download cooldown.yaml"}},
		{"no change", url.Values{"csrf": {csrf}, "type": {"min-age"}, "min_age": {"72h"}}, http.StatusOK, []string{"No differences"}},
		{"change it again", url.Values{"csrf": {csrf}, "type": {"min-age"}, "min_age": {"7d"}, "revise": {"form"}}, http.StatusOK,
			[]string{`value="7d"`, "Show the YAML"}},
		{"unparseable age", url.Values{"csrf": {csrf}, "type": {"min-age"}, "min_age": {"soon"}}, http.StatusBadRequest,
			[]string{"Not valid.", `id="min_age-error"`, `value="soon"`}},
		{"min-age without age", url.Values{"csrf": {csrf}, "type": {"min-age"}}, http.StatusBadRequest, []string{"Not valid.", `id="min_age-error"`}},
		{"breaks a runtime repository", url.Values{"csrf": {csrf}, "type": {"osv-malicious"}}, http.StatusBadRequest,
			[]string{"Not valid.", `id="type-error"`, "&#34;hub&#34;"}},
		{"bad parameters", url.Values{"csrf": {csrf}, "type": {"min-age"}, "min_age": {"1h"}, "params": {"{}"}}, http.StatusBadRequest,
			[]string{`id="params-error"`}},
	} {
		expect(t, tc.what, e.post(t, "/ui/rules/cooldown/edit", tc.form, adminC), tc.code, tc.want...)
	}

	dl := url.Values{}
	for k, v := range valid {
		dl[k] = v
	}
	dl.Set("download", "yaml")
	r = e.post(t, "/ui/rules/cooldown/edit", dl, adminC)
	expect(t, "download", r, http.StatusOK, "policy:", "name: cooldown", "min_age: 168h")
	if cd := r.header.Get("Content-Disposition"); cd != `attachment; filename="cooldown.yaml"` {
		t.Errorf("download disposition %q", cd)
	}
	if ct := r.header.Get("Content-Type"); !strings.HasPrefix(ct, "application/yaml") {
		t.Errorf("download type %q", ct)
	}

	after, err := e.srv.Admin().ListRules(t.Context())
	if err != nil || len(after) != len(before) {
		t.Fatalf("rules after the previews: %+v %v", after, err)
	}
	got, err := e.srv.Admin().GetRule(t.Context(), "cooldown")
	if err != nil || got.Source != admin.SourceFile || got.Config.MinAge.Std() != 72*time.Hour || got.Config.OnError != config.FailClosed || got.Config.DryRun {
		t.Errorf("cooldown after the previews: %+v %v", got, err)
	}
	if h, err := e.srv.Admin().RuleHistory(t.Context(), "cooldown", 10); err != nil || len(h) != 0 {
		t.Errorf("cooldown has history after the previews: %+v %v", h, err)
	}
	if a := e.audit.String(); a != auditBefore {
		t.Errorf("the previews were audited:\n%s", strings.TrimPrefix(a, auditBefore))
	}
}
