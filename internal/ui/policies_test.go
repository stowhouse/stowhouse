package ui_test

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// createRule creates the runtime rule name (min-age 24h, fail-open)
// through the form and returns its version.
func (e *env) createRule(t *testing.T, c *http.Cookie, csrf, name string) int64 {
	t.Helper()
	r := e.post(t, "/ui/policies/new", url.Values{"csrf": {csrf}, "name": {name}, "type": {"min-age"},
		"min_age": {"24h"}, "on_error": {"fail-open"}}, c)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/rules/"+name+"?done=created" {
		t.Fatalf("create rule = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	got, err := e.srv.Admin().GetRule(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	return got.Version
}

// changeIDs returns the IDs of the changes of the runtime object of kind
// named name, newest first.
func (e *env) changeIDs(t *testing.T, kind, name string) []int64 {
	t.Helper()
	var ids []int64
	if kind == meta.ChangeKindRule {
		h, err := e.srv.Admin().RuleHistory(t.Context(), name, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range h {
			ids = append(ids, c.ID)
		}
		return ids
	}
	h, err := e.srv.Admin().History(t.Context(), name, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range h {
		ids = append(ids, c.ID)
	}
	return ids
}

// dropPolicy removes every rule from the runtime repository name.
func (e *env) dropPolicy(t *testing.T, name string) {
	t.Helper()
	repo, err := e.srv.Admin().Get(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	spec := repo.Config
	spec.Policy = []string{}
	if _, err := e.srv.Admin().Update(t.Context(), "test", name, repo.Version, spec); err != nil {
		t.Fatal(err)
	}
}

func id(n int64) string { return strconv.FormatInt(n, 10) }

// TestPolicyPagesRender checks the policy, rule, version and changes pages
// for an admin and a viewer: the same content, write controls for the
// admin only, and the right navigation entry.
func TestPolicyPagesRender(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")
	e.createRule(t, admin, csrf, "fresh")
	e.createRemote(t, admin, csrf)
	repoChange, ruleChange := e.changeIDs(t, meta.ChangeKindRepository, "npm2")[0], e.changeIDs(t, meta.ChangeKindRule, "fresh")[0]

	pages := []struct {
		path, title, nav string
		// controls are shown to an admin only.
		controls []string
		// forms is the number of POST forms an admin sees, beside
		// sign-out.
		forms int
	}{
		{"/ui/policies", "Policies", "/ui/policies", []string{`href="/ui/policies/new"`, `href="/ui/export"`}, 0},
		{"/ui/rules/cooldown", "cooldown", "/ui/policies", []string{`href="/ui/rules/cooldown/edit"`, "Edit in file"}, 0},
		{"/ui/rules/fresh", "fresh", "/ui/policies", []string{`href="/ui/rules/fresh/edit"`, `href="/ui/rules/fresh/delete"`, `href="/ui/rules/fresh/history/` + id(ruleChange) + `#restore"`, `popovertarget="confirm-delete"`}, 1},
		{"/ui/rules/fresh/history/" + id(ruleChange), "fresh change #" + id(ruleChange), "/ui/policies", []string{`action="/ui/rules/fresh/history/` + id(ruleChange) + `/restore"`, `popovertarget="confirm-restore"`}, 2},
		{"/ui/repositories/npm2", "npm2", "/ui/repositories", []string{`href="/ui/repositories/npm2/history/` + id(repoChange) + `#restore"`, `popovertarget="confirm-delete"`}, 1},
		{"/ui/repositories/npm2/history/" + id(repoChange), "npm2 change #" + id(repoChange), "/ui/repositories", []string{`action="/ui/repositories/npm2/history/` + id(repoChange) + `/restore"`, `popovertarget="confirm-restore"`}, 2},
		{"/ui/changes", "Changes", "/ui/changes", nil, 0},
	}
	for _, who := range []struct {
		name  string
		c     *http.Cookie
		admin bool
	}{{"admin", admin, true}, {"viewer", viewer, false}} {
		for _, p := range pages {
			what := who.name + " " + p.path
			r := e.get(t, p.path, who.c)
			expect(t, what, r, http.StatusOK, "<title>"+p.title+" · stowhouse</title>")
			nav := between(r.body, `<nav class="mainnav" aria-label="Main">`, "</nav>")
			if cur := ariaCurrent.FindAllStringSubmatch(nav, -1); len(cur) != 1 || cur[0][1] != p.nav {
				t.Errorf("%s: current navigation entries %q, want %q", what, cur, p.nav)
			}
			for _, entry := range []string{`href="/ui/policies"`, `href="/ui/changes"`} {
				if !strings.Contains(nav, entry) {
					t.Errorf("%s: navigation lacks %s", what, entry)
				}
			}
			content := mainContent(t, r.body)
			for _, c := range p.controls {
				if strings.Contains(content, c) != who.admin {
					t.Errorf("%s: control %s shown = %v", what, c, !who.admin)
				}
			}
			forms := 1
			if who.admin {
				forms += p.forms
			}
			if n := strings.Count(r.body, `method="post"`); n != forms {
				t.Errorf("%s: %d POST forms, want %d", what, n, forms)
			}
		}
	}

	expect(t, "policies", e.get(t, "/ui/policies", viewer), http.StatusOK,
		`href="/ui/rules/no-malware"`, `href="/ui/rules/cooldown"`, `href="/ui/rules/fresh"`, "minimum age 72h", "minimum age 24h",
		">file<", ">runtime<", "fail-open", `href="/ui/repositories/npm2"`)
	expect(t, "file rule", e.get(t, "/ui/rules/cooldown", viewer), http.StatusOK, "Managed in the configuration file", "72h", "fail-closed", `href="/ui/repositories/npm2"`)
	expect(t, "runtime rule", e.get(t, "/ui/rules/fresh", viewer), http.StatusOK, "History", "created", "alice", "no repository")
	expect(t, "repository rules link to their pages", e.get(t, "/ui/repositories/npm2", viewer), http.StatusOK,
		`href="/ui/rules/cooldown"`, `href="/ui/rules/no-malware"`, `href="/ui/repositories/npm2/history/`+id(repoChange)+`"`)
	expect(t, "remote form offers runtime rules", e.get(t, "/ui/remotes/new", admin), http.StatusOK,
		`name="policy" value="fresh"`, `name="policy" value="cooldown"`, ">runtime<", ">file<")
	for _, p := range []string{"/ui/policies/new", "/ui/rules/fresh/edit", "/ui/rules/cooldown/edit", "/ui/rules/fresh/delete", "/ui/export-rules.yaml"} {
		expect(t, "viewer "+p, e.get(t, p, viewer), http.StatusForbidden, "Forbidden", "viewer")
	}
	expect(t, "delete of a file rule", e.get(t, "/ui/rules/cooldown/delete", admin), http.StatusConflict, "configuration file")
	expect(t, "missing rule", e.get(t, "/ui/rules/missing", viewer), http.StatusNotFound, "There is no such rule.")
	for _, p := range []string{"/ui/rules/fresh/history/9999", "/ui/rules/fresh/history/x", "/ui/rules/cooldown/history/" + id(ruleChange),
		"/ui/repositories/npm/history/" + id(repoChange)} {
		expect(t, p, e.get(t, p, viewer), http.StatusNotFound, "There is no such version.")
	}
}

// TestRuleFormRoundTrip creates, edits and deletes a runtime rule through
// the forms: field errors, a stale edit and delete, and a delete refused
// because a repository names the rule.
func TestRuleFormRoundTrip(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	expect(t, "new rule form", e.get(t, "/ui/policies/new", admin), http.StatusOK,
		`name="csrf" value=`, `<option value="min-age" selected>`, `name="min_age"`, `value="fail-closed" checked`, `name="dry_run"`)

	for _, tc := range []struct {
		what string
		form url.Values
		want []string
	}{
		{"file rule's name", url.Values{"name": {"cooldown"}, "type": {"min-age"}, "min_age": {"1h"}}, []string{`id="name-error"`, "configuration file"}},
		{"unparseable age", url.Values{"name": {"x"}, "type": {"min-age"}, "min_age": {"soon"}}, []string{`id="min_age-error"`, `value="soon"`}},
		{"age on osv-malicious", url.Values{"name": {"x"}, "type": {"osv-malicious"}, "min_age": {"1h"}}, []string{`id="min_age-error"`, `<option value="osv-malicious" selected>`}},
		{"unknown type", url.Values{"name": {"x"}, "type": {"vibes"}}, []string{`id="type-error"`}},
		{"bad on_error", url.Values{"name": {"x"}, "type": {"osv-malicious"}, "on_error": {"maybe"}}, []string{`id="on_error-error"`}},
	} {
		tc.form.Set("csrf", csrf)
		expect(t, tc.what, e.post(t, "/ui/policies/new", tc.form, admin), http.StatusBadRequest, append([]string{"Not saved."}, tc.want...)...)
	}
	if rules, _ := e.srv.Admin().ListRules(t.Context()); len(rules) != 2 {
		t.Fatalf("a refused form created a rule: %+v", rules)
	}

	v1 := e.createRule(t, admin, csrf, "fresh")
	expect(t, "after create", e.get(t, "/ui/rules/fresh?done=created", admin), http.StatusOK, "Rule created.", "24h", "fail-open")
	expect(t, "existing name", e.post(t, "/ui/policies/new", url.Values{"csrf": {csrf}, "name": {"fresh"}, "type": {"osv-malicious"}}, admin),
		http.StatusConflict, "already exists")
	expect(t, "edit form", e.get(t, "/ui/rules/fresh/edit", admin), http.StatusOK,
		`name="version" value="`+id(v1)+`"`, `value="24h"`, `value="fail-open" checked`)

	edit := url.Values{"csrf": {csrf}, "version": {id(v1)}, "type": {"min-age"}, "min_age": {"48h"}, "on_error": {"fail-closed"}, "dry_run": {"on"}}
	r := e.post(t, "/ui/rules/fresh/edit", edit, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/rules/fresh?done=updated" {
		t.Fatalf("edit = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	got, err := e.srv.Admin().GetRule(t.Context(), "fresh")
	if err != nil || got.Config.MinAge.Std() != 48*time.Hour || !got.Config.DryRun || got.Config.OnError != config.FailClosed || got.Version == v1 {
		t.Fatalf("after edit: %+v %v", got, err)
	}
	expect(t, "after edit", e.get(t, "/ui/rules/fresh?done=updated", admin), http.StatusOK, "Changes saved.", "48h", "rule dry-run", "updated")

	edit.Set("min_age", "1h")
	expect(t, "stale edit", e.post(t, "/ui/rules/fresh/edit", edit, admin), http.StatusPreconditionFailed,
		"Someone changed this rule", `value="1h"`, `href="/ui/rules/fresh/edit"`)
	expect(t, "edit without a version", e.post(t, "/ui/rules/fresh/edit", url.Values{"csrf": {csrf}, "type": {"osv-malicious"}}, admin),
		http.StatusPreconditionRequired, "Someone changed this rule")
	expect(t, "invalid edit", e.post(t, "/ui/rules/fresh/edit", url.Values{"csrf": {csrf}, "version": {id(got.Version)}, "type": {"min-age"}}, admin),
		http.StatusBadRequest, `id="min_age-error"`)

	// A remote naming the rule, created through the form's rule picker.
	r = e.post(t, "/ui/remotes/new", url.Values{"csrf": {csrf}, "format": {"npm"}, "name": {"npm3"}, "url": {publicUpstream}, "policy": {"fresh"}}, admin)
	if r.code != http.StatusSeeOther {
		t.Fatalf("create remote naming a runtime rule = %d\n%s", r.code, r.body)
	}
	expect(t, "delete page of a rule in use", e.get(t, "/ui/rules/fresh/delete", admin), http.StatusOK, "Used by", `href="/ui/repositories/npm3"`)
	// The rule page confirms in place with the confirmation page's
	// fields, and says the same about a rule in use.
	confirm := between(e.get(t, "/ui/rules/fresh", admin).body, `<div id="confirm-delete" popover`, "</div>")
	for _, want := range []string{`action="/ui/rules/fresh/delete"`, `name="csrf" value="` + csrf + `"`, `name="version" value="` + id(got.Version) + `"`,
		"Used by", `href="/ui/repositories/npm3"`, `href="/ui/rules/fresh/delete">confirmation page`} {
		if !strings.Contains(confirm, want) {
			t.Errorf("in-place delete confirmation lacks %q\n%s", want, confirm)
		}
	}
	expect(t, "delete of a rule in use", e.post(t, "/ui/rules/fresh/delete", url.Values{"csrf": {csrf}, "version": {id(got.Version)}}, admin),
		http.StatusConflict, "Not deleted.", "is used by runtime repositories", "&#34;npm3&#34;")
	expect(t, "stale delete", e.post(t, "/ui/rules/fresh/delete", url.Values{"csrf": {csrf}, "version": {id(v1)}}, admin),
		http.StatusPreconditionFailed, "Someone changed this rule", `name="version" value="`+id(got.Version)+`"`)
	if _, err := e.srv.Admin().GetRule(t.Context(), "fresh"); err != nil {
		t.Fatalf("a refused delete deleted the rule: %v", err)
	}

	e.dropPolicy(t, "npm3")
	r = e.post(t, "/ui/rules/fresh/delete", url.Values{"csrf": {csrf}, "version": {id(got.Version)}}, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/policies?deleted=fresh" {
		t.Fatalf("delete = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	expect(t, "after delete", e.get(t, "/ui/policies?deleted=fresh", admin), http.StatusOK, "Rule fresh was deleted.")
	expect(t, "deleted rule", e.get(t, "/ui/rules/fresh", admin), http.StatusNotFound, "There is no such rule.")
}

// TestRuleFormScope: the form sets a rule's stages and packages, shows and
// keeps them through an edit, puts their errors at their fields, and takes
// nothing ticked and nothing typed for not narrowed (ADR 0113).
func TestRuleFormScope(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	expect(t, "new rule form", e.get(t, "/ui/policies/new", admin), http.StatusOK,
		`id="stage-download" name="stages" value="download">`, `id="stage-publish"`, `id="stage-promote"`, `name="packages"`)
	form := func(set url.Values) url.Values {
		v := url.Values{"csrf": {csrf}, "name": {"acme"}, "type": {"min-age"}, "min_age": {"24h"}}
		for k, x := range set {
			v[k] = x
		}
		return v
	}
	for what, tc := range map[string]struct {
		set  url.Values
		want []string
	}{
		"a stage of no use":   {url.Values{"stages": {"publish"}}, []string{`id="stages-error"`, "never judged at publish", `value="publish" checked`}},
		"a pattern twice":     {url.Values{"packages": {"a a"}}, []string{`id="packages-error"`, ">a a</textarea>"}},
		"a type that may not": {url.Values{"type": {"osv-malicious"}, "min_age": {""}, "packages": {"a"}}, []string{`id="packages-error"`, "not for type osv-malicious"}},
	} {
		expect(t, what, e.post(t, "/ui/policies/new", form(tc.set), admin), http.StatusBadRequest, append([]string{"Not saved."}, tc.want...)...)
	}
	stored := func() config.Rule {
		t.Helper()
		r, err := e.srv.Admin().GetRule(t.Context(), "acme")
		if err != nil {
			t.Fatal(err)
		}
		return r.Config
	}
	r := e.post(t, "/ui/policies/new", form(url.Values{"stages": {"download", "promote"}, "packages": {"acme-*\r\n@acme/*\r\n"}}), admin)
	if got := stored(); r.code != http.StatusSeeOther || !slices.Equal(got.Stages, []string{"download", "promote"}) || !slices.Equal(got.Packages, []string{"acme-*", "@acme/*"}) {
		t.Fatalf("create = %d, stored %+v", r.code, got)
	}
	expect(t, "rule page", e.get(t, "/ui/rules/acme", admin), http.StatusOK, "<dd>download, promote", "only <code>acme-*</code>, <code>@acme/*</code>")
	expect(t, "policies", e.get(t, "/ui/policies", admin), http.StatusOK, "only at download and promote, only for acme-*, @acme/*")
	page := e.get(t, "/ui/rules/acme/edit", admin)
	expect(t, "edit form", page, http.StatusOK, `value="download" checked`, `value="publish">`, `value="promote" checked`, ">acme-*\n@acme/*</textarea>")
	cur, err := e.srv.Admin().GetRule(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	if r = e.post(t, "/ui/rules/acme/edit", form(url.Values{"version": {id(cur.Version)}, "packages": {" "}}), admin); r.code != http.StatusSeeOther {
		t.Fatalf("edit = %d\n%s", r.code, r.body)
	}
	if got := stored(); got.Stages != nil || got.Packages != nil {
		t.Errorf("an emptied form left %+v", got)
	}
	expect(t, "rule page of one not narrowed", e.get(t, "/ui/rules/acme", admin), http.StatusOK, "<dd>download, promote</dd>", "every package")

	// A file rule's edit goes through hidden fields and back to the form.
	edit := form(url.Values{"stages": {"promote"}, "packages": {"acme-*"}})
	expect(t, "file rule", e.post(t, "/ui/rules/cooldown/edit", edit, admin), http.StatusOK,
		"stages:", "- promote", `name="stages" value="promote"`, `name="packages" value="acme-*"`)
}

// diffLine matches a diff line's class and mark; html/template writes a
// "+" as "&#43;".
var diffLine = regexp.MustCompile(`<span class="diff-(add|del|same)">(&#43;|-| ) `)

// TestVersionPagesAndRestore shows the version pages of a repository and
// a rule (the diff, the stored settings) and restores an updated and a
// deleted one of each, including a stale restore and one that no longer
// validates.
func TestVersionPagesAndRestore(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	e.createRemote(t, admin, csrf)
	created := e.changeIDs(t, meta.ChangeKindRepository, "npm2")[0]
	repo, _ := e.srv.Admin().Get(t.Context(), "npm2")
	r := e.post(t, "/ui/repositories/npm2/edit", url.Values{"csrf": {csrf}, "version": {id(repo.Version)}, "url": {publicUpstream},
		"policy": {"cooldown", "no-malware"}, "dry_run": {"on"}, "timeout": {"45s"}}, admin)
	if r.code != http.StatusSeeOther {
		t.Fatalf("edit = %d\n%s", r.code, r.body)
	}
	updated := e.changeIDs(t, meta.ChangeKindRepository, "npm2")[0]

	r = e.get(t, "/ui/repositories/npm2/history/"+id(updated), admin)
	expect(t, "update version page", r, http.StatusOK, "Change #"+id(updated), "updated", "alice",
		`href="/ui/repositories/npm2/history/`+id(created)+`"`, "What changed", "Settings after this change", "45s")
	ops := map[string]int{}
	for _, m := range diffLine.FindAllStringSubmatch(r.body, -1) {
		ops[m[1]]++
		if want := map[string]string{"add": "&#43;", "del": "-", "same": " "}[m[1]]; m[2] != want {
			t.Errorf("diff line of class %s marked %q", m[1], m[2])
		}
	}
	if ops["add"] != 1 || ops["del"] != 1 || ops["same"] < 5 {
		t.Errorf("update diff lines %v, want one added, one removed, the rest the same\n%s", ops, r.body)
	}
	if d := between(r.body, `<pre class="diff"`, "</pre>"); !strings.Contains(d, `<span class="diff-add">&#43; `) || !strings.Contains(d, "45s") {
		t.Errorf("the added line is not the new timeout:\n%s", d)
	}
	r = e.get(t, "/ui/repositories/npm2/history/"+id(created), admin)
	expect(t, "create version page", r, http.StatusOK, "none: this is the first")
	if n := len(diffLine.FindAllStringSubmatch(r.body, -1)); n == 0 || strings.Contains(r.body, `class="diff-del"`) || strings.Contains(r.body, `class="diff-same"`) {
		t.Errorf("a create's diff is not all additions:\n%s", r.body)
	}

	// Restore the created version over the update.
	repo, _ = e.srv.Admin().Get(t.Context(), "npm2")
	r = e.get(t, "/ui/repositories/npm2/history/"+id(created), admin)
	expect(t, "restore form", r, http.StatusOK, `name="version" value="`+id(repo.Version)+`"`, "version "+id(repo.Version))
	// The in-place confirmation posts what the Restore section posts.
	confirm := between(r.body, `<div id="confirm-restore" popover`, "</div>")
	for _, want := range []string{`action="/ui/repositories/npm2/history/` + id(created) + `/restore"`, `name="csrf" value="` + csrf + `"`,
		`name="version" value="` + id(repo.Version) + `"`, `href="#restore"`} {
		if !strings.Contains(confirm, want) {
			t.Errorf("in-place restore confirmation lacks %q\n%s", want, confirm)
		}
	}
	expect(t, "stale restore", e.post(t, "/ui/repositories/npm2/history/"+id(created)+"/restore", url.Values{"csrf": {csrf}, "version": {id(repo.Version - 1)}}, admin),
		http.StatusPreconditionFailed, "Not restored.", `name="version" value="`+id(repo.Version)+`"`)
	expect(t, "restore without a version", e.post(t, "/ui/repositories/npm2/history/"+id(created)+"/restore", url.Values{"csrf": {csrf}}, admin),
		http.StatusPreconditionRequired, "Not restored.")
	r = e.post(t, "/ui/repositories/npm2/history/"+id(created)+"/restore", url.Values{"csrf": {csrf}, "version": {id(repo.Version)}}, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/repositories/npm2?done=restored" {
		t.Fatalf("restore = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	if got, _ := e.srv.Admin().Get(t.Context(), "npm2"); got.Config.Upstream.Timeout.Std() == 45*time.Second {
		t.Fatalf("restore kept the update: %+v", got.Config.Upstream)
	}
	restored := e.changeIDs(t, meta.ChangeKindRepository, "npm2")[0]
	expect(t, "after restore", e.get(t, "/ui/repositories/npm2?done=restored", admin), http.StatusOK,
		"Version restored.", "restored from", `href="/ui/repositories/npm2/history/`+id(created)+`">#`+id(created))
	expect(t, "restore version page", e.get(t, "/ui/repositories/npm2/history/"+id(restored), admin), http.StatusOK,
		"restored from", `href="/ui/repositories/npm2/history/`+id(created)+`">change #`+id(created))

	// Delete it; its version pages still work, and restore creates it.
	repo, _ = e.srv.Admin().Get(t.Context(), "npm2")
	if err := e.srv.Admin().Delete(t.Context(), "bob", "npm2", repo.Version); err != nil {
		t.Fatal(err)
	}
	deleted := e.changeIDs(t, meta.ChangeKindRepository, "npm2")[0]
	r = e.get(t, "/ui/repositories/npm2/history/"+id(deleted), admin)
	expect(t, "delete version page", r, http.StatusOK, "deleted", "Settings it removed", "bob", `name="version" value="0"`, "does not exist now")
	if confirm := between(r.body, `<div id="confirm-restore" popover`, "</div>"); !strings.Contains(confirm, `name="version" value="0"`) {
		t.Errorf("in-place restore of a deleted repository does not post version 0:\n%s", confirm)
	}
	if strings.Contains(r.body, `class="diff-add"`) || !strings.Contains(r.body, `class="diff-del"`) {
		t.Errorf("a delete's diff is not all removals:\n%s", r.body)
	}
	if strings.Contains(mainContent(t, r.body), `href="/ui/repositories/npm2"`) {
		t.Errorf("version page links to the deleted repository:\n%s", r.body)
	}
	r = e.post(t, "/ui/repositories/npm2/history/"+id(deleted)+"/restore", url.Values{"csrf": {csrf}, "version": {"0"}}, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/repositories/npm2?done=restored" {
		t.Fatalf("restore of a deleted repository = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	if _, err := e.srv.Admin().Get(t.Context(), "npm2"); err != nil {
		t.Fatalf("restore did not re-create npm2: %v", err)
	}
	expect(t, "restore of a re-created repository with version 0", e.post(t, "/ui/repositories/npm2/history/"+id(deleted)+"/restore",
		url.Values{"csrf": {csrf}, "version": {"0"}}, admin), http.StatusPreconditionRequired, "Not restored.")

	// A rule: update, restore, delete, restore.
	v1 := e.createRule(t, admin, csrf, "fresh")
	ruleCreated := e.changeIDs(t, meta.ChangeKindRule, "fresh")[0]
	if _, err := e.srv.Admin().UpdateRule(t.Context(), "bob", "fresh", v1, config.Rule{Name: "fresh", Type: config.RuleOSVMalicious}); err != nil {
		t.Fatal(err)
	}
	ruleUpdated := e.changeIDs(t, meta.ChangeKindRule, "fresh")[0]
	r = e.get(t, "/ui/rules/fresh/history/"+id(ruleUpdated), admin)
	expect(t, "rule version page", r, http.StatusOK, "Change #"+id(ruleUpdated), "osv-malicious", `class="diff-add"`, `class="diff-del"`)
	cur, _ := e.srv.Admin().GetRule(t.Context(), "fresh")
	r = e.post(t, "/ui/rules/fresh/history/"+id(ruleCreated)+"/restore", url.Values{"csrf": {csrf}, "version": {id(cur.Version)}}, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/rules/fresh?done=restored" {
		t.Fatalf("rule restore = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	if cur, _ = e.srv.Admin().GetRule(t.Context(), "fresh"); cur.Config.Type != config.RuleMinAge || cur.Config.MinAge.Std() != 24*time.Hour {
		t.Fatalf("rule after restore: %+v", cur.Config)
	}
	expect(t, "rule after restore", e.get(t, "/ui/rules/fresh?done=restored", admin), http.StatusOK, "Version restored.", "restored from")
	if err := e.srv.Admin().DeleteRule(t.Context(), "bob", "fresh", cur.Version); err != nil {
		t.Fatal(err)
	}
	ruleDeleted := e.changeIDs(t, meta.ChangeKindRule, "fresh")[0]
	expect(t, "deleted rule version page", e.get(t, "/ui/rules/fresh/history/"+id(ruleDeleted), admin), http.StatusOK,
		"Settings it removed", `name="version" value="0"`)
	r = e.post(t, "/ui/rules/fresh/history/"+id(ruleDeleted)+"/restore", url.Values{"csrf": {csrf}, "version": {"0"}}, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/rules/fresh?done=restored" {
		t.Fatalf("restore of a deleted rule = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	if _, err := e.srv.Admin().GetRule(t.Context(), "fresh"); err != nil {
		t.Fatalf("restore did not re-create the rule: %v", err)
	}

	// A version naming a rule that is gone no longer validates: the
	// version page shows why.
	r = e.post(t, "/ui/remotes/new", url.Values{"csrf": {csrf}, "format": {"npm"}, "name": {"npm3"}, "url": {publicUpstream}, "policy": {"fresh"}}, admin)
	if r.code != http.StatusSeeOther {
		t.Fatalf("create npm3 = %d\n%s", r.code, r.body)
	}
	withRule := e.changeIDs(t, meta.ChangeKindRepository, "npm3")[0]
	e.dropPolicy(t, "npm3")
	cur, _ = e.srv.Admin().GetRule(t.Context(), "fresh")
	if err := e.srv.Admin().DeleteRule(t.Context(), "bob", "fresh", cur.Version); err != nil {
		t.Fatal(err)
	}
	npm3, _ := e.srv.Admin().Get(t.Context(), "npm3")
	expect(t, "restore that does not validate", e.post(t, "/ui/repositories/npm3/history/"+id(withRule)+"/restore",
		url.Values{"csrf": {csrf}, "version": {id(npm3.Version)}}, admin), http.StatusBadRequest, "Not restored.", "policy", "fresh")
	if again, _ := e.srv.Admin().Get(t.Context(), "npm3"); again.Version != npm3.Version {
		t.Fatalf("a refused restore changed npm3: %+v", again)
	}
}

var nextLink = regexp.MustCompile(`<a href="([^"]+)" rel="next">`)

// TestChangesLog pages through the global changes log and filters it by
// kind.
func TestChangesLog(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")
	expect(t, "empty log", e.get(t, "/ui/changes", viewer), http.StatusOK, "No changes.")
	e.createRemote(t, admin, csrf)
	v := e.createRule(t, admin, csrf, "busy")
	for i := range 55 {
		got, err := e.srv.Admin().UpdateRule(t.Context(), "bob", "busy", v, config.Rule{Name: "busy", Type: config.RuleMinAge,
			MinAge: config.Duration(time.Duration(i+1) * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		v = got.Version
	}
	rows := func(body string) int { return strings.Count(body, `<th scope="row">`) }

	r := e.get(t, "/ui/changes", viewer)
	expect(t, "first page", r, http.StatusOK, `href="/ui/rules/busy/history/`, "bob", "rule")
	if rows(r.body) != 50 || strings.Contains(r.body, ">Newest<") {
		t.Errorf("first page: %d rows, want 50 and no link to the newest", rows(r.body))
	}
	m := nextLink.FindStringSubmatch(r.body)
	if m == nil {
		t.Fatalf("first page has no link to older changes:\n%s", r.body)
	}
	r = e.get(t, html.UnescapeString(m[1]), viewer)
	expect(t, "second page", r, http.StatusOK, ">Newest<", `href="/ui/repositories/npm2/history/`, "created", "alice")
	if rows(r.body) != 7 || nextLink.MatchString(r.body) {
		t.Errorf("second page: %d rows, want the last 7 and no next link\n%s", rows(r.body), r.body)
	}

	r = e.get(t, "/ui/changes?kind="+meta.ChangeKindRepository, viewer)
	expect(t, "repositories only", r, http.StatusOK, `<a href="/ui/changes?kind=repository" aria-current="page">`)
	if rows(r.body) != 1 || strings.Contains(r.body, "/ui/rules/busy") {
		t.Errorf("repository filter: %d rows\n%s", rows(r.body), r.body)
	}
	r = e.get(t, "/ui/changes?kind="+meta.ChangeKindRule, viewer)
	expect(t, "rules only", r, http.StatusOK)
	if rows(r.body) != 50 || strings.Contains(r.body, "/ui/repositories/npm2/history") {
		t.Errorf("rule filter: %d rows\n%s", rows(r.body), r.body)
	}
	if m := nextLink.FindStringSubmatch(r.body); m == nil || !strings.Contains(html.UnescapeString(m[1]), "kind=rule") {
		t.Errorf("rule filter's next link does not keep the filter: %q", m)
	} else if r = e.get(t, html.UnescapeString(m[1]), viewer); rows(r.body) != 6 || !strings.Contains(r.body, `href="/ui/changes?kind=rule">Newest`) {
		t.Errorf("rule filter's second page: %d rows, want 6\n%s", rows(r.body), r.body)
	}
	expect(t, "unknown kind", e.get(t, "/ui/changes?kind=bogus", viewer), http.StatusBadRequest, "kind")
	expect(t, "bad cursor", e.get(t, "/ui/changes?before=nope", viewer), http.StatusBadRequest, "before")
}

// TestViewerCannotWritePolicies posts every rule and restore form as a
// viewer, with a valid CSRF token and origin: each is 403 and nothing
// changes.
func TestViewerCannotWritePolicies(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, viewerCSRF := e.signIn(t, "victor", "viewers")
	e.createRemote(t, admin, csrf)
	v := e.createRule(t, admin, csrf, "fresh")
	repoChange, ruleChange := e.changeIDs(t, meta.ChangeKindRepository, "npm2")[0], e.changeIDs(t, meta.ChangeKindRule, "fresh")[0]
	repo, _ := e.srv.Admin().Get(t.Context(), "npm2")
	for _, tc := range []struct {
		path string
		form url.Values
	}{
		{"/ui/policies/new", url.Values{"name": {"other"}, "type": {"osv-malicious"}}},
		{"/ui/rules/fresh/edit", url.Values{"version": {id(v)}, "type": {"osv-malicious"}}},
		{"/ui/rules/cooldown/edit", url.Values{"type": {"min-age"}, "min_age": {"7d"}}},
		{"/ui/rules/cooldown/edit", url.Values{"type": {"min-age"}, "min_age": {"7d"}, "download": {"yaml"}}},
		{"/ui/rules/fresh/delete", url.Values{"version": {id(v)}}},
		{"/ui/rules/fresh/history/" + id(ruleChange) + "/restore", url.Values{"version": {id(v)}}},
		{"/ui/repositories/npm2/history/" + id(repoChange) + "/restore", url.Values{"version": {id(repo.Version)}}},
	} {
		tc.form.Set("csrf", viewerCSRF)
		expect(t, "viewer POST "+tc.path, e.post(t, tc.path, tc.form, viewer), http.StatusForbidden, "Forbidden")
	}
	rules, err := e.srv.Admin().ListRules(t.Context())
	if err != nil || len(rules) != 3 || rules[2].Version != v {
		t.Fatalf("a viewer's post changed a rule: %+v %v", rules, err)
	}
	if again, _ := e.srv.Admin().Get(t.Context(), "npm2"); again.Version != repo.Version {
		t.Fatalf("a viewer's post changed npm2: %+v", again)
	}
	expect(t, "rule form without CSRF", e.post(t, "/ui/policies/new", url.Values{"name": {"other"}, "type": {"osv-malicious"}}, admin),
		http.StatusForbidden, "Request refused")
}

// TestExportRules checks the export page shows both YAML blocks and the
// rules download.
func TestExportRules(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	e.createRemote(t, admin, csrf)
	e.createRule(t, admin, csrf, "fresh")
	expect(t, "export page", e.get(t, "/ui/export", admin), http.StatusOK,
		"repositories:", "name: npm2", "policy:", "rules:", "name: fresh", "min_age: 24h",
		`href="/ui/export.yaml"`, `href="/ui/export-rules.yaml"`)
	r := e.get(t, "/ui/export-rules.yaml", admin)
	expect(t, "rules download", r, http.StatusOK, "policy:", "name: fresh")
	if cd := r.header.Get("Content-Disposition"); cd != `attachment; filename="rules.yaml"` {
		t.Errorf("rules download disposition %q", cd)
	}
	if ct := r.header.Get("Content-Type"); !strings.HasPrefix(ct, "application/yaml") {
		t.Errorf("rules download type %q", ct)
	}
	if strings.Contains(r.body, "cooldown") {
		t.Errorf("the rules export has a file rule:\n%s", r.body)
	}
}

// TestPolicyPagesEscape signs in with a hostile subject, which every
// change records as its actor, and types markup into the rule form: every
// page shows it escaped.
func TestPolicyPagesEscape(t *testing.T) {
	e := newEnv(t, true)
	c, csrf := e.signIn(t, hostile, "admins")
	r := e.post(t, "/ui/policies/new", url.Values{"csrf": {csrf}, "name": {hostile}, "type": {"min-age"}, "min_age": {hostile}}, c)
	expect(t, "hostile form", r, http.StatusBadRequest, `id="min_age-error"`)
	e.createRule(t, c, csrf, "fresh")
	escaped := html.EscapeString(hostile)
	for _, p := range []string{"/ui/rules/fresh", "/ui/rules/fresh/history/" + id(e.changeIDs(t, meta.ChangeKindRule, "fresh")[0]), "/ui/changes"} {
		r := e.get(t, p, c)
		expect(t, p, r, http.StatusOK)
		if !strings.Contains(r.body, escaped) {
			t.Errorf("%s: the actor is not shown escaped (%q)\n%s", p, escaped, r.body)
		}
	}
	if strings.Contains(r.body, "alert('x')") || strings.Count(r.body, escaped) < 2 {
		t.Errorf("the typed values are not shown escaped:\n%s", r.body)
	}
}
