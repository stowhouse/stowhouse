package ui_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/server"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// fedIssuer is a public address literal, so the write-time address check
// needs no DNS; fileIssuer is the file rule's.
const (
	fedIssuer  = "https://93.184.215.14"
	fileIssuer = "https://93.184.216.34"
)

// fileFederation is the auth.federation block newFedEnv adds to the test
// configuration: one file rule, file-ci.
const fileFederation = `  federation:
    - {name: file-ci, issuer: "` + fileIssuer + `", audience: stowhouse-file, claims: {sub: builder}, repositories: [npm]}
`

// newFedEnv is newEnvWith with a federation rule in the configuration
// file, and the store wrapped by wrap (nil: the store itself).
func newFedEnv(t *testing.T, wrap func(*testutil.Store) meta.Store) *env {
	t.Helper()
	t.Setenv(secretEnv, secret)
	e := &env{store: testutil.NewStore(), idp: testutil.NewOIDCProvider(t, secret, false), logs: &testutil.SyncBuffer{}, audit: &testutil.SyncBuffer{}}
	var store meta.Store = e.store
	if wrap != nil {
		store = wrap(e.store)
	}
	ts := httptest.NewUnstartedServer(nil)
	e.url = "http://" + ts.Listener.Addr().String()
	text := strings.Replace(testConfig(t, e.url, e.idp.URL, true), "  tokens:\n", fileFederation+"  tokens:\n", 1)
	cfg, err := config.Parse(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	e.srv, err = server.New(t.Context(), server.Options{
		Config: cfg, Version: "test", AuditOutput: e.audit, Logger: slog.New(slog.NewTextHandler(e.logs, nil)),
		OpenMeta: func(context.Context, config.Metadata) (meta.Store, error) { return store, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = e.srv.Handler()
	ts.Start()
	t.Cleanup(func() {
		ts.Close()
		_ = e.srv.Close(context.Background())
	})
	return e
}

// fedSpec is a valid runtime rule named ci as the editor's JSON.
func fedSpec(scopes string) string {
	return `{"name": "ci", "issuer": "` + fedIssuer + `", "audience": "stowhouse",
  "claims": {"sub": "deployer", "ref": ["refs/heads/main", "refs/tags/*"]},
  "repositories": ["npm"], "scopes": ` + scopes + `}`
}

// TestFederationPages walks the workload identity pages as a viewer and an
// admin: list, detail, the JSON editor's create and edit with every
// refusal, delete with its confirmation, the file rule's read-only pages,
// and the export download.
func TestFederationPages(t *testing.T) {
	e := newFedEnv(t, nil)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, vcsrf := e.signIn(t, "victor", "viewers")

	r := e.get(t, "/ui/federation", nil)
	if r.code != http.StatusSeeOther || !strings.HasPrefix(r.header.Get("Location"), "/ui/auth/login") {
		t.Errorf("anonymous list = %d to %q", r.code, r.header.Get("Location"))
	}

	// The viewer sees the file rule and no write controls.
	r = e.get(t, "/ui/federation", viewer)
	expect(t, "viewer list", r, http.StatusOK, `aria-current="page">Workload identity`, "instead of a stored robot token",
		`<a href="/ui/federation/file-ci">file-ci</a>`, "<code>"+fileIssuer+"</code>", "<code>sub</code> <code>builder</code>",
		"<code>npm</code>", `<span class="badge muted">file</span>`, `<span class="badge good">applied</span>`)
	for _, absent := range []string{"/ui/federation/new", "/ui/export-federation.yaml"} {
		if strings.Contains(mainContent(t, r.body), absent) {
			t.Errorf("viewer list offers %s", absent)
		}
	}
	expect(t, "admin list", e.get(t, "/ui/federation", admin), http.StatusOK,
		`href="/ui/federation/new">New rule</a>`, `href="/ui/export-federation.yaml">Export runtime rules</a>`)

	// The new-rule editor starts from a skeleton with the field names.
	expect(t, "new", e.get(t, "/ui/federation/new", admin), http.StatusOK, "New workload identity rule",
		"repository_owner_id", "ci-release", config.GitHubActionsIssuer, e.url, "max_token_lifetime", `name="csrf"`, "Create rule")
	expect(t, "viewer new", e.get(t, "/ui/federation/new", viewer), http.StatusForbidden, "may only look")
	expect(t, "viewer create", e.post(t, "/ui/federation/new", url.Values{"csrf": {vcsrf}, "spec": {fedSpec(`["read"]`)}}, viewer),
		http.StatusForbidden, "may only look")
	expect(t, "create without CSRF", e.post(t, "/ui/federation/new", url.Values{"spec": {fedSpec(`["read"]`)}}, admin),
		http.StatusForbidden, "Request refused")

	// Refused creates keep the text and list the problems above it.
	for _, tc := range []struct{ what, spec, want string }{
		{"not JSON", `{"name": `, "not a JSON object"},
		{"unknown field", strings.Replace(fedSpec(`["read"]`), `"audience"`, `"audiences"`, 1), "audiences"},
		{"no audience", strings.Replace(fedSpec(`["read"]`), `"audience": "stowhouse",`, "", 1), "audience: "},
		{"file name", strings.Replace(fedSpec(`["read"]`), `"ci"`, `"file-ci"`, 1), "name: "},
		{"server file", strings.Replace(fedSpec(`["read"]`), `"audience"`, `"jwks_file": "/etc/jwks.json", "audience"`, 1), "jwks_file: "},
	} {
		r = e.post(t, "/ui/federation/new", url.Values{"csrf": {csrf}, "spec": {tc.spec}}, admin)
		expect(t, tc.what, r, http.StatusBadRequest, "Not saved.", tc.want, `aria-invalid="true"`, "&#34;name&#34;")
	}
	if stored, _, err := e.store.ListFederationRules(t.Context()); err != nil || len(stored) != 0 {
		t.Fatalf("refused creates stored %d rules (%v)", len(stored), err)
	}

	r = e.post(t, "/ui/federation/new", url.Values{"csrf": {csrf}, "spec": {fedSpec(`["read"]`)}}, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/federation/ci?done=created" {
		t.Fatalf("create = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	expect(t, "duplicate", e.post(t, "/ui/federation/new", url.Values{"csrf": {csrf}, "spec": {fedSpec(`["read"]`)}}, admin),
		http.StatusConflict, "already exists")

	r = e.get(t, "/ui/federation/ci?done=created", admin)
	expect(t, "created", r, http.StatusOK, "Rule created.", "within 1h", "oidc:ci:&lt;sub&gt;", "<code>"+fedIssuer+"</code>",
		"<code>stowhouse</code>", "discovery document", "1h", "<code>ref</code> matches <code>refs/heads/main</code>, <code>refs/tags/*</code>",
		`<span class="badge accent">runtime</span> version 1`, "by alice", "every package",
		`href="/ui/federation/ci/edit">Edit</a>`, `popovertarget="delete-rule"`, `<div id="delete-rule" popover>`,
		`action="/ui/federation/ci/delete"`, `name="version" value="1"`, "created by alice", `<pre class="json">`)
	r = e.get(t, "/ui/federation/ci", viewer)
	expect(t, "viewer detail", r, http.StatusOK, "History", "created by alice")
	for _, absent := range []string{"/edit", "popover", "Rule created."} {
		if strings.Contains(mainContent(t, r.body), absent) {
			t.Errorf("viewer detail has %q", absent)
		}
	}
	expect(t, "list with runtime", e.get(t, "/ui/federation", viewer), http.StatusOK,
		`<a href="/ui/federation/ci">ci</a>`, `<span class="badge accent">runtime</span> <span class="muted">v1</span>`, "<code>sub</code> <code>deployer</code>")

	// Edit: the stored rule, the version, and every refusal.
	expect(t, "edit", e.get(t, "/ui/federation/ci/edit", admin), http.StatusOK, "Edit ci", `name="version" value="1"`,
		"&#34;audience&#34;: &#34;stowhouse&#34;", "The name cannot change", "Save rule")
	expect(t, "viewer edit", e.get(t, "/ui/federation/ci/edit", viewer), http.StatusForbidden, "may only look")
	expect(t, "viewer update", e.post(t, "/ui/federation/ci/edit", url.Values{"csrf": {vcsrf}, "version": {"1"}, "spec": {fedSpec(`["read"]`)}}, viewer),
		http.StatusForbidden, "may only look")
	expect(t, "rename", e.post(t, "/ui/federation/ci/edit", url.Values{"csrf": {csrf}, "version": {"1"},
		"spec": {strings.Replace(fedSpec(`["read"]`), `"ci"`, `"ci2"`, 1)}}, admin), http.StatusBadRequest, "name: ", "ci2")
	expect(t, "update not JSON", e.post(t, "/ui/federation/ci/edit", url.Values{"csrf": {csrf}, "version": {"1"}, "spec": {"[]"}}, admin),
		http.StatusBadRequest, "not a JSON object")
	expect(t, "stale", e.post(t, "/ui/federation/ci/edit", url.Values{"csrf": {csrf}, "version": {"99"}, "spec": {fedSpec(`["read", "write"]`)}}, admin),
		http.StatusPreconditionFailed, "Someone changed this rule", `href="/ui/federation/ci/edit">Reload the editor`, "write")
	expect(t, "no version", e.post(t, "/ui/federation/ci/edit", url.Values{"csrf": {csrf}, "spec": {fedSpec(`["read", "write"]`)}}, admin),
		http.StatusPreconditionRequired, "Someone changed this rule")
	r = e.post(t, "/ui/federation/ci/edit", url.Values{"csrf": {csrf}, "version": {"1"}, "spec": {fedSpec(`["read", "write"]`)}}, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/federation/ci?done=updated" {
		t.Fatalf("update = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	r = e.get(t, "/ui/federation/ci?done=updated", admin)
	expect(t, "updated", r, http.StatusOK, "Rule saved.", "<code>read</code>, <code>write</code>", "version 2")
	if body := mainContent(t, r.body); strings.Index(body, "updated by alice") > strings.Index(body, "created by alice") {
		t.Errorf("history is not newest first:\n%s", body)
	}

	// The file rule is read-only.
	r = e.get(t, "/ui/federation/file-ci", admin)
	expect(t, "file detail", r, http.StatusOK, "Managed in the configuration file", "<code>stowhouse-file</code>")
	for _, absent := range []string{"/edit", "popover", "History"} {
		if strings.Contains(mainContent(t, r.body), absent) {
			t.Errorf("file detail has %q", absent)
		}
	}
	expect(t, "file edit", e.get(t, "/ui/federation/file-ci/edit", admin), http.StatusConflict, "read-only")
	expect(t, "file update", e.post(t, "/ui/federation/file-ci/edit", url.Values{"csrf": {csrf}, "version": {"1"}, "spec": {"{}"}}, admin),
		http.StatusConflict, "read-only")
	expect(t, "file delete page", e.get(t, "/ui/federation/file-ci/delete", admin), http.StatusConflict, "read-only")
	expect(t, "file delete", e.post(t, "/ui/federation/file-ci/delete", url.Values{"csrf": {csrf}, "version": {"1"}}, admin),
		http.StatusConflict, "read-only")

	for _, p := range []string{"/ui/federation/nope", "/ui/federation/nope/edit", "/ui/federation/nope/delete"} {
		expect(t, "missing "+p, e.get(t, p, admin), http.StatusNotFound, "There is no such workload identity rule.")
	}
	expect(t, "viewer missing", e.get(t, "/ui/federation/nope", viewer), http.StatusNotFound, "There is no such workload identity rule.")

	// Export: admins only, as an attachment.
	r = e.get(t, "/ui/export-federation.yaml", admin)
	expect(t, "export", r, http.StatusOK, "auth:", "federation:", "name: ci")
	if ct, cd := r.header.Get("Content-Type"), r.header.Get("Content-Disposition"); ct != "application/yaml; charset=utf-8" || cd != `attachment; filename="federation.yaml"` {
		t.Errorf("export headers %q, %q", ct, cd)
	}
	expect(t, "viewer export", e.get(t, "/ui/export-federation.yaml", viewer), http.StatusForbidden, "may only look")

	// Delete: the confirmation page, a stale version, then the delete.
	expect(t, "delete page", e.get(t, "/ui/federation/ci/delete", admin), http.StatusOK, "Delete ci?", `name="version" value="2"`,
		"refuses the workloads", `href="/ui/federation/ci">Cancel`)
	expect(t, "viewer delete page", e.get(t, "/ui/federation/ci/delete", viewer), http.StatusForbidden, "may only look")
	expect(t, "viewer delete", e.post(t, "/ui/federation/ci/delete", url.Values{"csrf": {vcsrf}, "version": {"2"}}, viewer),
		http.StatusForbidden, "may only look")
	expect(t, "delete without CSRF", e.post(t, "/ui/federation/ci/delete", url.Values{"version": {"2"}}, admin), http.StatusForbidden, "Request refused")
	expect(t, "stale delete", e.post(t, "/ui/federation/ci/delete", url.Values{"csrf": {csrf}, "version": {"1"}}, admin),
		http.StatusPreconditionFailed, "Not deleted.", `name="version" value="2"`)
	expect(t, "delete no version", e.post(t, "/ui/federation/ci/delete", url.Values{"csrf": {csrf}}, admin),
		http.StatusPreconditionRequired, "Not deleted.")
	r = e.post(t, "/ui/federation/ci/delete", url.Values{"csrf": {csrf}, "version": {"2"}}, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/federation?done=deleted" {
		t.Fatalf("delete = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	expect(t, "deleted", e.get(t, "/ui/federation?done=deleted", admin), http.StatusOK, "Rule deleted.", "within 1h")
	expect(t, "gone", e.get(t, "/ui/federation/ci", admin), http.StatusNotFound, "There is no such workload identity rule.")
	for _, action := range []string{"federation_create", "federation_update", "federation_delete"} {
		if !strings.Contains(e.audit.String(), action) {
			t.Errorf("audit lacks %s:\n%s", action, e.audit.String())
		}
	}
}

// TestFederationEmpty checks the empty state for both roles.
func TestFederationEmpty(t *testing.T) {
	e := newEnv(t, true)
	admin, _ := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")
	expect(t, "admin empty", e.get(t, "/ui/federation", admin), http.StatusOK, "No workload identity rules yet.",
		`<a href="/ui/federation/new">Create a rule</a>`)
	expect(t, "viewer empty", e.get(t, "/ui/federation", viewer), http.StatusOK, "No workload identity rules yet.",
		"An administrator can create one")
	expect(t, "export empty", e.get(t, "/ui/export-federation.yaml", admin), http.StatusOK, "federation: []")
}

// TestFederationStoredProblems shows stored rules that are not applied: one
// whose name the file has taken (deletable from the file rule's page, not
// editable) and one whose stored JSON does not decode.
func TestFederationStoredProblems(t *testing.T) {
	e := newFedEnv(t, nil)
	admin, csrf := e.signIn(t, "alice", "admins")
	ctx := t.Context()
	spec, err := config.MarshalFederationRuleJSON(config.FederationRule{Name: "file-ci", Issuer: fileIssuer, Audience: "other",
		Claims: map[string]config.ClaimPatterns{"sub": {"x"}}, Repositories: []string{"npm"}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := e.store.CreateFederationRule(ctx, meta.FederationRuleWrite{Name: "file-ci", Spec: spec, Actor: "bob", Time: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.CreateFederationRule(ctx, meta.FederationRuleWrite{Name: "broken", Spec: []byte(`{"name": "broken", "bogus": 1}`), Actor: "bob", Time: now}); err != nil {
		t.Fatal(err)
	}

	expect(t, "list", e.get(t, "/ui/federation", admin), http.StatusOK, "shadowed by the file", "not applied", "unreadable")
	expect(t, "broken detail", e.get(t, "/ui/federation/broken", admin), http.StatusOK, "Not applied.", "bogus",
		"The stored rule of this change could not be read.", "<dd><span class=\"muted\">none</span></dd>")
	expect(t, "broken edit", e.get(t, "/ui/federation/broken/edit", admin), http.StatusOK, "&#34;name&#34;: &#34;broken&#34;")

	r := e.get(t, "/ui/federation/file-ci", admin)
	expect(t, "shadowing file rule", r, http.StatusOK, "A stored runtime rule has this name too", `href="/ui/federation/file-ci/delete">Delete the stored rule`,
		"Managed in the configuration file", "History", "created by bob")
	expect(t, "shadowed edit", e.get(t, "/ui/federation/file-ci/edit", admin), http.StatusConflict, "read-only")
	expect(t, "shadowed delete page", e.get(t, "/ui/federation/file-ci/delete", admin), http.StatusOK, "stored runtime rule of this name", `name="version" value="1"`)
	r = e.post(t, "/ui/federation/file-ci/delete", url.Values{"csrf": {csrf}, "version": {"1"}}, admin)
	if r.code != http.StatusSeeOther {
		t.Fatalf("shadowed delete = %d\n%s", r.code, r.body)
	}
	r = e.get(t, "/ui/federation/file-ci", admin)
	expect(t, "file rule alone", r, http.StatusOK, "deleted by alice")
	if strings.Contains(r.body, "A stored runtime rule has this name too") {
		t.Error("the shadowed rule is still shown after its delete")
	}
}

// fedFaultStore is the in-memory store with the federation rule calls
// failing on demand.
type fedFaultStore struct {
	*testutil.Store
	mu   sync.Mutex
	fail map[string]bool
}

func (f *fedFaultStore) set(on bool, methods ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range methods {
		f.fail[m] = on
	}
}

func (f *fedFaultStore) fault(method string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail[method] {
		return errors.New(faultText + ": " + method)
	}
	return nil
}

func (f *fedFaultStore) ListFederationRules(ctx context.Context) ([]meta.FederationRule, int64, error) {
	if err := f.fault("ListFederationRules"); err != nil {
		return nil, 0, err
	}
	return f.Store.ListFederationRules(ctx)
}

func (f *fedFaultStore) ListFederationRuleChanges(ctx context.Context, name string, limit int) ([]meta.FederationRuleChange, error) {
	if err := f.fault("ListFederationRuleChanges"); err != nil {
		return nil, err
	}
	return f.Store.ListFederationRuleChanges(ctx, name, limit)
}

func (f *fedFaultStore) CreateFederationRule(ctx context.Context, w meta.FederationRuleWrite) (meta.FederationRule, error) {
	if err := f.fault("CreateFederationRule"); err != nil {
		return meta.FederationRule{}, err
	}
	return f.Store.CreateFederationRule(ctx, w)
}

func (f *fedFaultStore) DeleteFederationRule(ctx context.Context, w meta.FederationRuleWrite) error {
	if err := f.fault("DeleteFederationRule"); err != nil {
		return err
	}
	return f.Store.DeleteFederationRule(ctx, w)
}

// TestFederationStoreFaults fails each federation store call under the
// pages that make it: a generic 500 that names nothing of the error.
func TestFederationStoreFaults(t *testing.T) {
	var fs *fedFaultStore
	e := newFedEnv(t, func(s *testutil.Store) meta.Store {
		fs = &fedFaultStore{Store: s, fail: map[string]bool{}}
		return fs
	})
	admin, csrf := e.signIn(t, "alice", "admins")
	if r := e.post(t, "/ui/federation/new", url.Values{"csrf": {csrf}, "spec": {fedSpec(`["read"]`)}}, admin); r.code != http.StatusSeeOther {
		t.Fatalf("create = %d\n%s", r.code, r.body)
	}

	fs.set(true, "CreateFederationRule")
	expectInternal(t, "create", e.post(t, "/ui/federation/new", url.Values{"csrf": {csrf},
		"spec": {strings.Replace(fedSpec(`["read"]`), `"ci"`, `"ci2"`, 1)}}, admin))
	fs.set(false, "CreateFederationRule")

	fs.set(true, "DeleteFederationRule")
	expectInternal(t, "delete", e.post(t, "/ui/federation/ci/delete", url.Values{"csrf": {csrf}, "version": {"1"}}, admin))
	fs.set(false, "DeleteFederationRule")

	fs.set(true, "ListFederationRuleChanges")
	expectInternal(t, "history", e.get(t, "/ui/federation/ci", admin))
	fs.set(false, "ListFederationRuleChanges")

	fs.set(true, "ListFederationRules")
	for _, p := range []string{"/ui/federation", "/ui/federation/ci", "/ui/federation/file-ci", "/ui/federation/file-ci/delete", "/ui/export-federation.yaml"} {
		expectInternal(t, p, e.get(t, p, admin))
	}
}
