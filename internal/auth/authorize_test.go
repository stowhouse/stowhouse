package auth

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// scopedConfig returns a configuration with repositories npm and pypi and
// one token per scope, without path patterns ("<scope>") and, except
// admin, with path pattern "@acme/*" ("<scope>-acme"), each on [npm]
// (admin: ["*"]); token n's secret is "stw_scoped_<n>".
func scopedConfig(t testing.TB, anonymous bool) *config.Config {
	t.Helper()
	var b strings.Builder
	for _, s := range []string{config.ScopeRead, config.ScopeWrite, config.ScopeDelete} {
		fmt.Fprintf(&b, "    - {name: %s, sha256: %s, repositories: [npm], scopes: [%s]}\n", s, Hash("stw_scoped_"+s), s)
		fmt.Fprintf(&b, "    - {name: %s-acme, sha256: %s, repositories: [npm], scopes: [%s], paths: [\"@acme/*\"]}\n",
			s, Hash("stw_scoped_"+s+"-acme"), s)
	}
	fmt.Fprintf(&b, "    - {name: admin, sha256: %s, repositories: [\"*\"], scopes: [admin]}\n", Hash("stw_scoped_admin"))
	return testConfig(t, anonymous, b.String())
}

// identity returns the Identity of token secret, which must be active.
func identity(t testing.TB, a *Authenticator, secret string) Identity {
	t.Helper()
	e := a.lookup(t.Context(), secret, "192.0.2.1")
	if e == nil {
		t.Fatalf("no active token %q", secret)
	}
	return Identity{e: e}
}

// TestAuthorizeMatrix checks every scope (with and without a path
// pattern) against every action, repository and kind of path, with
// anonymous read off and on, against the rule Authorize documents.
func TestAuthorizeMatrix(t *testing.T) {
	type grant struct {
		token, scope string
		patterned    bool
	}
	grants := []grant{{token: "admin", scope: config.ScopeAdmin}}
	for _, s := range []string{config.ScopeRead, config.ScopeWrite, config.ScopeDelete} {
		grants = append(grants, grant{s, s, false}, grant{s + "-acme", s, true})
	}
	actions := map[Action]string{ActionRead: config.ScopeRead, ActionWrite: config.ScopeWrite, ActionDelete: config.ScopeDelete, ActionAdmin: config.ScopeAdmin}
	for _, anonymous := range []bool{false, true} {
		a, err := New(Options{Config: scopedConfig(t, anonymous)})
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range grants {
			id := identity(t, a, "stw_scoped_"+g.token)
			for action, needs := range actions {
				for _, repo := range []string{"npm", "pypi"} {
					for _, path := range []string{"", "@acme/tool", "@acme/tool/extra", "lodash"} {
						// A write or delete always names its path.
						matches := (path != "" || action == ActionRead) && (!g.patterned || path == "@acme/tool" || path == "")
						want := g.scope == config.ScopeAdmin ||
							(g.scope == needs && repo == "npm" && matches) ||
							(action == ActionRead && anonymous)
						err := a.Authorize(id, repo, action, path)
						if (err == nil) != want {
							t.Errorf("anonymous_read %t, token %s, %s %s %q: %v, want allowed %t", anonymous, g.token, action, repo, path, err, want)
						}
						if err != nil && (!errors.Is(err, ErrForbidden) || err.(*DeniedError).Status() != http.StatusForbidden) { //nolint:errorlint,forcetypeassert // Authorize returns *DeniedError itself.
							t.Errorf("token %s: %v is not a 403 ErrForbidden", g.token, err)
						}
					}
				}
			}
		}
		// Anonymous: read only, and only with anonymous read on.
		for action := range actions {
			err := a.Authorize(Identity{}, "npm", action, "x")
			want := action == ActionRead && anonymous
			if (err == nil) != want {
				t.Errorf("anonymous_read %t, anonymous %s: %v, want allowed %t", anonymous, action, err, want)
			}
			if err != nil && (!errors.Is(err, ErrUnauthenticated) || err.(*DeniedError).Status() != http.StatusUnauthorized) { //nolint:errorlint,forcetypeassert // As above.
				t.Errorf("anonymous %s: %v is not a 401 ErrUnauthenticated", action, err)
			}
		}
	}
}

func TestAuthorizeEdges(t *testing.T) {
	a, err := New(Options{Config: scopedConfig(t, false)})
	if err != nil {
		t.Fatal(err)
	}
	id := identity(t, a, "stw_scoped_admin")
	for _, bad := range []Action{0, ActionReplicate + 1} {
		if err := a.Authorize(id, "npm", bad, ""); !errors.Is(err, ErrForbidden) {
			t.Errorf("Authorize(%s) = %v, want ErrForbidden", bad, err)
		}
	}
	var none *Authenticator
	if err := none.Authorize(Identity{}, "npm", ActionDelete, "x"); err != nil {
		t.Errorf("nil Authenticator refused: %v", err)
	}
	if !(Identity{}).IsAnonymous() || (Identity{}).Name() != Anonymous || id.IsAnonymous() || id.Name() != "admin" {
		t.Error("Identity accessors")
	}
}

// TestAuthorizeReplicate checks ActionReplicate (ADR 0045): it needs the
// replicate scope on the repository, path "" and no path patterns; read,
// write and delete do not imply it, nor does anonymous read; admin holds
// it; and replicate grants nothing else.
func TestAuthorizeReplicate(t *testing.T) {
	extra := fmt.Sprintf("    - {name: repl, sha256: %s, repositories: [npm], scopes: [replicate]}\n", Hash("stw_repl")) +
		fmt.Sprintf("    - {name: repl-all, sha256: %s, repositories: [\"*\"], scopes: [replicate]}\n", Hash("stw_repl_all")) +
		fmt.Sprintf("    - {name: rw, sha256: %s, repositories: [\"*\"], scopes: [read, write, delete]}\n", Hash("stw_rw")) +
		fmt.Sprintf("    - {name: admin, sha256: %s, repositories: [\"*\"], scopes: [admin]}\n", Hash("stw_admin"))
	a, err := New(Options{Config: testConfig(t, true, extra)})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		secret, repo, path string
		action             Action
		want               bool
	}{
		{"stw_repl", "npm", "", ActionReplicate, true},
		{"stw_repl", "pypi", "", ActionReplicate, false},
		{"stw_repl", "npm", "lodash", ActionReplicate, false},
		{"stw_repl", "npm", "lodash", ActionWrite, false},
		{"stw_repl_all", "pypi", "", ActionReplicate, true},
		{"stw_rw", "npm", "", ActionReplicate, false},
		{"stw_admin", "npm", "", ActionReplicate, true},
	} {
		err := a.Authorize(identity(t, a, tc.secret), tc.repo, tc.action, tc.path)
		if (err == nil) != tc.want {
			t.Errorf("%s %s %s %q: %v, want allowed %t", tc.secret, tc.action, tc.repo, tc.path, err, tc.want)
		}
		if err != nil && !errors.Is(err, ErrForbidden) {
			t.Errorf("%s: %v is not ErrForbidden", tc.secret, err)
		}
	}
	if err := a.Authorize(Identity{}, "npm", ActionReplicate, ""); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("anonymous replicate: %v, want ErrUnauthenticated", err)
	}
	// Configuration refuses a replicate token with paths; an entry built
	// with them anyway is refused here too.
	patterned := Identity{e: newEntry("p", []string{"npm"}, []string{config.ScopeReplicate}, []string{"**"})}
	if err := a.Authorize(patterned, "npm", ActionReplicate, ""); !errors.Is(err, ErrForbidden) {
		t.Errorf("patterned replicate: %v, want ErrForbidden", err)
	}
}

func TestActionString(t *testing.T) {
	for a, want := range map[Action]string{ActionRead: "read", ActionWrite: "write", ActionDelete: "delete", ActionAdmin: "admin", ActionReplicate: "replicate", 9: "action 9"} {
		if a.String() != want {
			t.Errorf("%d = %q, want %q", int(a), a.String(), want)
		}
	}
}

func TestDeniedError(t *testing.T) {
	forbidden := &DeniedError{Principal: "ci", Repo: "npm", Action: ActionWrite, Path: "@acme/x", err: ErrForbidden}
	if got := forbidden.Error(); got != `auth: token "ci" may not write "@acme/x" in repository "npm"` || forbidden.Status() != 403 {
		t.Errorf("forbidden: %q %d", got, forbidden.Status())
	}
	unauth := &DeniedError{Principal: Anonymous, Repo: "npm", Action: ActionRead, err: ErrUnauthenticated}
	if got := unauth.Error(); got != `auth: read in repository "npm" needs credentials` || unauth.Status() != 401 {
		t.Errorf("unauthenticated: %q %d", got, unauth.Status())
	}
}

// send serves one request through h with method and Authorization authz.
func send(t *testing.T, h http.Handler, method, authz string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, "/repository/x/pkg", nil)
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// writeHandler authorizes a write (any unsafe method) of "@acme/tool" in
// npm the way a hosted handler does, then answers 201 with the principal.
func writeHandler(a *Authenticator) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if safeMethod(r.Method) {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(Principal(r.Context())))
			return
		}
		if err := a.AuthorizeRequest(r, "npm", ActionWrite, "@acme/tool"); err != nil {
			a.Deny(w, r, "npm", err)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(Principal(r.Context())))
	})
}

func TestWritableMiddleware(t *testing.T) {
	for _, anonymous := range []bool{false, true} {
		obs := newObserver()
		a, err := New(Options{Config: scopedConfig(t, anonymous), Observer: obs})
		if err != nil {
			t.Fatal(err)
		}
		h := a.WritableMiddleware("npm", writeHandler(a))
		readCode := 401
		if anonymous {
			readCode = 201
		}
		for _, tt := range []struct {
			method, authz string
			code          int
			body          string
		}{
			{http.MethodGet, "", readCode, map[bool]string{false: "", true: Anonymous}[anonymous]},
			{http.MethodGet, "Bearer stw_scoped_read", 201, "read"},
			{http.MethodHead, "Bearer stw_scoped_write", map[bool]int{false: 403, true: 201}[anonymous], ""},
			// Writes need credentials whatever anonymous read says.
			{http.MethodPut, "", 401, ""},
			{http.MethodPut, "Bearer stw_wrong", 401, ""},
			{http.MethodPut, "Bearer stw_scoped_write", 201, "write"},
			{http.MethodPost, "Bearer stw_scoped_write-acme", 201, "write-acme"},
			// A token that may not write or delete here is refused
			// before the handler reads the body.
			{http.MethodDelete, "Bearer stw_scoped_read", 403, `token "read" may not delete this repository`},
			{http.MethodPut, "Bearer stw_scoped_read", 403, `token "read" may not write this repository`},
			// Delete scope passes the pre-check; the handler decides.
			{http.MethodPut, "Bearer stw_scoped_delete", 403, `token "delete" may not write "@acme/tool" in this repository`},
			{http.MethodPut, basic("__token__:stw_scoped_admin"), 201, "admin"},
		} {
			rec := send(t, h, tt.method, tt.authz)
			if rec.Code != tt.code || (tt.body != "" && strings.TrimSpace(rec.Body.String()) != tt.body) {
				t.Errorf("anonymous_read %t, %s %q: %d %q, want %d %q", anonymous, tt.method, tt.authz, rec.Code, rec.Body.String(), tt.code, tt.body)
			}
		}
		if obs.failure("npm/"+ReasonForbidden) < 1 || obs.failure("npm/"+ReasonMissing) < 1 {
			t.Errorf("failures %v", obs.failures)
		}
	}
}

// bodyHandler records whether it ran and how much of the body it read.
type bodyHandler struct {
	ran  bool
	read int64
}

func (b *bodyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.ran = true
	b.read, _ = io.Copy(io.Discard, r.Body)
	w.WriteHeader(http.StatusCreated)
}

// TestWritePreCheck checks the write pre-check of WritableMiddleware and
// GroupMiddleware: an unsafe request reaches the handler, which would read
// its body, only with a token that may write or delete in the repository
// that takes the write, the writable member for a group.
func TestWritePreCheck(t *testing.T) {
	tokens := ""
	for _, tok := range []struct{ name, repos, scopes, paths string }{
		{"reader", `["*"]`, "[read]", "[]"},
		{"member-writer", "[npm]", "[write]", "[]"},
		{"member-deleter", "[npm]", "[delete]", `["acme/*"]`},
		{"group-writer", "[pypi]", "[read, write, delete]", "[]"},
		{"everything", `["*"]`, "[read, write]", `["**"]`},
		{"admin", `["*"]`, "[admin]", "[]"},
	} {
		tokens += fmt.Sprintf("    - {name: %s, sha256: %s, repositories: %s, scopes: %s, paths: %s}\n",
			tok.name, Hash("stw_"+tok.name), tok.repos, tok.scopes, tok.paths)
	}
	a, err := New(Options{Config: testConfig(t, true, tokens)})
	if err != nil {
		t.Fatal(err)
	}
	// npm stands for a hosted member, pypi for its group.
	inner := &bodyHandler{}
	member := a.WritableMiddleware("npm", inner)
	group := a.GroupMiddleware("pypi", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The group forwards a write unmarked, as group.Forward does.
		member.ServeHTTP(w, r.Clone(r.Context()))
	}))
	body := strings.Repeat("x", 1<<16)
	for _, tt := range []struct {
		name, method, token string
		h                   http.Handler
		code                int
	}{
		{"anonymous to member", http.MethodPut, "", member, 401},
		{"reader to member", http.MethodPut, "reader", member, 403},
		{"writer of another repository", http.MethodPost, "group-writer", member, 403},
		{"writer of the member", http.MethodPut, "member-writer", member, 201},
		{"path-scoped deleter", http.MethodDelete, "member-deleter", member, 201},
		{"\"**\" writer", http.MethodPut, "everything", member, 201},
		{"admin", http.MethodPut, "admin", member, 201},
		{"anonymous to group", http.MethodPut, "", group, 401},
		{"reader to group", http.MethodPut, "reader", group, 403},
		{"writer of the group only", http.MethodPut, "group-writer", group, 403},
		{"writer of the member through the group", http.MethodPut, "member-writer", group, 201},
		{"reader reads through the group", http.MethodGet, "reader", group, 201},
	} {
		*inner = bodyHandler{}
		req := httptest.NewRequestWithContext(t.Context(), tt.method, "/repository/x/pkg", strings.NewReader(body))
		if tt.token != "" {
			req.SetBasicAuth("__token__", "stw_"+tt.token)
		}
		rec := httptest.NewRecorder()
		tt.h.ServeHTTP(rec, req)
		reached := tt.code == 201
		if rec.Code != tt.code || inner.ran != reached || (!reached && inner.read != 0) {
			t.Errorf("%s: %d %q, handler ran %t; want %d", tt.name, rec.Code, rec.Body.String(), inner.ran, tt.code)
		}
	}
	// "**" matches the empty path, which no write or delete may have.
	id := identity(t, a, "stw_everything")
	for action, want := range map[Action]bool{ActionRead: true, ActionWrite: false, ActionDelete: false} {
		if err := a.Authorize(id, "npm", action, ""); (err == nil) != want {
			t.Errorf(`"**" token, %s of "": %v, want allowed %t`, action, err, want)
		}
	}
	if err := a.Authorize(id, "npm", ActionWrite, "a/b"); err != nil {
		t.Errorf(`"**" token, write of "a/b": %v`, err)
	}
	if err := a.Authorize(identity(t, a, "stw_admin"), "npm", ActionDelete, ""); err != nil {
		t.Errorf("admin, delete of \"\": %v", err)
	}
}

// TestGroupDelegation models a group handing a member a request: the
// group's guard authenticates once, marks the member read as authorized,
// and the member's guard neither authenticates again nor checks read; a
// write routed to a member is checked against the member.
func TestGroupDelegation(t *testing.T) {
	a, err := New(Options{Config: scopedConfig(t, false)})
	if err != nil {
		t.Fatal(err)
	}
	// "read" covers npm only; the group is npm, the member pypi.
	member := a.WritableMiddleware("pypi", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !safeMethod(r.Method) {
			if err := a.AuthorizeRequest(r, "pypi", ActionWrite, "@acme/tool"); err != nil {
				a.Deny(w, r, "pypi", err)
				return
			}
		}
		_, _ = w.Write([]byte(IdentityFrom(r.Context()).Name()))
	}))
	group := func(mark bool) http.Handler {
		return a.GroupMiddleware("npm", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			if mark {
				ctx = WithReadAuthorized(ctx, "pypi", "npm")
			}
			r2 := r.Clone(ctx)
			// A credential the member would refuse: it must not be read.
			r2.Header.Set("Authorization", "Bearer stw_not_checked_again")
			member.ServeHTTP(w, r2)
		}))
	}
	for _, tt := range []struct {
		name   string
		mark   bool
		method string
		authz  string
		code   int
	}{
		{"marked read", true, http.MethodGet, "Bearer stw_scoped_read", 200},
		{"unmarked read", false, http.MethodGet, "Bearer stw_scoped_read", 403},
		{"write without write on the member", true, http.MethodPut, "Bearer stw_scoped_write", 403},
		{"write as admin", true, http.MethodPut, "Bearer stw_scoped_admin", 200},
	} {
		if rec := send(t, group(tt.mark), tt.method, tt.authz); rec.Code != tt.code {
			t.Errorf("%s: %d %q, want %d", tt.name, rec.Code, rec.Body.String(), tt.code)
		}
	}
	// The mark names one repository.
	req := httptest.NewRequestWithContext(WithReadAuthorized(t.Context(), "pypi", "npm"), http.MethodGet, "/", nil)
	if err := a.AuthorizeRequest(req, "npm", ActionRead, ""); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("mark for pypi authorized npm: %v", err)
	}
	if err := a.AuthorizeRequest(req, "pypi", ActionWrite, "x"); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("mark authorized a write: %v", err)
	}
	// A marked read is decided as a read of the group, path included: a
	// token scoped to "@acme/*" on the group reads only those through the
	// member, though it has no grant on the member at all.
	id := identity(t, a, "stw_scoped_read-acme")
	ctx := withIdentity(WithReadAuthorized(t.Context(), "pypi", "npm"), id)
	req = httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
	for path, ok := range map[string]bool{"@acme/tool": true, "lodash": false, "": true} {
		if err := a.AuthorizeRequest(req, "pypi", ActionRead, path); (err == nil) != ok {
			t.Errorf("scoped read of %q through the group: %v, want allowed %t", path, err, ok)
		}
	}
	if err := a.AuthorizeRequest(req.WithContext(withIdentity(t.Context(), id)), "pypi", ActionRead, "@acme/tool"); err == nil {
		t.Error("an unmarked read of the member was allowed")
	}
}

func TestDeny(t *testing.T) {
	obs := newObserver()
	a, err := New(Options{Config: scopedConfig(t, false), Observer: obs})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		err  error
		code int
		body string
	}{
		{&DeniedError{Principal: Anonymous, err: ErrUnauthenticated}, 401, "authentication required: present a stowhouse token"},
		{&DeniedError{Principal: "ci", Action: ActionDelete, err: ErrForbidden}, 403, `token "ci" may not delete this repository`},
		{&DeniedError{Principal: "ci", Action: ActionWrite, Path: "a/b", err: ErrForbidden}, 403, `token "ci" may not write "a/b" in this repository`},
		{errors.New("not from Authorize"), 403, `token "anonymous" is not permitted here`},
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		a.Deny(rec, req, "npm", tt.err)
		if rec.Code != tt.code || strings.TrimSpace(rec.Body.String()) != tt.body {
			t.Errorf("Deny(%v) = %d %q, want %d %q", tt.err, rec.Code, rec.Body.String(), tt.code, tt.body)
		}
	}
	if obs.failure("npm/"+ReasonForbidden) != 3 || obs.failure("npm/"+ReasonMissing) != 1 {
		t.Errorf("failures %v", obs.failures)
	}
}

// TestProvisionsOnly checks which identities a SCIM client may be: a token
// whose only scope is scim, and nothing that holds more or stands for a
// person. The scope itself opens no repository and no admin action.
func TestProvisionsOnly(t *testing.T) {
	cfg := testConfig(t, false, fmt.Sprintf("    - {name: p-scim, sha256: %s, repositories: [\"*\"], scopes: [scim]}\n"+
		"    - {name: p-admin, sha256: %s, repositories: [\"*\"], scopes: [admin]}\n"+
		"    - {name: p-reader, sha256: %s, repositories: [\"*\"], scopes: [read]}\n"+
		"    - {name: p-most, sha256: %s, repositories: [\"*\"], scopes: [read, write, delete]}\n",
		Hash("stw_p_scim"), Hash("stw_p_admin"), Hash("stw_p_reader"), Hash("stw_p_all")))
	a, err := New(Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	for token, want := range map[string]bool{"scim": true, "admin": false, "reader": false, "all": false} {
		if got := identity(t, a, "stw_p_"+token).ProvisionsOnly(); got != want {
			t.Errorf("ProvisionsOnly of %s = %v, want %v", token, got, want)
		}
	}
	if (Identity{}).ProvisionsOnly() {
		t.Errorf("the anonymous identity provisions")
	}
	id := identity(t, a, "stw_p_scim")
	for _, action := range []Action{ActionRead, ActionWrite, ActionDelete, ActionAdmin} {
		for _, repo := range []string{"npm", "pypi", ""} {
			if err := a.Authorize(id, repo, action, "x"); !errors.Is(err, ErrForbidden) {
				t.Errorf("a provisioning token: %s on %q = %v, want forbidden", action, repo, err)
			}
		}
	}
	// A person's token never has the scope, whatever their role.
	for _, role := range []string{"admin", "viewer", "none"} {
		if PersonalTokenScope(role, config.ScopeSCIM) {
			t.Errorf("a personal token of role %s may hold the scim scope", role)
		}
	}
}
