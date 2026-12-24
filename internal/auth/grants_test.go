package auth

import (
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// TestGrantsPerRepository runs every check there is on tokens whose scopes
// differ per repository (ADR 0063): Authorize, the write pre-check of
// WritableMiddleware, RequireAll, Identify, and reads and writes through
// a group. A scope held on one repository must not show on another in any
// of them. Repositories a and b are hosted members of group g, whose
// writable member is a.
func TestGrantsPerRepository(t *testing.T) {
	const (
		r = config.ScopeRead
		w = config.ScopeWrite
		d = config.ScopeDelete
	)
	repos := []string{"a", "b", "g", "other"}
	on := func(scopes []string, repos ...string) grant { return grant{repositories: repos, scopes: scopes} }
	for _, tt := range []struct {
		name   string
		grants []grant
		paths  []string
		// can are the actions allowed per repository on path "@acme/x"; a
		// repository not listed allows none.
		can map[string][]Action
		// lodash is whether the same holds for a path outside "@acme/*".
		lodash bool
		// groupRead is whether a and b can be read through g.
		groupRead  bool
		requireAll bool
		identify   TokenIdentity
	}{
		{
			name: "write a, read b", grants: []grant{on([]string{w}, "a"), on([]string{r}, "b")}, lodash: true,
			can:      map[string][]Action{"a": {ActionWrite}, "b": {ActionRead}},
			identify: TokenIdentity{Read: true, Write: true},
		},
		{
			name: "write a, read b, only @acme", grants: []grant{on([]string{w}, "a"), on([]string{r}, "b")}, paths: []string{"@acme/*"},
			can:      map[string][]Action{"a": {ActionWrite}, "b": {ActionRead}},
			identify: TokenIdentity{Read: true, Write: true},
		},
		{
			name: "write a, read the group", grants: []grant{on([]string{w}, "a"), on([]string{r}, "g")}, lodash: true,
			can: map[string][]Action{"a": {ActionWrite}, "g": {ActionRead}}, groupRead: true,
			identify: TokenIdentity{Read: true, Write: true},
		},
		{
			name: "read the group, only @acme", grants: []grant{on([]string{d}, "b"), on([]string{r}, "g")}, paths: []string{"@acme/*"},
			can: map[string][]Action{"b": {ActionDelete}, "g": {ActionRead}}, groupRead: true,
			identify: TokenIdentity{Read: true, Delete: true},
		},
		{
			name: "write the group, read a", grants: []grant{on([]string{w, d}, "g"), on([]string{r}, "a")}, lodash: true,
			can:      map[string][]Action{"g": {ActionWrite, ActionDelete}, "a": {ActionRead}},
			identify: TokenIdentity{Read: true, Write: true, Delete: true},
		},
		{
			name: "read *, write a", grants: []grant{on([]string{r}, "*"), on([]string{w}, "a")}, lodash: true,
			can:       map[string][]Action{"a": {ActionRead, ActionWrite}, "b": {ActionRead}, "g": {ActionRead}, "other": {ActionRead}},
			groupRead: true, requireAll: true,
			// Not AllRepositories: it does not write everywhere.
			identify: TokenIdentity{Read: true, Write: true},
		},
		{
			name: "write *, read b", grants: []grant{on([]string{r}, "b"), on([]string{w}, "*")}, lodash: true,
			can:      map[string][]Action{"a": {ActionWrite}, "b": {ActionRead, ActionWrite}, "g": {ActionWrite}, "other": {ActionWrite}},
			identify: TokenIdentity{Read: true, Write: true},
		},
		{
			name: "* beside a name in one grant", grants: []grant{on([]string{r}, "a", "*")}, lodash: true,
			can:       map[string][]Action{"a": {ActionRead}, "b": {ActionRead}, "g": {ActionRead}, "other": {ActionRead}},
			groupRead: true, requireAll: true,
			identify: TokenIdentity{Read: true, AllRepositories: true},
		},
		{
			name: "grants on one repository add up", grants: []grant{on([]string{r}, "a", "b"), on([]string{w}, "a"), on([]string{d}, "a")}, lodash: true,
			can:      map[string][]Action{"a": {ActionRead, ActionWrite, ActionDelete}, "b": {ActionRead}},
			identify: TokenIdentity{Read: true, Write: true, Delete: true},
		},
		{
			name: "read each repository by name", grants: []grant{on([]string{r}, repos...)}, lodash: true,
			can:       map[string][]Action{"a": {ActionRead}, "b": {ActionRead}, "g": {ActionRead}, "other": {ActionRead}},
			groupRead: true, // not requireAll: that is every repository there will be
			identify:  TokenIdentity{Read: true},
		},
		{
			name: "viewer, write a", grants: []grant{on([]string{config.ScopeViewer}, "*"), on([]string{w}, "a")}, lodash: true,
			can:      map[string][]Action{"a": {ActionWrite}},
			identify: TokenIdentity{Write: true, Viewer: true},
		},
		{
			name: "admin, write a, only @acme", grants: []grant{on([]string{config.ScopeAdmin}, "*"), on([]string{w}, "a")}, paths: []string{"@acme/*"}, lodash: true,
			can: map[string][]Action{
				"a": {ActionRead, ActionWrite, ActionDelete}, "b": {ActionRead, ActionWrite, ActionDelete},
				"g": {ActionRead, ActionWrite, ActionDelete}, "other": {ActionRead, ActionWrite, ActionDelete},
			},
			groupRead: true, requireAll: true,
			identify: TokenIdentity{Write: true, Admin: true},
		},
		{
			name: "scopes nowhere, repositories without scopes", grants: []grant{on([]string{r, w}), on(nil, "a", "*")},
			identify: TokenIdentity{Read: true, Write: true},
		},
		{name: "no grants"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const secret = "stw_grants"
			e := newGrantsEntry("tok", tt.grants, tt.paths)
			e.digest = sha256.Sum256([]byte(secret))
			a, err := New(Options{Config: testConfig(t, false, ""), FailureBurst: 1000})
			if err != nil {
				t.Fatal(err)
			}
			a.set.Store(&tokenSet{byDigest: map[[sha256.Size]byte]*entry{e.digest: e}})
			id := identity(t, a, secret)
			has := func(repo string, action Action) bool {
				for _, c := range tt.can[repo] {
					if c == action {
						return true
					}
				}
				return false
			}
			status := func(h http.Handler, method string) int {
				return send(t, h, method, "Bearer "+secret).Code
			}
			code := func(allowed bool) int {
				if allowed {
					return http.StatusOK
				}
				return http.StatusForbidden
			}
			ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})

			for _, repo := range repos {
				for _, action := range []Action{ActionRead, ActionWrite, ActionDelete} {
					for path, want := range map[string]bool{
						"@acme/x": has(repo, action),
						"lodash":  has(repo, action) && tt.lodash,
						// Only a read may name no path; an admin is not asked.
						"": has(repo, action) && (action == ActionRead || tt.identify.Admin),
					} {
						if err := a.Authorize(id, repo, action, path); (err == nil) != want || err != nil && !errors.Is(err, ErrForbidden) {
							t.Errorf("Authorize %s %s %q: %v, want allowed %t", action, repo, path, err, want)
						}
					}
				}
				for _, action := range []Action{ActionAdmin, ActionReplicate} {
					if err := a.Authorize(id, repo, action, ""); (err == nil) != tt.identify.Admin {
						t.Errorf("Authorize %s %s: %v, want allowed %t", action, repo, err, tt.identify.Admin)
					}
				}

				changes := has(repo, ActionWrite) || has(repo, ActionDelete)
				for _, m := range []string{http.MethodPut, http.MethodDelete} {
					if got := status(a.WritableMiddleware(repo, ok), m); got != code(changes) {
						t.Errorf("%s %s: %d, want %d", m, repo, got, code(changes))
					}
				}
				for _, h := range []http.Handler{a.Middleware(repo, ok), a.WritableMiddleware(repo, ok), a.GroupMiddleware(repo, ok)} {
					if got := status(h, http.MethodGet); got != code(has(repo, ActionRead)) {
						t.Errorf("GET %s: %d, want %d", repo, got, code(has(repo, ActionRead)))
					}
				}
			}

			if got := status(a.RequireAll(ok), http.MethodGet); got != code(tt.requireAll) {
				t.Errorf("RequireAll: %d, want %d", got, code(tt.requireAll))
			}

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.Header.Set("Authorization", "Bearer "+secret)
			want := tt.identify
			want.Name = "tok"
			if got, err := a.Identify(req); err != nil || got != want {
				t.Errorf("Identify = %+v, %v; want %+v", got, err, want)
			}

			// Reads through the group are decided on the group, with the
			// path; writes on the member.
			for _, member := range []string{"a", "b"} {
				ctx := withIdentity(WithReadAuthorized(t.Context(), member, "g"), id)
				req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
				for path, want := range map[string]bool{"@acme/x": tt.groupRead, "lodash": tt.groupRead && tt.lodash, "": tt.groupRead} {
					if err := a.AuthorizeRequest(req, member, ActionRead, path); (err == nil) != want {
						t.Errorf("read of %s %q through g: %v, want allowed %t", member, path, err, want)
					}
				}
				if err := a.AuthorizeRequest(req, member, ActionWrite, "@acme/x"); (err == nil) != has(member, ActionWrite) {
					t.Errorf("write of %s through g: %v, want allowed %t", member, err, has(member, ActionWrite))
				}
				group := a.GroupMiddleware("g", http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
					if safeMethod(r.Method) {
						r = r.Clone(WithReadAuthorized(r.Context(), member, "g"))
					}
					a.WritableMiddleware(member, ok).ServeHTTP(rw, r)
				}))
				if got := status(group, http.MethodGet); got != code(tt.groupRead) {
					t.Errorf("GET %s through g: %d, want %d", member, got, code(tt.groupRead))
				}
				changes := has(member, ActionWrite) || has(member, ActionDelete)
				if got := status(group, http.MethodPut); got != code(changes) {
					t.Errorf("PUT %s through g: %d, want %d", member, got, code(changes))
				}
			}
		})
	}
}

// TestGrantsReplicate checks that replicate is per repository too, and
// still refused to a token with path patterns.
func TestGrantsReplicate(t *testing.T) {
	a := &Authenticator{}
	grants := []grant{
		{repositories: []string{"a"}, scopes: []string{config.ScopeReplicate}},
		{repositories: []string{"b"}, scopes: []string{config.ScopeRead, config.ScopeWrite}},
	}
	for _, tt := range []struct {
		repo   string
		paths  []string
		action Action
		want   bool
	}{
		{"a", nil, ActionReplicate, true},
		{"a", nil, ActionRead, false},
		{"b", nil, ActionReplicate, false},
		{"b", nil, ActionRead, true},
		{"a", []string{"**"}, ActionReplicate, false},
	} {
		id := Identity{e: newGrantsEntry("tok", grants, tt.paths)}
		if err := a.Authorize(id, tt.repo, tt.action, ""); (err == nil) != tt.want {
			t.Errorf("%s %s with paths %v: %v, want allowed %t", tt.action, tt.repo, tt.paths, err, tt.want)
		}
	}
}

// TestAuthorizeAllocs: the checks of an allowed request are map lookups
// and allocate nothing.
func TestAuthorizeAllocs(t *testing.T) {
	a := &Authenticator{}
	id := Identity{e: newGrantsEntry("tok", []grant{
		{repositories: []string{"a"}, scopes: []string{config.ScopeWrite}},
		{repositories: []string{"b"}, scopes: []string{config.ScopeRead}},
	}, nil)}
	if n := testing.AllocsPerRun(100, func() {
		if a.Authorize(id, "b", ActionRead, "x") != nil || a.Authorize(id, "a", ActionWrite, "x") != nil ||
			a.mayWrite(id, "a", http.MethodPut) != nil {
			t.Error("refused")
		}
	}); n != 0 {
		t.Errorf("%v allocations, want 0", n)
	}
}
