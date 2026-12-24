package api_test

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// newRolesEnv is newEnv with auth.repository_roles on and the repositories
// pypi and pub beside npm.
func newRolesEnv(t *testing.T) *env {
	t.Helper()
	return newEnvEdit(t, true, func(c string) string {
		return strings.Replace(c, "\nauth:\n", "\nauth:\n  repository_roles: {enabled: true}\n", 1) +
			`  - {name: pypi, format: pypi, type: proxy, upstream: {url: "https://pypi.org"}}
  - {name: pub, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"}}
`
	})
}

type caller struct {
	cookie *http.Cookie
	hdr    map[string]string
	id     int64
}

// member adds a user with role and bindings ("repo role" each) and signs
// them in.
func (e *env) member(t *testing.T, name, role string, bound ...string) caller {
	t.Helper()
	u := e.addUser(t, name, role)
	for _, b := range bound {
		repo, rr, _ := strings.Cut(b, " ")
		if _, err := e.store.CreateRoleBinding(t.Context(), meta.RoleBinding{Subject: meta.UserSubject(u.ID), Source: meta.RepositoryInFile,
			Repository: repo, Role: meta.RepositoryRole(rr), CreatedAt: time.Now(), CreatedBy: "ada"}); err != nil {
			t.Fatal(err)
		}
	}
	sc, csrf := e.userSession(t, u)
	return caller{cookie: sc, hdr: e.writeHeaders(csrf), id: u.ID}
}

func (e *env) as(t *testing.T, c caller, method, path string, body any) *reply {
	t.Helper()
	return e.do(t, method, path, c.hdr, body, c.cookie)
}

func (e *env) tokenNames(t *testing.T, r *reply) string {
	t.Helper()
	expect(t, "list", r, http.StatusOK, "")
	var list struct{ Tokens []tokenResp }
	if err := decode(t, r, &list); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, tok := range list.Tokens {
		out = append(out, tok.Name)
	}
	return strings.Join(out, " ")
}

// TestOwnTokens: with auth.repository_roles on, anyone signed in with a
// role or a binding mints, lists, reads and revokes their own tokens; to
// anyone but an admin another's does not exist.
func TestOwnTokens(t *testing.T) {
	e := newRolesEnv(t)
	ada := e.member(t, "ada", meta.UserRoleAdmin)
	vic := e.member(t, "vic", meta.UserRoleViewer)
	bob := e.member(t, "bob", meta.UserRoleNone, "npm publisher")
	expect(t, "service token", e.do(t, http.MethodPost, "/api/v1/tokens", admin(), map[string]any{"name": "svc", "repositories": []string{"*"}}), http.StatusCreated, "")
	mint := func(c caller, name string, scopes ...string) *reply {
		return e.as(t, c, http.MethodPost, "/api/v1/tokens", map[string]any{"name": name, "repositories": []string{"npm"}, "scopes": scopes})
	}
	expect(t, "ada's", mint(ada, "ada-ci", "read", "delete"), http.StatusCreated, "")
	expect(t, "vic's", mint(vic, "vic-ci", "read"), http.StatusCreated, "")
	r := mint(bob, "bob-ci", "read", "write")
	expect(t, "bob's", r, http.StatusCreated, "")
	var bobs ownedToken
	if err := decode(t, r, &bobs); err != nil || bobs.OwnerUserID != bob.id || bobs.CreatedBy != "local:bob" {
		t.Errorf("bob's token = %+v, %v", bobs, err)
	}
	expect(t, "over vic's role", mint(vic, "vic-w", "write"), http.StatusBadRequest, "scopes[0]")
	expect(t, "over bob's role", mint(bob, "bob-d", "delete"), http.StatusBadRequest, "scopes[0]")
	expect(t, "a taken name", mint(bob, "ada-ci", "read"), http.StatusConflict, "name")
	expect(t, "without CSRF", e.do(t, http.MethodPost, "/api/v1/tokens", map[string]string{"Origin": e.url}, map[string]any{"name": "x", "repositories": []string{"npm"}}, bob.cookie), http.StatusForbidden, "")

	for who, want := range map[string]struct {
		c    caller
		list string
	}{"ada": {ada, "ada-ci bob-ci svc vic-ci"}, "vic": {vic, "vic-ci"}, "bob": {bob, "bob-ci"}} {
		if got := e.tokenNames(t, e.as(t, want.c, http.MethodGet, "/api/v1/tokens", nil)); got != want.list {
			t.Errorf("%s lists %q, want %q", who, got, want.list)
		}
		for _, name := range []string{"ada-ci", "bob-ci", "svc", "vic-ci"} {
			code := http.StatusNotFound
			if slices.Contains(strings.Fields(want.list), name) {
				code = http.StatusOK
			}
			expect(t, who+" gets "+name, e.as(t, want.c, http.MethodGet, "/api/v1/tokens/"+name, nil), code, "")
			if code == http.StatusNotFound {
				got := e.as(t, want.c, http.MethodDelete, "/api/v1/tokens/"+name, nil)
				expect(t, who+" revokes "+name, got, http.StatusNotFound, "")
				if missing := e.as(t, want.c, http.MethodDelete, "/api/v1/tokens/no-such", nil); body(got) != body(missing) {
					t.Errorf("%s: another's token answers %s, a missing one %s", who, body(got), body(missing))
				}
			}
		}
	}
	// Refused above, so all of them still work; each owner ends their own,
	// and an admin anyone's.
	if n := strings.Count(body(e.do(t, http.MethodGet, "/api/v1/tokens", admin(), nil)), `"active":true`); n != 4 {
		t.Errorf("%d tokens active, want 4", n)
	}
	expect(t, "bob revokes his", e.as(t, bob, http.MethodDelete, "/api/v1/tokens/bob-ci", nil), http.StatusOK, "")
	expect(t, "ada revokes vic's", e.as(t, ada, http.MethodDelete, "/api/v1/tokens/vic-ci", nil), http.StatusOK, "")
}

// TestOwnTokensNotByToken: a bearer token gains no self-service: a personal
// one neither mints nor revokes for its owner, and with the viewer scope
// reads only its owner's tokens. A viewer token nobody owns reads all, as
// `terraform plan` needs.
func TestOwnTokensNotByToken(t *testing.T) {
	e := newRolesEnv(t)
	vic := e.member(t, "vic", meta.UserRoleViewer, "npm maintainer")
	bob := e.member(t, "bob", meta.UserRoleNone, "npm maintainer")
	secret := func(c caller, name string, repos []string, scopes ...string) map[string]string {
		r := e.as(t, c, http.MethodPost, "/api/v1/tokens", map[string]any{"name": name, "repositories": repos, "scopes": scopes})
		expect(t, name, r, http.StatusCreated, "")
		var tok ownedToken
		if err := decode(t, r, &tok); err != nil {
			t.Fatal(err)
		}
		return bearer(tok.Token)
	}
	view, bobs := secret(vic, "vic-view", []string{"*"}, "read", "viewer"), secret(bob, "bob-ci", []string{"npm"}, "read", "write", "delete")
	body := map[string]any{"name": "more", "repositories": []string{"npm"}}
	for who, h := range map[string]map[string]string{"vic's viewer token": view, "bob's token": bobs, "a service viewer token": viewerToken()} {
		expect(t, who+" mints", e.do(t, http.MethodPost, "/api/v1/tokens", h, body), http.StatusForbidden, "")
		for _, name := range []string{"vic-view", "bob-ci"} {
			expect(t, who+" revokes "+name, e.do(t, http.MethodDelete, "/api/v1/tokens/"+name, h, nil), http.StatusForbidden, "")
		}
	}
	expect(t, "bob's token lists", e.do(t, http.MethodGet, "/api/v1/tokens", bobs, nil), http.StatusForbidden, "")
	if got := e.tokenNames(t, e.do(t, http.MethodGet, "/api/v1/tokens", view, nil)); got != "vic-view" {
		t.Errorf("vic's viewer token lists %q, want its owner's", got)
	}
	expect(t, "vic's viewer token gets bob's", e.do(t, http.MethodGet, "/api/v1/tokens/bob-ci", view, nil), http.StatusNotFound, "")
	if got := e.tokenNames(t, e.do(t, http.MethodGet, "/api/v1/tokens", viewerToken(), nil)); got != "bob-ci vic-view" {
		t.Errorf("a service viewer token lists %q, want all", got)
	}
	// A session from before users existed owns nothing, service tokens
	// included.
	expect(t, "service token", e.do(t, http.MethodPost, "/api/v1/tokens", admin(), map[string]any{"name": "svc", "repositories": []string{"*"}}), http.StatusCreated, "")
	s := session.Identity{Principal: "ghost", Role: "viewer", Via: session.ViaSession}
	if ts, err := e.srv.API().ListTokens(t.Context(), s); err != nil || len(ts) != 0 {
		t.Errorf("a viewer session without a user lists %+v, %v", ts, err)
	}
	if err := e.srv.API().AuthorizeTokens(s); err == nil {
		t.Error("a viewer session without a user mints")
	}
}

// TestTokenGrantsAPI: grants in the request and the answer, and what a
// client that knows neither sees.
func TestTokenGrantsAPI(t *testing.T) {
	e := newRolesEnv(t)
	type grant struct {
		Repositories []string `json:"repositories"`
		Scopes       []string `json:"scopes"`
	}
	read := func(r *reply) (tokenResp, []grant) {
		t.Helper()
		expect(t, "create", r, http.StatusCreated, "")
		var tok struct {
			tokenResp
			Grants []grant `json:"grants"`
		}
		if err := json.Unmarshal([]byte(body(r)), &tok); err != nil {
			t.Fatal(err)
		}
		return tok.tokenResp, tok.Grants
	}
	bob := e.member(t, "bob", meta.UserRoleNone, "npm publisher", "pypi reader")

	tok, grants := read(e.as(t, bob, http.MethodPost, "/api/v1/tokens",
		`{"name": "two", "grants": [{"repositories": ["npm"], "scopes": ["read", "write"]}, {"repositories": ["pypi", "npm"]}]}`))
	if want := []grant{{[]string{"npm"}, []string{"read", "write"}}, {[]string{"pypi", "npm"}, []string{"read"}}}; !reflect.DeepEqual(grants, want) ||
		!slices.Equal(tok.Repositories, []string{"npm", "pypi"}) || !slices.Equal(tok.Scopes, []string{"read", "write"}) {
		t.Errorf("two grants = %+v %+v", tok, grants)
	}
	tok, grants = read(e.as(t, bob, http.MethodPost, "/api/v1/tokens", `{"name": "one", "repositories": ["npm"]}`))
	if len(grants) != 1 || !slices.Equal(tok.Repositories, []string{"npm"}) || !slices.Equal(tok.Scopes, []string{"read"}) {
		t.Errorf("one grant = %+v %+v", tok, grants)
	}
	tok, grants = read(e.do(t, http.MethodPost, "/api/v1/tokens", admin(), `{"name": "all", "grants": [{"repositories": ["npm"], "scopes": ["write"]}, {"repositories": ["*"]}]}`))
	if len(grants) != 2 || !slices.Equal(tok.Repositories, []string{"*"}) || !slices.Equal(tok.Scopes, []string{"write", "read"}) {
		t.Errorf("a service token with grants = %+v %+v", tok, grants)
	}
	// What the Terraform provider sends gets the answer it always got.
	r := e.do(t, http.MethodPost, "/api/v1/tokens", admin(), `{"name": "plain", "repositories": ["npm"], "scopes": ["read"]}`)
	if _, grants = read(r); grants != nil || strings.Contains(body(r), "grants") {
		t.Errorf("an admin's token has grants: %s", body(r))
	}
	for what, tc := range map[string]struct{ body, field string }{
		"both":            {`{"name": "x", "repositories": ["npm"], "grants": [{"repositories": ["npm"]}]}`, "grants"},
		"scopes and":      {`{"name": "x", "scopes": ["read"], "grants": [{"repositories": ["npm"]}]}`, "grants"},
		"empty":           {`{"name": "x", "grants": []}`, "grants"},
		"no repositories": {`{"name": "x", "grants": [{"scopes": ["read"]}]}`, "grants[0].repositories"},
		"no scopes":       {`{"name": "x", "grants": [{"repositories": ["npm"], "scopes": []}]}`, "grants[0].scopes"},
		"unknown field":   {`{"name": "x", "grants": [{"repositories": ["npm"], "paths": ["a"]}]}`, "paths"},
		"over the role":   {`{"name": "x", "grants": [{"repositories": ["npm"]}, {"repositories": ["pypi"], "scopes": ["write"]}]}`, "grants[1].scopes[0]"},
		"hidden":          {`{"name": "x", "grants": [{"repositories": ["pub"]}]}`, "grants[0].repositories[0]"},
	} {
		expect(t, what, e.as(t, bob, http.MethodPost, "/api/v1/tokens", tc.body), http.StatusBadRequest, tc.field)
	}
	// With the key off the field is refused, and a viewer sees every token
	// and mints none, as before (TestTokenViewer).
	off := newEnv(t, true)
	expect(t, "key off", off.do(t, http.MethodPost, "/api/v1/tokens", admin(), `{"name": "x", "grants": [{"repositories": ["npm"]}]}`), http.StatusBadRequest, "grants")
}
