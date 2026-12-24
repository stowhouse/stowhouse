package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestDownloadLinks: a link opens one file of one repository, for reading,
// for a few minutes, as whom it was given to, and nothing else.
func TestDownloadLinks(t *testing.T) {
	now := time.Now()
	build := func(anonymous bool, key string) *Authenticator {
		cfg := testConfig(t, anonymous, "")
		if key != "" {
			cfg.Auth.DownloadLinks.KeyFile = exchangeKey(t, key)
		}
		a, err := New(Options{Config: cfg, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := build(false, testExchangeKey)
	var query string
	mint := func(a *Authenticator, repo, authz string) {
		query = ""
		do(t, a.Middleware(repo, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			query = a.LinkQuery(r, repo, "dir/a file.zip")
		})), "", authz)
	}
	get := func(a *Authenticator, method, repo, path, q, authz string) (int, string) {
		req := httptest.NewRequestWithContext(t.Context(), method, "/repository/"+repo+"/"+path+q, nil)
		if authz != "" {
			req.Header.Set("Authorization", authz)
		}
		rec := httptest.NewRecorder()
		a.WritableMiddleware(repo, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, action := range []Action{ActionWrite, ActionDelete, ActionReplicate, ActionAdmin} {
				if a.AuthorizeRequest(r, repo, action, "x") == nil {
					t.Errorf("a link allows %s", action)
				}
			}
			if a.Authorize(IdentityFrom(r.Context()), "pypi", ActionRead, "") == nil && repo != "pypi" && authz == "" && a.Required("pypi") {
				t.Error("a link opens another repository")
			}
			principalEcho(w, r)
		})).ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	mint(a, "npm", "Bearer "+tokNPM)
	if !strings.HasPrefix(query, "?"+linkParam+"=") {
		t.Fatalf("no link: %q", query)
	}
	const file = "dir/a%20file.zip"
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		if code, who := get(a, m, "npm", file, query, ""); code != 200 || who != "npm-only" {
			t.Errorf("%s with the link: %d %q", m, code, who)
		}
	}
	last := query[len(query)-1:]
	flipped := query[:len(query)-1] + map[bool]string{true: "B", false: "A"}[last == "A"]
	for name, c := range map[string]struct{ method, repo, path, q string }{
		"write":            {http.MethodPut, "npm", file, query},
		"delete":           {http.MethodDelete, "npm", file, query},
		"another file":     {http.MethodGet, "npm", "dir/b.zip", query},
		"the directory":    {http.MethodGet, "npm", "dir/", query},
		"other repository": {http.MethodGet, "pypi", file, query},
		"no link":          {http.MethodGet, "npm", file, ""},
		"no signature":     {http.MethodGet, "npm", file, strings.SplitN(query, ".", 2)[0]},
		"changed":          {http.MethodGet, "npm", file, flipped},
		"twice":            {http.MethodGet, "npm", file, query + "&" + query[1:]},
	} {
		if code, _ := get(a, c.method, c.repo, c.path, c.q, ""); code != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, code)
		}
	}
	// Credentials count before a link, also wrong ones.
	if code, who := get(a, http.MethodGet, "npm", file, query, "Bearer "+tokAll); code != 200 || who != "all" {
		t.Errorf("with a token: %d %q", code, who)
	}
	if code, _ := get(a, http.MethodGet, "npm", file, query, "Bearer stw_unknown"); code != http.StatusUnauthorized {
		t.Errorf("with a wrong token: %d", code)
	}
	if code, _ := get(build(false, strings.Repeat("k", 40)), http.MethodGet, "npm", file, query, ""); code != http.StatusUnauthorized {
		t.Errorf("signed with another key: %d", code)
	}
	if code, _ := get(build(false, ""), http.MethodGet, "npm", file, query, ""); code != http.StatusUnauthorized {
		t.Errorf("without a key: %d", code)
	}
	now = now.Add(linkTTL)
	if code, _ := get(a, http.MethodGet, "npm", file, query, ""); code != http.StatusUnauthorized {
		t.Errorf("expired: %d", code)
	}

	// None is given where it is not needed or cannot be signed.
	open := build(true, testExchangeKey)
	mint(open, "npm", "")
	if query != "" {
		t.Errorf("a link for an open repository: %q", query)
	}
	mint(build(false, ""), "npm", "Bearer "+tokAll)
	if query != "" {
		t.Errorf("a link without a key: %q", query)
	}
	// A member asked by a group links to the group.
	req := httptest.NewRequestWithContext(WithReadAuthorized(t.Context(), "npm", "pypi"), http.MethodGet, "/repository/npm/x", nil)
	req.Header.Set("Authorization", "Bearer "+tokAll)
	id, err := a.Authenticate(req)
	if err != nil {
		t.Fatal(err)
	}
	q := a.LinkQuery(req.WithContext(WithIdentity(req.Context(), id)), "npm", "x")
	if code, who := get(a, http.MethodGet, "pypi", "x", q, ""); code != 200 || who != "all" {
		t.Errorf("a group's link: %d %q", code, who)
	}
	if code, _ := get(a, http.MethodGet, "npm", "x", q, ""); code != http.StatusUnauthorized {
		t.Errorf("a group's link at its member: %d", code)
	}
	cfg := testConfig(t, false, "")
	cfg.Auth.DownloadLinks.KeyFile = exchangeKey(t, "short")
	if _, err := New(Options{Config: cfg}); err == nil || !strings.Contains(err.Error(), "download links key file") || strings.Contains(err.Error(), "short") {
		t.Errorf("a short key: %v", err)
	}
}
