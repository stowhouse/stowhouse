package auth

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// anonymousConfig is scopedConfig plus group "all" of npm and pypi, with
// the anonymous_read of each repository set from own (absent: unset).
func anonymousConfig(t *testing.T, global bool, own map[string]bool) *config.Config {
	t.Helper()
	c := scopedConfig(t, global)
	c.Repositories = append(c.Repositories, config.Repository{Name: "all", Format: config.FormatNPM, Type: config.TypeGroup,
		Group: &config.Group{Members: []string{"npm", "pypi"}}})
	for i := range c.Repositories {
		if v, ok := own[c.Repositories[i].Name]; ok {
			c.Repositories[i].AnonymousRead = &v
		}
	}
	return c
}

// TestAnonymousReadPerRepository checks the override against the global
// switch for a repository and its group, for no credentials and for a
// token without a grant, and that it grants reads only.
func TestAnonymousReadPerRepository(t *testing.T) {
	for _, tc := range []struct {
		global           bool
		own              map[string]bool
		npm, pypi, group bool
	}{
		{false, nil, false, false, false},
		{true, nil, true, true, true},
		{false, map[string]bool{"npm": true}, true, false, false},
		{true, map[string]bool{"npm": false}, false, true, false},
		{true, map[string]bool{"all": false}, true, true, false},
		{false, map[string]bool{"all": true}, false, false, false},
		{false, map[string]bool{"all": true, "npm": true}, true, false, false},
		{false, map[string]bool{"all": true, "npm": true, "pypi": true}, true, true, true},
		{false, map[string]bool{"npm": true, "pypi": true}, true, true, false},
	} {
		a, err := New(Options{Config: anonymousConfig(t, tc.global, tc.own)})
		if err != nil {
			t.Fatal(err)
		}
		// The write-only token has read nowhere, so it reads what anyone may.
		writer := identity(t, a, "stw_scoped_write")
		for repo, open := range map[string]bool{"npm": tc.npm, "pypi": tc.pypi, "all": tc.group, "unknown": false} {
			name := fmt.Sprintf("global %t own %v repo %s", tc.global, tc.own, repo)
			if got := a.Required(repo); got == open {
				t.Errorf("%s: Required = %t", name, got)
			}
			if err := a.Authorize(Identity{}, repo, ActionRead, "x"); (err == nil) != open || err != nil && !errors.Is(err, ErrUnauthenticated) {
				t.Errorf("%s: anonymous read = %v, want allowed %t", name, err, open)
			}
			if err := a.Authorize(writer, repo, ActionRead, "x"); (err == nil) != open || err != nil && !errors.Is(err, ErrForbidden) {
				t.Errorf("%s: read with no read grant = %v, want allowed %t", name, err, open)
			}
			for _, action := range []Action{ActionWrite, ActionDelete, ActionAdmin, ActionReplicate} {
				for _, path := range []string{"", "x"} {
					if err := a.Authorize(Identity{}, repo, action, path); !errors.Is(err, ErrUnauthenticated) {
						t.Errorf("%s: anonymous %s %q = %v, want ErrUnauthenticated", name, action, path, err)
					}
				}
			}

			ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
			want := http.StatusUnauthorized
			if open {
				want = http.StatusOK
			}
			for kind, h := range map[string]http.Handler{
				"proxy": a.Middleware(repo, ok), "hosted": a.WritableMiddleware(repo, ok), "group": a.GroupMiddleware(repo, ok),
			} {
				if rec := send(t, h, http.MethodGet, ""); rec.Code != want {
					t.Errorf("%s: anonymous GET of a %s = %d, want %d", name, kind, rec.Code, want)
				}
				if rec := send(t, h, http.MethodGet, "Bearer stw_wrong"); rec.Code != http.StatusUnauthorized {
					t.Errorf("%s: wrong token on a %s = %d, want 401", name, kind, rec.Code)
				}
				if kind == "proxy" {
					continue
				}
				if rec := send(t, h, http.MethodPut, ""); rec.Code != http.StatusUnauthorized {
					t.Errorf("%s: anonymous PUT to a %s = %d, want 401", name, kind, rec.Code)
				}
			}
			if rec := send(t, a.RequireAll(ok), http.MethodGet, ""); rec.Code != http.StatusUnauthorized {
				t.Errorf("%s: anonymous metrics = %d, want 401", name, rec.Code)
			}
		}
	}
}

// TestAnonymousReadOfClosedMember: a read marked as a group's is refused
// by a closed member when nothing but the group's openness allows it, which
// the effective setting of the group prevents already, and is allowed to a
// token with a grant on the group. A replaced set applies at once.
func TestAnonymousReadOfClosedMember(t *testing.T) {
	a, err := New(Options{Config: anonymousConfig(t, false, nil)})
	if err != nil {
		t.Fatal(err)
	}
	read := func(id Identity) error {
		ctx := withIdentity(WithReadAuthorized(t.Context(), "pypi", "npm"), id)
		return a.AuthorizeRequest(httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil), "pypi", ActionRead, "x")
	}
	reader, writer := identity(t, a, "stw_scoped_read"), identity(t, a, "stw_scoped_write")
	a.SetAnonymousRead(map[string]bool{"npm": true})
	if err := read(Identity{}); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("anonymous read of a closed member = %v", err)
	}
	if err := read(writer); !errors.Is(err, ErrForbidden) {
		t.Errorf("ungranted token's read of a closed member = %v", err)
	}
	if err := read(reader); err != nil {
		t.Errorf("read granted on the group = %v", err)
	}
	a.SetAnonymousRead(map[string]bool{"npm": true, "pypi": true})
	if err := read(Identity{}); err != nil {
		t.Errorf("anonymous read of an open member = %v", err)
	}
}

// TestReadableRepositoriesAnonymous: a listing keeps what the token reads and
// what anyone reads, and nothing else, as Authorize decides.
func TestReadableRepositoriesAnonymous(t *testing.T) {
	a, err := New(Options{Config: anonymousConfig(t, false, nil)})
	if err != nil {
		t.Fatal(err)
	}
	for _, open := range []map[string]bool{{}, {"pypi": true}, {"npm": true, "pypi": false}, {"npm": true, "pypi": true, "all": true}} {
		a.SetAnonymousRead(open)
		for name, id := range map[string]Identity{"nobody": {}, "reader": identity(t, a, "stw_scoped_read"), "writer": identity(t, a, "stw_scoped_write")} {
			got := a.ReadableRepositories(id)
			if name != "reader" && got == nil {
				t.Errorf("open %v: %s may read any repository", open, name)
			}
			for _, repo := range []string{"npm", "pypi", "all", "unknown"} {
				want := a.Authorize(id, repo, ActionRead, "") == nil
				if listed := got == nil || slices.Contains(got, repo); listed != want {
					t.Errorf("open %v: %s lists %s = %t, Authorize allows %t", open, name, repo, listed, want)
				}
			}
		}
	}
}
