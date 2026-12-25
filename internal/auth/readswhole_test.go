package auth

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestReadsWhole: only who may read every path of a repository reads it
// whole, and whoever does is allowed each path by Authorize.
func TestReadsWhole(t *testing.T) {
	scoped := func(repos, paths, exclude []string, actions ...string) meta.Grant {
		return meta.Grant{Repositories: repos, Paths: paths, ExcludePaths: exclude, Actions: meta.NewRoleActions(actions...)}
	}
	person := func(role string, grants ...meta.Grant) Identity {
		return Identity{e: newRightsEntry("alice", NewOwnerAccess(role, meta.Access{Grants: grants}).r, nil)}
	}
	run := Identity{e: newEntry("run", []string{"npm"}, []string{config.ScopeRead}, nil)}
	run.e.ceiling = []string{"team/**"}
	for _, tc := range []struct {
		name string
		id   Identity
		repo string
		want bool
	}{
		{"anonymous", Identity{}, "npm", false},
		{"a token that reads it", Identity{e: newEntry("t", []string{"npm"}, []string{config.ScopeRead}, nil)}, "npm", true},
		{"another repository", Identity{e: newEntry("t", []string{"npm"}, []string{config.ScopeRead}, nil)}, "pypi", false},
		{"every repository", Identity{e: newEntry("t", []string{"*"}, []string{config.ScopeRead}, nil)}, "pypi", true},
		{"write without read", Identity{e: newEntry("t", []string{"npm"}, []string{config.ScopeWrite}, nil)}, "npm", false},
		{"limited to paths", Identity{e: newEntry("t", []string{"npm"}, []string{config.ScopeRead}, []string{"team/**"})}, "npm", false},
		{"limited to paths that match everything", Identity{e: newEntry("t", []string{"npm"}, []string{config.ScopeRead}, []string{"**"})}, "npm", false},
		{"an agent run under a token limited to paths", run, "npm", false},
		{"admin", Identity{e: newEntry("t", []string{"*"}, []string{config.ScopeAdmin}, nil)}, "npm", true},
		{"admin limited to paths, which do not limit an admin", Identity{e: newEntry("t", []string{"*"}, []string{config.ScopeAdmin}, []string{"x"})}, "npm", true},
		{"a viewer", person(meta.UserRoleViewer), "npm", true},
		{"a person with nothing", person(meta.UserRoleNone), "npm", false},
		{"a grant on the repository", person(meta.UserRoleNone, wholeGrant([]string{"npm"}, "read")), "npm", true},
		{"a grant on a pattern of names", person(meta.UserRoleNone, wholeGrant([]string{"np*"}, "read")), "npm", true},
		{"a pattern that does not match", person(meta.UserRoleNone, wholeGrant([]string{"np*"}, "read")), "pypi", false},
		{"a grant limited to paths", person(meta.UserRoleNone, scoped([]string{"npm"}, []string{"@acme/*"}, nil, "read")), "npm", false},
		{"a grant with an exclusion", person(meta.UserRoleNone, scoped([]string{"npm"}, nil, []string{"@acme/secret"}, "read")), "npm", false},
		{"a grant without read", person(meta.UserRoleNone, wholeGrant([]string{"npm"}, "write", "delete")), "npm", false},
		{"limited to paths, and whole by another grant", person(meta.UserRoleNone, scoped([]string{"npm"}, []string{"@acme/*"}, nil, "read"), wholeGrant([]string{"n*"}, "read")), "npm", true},
	} {
		a := &Authenticator{}
		a.SetAnonymousRead(nil)
		if got := a.ReadsWhole(tc.id, tc.repo); got != tc.want {
			t.Errorf("%s: ReadsWhole = %v, want %v", tc.name, got, tc.want)
		}
		if tc.want {
			for _, path := range []string{"", "pkg", "@acme/secret", "team/a/b", "x"} {
				if err := a.Authorize(tc.id, tc.repo, ActionRead, path); err != nil {
					t.Errorf("%s: reads whole, and Authorize refuses %q: %v", tc.name, path, err)
				}
			}
		}
		a.SetAnonymousRead(map[string]bool{tc.repo: true})
		if !a.ReadsWhole(tc.id, tc.repo) {
			t.Errorf("%s: a repository anyone reads is not read whole", tc.name)
		}
	}
	if !(*Authenticator)(nil).ReadsWhole(Identity{}, "npm") {
		t.Error("without authentication everything is read")
	}
}
