package api

import (
	"errors"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
)

// repositoryActionOrder are the actions a role on a repository can allow,
// in the order of the tables below: read, publish, annotate, promote,
// delete, audit.
var repositoryActionOrder = []Action{ActionRead, ActionPublish, ActionAnnotate, ActionPromote, ActionDeleteContent, ActionAudit}

// decided is what AuthorizeRepository says of each action in
// repositoryActionOrder: its letter if allowed, "-" if forbidden, "?" if
// the repository answers as a missing one.
func decided(t *testing.T, id session.Identity, repo string) string {
	t.Helper()
	var b strings.Builder
	for i, a := range repositoryActionOrder {
		switch err := AuthorizeRepository(id, a, repo); {
		case err == nil:
			b.WriteByte("rwapdu"[i])
		case errors.Is(err, admin.ErrNotFound):
			b.WriteByte('?')
		case errors.Is(err, ErrForbidden):
			b.WriteByte('-')
		default:
			t.Errorf("%s on %q: %v", a, repo, err)
		}
	}
	return b.String()
}

// TestAuthorizeRepositoryBuiltInParity: a built-in role held as a grant of
// its actions (as through a group or a pattern of names) decides every
// action as the role bound directly does, and the roles decide as ADR 0063
// said: reader reads; publisher also publishes, annotates and promotes;
// maintainer also deletes and reads the audit log.
func TestAuthorizeRepositoryBuiltInParity(t *testing.T) {
	before := map[meta.RepositoryRole]string{meta.RepositoryReader: "r-----", meta.RepositoryPublisher: "rwap--", meta.RepositoryMaintainer: "rwapdu"}
	for _, global := range []oidc.Role{oidc.RoleNone, oidc.RoleViewer, oidc.RoleAdmin, oidc.Role("owner")} {
		for _, role := range meta.BuiltInRoles() {
			direct := session.Identity{Principal: "bob", Role: global, Via: session.ViaSession, UserID: 1,
				RepositoryRoles: map[string]meta.RepositoryRole{"mine": role}}
			granted := session.Identity{Principal: "bob", Role: global, Via: session.ViaSession, UserID: 1,
				RepositoryRoles: map[string]meta.RepositoryRole{}, GrantedActions: map[string]meta.RoleActions{"mine": role.Actions()}}
			for _, repo := range []string{"mine", "other", ""} {
				want := decided(t, direct, repo)
				if global == oidc.RoleNone && repo == "mine" && want != before[role] {
					t.Errorf("%s bound directly = %s, want %s as before ADR 0139", role, want, before[role])
				}
				if got := decided(t, granted, repo); got != want {
					t.Errorf("global %s, %s as a grant on %q = %s, want %s", global, role, repo, got, want)
				}
			}
		}
	}
}

// TestAuthorizeRepositoryCustomRoles is the table of custom roles: each
// action is allowed by the role action that stands for it and by no other,
// only on the repository granted, and no grant allows anything that is
// about the registry as a whole.
func TestAuthorizeRepositoryCustomRoles(t *testing.T) {
	for _, tt := range []struct {
		name    string
		global  oidc.Role
		actions []string
		repo    string
		want    string
	}{
		{"no grant", oidc.RoleNone, nil, "mine", "??????"},
		{"read", oidc.RoleNone, []string{"read"}, "mine", "r-----"},
		{"read, elsewhere", oidc.RoleNone, []string{"read"}, "other", "??????"},
		{"annotate only", oidc.RoleNone, []string{"read", "annotate"}, "mine", "r-a---"},
		{"promote only", oidc.RoleNone, []string{"read", "promote"}, "mine", "r--p--"},
		{"delete without write", oidc.RoleNone, []string{"read", "delete"}, "mine", "r---d-"},
		{"audit only", oidc.RoleNone, []string{"read", "audit"}, "mine", "r----u"},
		{"write with what it needs", oidc.RoleNone, []string{"read", "write", "annotate", "promote"}, "mine", "rwap--"},
		{"everything", oidc.RoleNone, []string{"read", "write", "annotate", "promote", "delete", "audit"}, "mine", "rwapdu"},
		{"everything, elsewhere", oidc.RoleNone, []string{"read", "write", "annotate", "promote", "delete", "audit"}, "other", "??????"},
		// An action without read cannot be stored; if it were, the
		// repository still answers as missing to one who may not read it.
		{"delete without read", oidc.RoleNone, []string{"delete"}, "mine", "????d?"},
		{"a viewer gains only the grant", oidc.RoleViewer, []string{"read", "delete"}, "mine", "r---du"},
		{"a viewer elsewhere", oidc.RoleViewer, []string{"read", "delete"}, "other", "r----u"},
		{"an unknown global role", oidc.Role("owner"), []string{"read", "write", "annotate", "promote", "delete", "audit"}, "mine", "------"},
	} {
		id := session.Identity{Principal: "bob", Role: tt.global, Via: session.ViaSession, UserID: 1,
			RepositoryRoles: map[string]meta.RepositoryRole{}}
		if tt.actions != nil {
			id.GrantedActions = map[string]meta.RoleActions{"mine": meta.NewRoleActions(tt.actions...)}
		}
		if got := decided(t, id, tt.repo); got != tt.want {
			t.Errorf("%s: %s, want %s", tt.name, got, tt.want)
		}
	}

	// Nothing a binding grants reaches an action on the registry as a whole.
	all := meta.NewRoleActions("read", "write", "annotate", "promote", "delete", "audit")
	id := session.Identity{Principal: "bob", Role: oidc.RoleNone, Via: session.ViaSession, UserID: 1,
		RepositoryRoles: map[string]meta.RepositoryRole{"mine": meta.RepositoryMaintainer},
		GrantedActions:  map[string]meta.RoleActions{"mine": all, "*": all}}
	for a := ActionRead; !strings.HasPrefix(a.String(), "action "); a++ {
		if err := Authorize(id, a); !errors.Is(err, ErrForbidden) {
			t.Errorf("a grant allows %s registry-wide: %v", a, err)
		}
		if _, ok := repositoryActions[a]; !ok {
			if err := AuthorizeRepository(id, a, "mine"); err == nil {
				t.Errorf("a grant allows %s, which no role on a repository holds", a)
			}
		}
	}
}

// TestAuthorizeRepositoryPathGrants: a grant limited to paths decides
// nothing here. The API and UI show a repository as a whole.
func TestAuthorizeRepositoryPathGrants(t *testing.T) {
	id := session.Identity{Principal: "bob", Role: oidc.RoleNone, Via: session.ViaSession, UserID: 1,
		RepositoryRoles: map[string]meta.RepositoryRole{},
		Grants:          []meta.Grant{{Repositories: []string{"mine"}, Paths: []string{"@acme/*"}, Actions: meta.RepositoryMaintainer.Actions()}}}
	if got := decided(t, id, "mine"); got != "??????" {
		t.Errorf("a grant limited to paths = %s, want the repository to answer as missing", got)
	}
	if got := ReadableRepositories(id); len(got) != 0 {
		t.Errorf("readable repositories = %v", got)
	}
	if !id.HasBindings() {
		t.Error("a grant limited to paths is a binding: its holder makes tokens")
	}
}
