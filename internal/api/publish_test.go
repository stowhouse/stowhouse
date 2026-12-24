package api

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Who may use the upload form (ActionPublish) is who could publish with a
// token of their own: the two rules live apart and must agree.
func TestPublishAgreesWithTokens(t *testing.T) {
	for _, role := range []oidc.Role{oidc.RoleAdmin, oidc.RoleViewer, oidc.RoleNone, "owner", ""} {
		for _, bound := range []meta.RepositoryRole{"", meta.RepositoryReader, meta.RepositoryPublisher, meta.RepositoryMaintainer} {
			roles := map[string]meta.RepositoryRole{}
			if bound != "" {
				roles["mine"] = bound
			}
			id := session.Identity{Principal: "alice", Role: role, RepositoryRoles: roles, Via: session.ViaSession}
			rights := auth.NewOwnerRights(string(role), roles)
			for _, repo := range []string{"mine", "other"} {
				form, token := AuthorizeRepository(id, ActionPublish, repo) == nil, rights.Holds(repo, config.ScopeWrite)
				if form != token {
					t.Errorf("role %q with %q, %s: the form %t, a token %t", role, bound, repo, form, token)
				}
			}
		}
	}
}
