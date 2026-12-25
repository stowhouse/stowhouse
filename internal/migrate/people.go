package migrate

import (
	"maps"
	"slices"
	"strings"
)

// Grant is what one account or group of the source may do in one
// repository, for the operator to grant again: nothing is created from it
// (ADR 0074). It holds no e-mail address and no person's name.
type Grant struct {
	Account string `json:"account"`
	// Kind is "user" or "group".
	Kind string `json:"kind"`
	// Realm is where the source authenticates the account ("default",
	// "LDAP", "SAML"), or "".
	Realm    string `json:"realm,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
	// Repository is a repository of the source, or a pattern of its;
	// "" for an account with no grant.
	Repository string `json:"repository,omitempty"`
	// Actions are the source's names of what is allowed.
	Actions []string `json:"actions,omitempty"`
	// Role is the closest built-in role on a repository here (ADR 0063):
	// reader, publisher or maintainer. "" when no single one is close.
	// Where it allows more than Actions, a custom role with those actions,
	// bound to a group of users or limited to paths, can say it exactly
	// (ADR 0139); the report still names only the built-in one, and
	// nothing is created from it.
	Role string `json:"role,omitempty"`
}

// closestRole is the least role that allows actions. A role never allows
// less than the source did, and may allow more: a source that lets an
// account deploy but not read has no counterpart.
func closestRole(actions []string) string {
	role := ""
	for _, a := range actions {
		switch strings.ToLower(a) {
		case "read", "browse", "r":
			if role == "" {
				role = "reader"
			}
		case "add", "edit", "write", "annotate", "w", "n", "managedxraymeta", "distribute":
			if role != "maintainer" {
				role = "publisher"
			}
		case "delete", "manage", "admin", "all", "*", "d", "m":
			role = "maintainer"
		}
	}
	return role
}

// eachGrant calls fn with one Grant per repository of actions, or with one
// that has no repository when there is none.
func eachGrant(g Grant, actions map[string][]string, fn func(Grant) error) error {
	if len(actions) == 0 {
		return fn(g)
	}
	for _, repo := range slices.Sorted(maps.Keys(actions)) {
		as := slices.Compact(slices.Sorted(slices.Values(actions[repo])))
		g.Repository, g.Actions, g.Role = repo, as, closestRole(as)
		if err := fn(g); err != nil {
			return err
		}
	}
	return nil
}
