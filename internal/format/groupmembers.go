package format

import (
	"context"
	"slices"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// HostedFirst sorts a group's members as a merge asks them and returns
// them: every one that is not a proxy first, each kind in the configured
// order. One that is not served now counts as hosted, its type being
// unknown.
func HostedFirst(members []Member) []Member {
	rank := func(m Member) int {
		if m.Type == config.TypeProxy {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(members, func(a, b Member) int { return rank(a) - rank(b) })
	return members
}

// HostedClaims returns the names the members that are not proxies have
// claimed (meta.HostedClaim): the internal names a group does not ask its
// proxies about. It is empty without a store or without such a member. The
// error is the store's, for the caller to wrap.
func HostedClaims(ctx context.Context, store meta.Hosted, members []Member) (map[string]bool, error) {
	out := map[string]bool{}
	var repos []string
	for _, m := range members {
		if m.Type != config.TypeProxy {
			repos = append(repos, m.Name)
		}
	}
	if store == nil || len(repos) == 0 {
		return out, nil
	}
	claims, err := store.ListHostedClaimsIn(ctx, repos)
	if err != nil {
		return nil, err
	}
	for _, c := range claims {
		out[c.Name] = true
	}
	return out, nil
}
