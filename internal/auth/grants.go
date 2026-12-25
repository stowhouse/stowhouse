package auth

import (
	"slices"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// scopeSet is a set of token scopes.
type scopeSet uint8

const (
	scopeRead scopeSet = 1 << iota
	scopeWrite
	scopeDelete
	scopeAdmin
	scopeViewer
	scopeReplicate
	scopeSCIM
)

// newScopeSet returns the set of scopes (config.Scope*). A scope it does
// not know grants nothing.
func newScopeSet(scopes []string) scopeSet {
	var s scopeSet
	for _, sc := range scopes {
		switch sc {
		case config.ScopeRead:
			s |= scopeRead
		case config.ScopeWrite:
			s |= scopeWrite
		case config.ScopeDelete:
			s |= scopeDelete
		case config.ScopeAdmin:
			s |= scopeAdmin
		case config.ScopeViewer:
			s |= scopeViewer
		case config.ScopeReplicate:
			s |= scopeReplicate
		case config.ScopeSCIM:
			s |= scopeSCIM
		}
	}
	return s
}

// hasAny reports whether s holds at least one scope of want.
func (s scopeSet) hasAny(want scopeSet) bool { return s&want != 0 }

// grant is a set of scopes on a set of repositories, which may include
// config.WildcardRepositories. A token holds one or more (ADR 0063).
type grant struct {
	repositories, scopes []string
}

// rights are a token's grants, compiled: a scope set per repository.
// Immutable once built. The zero rights grant nothing.
//
// Nothing outside this file reads the fields: every check asks a method,
// here or on entry, so that rights narrowed before they reach an entry (a
// personal token's, to its owner's) are narrow in every check.
type rights struct {
	// all is whether some grant names "*", with whatever scopes, and
	// everywhere the scopes of those grants.
	all        bool
	everywhere scopeSet
	// named are the scopes of the grants that name a repository, on top of
	// everywhere; nil without any.
	named map[string]scopeSet
	// held are the scopes of every grant together, whatever its
	// repositories.
	held scopeSet
	// scoped are the grants on patterns of repository names or limited to
	// paths (ADR 0139), on top of the others; nil without any. Only a
	// person's rights have them, and what is narrowed to a person's.
	scoped []scopedGrant
}

// scopedGrant is scopes on the repositories and paths a meta.Grant covers.
type scopedGrant struct {
	meta.Grant
	scopes scopeSet
}

// newRights compiles grants, which add up: a repository has the scopes of
// every grant that names it or "*".
func newRights(grants []grant) rights {
	var r rights
	for _, g := range grants {
		s := newScopeSet(g.scopes)
		r.held |= s
		if slices.Contains(g.repositories, config.WildcardRepositories) {
			r.all = true
			r.everywhere |= s
		}
		for _, repo := range g.repositories {
			if repo == config.WildcardRepositories {
				continue
			}
			if r.named == nil {
				r.named = make(map[string]scopeSet, len(g.repositories))
			}
			r.named[repo] |= s
		}
	}
	return r
}

// on returns the scopes held on the whole of repo by its name: not those
// of scoped grants.
func (r *rights) on(repo string) scopeSet { return r.everywhere | r.named[repo] }

// reach returns the scopes held on repo on some path at least: on's, and
// those of the scoped grants on it. It says where a scope may be worth
// asking for; holds decides.
func (r *rights) reach(repo string) scopeSet {
	s := r.on(repo)
	for i := range r.scoped {
		if g := &r.scoped[i]; g.scopes&^s != 0 && g.OnRepository(repo) {
			s |= g.scopes
		}
	}
	return s
}

// holds reports whether a scope of need is held on path in repo. Path ""
// is a request about the repository rather than one package, which a grant
// limited to paths allows as a token's path patterns do (Authorize): the
// handler decides on each path it then lists.
func (r *rights) holds(repo string, need scopeSet, path string) bool {
	if r.on(repo).hasAny(need) {
		return true
	}
	for i := range r.scoped {
		if g := &r.scoped[i]; g.scopes.hasAny(need) && g.OnRepository(repo) && (path == "" || g.OnPath(path)) {
			return true
		}
	}
	return false
}

// readable returns the names of the repositories read is held on, sorted
// and never nil, or nil when it is held on every one. known are the
// repositories there are, among which those that scoped grants read are
// found.
func (r *rights) readable(known func(yield func(string) bool)) []string {
	if r.registryWide(scopeAdmin) || r.everywhere.hasAny(scopeRead) {
		return nil
	}
	out := []string{}
	for repo, s := range r.named {
		if s.hasAny(scopeRead) {
			out = append(out, repo)
		}
	}
	if len(r.scoped) > 0 && known != nil {
		for repo := range known {
			if !r.named[repo].hasAny(scopeRead) && r.reach(repo).hasAny(scopeRead) {
				out = append(out, repo)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// registryWide reports whether scope, admin or viewer, is held. These two
// are about the registry, not a repository, so the repositories of the
// grant do not matter (configuration accepts them with "*" only).
func (r *rights) registryWide(scope scopeSet) bool { return r.held.hasAny(scope) }

// uniform reports whether every scope held is held on every repository.
func (r *rights) uniform() bool { return r.all && r.everywhere == r.held }

// newEntry compiles a token with one grant, scopes on repos; the caller
// sets the digest.
func newEntry(name string, repos, scopes, paths []string) *entry {
	return newGrantsEntry(name, []grant{{repositories: repos, scopes: scopes}}, paths)
}

// newGrantsEntry compiles a token with any number of grants. paths limit
// all of them. The caller sets the digest.
func newGrantsEntry(name string, grants []grant, paths []string) *entry {
	return newRightsEntry(name, newRights(grants), paths)
}

// newRightsEntry is newGrantsEntry for grants compiled already.
func newRightsEntry(name string, r rights, paths []string) *entry {
	return &entry{name: name, rights: r, paths: slices.Clone(paths)}
}

// allows reports whether e's own grants allow action on path in repo, the
// token half of Authorize, which documents the rule.
func (e *entry) allows(repo string, action Action, path string) bool {
	if e.rights.registryWide(scopeAdmin) {
		return true
	}
	switch action {
	case ActionRead:
		return e.pathAllowed(action, path) && e.rights.holds(repo, scopeRead, path)
	case ActionWrite:
		return e.pathAllowed(action, path) && e.rights.holds(repo, scopeWrite, path)
	case ActionDelete:
		return e.pathAllowed(action, path) && e.rights.holds(repo, scopeDelete, path)
	case ActionReplicate:
		// Replication copies the whole repository: a token limited to
		// some paths may not, and no scoped grant gives it.
		return e.rights.on(repo).hasAny(scopeReplicate) && len(e.readPatterns()) == 0 && path == ""
	case ActionAdmin:
		// The admin scope only, above.
	}
	return false
}

// pathAllowed reports whether e's path patterns allow action on path. A
// write or delete without a path is never allowed.
func (e *entry) pathAllowed(action Action, path string) bool {
	if path == "" {
		return action == ActionRead
	}
	return matchesPath(e.paths, path) && matchesPath(e.ceiling, path)
}

// matchesPath reports whether path matches a pattern, or there is none.
func matchesPath(patterns []string, path string) bool {
	return len(patterns) == 0 || slices.ContainsFunc(patterns, func(p string) bool { return config.MatchPathPattern(p, path) })
}

// readPatterns returns patterns such that every path e may read matches one
// of them, none when that may be any path.
func (e *entry) readPatterns() []string {
	if len(e.paths) == 0 {
		return e.ceiling
	}
	return e.paths
}

// mayChange reports whether e may write or delete in repo, whatever its
// path patterns.
func (e *entry) mayChange(repo string) bool {
	return e.rights.registryWide(scopeAdmin) || e.rights.reach(repo).hasAny(scopeWrite|scopeDelete)
}

// readsAll reports whether e may read every repository there is or will
// be: read or admin on "*".
func (e *entry) readsAll() bool { return e.rights.everywhere.hasAny(scopeRead | scopeAdmin) }

// identity describes e for Identify.
func (e *entry) identity() TokenIdentity {
	held := e.rights.held
	return TokenIdentity{Name: e.name,
		Read: held.hasAny(scopeRead), Write: held.hasAny(scopeWrite), Delete: held.hasAny(scopeDelete),
		Admin: e.rights.registryWide(scopeAdmin), Viewer: e.rights.registryWide(scopeViewer),
		AllRepositories: e.rights.uniform(), Robot: e.robot, OwnerUserID: e.owner}
}

// OwnerRights are what a user may do now, which is the most a personal
// token of theirs does (ADR 0063 section 5): the scopes their global role
// gives everywhere, and the ones each role on a repository adds there. It
// is the one rule for minting a token (internal/admin), for using it (here)
// and for what a form offers (internal/ui). The zero value holds nothing.
type OwnerRights struct{ r rights }

// allScopes are the scopes a token may carry.
var allScopes = []string{config.ScopeRead, config.ScopeWrite, config.ScopeDelete, config.ScopeAdmin, config.ScopeViewer, config.ScopeReplicate}

// NewOwnerRights returns the rights of a user with the global role role
// (meta.UserRole*) and roles on single repositories, repos, as
// meta.BoundRoles.Resolve gives them (nil with auth.repository_roles off).
// An unknown global role holds nothing, not even what repos says: whatever
// wrote it may have meant to take rights away.
func NewOwnerRights(role string, repos map[string]meta.RepositoryRole) OwnerRights {
	if role != meta.UserRoleAdmin && role != meta.UserRoleViewer && role != meta.UserRoleNone {
		return OwnerRights{}
	}
	var everywhere []string
	for _, s := range allScopes {
		if PersonalTokenScope(role, s) {
			everywhere = append(everywhere, s)
		}
	}
	var grants []grant
	if len(everywhere) > 0 {
		grants = append(grants, grant{repositories: []string{config.WildcardRepositories}, scopes: everywhere})
	}
	for repo, rr := range repos {
		if scopes := repositoryRoleScopes(rr); len(scopes) > 0 {
			grants = append(grants, grant{repositories: []string{repo}, scopes: scopes})
		}
	}
	return OwnerRights{r: newRights(grants)}
}

// NewOwnerAccess is NewOwnerRights for everything the user's bindings
// grant (meta.BoundRoles.Access; the zero Access with auth.repository_roles
// off): the built-in roles as NewOwnerRights has them, and for each
// meta.Grant the scopes its actions stand for, on the repositories and
// paths it covers. It is how a custom role, a role on a pattern of
// repository names and a role limited to paths reach every check here.
func NewOwnerAccess(role string, a meta.Access) OwnerRights {
	o := NewOwnerRights(role, a.Roles)
	if role != meta.UserRoleAdmin && role != meta.UserRoleViewer && role != meta.UserRoleNone {
		return o
	}
	for _, g := range a.Grants {
		s := newScopeSet(actionScopes(g.Actions))
		if s == 0 || len(g.Repositories) == 0 {
			continue
		}
		g.Repositories, g.Paths, g.ExcludePaths = slices.Clone(g.Repositories), slices.Clone(g.Paths), slices.Clone(g.ExcludePaths)
		o.r.scoped = append(o.r.scoped, scopedGrant{Grant: g, scopes: s})
		o.r.held |= s
	}
	return o
}

// actionScopes returns the token scopes a role's actions stand for. The
// actions annotate, promote and audit are no scope: a token changes
// properties and promotes with write, which is why a role with write has
// both (meta.RoleActions.Validate), and nothing a token does needs audit.
func actionScopes(a meta.RoleActions) []string {
	var out []string
	for _, x := range []struct {
		action meta.RoleAction
		scope  string
	}{
		{meta.RoleRead, config.ScopeRead},
		{meta.RoleWrite, config.ScopeWrite},
		{meta.RoleDelete, config.ScopeDelete},
	} {
		if a.Has(x.action) {
			out = append(out, x.scope)
		}
	}
	return out
}

// repositoryRoleScopes returns the scopes a role on a repository stands for
// there, none for one this build does not know. No role gives admin, viewer
// or replicate.
func repositoryRoleScopes(role meta.RepositoryRole) []string { return actionScopes(role.Actions()) }

// Holds reports whether the user holds scope on repo, which may be
// config.WildcardRepositories: every repository there is or will be. On a
// named repository it is enough to hold the scope on some of its paths (a
// role limited to paths, ADR 0139): a token minted for the scope is held
// to those paths at each use.
func (o OwnerRights) Holds(repo, scope string) bool {
	want := newScopeSet([]string{scope})
	if repo == config.WildcardRepositories {
		return o.r.everywhere.hasAny(want)
	}
	return o.r.reach(repo).hasAny(want)
}

// Repositories returns, sorted, the repositories among known on which the
// user holds a scope of scopes (config.Scope*) on some path at least.
func (o OwnerRights) Repositories(known []string, scopes ...string) []string {
	want := newScopeSet(scopes)
	out := []string{}
	for _, repo := range known {
		if o.r.reach(repo).hasAny(want) {
			out = append(out, repo)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// within returns what r and most both allow: on each repository the scopes
// held in both, and admin and viewer only if both hold them.
func (r *rights) within(most *rights) rights {
	registry := scopeAdmin | scopeViewer
	out := rights{all: r.all, everywhere: r.everywhere & most.everywhere}
	out.held = out.everywhere | r.held&most.held&registry
	add := func(repo string) {
		// Only what everywhere does not say already.
		s := r.on(repo) & most.on(repo) &^ out.everywhere
		if s == 0 {
			return
		}
		if out.named == nil {
			out.named = map[string]scopeSet{}
		}
		out.named[repo] = s
		out.held |= s
	}
	for repo := range r.named {
		add(repo)
	}
	if r.everywhere != 0 {
		for repo := range most.named {
			add(repo)
		}
	}
	// What most holds through scoped grants, r keeps within them: the
	// scopes r has everywhere on the grant as it is, and those it has on a
	// repository the grant is on, there and on the grant's paths.
	keep := func(g meta.Grant, s scopeSet) {
		if s != 0 {
			out.scoped = append(out.scoped, scopedGrant{Grant: g, scopes: s})
			out.held |= s
		}
	}
	for _, g := range most.scoped {
		keep(g.Grant, g.scopes&r.everywhere&^out.everywhere)
		for repo, s := range r.named {
			if g.OnRepository(repo) {
				keep(meta.Grant{Repositories: []string{repo}, Paths: g.Paths, ExcludePaths: g.ExcludePaths}, g.scopes&s&^r.everywhere&^out.on(repo))
			}
		}
	}
	// What r itself holds through scoped grants it keeps where most holds
	// the scope on whole repositories. Two scoped grants are not
	// intersected: patterns have no intersection to write down, and nothing
	// asks for it, since what is narrowed (a token, an agent run) has its
	// grants by name.
	for _, g := range r.scoped {
		keep(g.Grant, g.scopes&most.everywhere)
		for repo, s := range most.named {
			if g.OnRepository(repo) {
				keep(meta.Grant{Repositories: []string{repo}, Paths: g.Paths, ExcludePaths: g.ExcludePaths}, g.scopes&s&^most.everywhere)
			}
		}
	}
	return out
}

// namedOnly returns the scopes of keep that r's grants give by name on
// each of repos, and nothing else: no grant on "*", no scope about the
// registry, no scoped grant. It is what a project's token may do (ADR
// 0156): repos are the project's.
func (r *rights) namedOnly(repos []string, keep scopeSet) rights {
	var out rights
	for _, repo := range repos {
		if s := r.named[repo] & keep; s != 0 {
			if out.named == nil {
				out.named = map[string]scopeSet{}
			}
			out.named[repo] = s
			out.held |= s
		}
	}
	return out
}

// only returns r without any scope that is not in keep.
func (r rights) only(keep scopeSet) rights {
	out := rights{all: r.all, everywhere: r.everywhere & keep, held: r.held & keep}
	for repo, s := range r.named {
		if s &= keep; s != 0 {
			if out.named == nil {
				out.named = make(map[string]scopeSet, len(r.named))
			}
			out.named[repo] = s
		}
	}
	for _, g := range r.scoped {
		if g.scopes &= keep; g.scopes != 0 {
			out.scoped = append(out.scoped, g)
		}
	}
	return out
}

// names returns the scopes of s, in the order of allScopes.
func (s scopeSet) names() []string {
	var out []string
	for _, n := range allScopes {
		if s.hasAny(newScopeSet([]string{n})) {
			out = append(out, n)
		}
	}
	return out
}

// beyond says what r allows and got, r narrowed by within, does not: the
// scopes, and each with where it is refused ("write on npm", "read on *"
// for a grant on every repository that now covers some or none), sorted.
// Both are nil when got is all of r.
func (r *rights) beyond(got *rights) (scopes, where []string) {
	lost := r.everywhere &^ got.everywhere
	for _, s := range lost.names() {
		where = append(where, s+" on "+config.WildcardRepositories)
	}
	for repo, s := range r.named {
		// What is lost everywhere is said once, above.
		n := s &^ got.reach(repo) &^ r.everywhere
		lost |= n
		for _, name := range n.names() {
			where = append(where, name+" on "+repo)
		}
	}
	slices.Sort(where)
	return lost.names(), where
}
