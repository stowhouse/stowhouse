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

// on returns the scopes held on repo.
func (r *rights) on(repo string) scopeSet { return r.everywhere | r.named[repo] }

// readable returns the names of the repositories read is held on, sorted
// and never nil, or nil when it is held on every one.
func (r *rights) readable() []string {
	if r.registryWide(scopeAdmin) || r.everywhere.hasAny(scopeRead) {
		return nil
	}
	out := []string{}
	for repo, s := range r.named {
		if s.hasAny(scopeRead) {
			out = append(out, repo)
		}
	}
	slices.Sort(out)
	return out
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
	on := e.rights.on(repo)
	switch action {
	case ActionRead:
		return on.hasAny(scopeRead) && e.pathAllowed(action, path)
	case ActionWrite:
		return on.hasAny(scopeWrite) && e.pathAllowed(action, path)
	case ActionDelete:
		return on.hasAny(scopeDelete) && e.pathAllowed(action, path)
	case ActionReplicate:
		// Replication copies the whole repository: a token limited to
		// some paths may not.
		return on.hasAny(scopeReplicate) && len(e.readPatterns()) == 0 && path == ""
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
	return e.rights.registryWide(scopeAdmin) || e.rights.on(repo).hasAny(scopeWrite|scopeDelete)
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

// repositoryRoleScopes returns the scopes a role on a repository stands for
// there, none for one this build does not know. No role gives admin, viewer
// or replicate.
func repositoryRoleScopes(role meta.RepositoryRole) []string {
	var out []string
	for _, x := range []struct {
		least meta.RepositoryRole
		scope string
	}{
		{meta.RepositoryReader, config.ScopeRead},
		{meta.RepositoryPublisher, config.ScopeWrite},
		{meta.RepositoryMaintainer, config.ScopeDelete},
	} {
		if role.AtLeast(x.least) {
			out = append(out, x.scope)
		}
	}
	return out
}

// Holds reports whether the user holds scope on repo, which may be
// config.WildcardRepositories: every repository there is or will be.
func (o OwnerRights) Holds(repo, scope string) bool {
	want := newScopeSet([]string{scope})
	if repo == config.WildcardRepositories {
		return o.r.everywhere.hasAny(want)
	}
	return o.r.on(repo).hasAny(want)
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
		n := s &^ got.on(repo) &^ r.everywhere
		lost |= n
		for _, name := range n.names() {
			where = append(where, name+" on "+repo)
		}
	}
	slices.Sort(where)
	return lost.names(), where
}
