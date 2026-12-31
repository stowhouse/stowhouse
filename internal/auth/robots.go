package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// DefaultRobotPollInterval is the robot token poll interval when neither
// Options.RobotPollInterval nor runtime_repositories.poll_interval is set.
const DefaultRobotPollInterval = 5 * time.Second

// TouchInterval is the least time between two last-used updates of one
// robot token: a busy CI token costs one write a minute, not one per
// request.
const TouchInterval = time.Minute

// touchTimeout bounds one last-used update.
const touchTimeout = 5 * time.Second

// robotTokens keeps this replica's copy of the robot tokens in the
// metadata store. Every poll interval it reads the store's robot token
// generation, one single-row query; only when that changed does it list
// the tokens and swap in a new set, so every replica sees a token created
// or revoked anywhere within one interval. The replica that creates or
// revokes one applies it at once (Authenticator.ApplyRobotTokens and
// ForgetRobotToken). A request never queries the store: an unknown digest
// costs a map lookup, however many a client sends.
//
// Revoked tokens are left out of the set. Expired ones stay in it and are
// refused at lookup against the clock, so expiry needs no poll.
//
// A rotated token (ADR 0083) has two entries while the rotation lets the
// secret it replaced go on: one per digest, alike but for when they end, so
// a lookup costs what it did. Whatever removes a token removes both.
//
// A personal token (one a user owns, ADR 0062) also depends on its owner:
// it does no more than the owner may do now, by their role and, with
// auth.repository_roles on, by their roles on repositories (ADR 0063,
// OwnerRights). With auth.personal_token_owner_idle_timeout set it is also
// suspended while the owner has not signed in for that long. Changing a
// role or a binding and signing in do not move the generation, so while the
// set holds a personal token each poll reads the owners too, one more small
// query, and rebuilds the set when one changed. Reading them, rather than having sign-ins move the
// generation, also sees the sign-ins that a previous-release replica
// handles during a rolling upgrade. The suspension itself is decided at
// lookup against the clock, like expiry, and changes nothing in the store:
// the owner's next sign-in ends it.
//
// Last use is recorded asynchronously, at most once per TouchInterval per
// token (see touch); a failed update is logged and never fails the
// request.
type robotTokens struct {
	a        *Authenticator
	store    meta.RobotTokens
	interval time.Duration
	// ownerIdle is auth.personal_token_owner_idle_timeout; 0 is off.
	ownerIdle time.Duration
	// inFile is DeclaresRepository of the configuration file, or nil while
	// auth.repository_roles is off: role bindings then count for nothing,
	// and so do tokens stored with grants (meta.RobotToken.Grants), as for
	// a release that knows neither.
	inFile func(repo string) bool
	// projects is projects.enabled (ADR 0156): whether an owner's
	// membership of a project counts, and whether a project's token does.
	projects bool
	// maxLifetime is auth.max_token_lifetime; 0 is off. Tokens that were
	// given longer before it was set keep working and are logged.
	maxLifetime time.Duration

	set atomic.Pointer[robotSet]

	// mu serialises loads; lastErr and lastOver, the tokens last logged as
	// living longer than maxLifetime, belong to it.
	mu       sync.Mutex
	lastErr  string
	lastOver []string

	// touched holds, per token name, the Unix nanoseconds of its last
	// recorded use (*atomic.Int64). Names are never reused, so entries
	// outlive set swaps.
	touched sync.Map
	// touches tracks the updates in flight, which Run waits for.
	touches sync.WaitGroup
}

// robotSet is an immutable set of active robot tokens keyed by digest, as
// of a store generation (-1 before the first load), and the owners its
// personal tokens were built with, by user ID (nil without any).
type robotSet struct {
	gen      int64
	byDigest map[[sha256.Size]byte]*entry
	owners   map[int64]tokenOwner
	// projects are the repositories of each project that count now, by
	// key, as the set's project tokens were built with them (ADR 0156);
	// nil without such a token, else never nil.
	projects map[string][]string
}

// tokenOwner is what a personal token takes from its owner.
type tokenOwner struct {
	role string
	// bound are the owner's role bindings; none while they count for
	// nothing, so that changing one then rebuilds nothing.
	bound meta.BoundRoles
	// active is when the owner last signed in or, for one who never did,
	// was created. Zero while ownerIdle is off, so that sign-ins then
	// rebuild nothing.
	active time.Time
}

// PersonalTokenScope reports whether a personal token of a user with role
// (meta.UserRoleAdmin or UserRoleViewer) may carry scope: an admin's any but scim,
// a viewer's reads only (read and viewer; not replicate, which bypasses
// read-time policy). Role none and an unknown role may carry none. It is
// about the role alone; OwnerRights adds the roles on repositories.
func PersonalTokenScope(role, scope string) bool {
	switch role {
	case meta.UserRoleAdmin:
		// Not scim: the token of a provisioning client is a service token,
		// which does not stop when the admin who made it leaves.
		return scope != config.ScopeSCIM
	case meta.UserRoleViewer:
		return scope == config.ScopeRead || scope == config.ScopeViewer
	}
	return false
}

// readOwners returns the owners of the store's personal tokens.
func (rt *robotTokens) readOwners(ctx context.Context) (map[int64]tokenOwner, error) {
	list, err := rt.store.ListRobotTokenOwners(ctx)
	if err != nil {
		return nil, err
	}
	owners := make(map[int64]tokenOwner, len(list))
	for _, o := range list {
		to := tokenOwner{role: o.Role}
		if rt.inFile != nil {
			to.bound = o.Bound
		}
		if rt.ownerIdle > 0 {
			if to.active = o.LastSignInAt; to.active.IsZero() {
				to.active = o.CreatedAt
			}
		}
		owners[o.UserID] = to
	}
	return owners, nil
}

func sameOwners(a, b map[int64]tokenOwner) bool {
	return maps.EqualFunc(a, b, func(x, y tokenOwner) bool {
		return x.role == y.role && x.active.Equal(y.active) && x.bound.Equal(y.bound)
	})
}

// projectRepositories is the part of meta.Projects a project's tokens need.
type projectRepositories interface {
	ListProjectRepositories(ctx context.Context, key string) ([]meta.ProjectRepository, error)
}

// readProjects returns the repositories of every project that count now,
// by key and sorted; never nil. While projects are off, or the store has
// none, no project has any, so that a project's token does nothing.
func (rt *robotTokens) readProjects(ctx context.Context) (map[string][]string, error) {
	out := map[string][]string{}
	store, ok := rt.store.(projectRepositories)
	if !ok || !rt.projects || rt.inFile == nil {
		return out, nil
	}
	rows, err := store.ListProjectRepositories(ctx, "")
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if r.Counts(rt.inFile) {
			out[r.Project] = append(out[r.Project], r.Repository)
		}
	}
	for _, names := range out {
		slices.Sort(names)
	}
	return out, nil
}

// ownerRights returns what the owner may do now.
func (rt *robotTokens) ownerRights(o tokenOwner) OwnerRights {
	if rt.inFile == nil {
		return NewOwnerRights(o.role, nil)
	}
	bound := o.bound
	if !rt.projects {
		// A membership of a project gives nothing while projects are off.
		bound = bound.WithoutProjects()
	}
	return NewOwnerAccess(o.role, bound.Access(rt.inFile))
}

// tokenRights returns what t itself grants, before its owner is considered.
func (rt *robotTokens) tokenRights(t meta.RobotToken) rights {
	if len(t.Grants) == 0 || rt.inFile == nil {
		// With grants, Repositories and Scopes are empty: no rights.
		return newRights([]grant{{repositories: t.Repositories, scopes: t.Scopes}})
	}
	gs := make([]grant, len(t.Grants))
	for i, g := range t.Grants {
		gs[i] = grant{repositories: g.Repositories, scopes: g.Scopes}
	}
	return newRights(gs)
}

// pollInterval is how often Run polls the robot token and federation rule
// stores: Options.RobotPollInterval, else runtime_repositories.poll_interval,
// else DefaultRobotPollInterval.
func pollInterval(o Options) time.Duration {
	interval := o.RobotPollInterval
	if interval <= 0 {
		interval = o.Config.RuntimeRepositories.PollInterval.Std()
	}
	if interval <= 0 {
		interval = DefaultRobotPollInterval
	}
	return interval
}

func newRobotTokens(a *Authenticator, o Options) *robotTokens {
	rt := &robotTokens{a: a, store: o.RobotTokens, interval: pollInterval(o),
		ownerIdle: o.Config.Auth.PersonalTokenOwnerIdleTimeout.Std(), maxLifetime: o.Config.Auth.MaxTokenLifetime.Std()}
	if o.Config.Auth.RepositoryRoles.Enabled {
		rt.inFile = o.Config.DeclaresRepository
		rt.projects = o.Config.Projects.Enabled
	}
	rt.set.Store(&robotSet{gen: -1, byDigest: map[[sha256.Size]byte]*entry{}})
	return rt
}

// lookup returns the robot token with digest d, or nil.
func (rt *robotTokens) lookup(d [sha256.Size]byte) *entry {
	e, ok := rt.set.Load().byDigest[d]
	if !ok || subtle.ConstantTimeCompare(e.digest[:], d[:]) != 1 {
		return nil
	}
	return e
}

// suspended reports whether e is a personal token whose owner has not
// signed in for ownerIdle at now.
func (rt *robotTokens) suspended(e *entry, now time.Time) bool {
	return rt.ownerIdle > 0 && e.owner != 0 && !now.Before(e.ownerActive.Add(rt.ownerIdle))
}

// load installs the store's tokens if its generation, or an owner of a
// personal token, changed since the last load. A failure keeps the current
// set and is logged once per distinct error.
func (rt *robotTokens) load(ctx context.Context) error {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	err := rt.loadLocked(ctx)
	if err != nil {
		if msg := err.Error(); msg != rt.lastErr && ctx.Err() == nil {
			rt.lastErr = msg
			rt.a.log.LogAttrs(ctx, slog.LevelError, "auth: robot tokens: load failed; keeping the previous set",
				slog.String("error", msg))
		}
		return err
	}
	rt.lastErr = ""
	return nil
}

// maxRefusedLogged bounds the "refused" list of one log line: a token may
// name thousands of repositories.
const maxRefusedLogged = 20

// atMost returns the first n of list, and how many more there are.
func atMost(list []string, n int) []string {
	if len(list) <= n {
		return list
	}
	return append(slices.Clone(list[:n]), fmt.Sprintf("and %d more", len(list)-n))
}

func (rt *robotTokens) loadLocked(ctx context.Context) error {
	cur := rt.set.Load()
	gen, err := rt.store.RobotTokenGeneration(ctx)
	if err != nil {
		return err
	}
	if gen == cur.gen {
		changed := false
		if cur.owners != nil {
			owners, err := rt.readOwners(ctx)
			if err != nil {
				return err
			}
			changed = !sameOwners(owners, cur.owners)
		}
		if !changed && cur.projects != nil {
			projects, err := rt.readProjects(ctx)
			if err != nil {
				return err
			}
			changed = !maps.EqualFunc(projects, cur.projects, slices.Equal[[]string])
		}
		if !changed {
			return nil
		}
	}
	tokens, gen, err := rt.store.ListUnrevokedRobotTokens(ctx)
	if err != nil {
		return err
	}
	next := &robotSet{gen: gen, byDigest: make(map[[sha256.Size]byte]*entry, len(tokens))}
	if slices.ContainsFunc(tokens, func(t meta.RobotToken) bool { return t.OwnerUserID != 0 }) {
		// Read after the tokens, so every token's owner is among them
		// (users are never deleted), unless their last token was revoked
		// in between. The zero tokenOwner of a missing owner grants
		// nothing, and the revoke's generation brings the next load.
		if next.owners, err = rt.readOwners(ctx); err != nil {
			return err
		}
	}
	if slices.ContainsFunc(tokens, func(t meta.RobotToken) bool { return t.Project != "" }) {
		// Read after the tokens, as the owners are. A token of a project
		// deleted in between is revoked, and the revoke's generation
		// brings the next load.
		if next.projects, err = rt.readProjects(ctx); err != nil {
			return err
		}
	}
	most := make(map[int64]OwnerRights, len(next.owners))
	for id, o := range next.owners {
		most[id] = rt.ownerRights(o)
	}
	var over []string
	for _, t := range tokens {
		if t.Outlives(rt.maxLifetime) && t.Active(rt.a.now()) {
			over = append(over, t.Name)
		}
		granted := rt.tokenRights(t)
		r, owner := granted, next.owners[t.OwnerUserID]
		var beyond, where []string
		if t.OwnerUserID != 0 {
			o := most[t.OwnerUserID]
			r = granted.within(&o.r)
			beyond, where = granted.beyond(&r)
		}
		if t.Project != "" {
			// A project's token counts on the repositories its project has
			// now, and for reading, writing and deleting only (ADR 0156).
			r = granted.namedOnly(next.projects[t.Project], scopeRead|scopeWrite|scopeDelete)
		}
		e := newRightsEntry(t.Name, r, t.Paths)
		e.robot, e.expires, e.owner, e.from = true, t.ExpiresAt, t.OwnerUserID, newSources(t.AllowedCIDRs)
		e.ownerActive, e.refused = owner.active, strings.Join(where, ", ")
		if !decodeDigest(e, t.SHA256) {
			// The store validates digests; a row that is not one can
			// never match a presented token anyway.
			continue
		}
		if rt.a.FileTokenNamed(t.Name) {
			rt.a.log.LogAttrs(ctx, slog.LevelWarn, "auth: robot token is refused: a token in the configuration has its name",
				slog.String("token", t.Name))
		}
		if was := cur.byDigest[e.digest]; e.refused != "" && (was == nil || was.refused != e.refused) {
			rt.a.log.LogAttrs(ctx, slog.LevelWarn, "auth: personal token is limited: it has scopes its owner's role no longer allows",
				slog.String("token", t.Name), slog.Int64("owner_user_id", t.OwnerUserID),
				slog.String("role", owner.role), slog.Any("refused_scopes", beyond), slog.Any("refused", atMost(where, maxRefusedLogged)))
		}
		next.byDigest[e.digest] = e
		if t.PreviousAccepted() {
			prev := *e
			if prev.expires.IsZero() || t.PreviousExpiresAt.Before(prev.expires) {
				prev.expires = t.PreviousExpiresAt
			}
			if decodeDigest(&prev, t.PreviousSHA256) {
				next.byDigest[prev.digest] = &prev
			}
		}
		if !t.LastUsedAt.IsZero() {
			rt.seen(t.Name, t.LastUsedAt.UnixNano())
		}
	}
	rt.set.Store(next)
	if cur.gen >= 0 && gen != cur.gen {
		rt.a.log.LogAttrs(ctx, slog.LevelInfo, "auth: robot tokens loaded",
			slog.Int64("generation", gen), slog.Int("active", len(tokens)))
	}
	if len(over) > 0 && !slices.Equal(over, rt.lastOver) {
		rt.a.log.LogAttrs(ctx, slog.LevelWarn, "auth: robot tokens live longer than auth.max_token_lifetime: they keep working; rotate or revoke them",
			slog.Int("count", len(over)), slog.Any("tokens", atMost(over, maxRefusedLogged)), slog.String("max_token_lifetime", rt.maxLifetime.String()))
	}
	rt.lastOver = over
	return nil
}

// forget removes the token with digest d, under every digest it has, from
// the current set at once, without waiting for a load.
func (rt *robotTokens) forget(d [sha256.Size]byte) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	cur := rt.set.Load()
	gone, ok := cur.byDigest[d]
	if !ok {
		return
	}
	next := &robotSet{gen: cur.gen, byDigest: maps.Clone(cur.byDigest), owners: cur.owners, projects: cur.projects}
	maps.DeleteFunc(next.byDigest, func(_ [sha256.Size]byte, e *entry) bool { return e.name == gone.name })
	rt.set.Store(next)
}

// last returns the last-use clock of token name.
func (rt *robotTokens) last(name string) *atomic.Int64 {
	v, ok := rt.touched.Load(name)
	if !ok {
		v, _ = rt.touched.LoadOrStore(name, new(atomic.Int64))
	}
	return v.(*atomic.Int64) //nolint:forcetypeassert // Only *atomic.Int64 is stored.
}

// seen records that token name was last used at ns (Unix nanoseconds), as
// the store says, unless a later use is known.
func (rt *robotTokens) seen(name string, ns int64) {
	l := rt.last(name)
	for {
		cur := l.Load()
		if cur >= ns || l.CompareAndSwap(cur, ns) {
			return
		}
	}
}

// touch records a use of e in the store, asynchronously, unless one was
// recorded less than TouchInterval ago. Of concurrent requests only the
// one that wins the compare-and-swap writes.
func (rt *robotTokens) touch(e *entry) {
	now := rt.a.now()
	l := rt.last(e.name)
	prev := l.Load()
	if prev != 0 && now.Sub(time.Unix(0, prev)) < TouchInterval {
		return
	}
	if !l.CompareAndSwap(prev, now.UnixNano()) {
		return
	}
	rt.touches.Go(func() {
		ctx, cancel := context.WithTimeout(context.Background(), touchTimeout)
		defer cancel()
		if err := rt.store.TouchRobotToken(ctx, e.name, now); err != nil {
			rt.a.log.LogAttrs(ctx, slog.LevelWarn, "auth: robot token: recording last use failed",
				slog.String("token", e.name), slog.String("error", err.Error()))
		}
	})
}

// ApplyRobotTokens loads the robot tokens from the store if they changed
// since the last load, so that this replica serves a token it just
// created at once rather than at its next poll. Without a robot token
// store it does nothing.
func (a *Authenticator) ApplyRobotTokens(ctx context.Context) error {
	if a.robots == nil {
		return nil
	}
	return a.robots.load(ctx)
}

// ForgetRobotToken stops accepting the robot token that has the digest
// sha256Hex at once, on this replica and with every secret it has, without
// waiting for a load: the admin service calls it after revoking the token, or
// ending its replaced secret, so that works on the replica that made the
// change even if the store cannot be read back. Other
// replicas stop accepting it at their next poll.
func (a *Authenticator) ForgetRobotToken(sha256Hex string) {
	if a.robots == nil {
		return
	}
	e := &entry{}
	if decodeDigest(e, sha256Hex) {
		a.robots.forget(e.digest)
	}
}
