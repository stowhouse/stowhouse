package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/netguard"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// runtimeRepos keeps this replica's routes in step with the runtime
// repositories and rules in the metadata store (ADR 0014). Every
// poll_interval it reads the store's generation, one single-row query; only
// when that changed does it load the repositories and rules in one
// snapshot, build the effective configuration (the file and the runtime
// rules that validate against it), build handlers for the repositories
// added or changed, and swap the router's whole map. A repository is
// changed when its stored JSON or the stored JSON of a runtime rule it
// names changed; one whose route key (see routeKey) is byte-for-byte the
// same keeps its handler, breaker and in-process caches, so a rule edit
// rebuilds exactly the repositories naming it, and never a file
// repository, which names only file rules.
//
// A stored rule that does not validate against this replica's file is
// left out of the effective configuration, logged once per distinct spec
// and counted in stowhouse_runtime_rule_invalid; the repositories naming it
// then fail to validate in turn. A stored repository that does not
// validate is skipped, logged once per distinct route key and counted in
// stowhouse_runtime_repository_invalid. Neither ever stops the others or
// the server.
type runtimeRepos struct {
	s        *Server
	store    meta.RuntimeRepositories
	interval time.Duration

	// mu serialises loads (the poll and the writes this replica applies);
	// the fields below belong to it.
	mu           sync.Mutex
	gen          int64                 // generation applied; -1 before the first load
	loaded       map[string]*repoRoute // runtime routes now served
	invalid      map[string][]byte     // by repository name: the route key that failed to build
	invalidRules map[string][]byte     // by rule name: the stored spec that failed to validate
	lastErr      string

	// first is set once the first load has succeeded: from then on the
	// router serves every runtime repository that builds.
	first atomic.Bool
}

func newRuntimeRepos(s *Server, store meta.RuntimeRepositories) *runtimeRepos {
	return &runtimeRepos{
		s: s, store: store, interval: s.cfg.RuntimeRepositories.PollInterval.Std(),
		gen: -1, loaded: map[string]*repoRoute{}, invalid: map[string][]byte{}, invalidRules: map[string][]byte{},
	}
}

// run polls until ctx ends.
func (rr *runtimeRepos) run(ctx context.Context) {
	t := time.NewTicker(rr.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = rr.apply(ctx)
		}
	}
}

// apply loads the runtime repositories and rules if the generation changed
// since the last load and installs them. A failure keeps the routes as
// they are and is logged once per distinct error and counted every time.
func (rr *runtimeRepos) apply(ctx context.Context) error {
	rr.mu.Lock()
	defer rr.mu.Unlock()
	err := rr.load(ctx)
	if err != nil {
		rr.s.metrics.ObserveRuntimeRepositories(false, 0, nil, nil)
		if msg := err.Error(); msg != rr.lastErr && ctx.Err() == nil {
			rr.lastErr = msg
			what := "runtime repositories: load failed; serving the previous set"
			if rr.gen < 0 {
				what = "runtime repositories: first load failed; serving only the file's repositories until a poll succeeds"
			}
			rr.s.log.LogAttrs(ctx, slog.LevelError, what, slog.String("error", msg))
		}
		return err
	}
	rr.lastErr = ""
	return nil
}

// load does apply's work; rr.mu is held.
func (rr *runtimeRepos) load(ctx context.Context) error {
	gen, err := rr.store.RuntimeGeneration(ctx)
	if err != nil {
		return fmt.Errorf("server: runtime repositories: %w", err)
	}
	if gen == rr.gen {
		return nil
	}
	state, err := rr.store.RuntimeSnapshot(ctx)
	if err != nil {
		return fmt.Errorf("server: runtime repositories: %w", err)
	}
	gen = state.Generation

	eff, ruleSpecs, invalidRules := rr.rules(ctx, state.Rules)

	next := make(map[string]*repoRoute, len(state.Repositories))
	invalid := map[string][]byte{}
	var added, changed []string
	build := func(cfg *config.Config, m meta.RuntimeRepository, key []byte) {
		if old := rr.loaded[m.Name]; old != nil && bytes.Equal(old.key, key) {
			next[m.Name] = old
			return
		}
		route, err := rr.s.runtimeRoute(cfg, m, key)
		if err != nil {
			invalid[m.Name] = key
			if !bytes.Equal(rr.invalid[m.Name], key) {
				rr.s.log.LogAttrs(ctx, slog.LevelError, "runtime repository is not served: it does not validate against the configuration file and the runtime rules; fix or delete it",
					slog.String("repo", m.Name), slog.Int64("version", m.Version), slog.String("error", err.Error()))
			}
			return
		}
		next[m.Name] = route
		if rr.loaded[m.Name] == nil {
			added = append(added, m.Name)
		} else {
			changed = append(changed, m.Name)
		}
	}
	// Groups are built last, validated against the effective
	// configuration extended with the runtime repositories that built,
	// which they may name as members.
	keys := make(map[string][]byte, len(state.Repositories))
	var groups []meta.RuntimeRepository
	for _, m := range state.Repositories {
		keys[m.Name] = routeKey(m, ruleSpecs)
		if isGroupSpec(m.Spec) {
			groups = append(groups, m)
			continue
		}
		build(eff, m, keys[m.Name])
	}
	if len(groups) > 0 {
		members := make([]config.Repository, 0, len(next))
		for _, name := range slices.Sorted(maps.Keys(next)) {
			members = append(members, next[name].repo)
		}
		geff := eff.WithRuntimeRepositories(members)
		for _, m := range groups {
			build(geff, m, groupKey(m, keys, next))
		}
	}

	routes := fileRoutes(rr.s.router.snapshot())
	maps.Copy(routes, next)
	rr.s.installRoutes(eff, routes)

	var removed, cleared, clearedRules []string
	for name, old := range rr.loaded {
		switch nr := next[name]; {
		case nr == nil:
			removed = append(removed, name)
			rr.s.metrics.UnregisterRepo(name)
		case nr.repo.Type != old.repo.Type:
			// Only a proxy has an upstream (breakers), and a group has
			// no policy engine of its own.
			rr.s.metrics.RetypeRepo(name, nr.repo.Type == config.TypeProxy, nr.repo.Type != config.TypeGroup)
		}
		if old != next[name] {
			rr.s.closeRoute(old)
		}
	}
	for name := range rr.invalid {
		if _, still := invalid[name]; !still {
			cleared = append(cleared, name)
		}
	}
	for name := range rr.invalidRules {
		if _, still := invalidRules[name]; !still {
			clearedRules = append(clearedRules, name)
		}
	}
	rr.s.metrics.ObserveRuntimeRepositories(true, len(next), slices.Sorted(maps.Keys(invalid)), cleared)
	rr.s.metrics.ObserveRuntimeRules(slices.Sorted(maps.Keys(invalidRules)), clearedRules)
	if len(added)+len(changed)+len(removed) > 0 || rr.gen < 0 {
		slices.Sort(removed)
		rr.s.log.LogAttrs(ctx, slog.LevelInfo, "runtime repositories applied",
			slog.Int64("generation", gen), slog.Int("served", len(next)), slog.Int("rules", len(ruleSpecs)-len(invalidRules)),
			slog.Any("added", added), slog.Any("changed", changed), slog.Any("removed", removed))
	}
	rr.loaded, rr.invalid, rr.invalidRules, rr.gen = next, invalid, invalidRules, gen
	rr.first.Store(true)
	return nil
}

// installRoutes serves routes and has readiness wait for the feeds
// they depend on, computed from the same routes and from eff,
// the configuration whose rules they were built with (the file's plus the
// valid runtime rules). Readiness is set first: a request is then never
// served by an enforcing route while readiness still reflects the routes
// before it. So is what may be read anonymously (ADR 0070), for the same
// reason: a repository closed by the change is closed before it is served.
func (s *Server) installRoutes(eff *config.Config, routes map[string]*repoRoute) {
	repos := make([]config.Repository, 0, len(routes))
	var runtime []config.Repository
	for _, r := range routes {
		repos = append(repos, r.repo)
		if r.source == admin.SourceRuntime {
			runtime = append(runtime, r.repo)
		}
	}
	s.ready.setGating(gatingFeeds(eff, repos))
	members := eff.WithRuntimeRepositories(runtime)
	open := make(map[string]bool, len(repos))
	for _, r := range repos {
		open[r.Name] = members.AnonymousReadFor(r)
	}
	s.authn.SetAnonymousRead(open)
	s.router.swap(routes)
}

// rules validates the stored runtime rules against the file and returns
// the effective configuration (the file with the valid ones appended), the
// stored spec of every runtime rule by name (valid or not, for route
// keys), and the invalid ones by name, each logged when its spec is new
// since the last load; rr.mu is held.
func (rr *runtimeRepos) rules(ctx context.Context, stored []meta.RuntimeRule) (eff *config.Config, specs, invalid map[string][]byte) {
	specs = make(map[string][]byte, len(stored))
	invalid = map[string][]byte{}
	var valid []config.Rule
	for _, m := range stored {
		specs[m.Name] = m.Spec
		r, err := rr.s.runtimeRule(m)
		if err != nil {
			invalid[m.Name] = m.Spec
			if !bytes.Equal(rr.invalidRules[m.Name], m.Spec) {
				rr.s.log.LogAttrs(ctx, slog.LevelError, "runtime rule is not applied: it does not validate against the configuration file; runtime repositories naming it are not served; fix or delete it",
					slog.String("rule", m.Name), slog.Int64("version", m.Version), slog.String("error", err.Error()))
			}
			continue
		}
		valid = append(valid, r)
	}
	return rr.s.cfg.WithRuntimeRules(valid), specs, invalid
}

// routeKey identifies what a runtime repository's handler is built from:
// its stored JSON, then the name and stored JSON of each runtime rule its
// policy names, in policy order (a NUL byte, which JSON text never holds,
// separating each). A name its policy gives that is no runtime rule (a file
// rule, or a missing one) adds nothing: file rules do not change at
// runtime, and a missing rule leaves the repository invalid, which is
// rebuilt at every load. A spec that does not decode is its own key.
func routeKey(m meta.RuntimeRepository, ruleSpecs map[string][]byte) []byte {
	key := slices.Clone(m.Spec)
	spec, err := config.ParseRepositoryJSON(m.Spec)
	if err != nil {
		return key
	}
	for _, name := range spec.Policy {
		if rs, ok := ruleSpecs[name]; ok {
			key = append(key, 0)
			key = append(key, name...)
			key = append(key, 0)
			key = append(key, rs...)
		}
	}
	return key
}

// isGroupSpec reports whether a stored repository specification is a
// group's. One that does not decode is not: it fails as a repository.
func isGroupSpec(spec []byte) bool {
	r, err := config.ParseRepositoryJSON(spec)
	return err == nil && r.Type == config.TypeGroup
}

// groupKey is a runtime group's route key: its own (see routeKey), then,
// for each member that is a runtime repository, its name, its route key
// and whether it is served (built holds the repositories that built), so a
// group is validated again whenever a runtime member changes or starts or
// stops validating. The group's handler resolves its members at request
// time, so this rebuild only revalidates it.
func groupKey(m meta.RuntimeRepository, keys map[string][]byte, built map[string]*repoRoute) []byte {
	key := slices.Clone(keys[m.Name])
	for _, name := range meta.GroupMembers(m.Spec) {
		mk, ok := keys[name]
		if !ok {
			continue
		}
		served := byte('0')
		if built[name] != nil {
			served = '1'
		}
		key = append(key, 0, 'm', 0)
		key = append(key, name...)
		key = append(key, 0, served, 0)
		key = append(key, mk...)
	}
	return key
}

// ApplyRuntimeRepositories implements admin.Applier: the service layer
// calls it after a write, so this replica serves the change at once rather
// than at its next poll.
func (s *Server) ApplyRuntimeRepositories(ctx context.Context) error {
	if s.runtime == nil {
		return nil
	}
	return s.runtime.apply(ctx)
}

var _ admin.Applier = (*Server)(nil)

// runtimeRule decodes and validates a stored runtime rule against the file
// and returns it with its defaults applied.
func (s *Server) runtimeRule(m meta.RuntimeRule) (config.Rule, error) {
	spec, err := config.ParseRuleJSON(m.Spec)
	if err != nil {
		return config.Rule{}, err
	}
	r, err := s.cfg.MergeRuntimeRule(spec)
	if err != nil {
		return config.Rule{}, err
	}
	if r.Name != m.Name {
		return config.Rule{}, fmt.Errorf("stored under %q but named %q", m.Name, r.Name)
	}
	return r, nil
}

// runtimeRoute decodes, validates and builds a stored runtime repository
// against cfg, the effective configuration; key is its routeKey.
func (s *Server) runtimeRoute(cfg *config.Config, m meta.RuntimeRepository, key []byte) (*repoRoute, error) {
	spec, err := config.ParseRepositoryJSON(m.Spec)
	if err != nil {
		return nil, err
	}
	eff, err := cfg.MergeRuntimeRepository(spec)
	if err != nil {
		return nil, err
	}
	if eff.Name != m.Name {
		return nil, fmt.Errorf("stored under %q but named %q", m.Name, eff.Name)
	}
	h, eng, err := s.repositoryHandler(cfg, eff, s.runtimeHTTP, s.runtimeGetenv)
	if err != nil {
		return nil, err
	}
	outer, member := s.mount(eff, h)
	return &repoRoute{repo: eff, source: admin.SourceRuntime, key: key, version: m.Version, handler: outer, member: member, raw: rawHandler(eff, h), policy: eng}, nil
}

// runtimeGetenv is the only view of the environment a runtime repository's
// upstream client gets: the variables in
// runtime_repositories.credential_env (ADR 0022), and nothing for any other
// name. config.MergeRuntimeRepository already refuses a specification that
// names another variable; this holds also if a specification reaches the
// build some other way.
func (s *Server) runtimeGetenv(name string) string {
	if !s.cfg.RuntimeRepositories.AllowsCredentialEnv(name) {
		return ""
	}
	return os.Getenv(name)
}

// closeRoute releases what a replaced or removed route holds that its
// in-flight requests do not need. Each repository's upstream client keeps
// only idle connections on the shared runtime transport; closing the idle
// ones there is harmless to every other repository. Its policy engine
// gives back its wasm rules' instance pools; load builds the replacement
// route before closing the old one, so an unchanged rule keeps its pool
// warm, and requests still in flight on the old route finish on fresh
// instances.
func (s *Server) closeRoute(r *repoRoute) {
	if t, ok := s.runtimeHTTPTransport(); ok {
		t.CloseIdleConnections()
	}
	if r.policy != nil {
		r.policy.Close()
	}
}

// runtimeHTTPTransport returns the transport runtime repositories share,
// if they share one.
func (s *Server) runtimeHTTPTransport() (*http.Transport, bool) {
	if s.runtimeHTTP == nil {
		return nil, false
	}
	t, ok := s.runtimeHTTP.Transport.(*http.Transport)
	return t, ok
}

// runtimeHTTPClient returns the client runtime repositories fetch with:
// base (nil: each repository gets a default client, as file repositories
// do) unless the SSRF guard applies, in which case a copy of base whose
// transport refuses internal addresses at dial time (internal/netguard).
// The guard needs an *http.Transport to install its dialer in.
func runtimeHTTPClient(cfg config.RuntimeRepositories, base *http.Client) (*http.Client, error) {
	if !cfg.Enabled || cfg.AllowPrivateUpstreams {
		return base, nil
	}
	hc := &http.Client{}
	if base != nil {
		*hc = *base
	}
	var t *http.Transport
	switch bt := hc.Transport.(type) {
	case nil:
		// The client file repositories get by default, so runtime
		// repositories pool connections the same way.
		t = upstream.Transport()
	case *http.Transport:
		t = bt
	default:
		return nil, errors.New("server: runtime_repositories: the upstream HTTP client's transport is not an *http.Transport, so the private-address guard cannot be installed")
	}
	hc.Transport = netguard.Transport(t)
	return hc, nil
}
