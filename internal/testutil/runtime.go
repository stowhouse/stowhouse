package testutil

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// runtimeRepos is the in-memory meta.RuntimeRepositories (and
// meta.RuntimeRules) of Store, with the documented semantics (versions,
// conflicts, history, one generation for both kinds, the checks between
// repositories and the rules they name). Several Servers sharing one Store
// behave as replicas sharing one database.
type runtimeRepos struct {
	mu      sync.Mutex
	gen     int64
	repos   map[string]meta.RuntimeRepository
	rules   map[string]meta.RuntimeRule
	changes map[string][]meta.RuntimeChange // by kind, oldest first; ID = index+1
}

func (r *runtimeRepos) init() {
	if r.repos == nil {
		r.repos = map[string]meta.RuntimeRepository{}
		r.rules = map[string]meta.RuntimeRule{}
		r.changes = map[string][]meta.RuntimeChange{}
	}
}

// what names a change kind in errors.
func what(kind string) string { return "runtime " + kind }

func checkRuntimeWrite(kind, action, name, actor string, t time.Time, spec []byte, version, restoredFrom int64) error {
	switch {
	case name == "" || actor == "" || t.IsZero():
		return fmt.Errorf("%s %s: %w", what(kind), action, meta.ErrInvalid)
	case action != meta.ChangeDelete && (!json.Valid(spec) || !bytes.HasPrefix(bytes.TrimSpace(spec), []byte("{"))):
		return fmt.Errorf("%s %s %q: spec: %w", what(kind), action, name, meta.ErrInvalid)
	case action != meta.ChangeCreate && version < 1:
		return fmt.Errorf("%s %s %q: version: %w", what(kind), action, name, meta.ErrInvalid)
	case restoredFrom < 0 || (action == meta.ChangeDelete && restoredFrom != 0):
		return fmt.Errorf("%s %s %q: restored from: %w", what(kind), action, name, meta.ErrInvalid)
	case !storableAll(name, actor):
		return fmt.Errorf("%s %s: name or actor not storable: %w", what(kind), action, meta.ErrInvalid)
	case action != meta.ChangeDelete && bytes.Contains(spec, []byte(`\u0000`)):
		// Postgres jsonb cannot hold NUL either.
		return fmt.Errorf("%s %s %q: spec contains NUL: %w", what(kind), action, name, meta.ErrInvalid)
	}
	return nil
}

func checkRepoWrite(w meta.RuntimeRepositoryWrite, action string) error {
	if err := checkRuntimeWrite(meta.ChangeKindRepository, action, w.Name, w.Actor, w.Time, w.Spec, w.Version, w.RestoredFrom); err != nil {
		return err
	}
	if action != meta.ChangeDelete && (slices.Contains(w.RuleRefs, "") || !storableAll(w.RuleRefs...)) {
		return fmt.Errorf("runtime repository %s %q: rule references: %w", action, w.Name, meta.ErrInvalid)
	}
	if action != meta.ChangeDelete && (slices.Contains(w.MemberRefs, "") || !storableAll(w.MemberRefs...)) {
		return fmt.Errorf("runtime repository %s %q: member references: %w", action, w.Name, meta.ErrInvalid)
	}
	return nil
}

func checkRuleWrite(w meta.RuntimeRuleWrite, action string) error {
	return checkRuntimeWrite(meta.ChangeKindRule, action, w.Name, w.Actor, w.Time, w.Spec, w.Version, w.RestoredFrom)
}

// RuntimeGeneration implements meta.RuntimeRepositories.
func (s *Store) RuntimeGeneration(context.Context) (int64, error) {
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	return s.rt.gen, nil
}

func cloneRepo(r meta.RuntimeRepository) meta.RuntimeRepository {
	r.Spec = slices.Clone(r.Spec)
	r.RuleRefs = append([]string{}, r.RuleRefs...)
	return r
}

func cloneRule(r meta.RuntimeRule) meta.RuntimeRule {
	r.Spec = slices.Clone(r.Spec)
	return r
}

// snapshot returns copies of the repositories and rules by name; s.rt.mu
// is held.
func (s *Store) snapshot() meta.RuntimeState {
	st := meta.RuntimeState{Repositories: []meta.RuntimeRepository{}, Rules: []meta.RuntimeRule{}, Generation: s.rt.gen}
	for _, name := range slices.Sorted(maps.Keys(s.rt.repos)) {
		st.Repositories = append(st.Repositories, cloneRepo(s.rt.repos[name]))
	}
	for _, name := range slices.Sorted(maps.Keys(s.rt.rules)) {
		st.Rules = append(st.Rules, cloneRule(s.rt.rules[name]))
	}
	return st
}

// ListRuntimeRepositories implements meta.RuntimeRepositories.
func (s *Store) ListRuntimeRepositories(context.Context) ([]meta.RuntimeRepository, int64, error) {
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	st := s.snapshot()
	return st.Repositories, st.Generation, nil
}

// ListRuntimeRules implements meta.RuntimeRules.
func (s *Store) ListRuntimeRules(context.Context) ([]meta.RuntimeRule, int64, error) {
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	st := s.snapshot()
	return st.Rules, st.Generation, nil
}

// RuntimeSnapshot implements meta.RuntimeRepositories.
func (s *Store) RuntimeSnapshot(context.Context) (meta.RuntimeState, error) {
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	return s.snapshot(), nil
}

// GetRuntimeRepository implements meta.RuntimeRepositories.
func (s *Store) GetRuntimeRepository(_ context.Context, name string) (meta.RuntimeRepository, error) {
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	r, ok := s.rt.repos[name]
	if !ok {
		return meta.RuntimeRepository{}, fmt.Errorf("runtime repository %q: %w", name, meta.ErrNotFound)
	}
	return cloneRepo(r), nil
}

// GetRuntimeRule implements meta.RuntimeRules.
func (s *Store) GetRuntimeRule(_ context.Context, name string) (meta.RuntimeRule, error) {
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	r, ok := s.rt.rules[name]
	if !ok {
		return meta.RuntimeRule{}, fmt.Errorf("runtime rule %q: %w", name, meta.ErrNotFound)
	}
	return cloneRule(r), nil
}

// record appends a change of kind and bumps the generation, returning the
// new generation, which a create or update stores as the version (as
// Postgres does, so versions never repeat for a name or across kinds);
// s.rt.mu is held.
func (s *Store) record(kind, action, name, actor string, t time.Time, restoredFrom int64, spec []byte) int64 {
	s.rt.init()
	s.rt.gen++
	if restoredFrom != 0 {
		action = meta.ChangeRestore
	}
	cs := s.rt.changes[kind]
	s.rt.changes[kind] = append(cs, meta.RuntimeChange{
		Kind: kind, ID: int64(len(cs) + 1), Name: name, Action: action, Spec: slices.Clone(spec),
		RestoredFrom: restoredFrom, Actor: actor, Time: dbTime(t),
	})
	return s.rt.gen
}

// checkVersion returns the error for an update or delete of an object at
// version when the current one is at current (ok false: missing).
func checkVersion(kind, action, name string, ok bool, current, version int64) error {
	switch {
	case !ok:
		return fmt.Errorf("%s %s %q: %w", what(kind), action, name, meta.ErrNotFound)
	case current != version:
		return fmt.Errorf("%s %s %q: version is %d: %w", what(kind), action, name, current, meta.ErrConflict)
	}
	return nil
}

// checkRuleRefs returns a *meta.MissingRulesError when a rule in refs is
// not a runtime rule; s.rt.mu is held.
func (s *Store) checkRuleRefs(action, repo string, refs []string) error {
	var missing []string
	for _, r := range refs {
		if _, ok := s.rt.rules[r]; !ok {
			missing = append(missing, r)
		}
	}
	if missing != nil {
		return fmt.Errorf("runtime repository %s %q: %w", action, repo, &meta.MissingRulesError{Repository: repo, Rules: missing})
	}
	return nil
}

// checkMemberRefs returns a *meta.MissingMembersError when a repository
// in refs is not a runtime repository; s.rt.mu is held.
func (s *Store) checkMemberRefs(action, repo string, refs []string) error {
	var missing []string
	for _, r := range refs {
		if _, ok := s.rt.repos[r]; !ok {
			missing = append(missing, r)
		}
	}
	if missing != nil {
		return fmt.Errorf("runtime repository %s %q: %w", action, repo, &meta.MissingMembersError{Repository: repo, Members: missing})
	}
	return nil
}

// CreateRuntimeRepository implements meta.RuntimeRepositories.
func (s *Store) CreateRuntimeRepository(_ context.Context, w meta.RuntimeRepositoryWrite) (meta.RuntimeRepository, error) {
	if err := checkRepoWrite(w, meta.ChangeCreate); err != nil {
		return meta.RuntimeRepository{}, err
	}
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	s.rt.init()
	if _, ok := s.rt.repos[w.Name]; ok {
		return meta.RuntimeRepository{}, fmt.Errorf("runtime repository create %q: %w", w.Name, meta.ErrConflict)
	}
	if err := s.checkRuleRefs(meta.ChangeCreate, w.Name, w.RuleRefs); err != nil {
		return meta.RuntimeRepository{}, err
	}
	if err := s.checkMemberRefs(meta.ChangeCreate, w.Name, w.MemberRefs); err != nil {
		return meta.RuntimeRepository{}, err
	}
	t := dbTime(w.Time)
	r := meta.RuntimeRepository{Name: w.Name, Spec: slices.Clone(w.Spec), RuleRefs: append([]string{}, w.RuleRefs...),
		CreatedBy: w.Actor, CreatedAt: t, UpdatedBy: w.Actor, UpdatedAt: t, Replicated: w.Replicated}
	r.Version = s.record(meta.ChangeKindRepository, meta.ChangeCreate, w.Name, w.Actor, w.Time, w.RestoredFrom, w.Spec)
	s.rt.repos[w.Name] = r
	return cloneRepo(r), nil
}

// UpdateRuntimeRepository implements meta.RuntimeRepositories.
func (s *Store) UpdateRuntimeRepository(_ context.Context, w meta.RuntimeRepositoryWrite) (meta.RuntimeRepository, error) {
	if err := checkRepoWrite(w, meta.ChangeUpdate); err != nil {
		return meta.RuntimeRepository{}, err
	}
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	r, ok := s.rt.repos[w.Name]
	if err := checkVersion(meta.ChangeKindRepository, meta.ChangeUpdate, w.Name, ok, r.Version, w.Version); err != nil {
		return meta.RuntimeRepository{}, err
	}
	if err := s.checkRuleRefs(meta.ChangeUpdate, w.Name, w.RuleRefs); err != nil {
		return meta.RuntimeRepository{}, err
	}
	if err := s.checkMemberRefs(meta.ChangeUpdate, w.Name, w.MemberRefs); err != nil {
		return meta.RuntimeRepository{}, err
	}
	var refused []string
	for _, name := range slices.Sorted(maps.Keys(s.rt.repos)) {
		g := s.rt.repos[name].Spec
		if slices.Contains(meta.GroupMembers(g), w.Name) && !meta.GroupAccepts(g, w.Name, w.Spec) {
			refused = append(refused, name)
		}
	}
	if refused != nil {
		return meta.RuntimeRepository{}, fmt.Errorf("runtime repository update %q: %w", w.Name, &meta.MemberMismatchError{Repository: w.Name, Groups: refused})
	}
	r.Spec, r.RuleRefs, r.UpdatedBy, r.UpdatedAt = slices.Clone(w.Spec), append([]string{}, w.RuleRefs...), w.Actor, dbTime(w.Time)
	r.Replicated = w.Replicated
	r.Version = s.record(meta.ChangeKindRepository, meta.ChangeUpdate, w.Name, w.Actor, w.Time, w.RestoredFrom, w.Spec)
	s.rt.repos[w.Name] = r
	return cloneRepo(r), nil
}

// DeleteRuntimeRepository implements meta.RuntimeRepositories.
func (s *Store) DeleteRuntimeRepository(_ context.Context, w meta.RuntimeRepositoryWrite) error {
	if err := checkRepoWrite(w, meta.ChangeDelete); err != nil {
		return err
	}
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	r, ok := s.rt.repos[w.Name]
	if err := checkVersion(meta.ChangeKindRepository, meta.ChangeDelete, w.Name, ok, r.Version, w.Version); err != nil {
		return err
	}
	var groups []string
	for _, name := range slices.Sorted(maps.Keys(s.rt.repos)) {
		if slices.Contains(meta.GroupMembers(s.rt.repos[name].Spec), w.Name) {
			groups = append(groups, name)
		}
	}
	if groups != nil {
		return fmt.Errorf("runtime repository delete %q: %w", w.Name, &meta.RepositoryInUseError{Repository: w.Name, Groups: groups})
	}
	delete(s.rt.repos, w.Name)
	s.users.mu.Lock()
	s.users.bindings.dropRuntime(w.Name)
	s.users.projects.dropRuntime(w.Name)
	s.users.mu.Unlock()
	s.record(meta.ChangeKindRepository, meta.ChangeDelete, w.Name, w.Actor, w.Time, 0, r.Spec)
	return nil
}

// CreateRuntimeRule implements meta.RuntimeRules.
func (s *Store) CreateRuntimeRule(_ context.Context, w meta.RuntimeRuleWrite) (meta.RuntimeRule, error) {
	if err := checkRuleWrite(w, meta.ChangeCreate); err != nil {
		return meta.RuntimeRule{}, err
	}
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	s.rt.init()
	if _, ok := s.rt.rules[w.Name]; ok {
		return meta.RuntimeRule{}, fmt.Errorf("runtime rule create %q: %w", w.Name, meta.ErrConflict)
	}
	t := dbTime(w.Time)
	r := meta.RuntimeRule{Name: w.Name, Spec: slices.Clone(w.Spec), CreatedBy: w.Actor, CreatedAt: t, UpdatedBy: w.Actor, UpdatedAt: t, Replicated: w.Replicated}
	r.Version = s.record(meta.ChangeKindRule, meta.ChangeCreate, w.Name, w.Actor, w.Time, w.RestoredFrom, w.Spec)
	s.rt.rules[w.Name] = r
	return cloneRule(r), nil
}

// UpdateRuntimeRule implements meta.RuntimeRules.
func (s *Store) UpdateRuntimeRule(_ context.Context, w meta.RuntimeRuleWrite) (meta.RuntimeRule, error) {
	if err := checkRuleWrite(w, meta.ChangeUpdate); err != nil {
		return meta.RuntimeRule{}, err
	}
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	r, ok := s.rt.rules[w.Name]
	if err := checkVersion(meta.ChangeKindRule, meta.ChangeUpdate, w.Name, ok, r.Version, w.Version); err != nil {
		return meta.RuntimeRule{}, err
	}
	r.Spec, r.UpdatedBy, r.UpdatedAt, r.Replicated = slices.Clone(w.Spec), w.Actor, dbTime(w.Time), w.Replicated
	r.Version = s.record(meta.ChangeKindRule, meta.ChangeUpdate, w.Name, w.Actor, w.Time, w.RestoredFrom, w.Spec)
	s.rt.rules[w.Name] = r
	return cloneRule(r), nil
}

// DeleteRuntimeRule implements meta.RuntimeRules.
func (s *Store) DeleteRuntimeRule(_ context.Context, w meta.RuntimeRuleWrite) error {
	if err := checkRuleWrite(w, meta.ChangeDelete); err != nil {
		return err
	}
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	r, ok := s.rt.rules[w.Name]
	if err := checkVersion(meta.ChangeKindRule, meta.ChangeDelete, w.Name, ok, r.Version, w.Version); err != nil {
		return err
	}
	var users []string
	for _, name := range slices.Sorted(maps.Keys(s.rt.repos)) {
		if slices.Contains(s.rt.repos[name].RuleRefs, w.Name) {
			users = append(users, name)
		}
	}
	if users != nil {
		return fmt.Errorf("runtime rule delete %q: %w", w.Name, &meta.RuleInUseError{Rule: w.Name, Repositories: users})
	}
	delete(s.rt.rules, w.Name)
	s.record(meta.ChangeKindRule, meta.ChangeDelete, w.Name, w.Actor, w.Time, 0, r.Spec)
	return nil
}

// ListRuntimeRepositoryChanges implements meta.RuntimeRepositories.
func (s *Store) ListRuntimeRepositoryChanges(_ context.Context, name string, limit int) ([]meta.RuntimeRepositoryChange, error) {
	return s.objectChanges(meta.ChangeKindRepository, name, limit), nil
}

// ListRuntimeRuleChanges implements meta.RuntimeRules.
func (s *Store) ListRuntimeRuleChanges(_ context.Context, name string, limit int) ([]meta.RuntimeChange, error) {
	return s.objectChanges(meta.ChangeKindRule, name, limit), nil
}

func cloneChange(c meta.RuntimeChange) meta.RuntimeChange {
	c.Spec = slices.Clone(c.Spec)
	return c
}

// objectChanges returns up to limit changes of the object of kind named
// name, newest first.
func (s *Store) objectChanges(kind, name string, limit int) []meta.RuntimeChange {
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	if limit <= 0 {
		limit = meta.DefaultChangeLimit
	}
	cs := s.rt.changes[kind]
	out := []meta.RuntimeChange{}
	for i := len(cs) - 1; i >= 0 && len(out) < limit; i-- {
		if cs[i].Name == name {
			out = append(out, cloneChange(cs[i]))
		}
	}
	return out
}

// GetRuntimeChange implements meta.RuntimeRepositories.
func (s *Store) GetRuntimeChange(_ context.Context, kind string, id int64) (change, previous meta.RuntimeChange, err error) {
	if kind != meta.ChangeKindRepository && kind != meta.ChangeKindRule {
		return change, previous, fmt.Errorf("runtime change kind %q: %w", kind, meta.ErrInvalid)
	}
	s.rt.mu.Lock()
	defer s.rt.mu.Unlock()
	cs := s.rt.changes[kind]
	if id < 1 || id > int64(len(cs)) {
		return change, previous, fmt.Errorf("%s change %d: %w", what(kind), id, meta.ErrNotFound)
	}
	change = cloneChange(cs[id-1])
	for i := id - 2; i >= 0; i-- {
		if cs[i].Name == change.Name {
			return change, cloneChange(cs[i]), nil
		}
	}
	return change, previous, nil
}

// changeOrder orders changes as the global log does: by Time, Kind, ID
// ascending (the log is its reverse).
func changeOrder(a, b meta.RuntimeChangeCursor) int {
	return cmp.Or(a.Time.Compare(b.Time), strings.Compare(a.Kind, b.Kind), cmp.Compare(a.ID, b.ID))
}

// ListRuntimeChanges implements meta.RuntimeRepositories.
func (s *Store) ListRuntimeChanges(_ context.Context, f meta.RuntimeChangeFilter) ([]meta.RuntimeChange, error) {
	if f.Kind != "" && f.Kind != meta.ChangeKindRepository && f.Kind != meta.ChangeKindRule {
		return nil, fmt.Errorf("runtime changes kind %q: %w", f.Kind, meta.ErrInvalid)
	}
	if !storableAll(f.Before.Kind) {
		return nil, fmt.Errorf("runtime changes cursor: %w", meta.ErrInvalid)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultChangeLimit
	}
	s.rt.mu.Lock()
	var all []meta.RuntimeChange
	for kind, cs := range s.rt.changes {
		if f.Kind != "" && kind != f.Kind {
			continue
		}
		for _, c := range cs {
			if f.Before.Time.IsZero() || changeOrder(c.Cursor(), f.Before) < 0 {
				all = append(all, cloneChange(c))
			}
		}
	}
	s.rt.mu.Unlock()
	slices.SortFunc(all, func(a, b meta.RuntimeChange) int { return changeOrder(b.Cursor(), a.Cursor()) })
	out := []meta.RuntimeChange{}
	return append(out, all[:min(limit, len(all))]...), nil
}
