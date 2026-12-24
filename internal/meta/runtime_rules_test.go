package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

func testRuntimeRules(t *testing.T, s Store) {
	ctx := context.Background()
	if list, g, err := s.ListRuntimeRules(ctx); err != nil || list == nil || len(list) != 0 || g != 0 {
		t.Fatalf("empty list = %#v, %d, %v", list, g, err)
	}
	if _, err := s.GetRuntimeRule(ctx, "age"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing rule: %v, want ErrNotFound", err)
	}

	// Rules and repositories share one generation: versions never repeat
	// across the kinds.
	if _, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: []byte(`{}`), Actor: "alice", Time: t0}); err != nil {
		t.Fatal(err)
	}
	spec1 := []byte(`{"name": "age", "type": "min-age", "min_age": "72h0m0s"}`)
	r, err := s.CreateRuntimeRule(ctx, RuntimeRuleWrite{Name: "age", Spec: spec1, Actor: "alice", Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "age" || r.Version != 2 || r.CreatedBy != "alice" || r.UpdatedBy != "alice" ||
		!r.CreatedAt.Equal(us(t0)) || !r.UpdatedAt.Equal(us(t0)) || !jsonEqual(t, r.Spec, spec1) {
		t.Fatalf("created = %+v", r)
	}
	if got, err := s.GetRuntimeRule(ctx, "age"); err != nil || got.Version != 2 || !jsonEqual(t, got.Spec, spec1) || got.CreatedAt.Location() != time.UTC {
		t.Fatalf("GetRuntimeRule = %+v, %v", got, err)
	}
	if _, err := s.CreateRuntimeRule(ctx, RuntimeRuleWrite{Name: "age", Spec: []byte(`{}`), Actor: "bob", Time: t0}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate create: %v, want ErrConflict", err)
	}

	spec2 := []byte(`{"name": "age", "type": "min-age", "min_age": "24h0m0s"}`)
	t1 := t0.Add(time.Hour)
	if _, err := s.UpdateRuntimeRule(ctx, RuntimeRuleWrite{Name: "age", Spec: spec2, Version: 1, Actor: "bob", Time: t1}); !errors.Is(err, ErrConflict) {
		t.Fatalf("update at a stale version: %v, want ErrConflict", err)
	}
	if _, err := s.UpdateRuntimeRule(ctx, RuntimeRuleWrite{Name: "nope", Spec: spec2, Version: 2, Actor: "bob", Time: t1}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update of a missing rule: %v, want ErrNotFound", err)
	}
	r, err = s.UpdateRuntimeRule(ctx, RuntimeRuleWrite{Name: "age", Spec: spec2, Version: 2, Actor: "bob", Time: t1})
	if err != nil || r.Version != 3 || r.CreatedBy != "alice" || r.UpdatedBy != "bob" || !r.UpdatedAt.Equal(us(t1)) || !jsonEqual(t, r.Spec, spec2) {
		t.Fatalf("updated = %+v, %v", r, err)
	}
	if _, err := s.CreateRuntimeRule(ctx, RuntimeRuleWrite{Name: "a-first", Spec: []byte(`{"name": "a-first"}`), Actor: "alice", Time: t1}); err != nil {
		t.Fatal(err)
	}
	list, g, err := s.ListRuntimeRules(ctx)
	if err != nil || g != 4 || len(list) != 2 || list[0].Name != "a-first" || list[1].Name != "age" || list[1].Version != 3 {
		t.Fatalf("list = %+v, generation %d, %v", list, g, err)
	}

	if err := s.DeleteRuntimeRule(ctx, RuntimeRuleWrite{Name: "age", Version: 2, Actor: "carol", Time: t1}); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete at a stale version: %v, want ErrConflict", err)
	}
	if err := s.DeleteRuntimeRule(ctx, RuntimeRuleWrite{Name: "age", Version: 3, Actor: "carol", Time: t1}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRuntimeRule(ctx, RuntimeRuleWrite{Name: "age", Version: 3, Actor: "carol", Time: t1}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v, want ErrNotFound", err)
	}
	if g, err := s.RuntimeGeneration(ctx); err != nil || g != 5 {
		t.Fatalf("generation = %d, %v; want 5", g, err)
	}

	changes, err := s.ListRuntimeRuleChanges(ctx, "age", 0)
	if err != nil || len(changes) != 3 {
		t.Fatalf("changes = %+v, %v", changes, err)
	}
	for i, want := range []struct {
		action, actor string
		spec          []byte
	}{{ChangeDelete, "carol", spec2}, {ChangeUpdate, "bob", spec2}, {ChangeCreate, "alice", spec1}} {
		c := changes[i]
		if c.Kind != ChangeKindRule || c.Name != "age" || c.Action != want.action || c.Actor != want.actor ||
			!jsonEqual(t, c.Spec, want.spec) || c.ID <= 0 || c.RestoredFrom != 0 {
			t.Errorf("change %d = %+v, want %s by %s", i, c, want.action, want.actor)
		}
		if i > 0 && c.ID >= changes[i-1].ID {
			t.Errorf("changes not newest first: %d then %d", changes[i-1].ID, c.ID)
		}
	}
	if changes, err := s.ListRuntimeRuleChanges(ctx, "age", 1); err != nil || len(changes) != 1 || changes[0].Action != ChangeDelete {
		t.Fatalf("changes with limit 1 = %+v, %v", changes, err)
	}
	// The kinds keep separate histories: no repository named "age".
	if changes, err := s.ListRuntimeRepositoryChanges(ctx, "age", 0); err != nil || len(changes) != 0 {
		t.Fatalf("repository changes of a rule's name = %+v, %v", changes, err)
	}
	if changes, err := s.ListRuntimeRuleChanges(ctx, "npm2", 0); err != nil || changes == nil || len(changes) != 0 {
		t.Fatalf("rule changes of a repository's name = %#v, %v", changes, err)
	}

	// Rule writes are validated as repository writes are.
	for _, w := range []RuntimeRuleWrite{
		{Spec: []byte(`{}`), Actor: "a", Time: t0},
		{Name: "r", Spec: []byte(`[]`), Actor: "a", Time: t0},
		{Name: "r", Spec: []byte(`{}`), Actor: "a"},
		{Name: "r", Spec: []byte(`{}`), Actor: "a", Time: t0, RestoredFrom: -1},
	} {
		if _, err := s.CreateRuntimeRule(ctx, w); !errors.Is(err, ErrInvalid) {
			t.Errorf("create %+v: %v, want ErrInvalid", w, err)
		}
	}
	if err := s.DeleteRuntimeRule(ctx, RuntimeRuleWrite{Name: "a-first", Actor: "a", Time: t0}); !errors.Is(err, ErrInvalid) {
		t.Errorf("delete at version 0: %v, want ErrInvalid", err)
	}
	if err := s.DeleteRuntimeRule(ctx, RuntimeRuleWrite{Name: "a-first", Version: 4, RestoredFrom: 1, Actor: "a", Time: t0}); !errors.Is(err, ErrInvalid) {
		t.Errorf("delete restoring a change: %v, want ErrInvalid", err)
	}
	if g, err := s.RuntimeGeneration(ctx); err != nil || g != 5 {
		t.Fatalf("generation after invalid writes = %d, %v; want 5", g, err)
	}
}

// testRuntimeRuleRefs checks the referential integrity between runtime
// repositories and the runtime rules they name.
func testRuntimeRuleRefs(t *testing.T, s Store) {
	ctx := context.Background()
	gen := func() int64 {
		t.Helper()
		g, err := s.RuntimeGeneration(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	spec := []byte(`{"name": "x"}`)

	// A repository may not name a rule that does not exist.
	_, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: spec, RuleRefs: []string{"age", "mal"}, Actor: "a", Time: t0})
	var missing *MissingRulesError
	if !errors.Is(err, ErrConflict) || !errors.As(err, &missing) || missing.Repository != "npm2" || !slices.Equal(missing.Rules, []string{"age", "mal"}) {
		t.Fatalf("create naming missing rules: %v, want a MissingRulesError for age and mal", err)
	}
	if g := gen(); g != 0 {
		t.Fatalf("generation after a refused create = %d, want 0", g)
	}
	age, err := s.CreateRuntimeRule(ctx, RuntimeRuleWrite{Name: "age", Spec: spec, Actor: "a", Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: spec, RuleRefs: []string{"age", "mal"}, Actor: "a", Time: t0}); !errors.As(err, &missing) || !slices.Equal(missing.Rules, []string{"mal"}) {
		t.Fatalf("create naming one missing rule: %v, want a MissingRulesError for mal", err)
	}
	npm2, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: spec, RuleRefs: []string{"age"}, Actor: "a", Time: t0})
	if err != nil || !slices.Equal(npm2.RuleRefs, []string{"age"}) {
		t.Fatalf("create naming a rule = %+v, %v", npm2, err)
	}
	if got, err := s.GetRuntimeRepository(ctx, "npm2"); err != nil || !slices.Equal(got.RuleRefs, []string{"age"}) {
		t.Fatalf("GetRuntimeRepository = %+v, %v", got, err)
	}
	pypi2, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "pypi2", Spec: spec, RuleRefs: []string{"age"}, Actor: "a", Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "plain", Spec: spec, Actor: "a", Time: t0})
	if err != nil || plain.RuleRefs == nil || len(plain.RuleRefs) != 0 {
		t.Fatalf("repository naming no rules = %#v, %v; want empty, non-nil RuleRefs", plain, err)
	}

	// A rule in use cannot be deleted; the error names its users by name.
	g := gen()
	err = s.DeleteRuntimeRule(ctx, RuntimeRuleWrite{Name: "age", Version: age.Version, Actor: "a", Time: t0})
	var inUse *RuleInUseError
	if !errors.Is(err, ErrConflict) || !errors.As(err, &inUse) || inUse.Rule != "age" || !slices.Equal(inUse.Repositories, []string{"npm2", "pypi2"}) {
		t.Fatalf("delete of a rule in use: %v, want a RuleInUseError naming npm2 and pypi2", err)
	}
	if gen() != g {
		t.Fatal("a refused delete moved the generation")
	}
	if _, err := s.GetRuntimeRule(ctx, "age"); err != nil {
		t.Fatalf("rule after a refused delete: %v", err)
	}
	// A stale version is still a plain conflict, not an in-use error.
	err = s.DeleteRuntimeRule(ctx, RuntimeRuleWrite{Name: "age", Version: age.Version + 100, Actor: "a", Time: t0})
	if !errors.Is(err, ErrConflict) || errors.As(err, &inUse) {
		t.Fatalf("delete at a stale version: %v, want ErrConflict without RuleInUseError", err)
	}

	// Dropping the references frees the rule.
	if _, err := s.UpdateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: spec, Version: npm2.Version, Actor: "a", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "pypi2", Version: pypi2.Version, Actor: "a", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRuntimeRule(ctx, RuntimeRuleWrite{Name: "age", Version: age.Version, Actor: "a", Time: t0}); err != nil {
		t.Fatalf("delete of a rule no longer named: %v", err)
	}
	// An update naming the deleted rule is refused.
	if _, err := s.UpdateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "plain", Spec: spec, RuleRefs: []string{"age"}, Version: plain.Version, Actor: "a", Time: t0}); !errors.As(err, &missing) || !errors.Is(err, ErrConflict) {
		t.Fatalf("update naming a deleted rule: %v, want a MissingRulesError", err)
	}
	if got, err := s.GetRuntimeRepository(ctx, "plain"); err != nil || got.Version != plain.Version {
		t.Fatalf("repository after a refused update = %+v, %v", got, err)
	}
	for _, refs := range [][]string{{""}, {"bad\x00"}} {
		if _, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "r", Spec: spec, RuleRefs: refs, Actor: "a", Time: t0}); !errors.Is(err, ErrInvalid) {
			t.Errorf("rule references %q: %v, want ErrInvalid", refs, err)
		}
	}
}

// testRuntimeRuleRefsConcurrent races deleting a rule against creating
// repositories that name it: whatever the interleaving, no repository may
// end up naming a rule that does not exist.
func testRuntimeRuleRefsConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	spec := []byte(`{}`)
	for round := range 5 {
		rule := fmt.Sprintf("rule%d", round)
		r, err := s.CreateRuntimeRule(ctx, RuntimeRuleWrite{Name: rule, Spec: spec, Actor: "a", Time: t0})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Go(func() {
			if err := s.DeleteRuntimeRule(ctx, RuntimeRuleWrite{Name: rule, Version: r.Version, Actor: "a", Time: t0}); err != nil && !errors.Is(err, ErrConflict) {
				t.Error(err)
			}
		})
		for i := range 4 {
			wg.Go(func() {
				_, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: fmt.Sprintf("%s-repo%d", rule, i),
					Spec: spec, RuleRefs: []string{rule}, Actor: "a", Time: t0})
				if err != nil && !errors.Is(err, ErrConflict) {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		st, err := s.RuntimeSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		exists := slices.ContainsFunc(st.Rules, func(r RuntimeRule) bool { return r.Name == rule })
		for _, repo := range st.Repositories {
			if slices.Contains(repo.RuleRefs, rule) && !exists {
				t.Fatalf("round %d: repository %s names deleted rule %s", round, repo.Name, rule)
			}
		}
	}
}

func testRuntimeSnapshot(t *testing.T, s Store) {
	ctx := context.Background()
	if st, err := s.RuntimeSnapshot(ctx); err != nil || st.Generation != 0 || st.Repositories == nil || st.Rules == nil ||
		len(st.Repositories)+len(st.Rules) != 0 {
		t.Fatalf("empty snapshot = %#v, %v", st, err)
	}
	for _, name := range []string{"rb", "ra"} {
		if _, err := s.CreateRuntimeRule(ctx, RuntimeRuleWrite{Name: name, Spec: []byte(`{}`), Actor: "a", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: []byte(`{}`), RuleRefs: []string{"rb"}, Actor: "a", Time: t0}); err != nil {
		t.Fatal(err)
	}
	st, err := s.RuntimeSnapshot(ctx)
	if err != nil || st.Generation != 3 || len(st.Rules) != 2 || st.Rules[0].Name != "ra" || st.Rules[1].Name != "rb" ||
		len(st.Repositories) != 1 || st.Repositories[0].Name != "npm2" || !slices.Equal(st.Repositories[0].RuleRefs, []string{"rb"}) {
		t.Fatalf("snapshot = %+v, %v", st, err)
	}
	if repos, g, err := s.ListRuntimeRepositories(ctx); err != nil || g != 3 || len(repos) != 1 {
		t.Fatalf("ListRuntimeRepositories = %+v, %d, %v", repos, g, err)
	}
}

// testRuntimeRestore writes back earlier changes: a restore is a create or
// update recorded as ChangeRestore with the change it wrote back, and every
// change can be read with the one before it.
func testRuntimeRestore(t *testing.T, s Store) {
	ctx := context.Background()
	spec1 := []byte(`{"n": 1}`)
	spec2 := []byte(`{"n": 2}`)
	r, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: spec1, Actor: "alice", Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	if r, err = s.UpdateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: spec2, Version: r.Version, Actor: "bob", Time: t0}); err != nil {
		t.Fatal(err)
	}
	hist, err := s.ListRuntimeRepositoryChanges(ctx, "npm2", 0)
	if err != nil || len(hist) != 2 {
		t.Fatalf("history = %+v, %v", hist, err)
	}
	created, updated := hist[1], hist[0]

	// Restore by update.
	r, err = s.UpdateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: created.Spec, Version: r.Version,
		RestoredFrom: created.ID, Actor: "carol", Time: t0})
	if err != nil || !jsonEqual(t, r.Spec, spec1) {
		t.Fatalf("restore by update = %+v, %v", r, err)
	}
	// Delete, then restore by create.
	if err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Version: r.Version, Actor: "dave", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if r, err = s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: updated.Spec,
		RestoredFrom: updated.ID, Actor: "erin", Time: t0}); err != nil || !jsonEqual(t, r.Spec, spec2) || r.CreatedBy != "erin" {
		t.Fatalf("restore by create = %+v, %v", r, err)
	}
	hist, err = s.ListRuntimeRepositoryChanges(ctx, "npm2", 0)
	if err != nil || len(hist) != 5 {
		t.Fatalf("history = %+v, %v", hist, err)
	}
	for i, want := range []struct {
		action   string
		restored int64
	}{{ChangeRestore, updated.ID}, {ChangeDelete, 0}, {ChangeRestore, created.ID}, {ChangeUpdate, 0}, {ChangeCreate, 0}} {
		if c := hist[i]; c.Action != want.action || c.RestoredFrom != want.restored || c.Kind != ChangeKindRepository {
			t.Errorf("change %d = %+v, want %s restoring %d", i, c, want.action, want.restored)
		}
	}

	// Rules restore the same way.
	rule, err := s.CreateRuntimeRule(ctx, RuntimeRuleWrite{Name: "age", Spec: spec1, Actor: "a", Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	ruleHist, err := s.ListRuntimeRuleChanges(ctx, "age", 0)
	if err != nil || len(ruleHist) != 1 {
		t.Fatalf("rule history = %+v, %v", ruleHist, err)
	}
	if _, err := s.UpdateRuntimeRule(ctx, RuntimeRuleWrite{Name: "age", Spec: spec1, Version: rule.Version,
		RestoredFrom: ruleHist[0].ID, Actor: "a", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if ruleHist, err = s.ListRuntimeRuleChanges(ctx, "age", 1); err != nil || ruleHist[0].Action != ChangeRestore || ruleHist[0].RestoredFrom == 0 {
		t.Fatalf("rule restore recorded as %+v, %v", ruleHist, err)
	}

	// GetRuntimeChange returns a change with the one before it of the same
	// object, and none before an object's first.
	c, prev, err := s.GetRuntimeChange(ctx, ChangeKindRepository, hist[0].ID)
	if err != nil || c.ID != hist[0].ID || c.Name != "npm2" || c.Action != ChangeRestore || c.RestoredFrom != updated.ID ||
		c.Kind != ChangeKindRepository || !jsonEqual(t, c.Spec, spec2) || prev.ID != hist[1].ID || prev.Action != ChangeDelete {
		t.Fatalf("GetRuntimeChange(latest) = %+v, %+v, %v", c, prev, err)
	}
	c, prev, err = s.GetRuntimeChange(ctx, ChangeKindRepository, created.ID)
	if err != nil || c.Action != ChangeCreate || prev.ID != 0 {
		t.Fatalf("GetRuntimeChange(first) = %+v, %+v, %v; want no previous", c, prev, err)
	}
	c, prev, err = s.GetRuntimeChange(ctx, ChangeKindRule, ruleHist[0].ID)
	if err != nil || c.Kind != ChangeKindRule || c.Name != "age" || prev.Action != ChangeCreate || prev.Kind != ChangeKindRule {
		t.Fatalf("GetRuntimeChange(rule) = %+v, %+v, %v", c, prev, err)
	}
	if _, _, err := s.GetRuntimeChange(ctx, ChangeKindRule, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown change: %v, want ErrNotFound", err)
	}
	if _, _, err := s.GetRuntimeChange(ctx, "token", 1); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown kind: %v, want ErrInvalid", err)
	}
}

// testRuntimeChanges pages the global changes log: both kinds, newest
// first by time, then kind, then ID.
func testRuntimeChanges(t *testing.T, s Store) {
	ctx := context.Background()
	if cs, err := s.ListRuntimeChanges(ctx, RuntimeChangeFilter{}); err != nil || cs == nil || len(cs) != 0 {
		t.Fatalf("empty log = %#v, %v", cs, err)
	}
	t1, t2 := t0.Add(time.Minute), t0.Add(2*time.Minute)
	spec := []byte(`{}`)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Written out of time order, with ties across and within the kinds.
	_, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "r1", Spec: spec, Actor: "a", Time: t1})
	must(err)
	_, err = s.CreateRuntimeRule(ctx, RuntimeRuleWrite{Name: "p1", Spec: spec, Actor: "a", Time: t1})
	must(err)
	_, err = s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "r2", Spec: spec, Actor: "a", Time: t0})
	must(err)
	_, err = s.CreateRuntimeRule(ctx, RuntimeRuleWrite{Name: "p2", Spec: spec, Actor: "a", Time: t2})
	must(err)
	_, err = s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "r3", Spec: spec, Actor: "a", Time: t1})
	must(err)

	key := func(c RuntimeChange) string { return c.Kind + ":" + c.Name }
	want := []string{"rule:p2", "rule:p1", "repository:r3", "repository:r1", "repository:r2"}
	all, err := s.ListRuntimeChanges(ctx, RuntimeChangeFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range all {
		got = append(got, key(c))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("log = %v, want %v", got, want)
	}
	if c := all[0]; c.ID == 0 || c.Action != ChangeCreate || c.Actor != "a" || !c.Time.Equal(us(t2)) {
		t.Errorf("newest change = %+v", c)
	}

	// Pages of two continue from the last change's cursor.
	got = nil
	var before RuntimeChangeCursor
	for range 4 {
		page, err := s.ListRuntimeChanges(ctx, RuntimeChangeFilter{Before: before, Limit: 2})
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		if len(page) > 2 {
			t.Fatalf("page of %d", len(page))
		}
		for _, c := range page {
			got = append(got, key(c))
		}
		before = page[len(page)-1].Cursor()
	}
	if !slices.Equal(got, want) {
		t.Fatalf("paged log = %v, want %v", got, want)
	}

	rules, err := s.ListRuntimeChanges(ctx, RuntimeChangeFilter{Kind: ChangeKindRule})
	if err != nil || len(rules) != 2 || key(rules[0]) != "rule:p2" || key(rules[1]) != "rule:p1" {
		t.Fatalf("rule log = %+v, %v", rules, err)
	}
	repos, err := s.ListRuntimeChanges(ctx, RuntimeChangeFilter{Kind: ChangeKindRepository, Before: all[2].Cursor()})
	if err != nil || len(repos) != 2 || key(repos[0]) != "repository:r1" || key(repos[1]) != "repository:r2" {
		t.Fatalf("repository log after r3 = %+v, %v", repos, err)
	}
	if _, err := s.ListRuntimeChanges(ctx, RuntimeChangeFilter{Kind: "token"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown kind: %v, want ErrInvalid", err)
	}
}
