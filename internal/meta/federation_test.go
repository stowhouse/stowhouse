package meta

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestPostgresFederation runs the federation rule conformance suite
// against Postgres.
func TestPostgresFederation(t *testing.T) {
	testDSN(t)
	for name, fn := range FederationConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, newTestPostgres(t)) })
	}
}

func testFederationRules(t *testing.T, s Store) {
	ctx := context.Background()
	if list, g, err := s.ListFederationRules(ctx); err != nil || list == nil || len(list) != 0 || g != 0 {
		t.Fatalf("empty list = %#v, %d, %v", list, g, err)
	}
	if _, err := s.GetFederationRule(ctx, "ci"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing rule: %v, want ErrNotFound", err)
	}
	if _, err := s.GetFederationRule(ctx, "bad\x00name"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unstorable name: %v, want ErrNotFound", err)
	}

	// The generation is federation's own: other runtime writes leave it.
	if _, err := s.CreateRuntimeRule(ctx, RuntimeRuleWrite{Name: "age", Spec: []byte(`{}`), Actor: "alice", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if g, err := s.FederationRuleGeneration(ctx); err != nil || g != 0 {
		t.Fatalf("generation after a policy rule write = %d, %v; want 0", g, err)
	}

	spec1 := []byte(`{"name": "ci", "issuer": "https://issuer.example", "audience": "stowhouse", "claims": {"sub": "x"}}`)
	r, err := s.CreateFederationRule(ctx, FederationRuleWrite{Name: "ci", Spec: spec1, Actor: "alice", Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "ci" || r.Version != 1 || r.CreatedBy != "alice" || r.UpdatedBy != "alice" ||
		!r.CreatedAt.Equal(us(t0)) || !r.UpdatedAt.Equal(us(t0)) || !jsonEqual(t, r.Spec, spec1) {
		t.Fatalf("created = %+v", r)
	}
	if got, err := s.GetFederationRule(ctx, "ci"); err != nil || got.Version != 1 || !jsonEqual(t, got.Spec, spec1) || got.CreatedAt.Location() != time.UTC {
		t.Fatalf("GetFederationRule = %+v, %v", got, err)
	}
	if _, err := s.CreateFederationRule(ctx, FederationRuleWrite{Name: "ci", Spec: []byte(`{}`), Actor: "bob", Time: t0}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate create: %v, want ErrConflict", err)
	}

	spec2 := []byte(`{"name": "ci", "issuer": "https://issuer.example", "audience": "stowhouse", "claims": {"sub": "y"}}`)
	t1 := t0.Add(time.Hour)
	if _, err := s.UpdateFederationRule(ctx, FederationRuleWrite{Name: "ci", Spec: spec2, Version: 7, Actor: "bob", Time: t1}); !errors.Is(err, ErrConflict) {
		t.Fatalf("update at a stale version: %v, want ErrConflict", err)
	}
	if _, err := s.UpdateFederationRule(ctx, FederationRuleWrite{Name: "nope", Spec: spec2, Version: 1, Actor: "bob", Time: t1}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update of a missing rule: %v, want ErrNotFound", err)
	}
	r, err = s.UpdateFederationRule(ctx, FederationRuleWrite{Name: "ci", Spec: spec2, Version: 1, Actor: "bob", Time: t1})
	if err != nil || r.Version != 2 || r.CreatedBy != "alice" || !r.CreatedAt.Equal(us(t0)) || r.UpdatedBy != "bob" ||
		!r.UpdatedAt.Equal(us(t1)) || !jsonEqual(t, r.Spec, spec2) {
		t.Fatalf("updated = %+v, %v", r, err)
	}
	// Byte order, not a locale's: "B" sorts before "a".
	for _, name := range []string{"a-first", "B-upper"} {
		if _, err := s.CreateFederationRule(ctx, FederationRuleWrite{Name: name, Spec: []byte(`{}`), Actor: "alice", Time: t1}); err != nil {
			t.Fatal(err)
		}
	}
	list, g, err := s.ListFederationRules(ctx)
	if err != nil || g != 4 || len(list) != 3 || list[0].Name != "B-upper" || list[1].Name != "a-first" ||
		list[2].Name != "ci" || list[2].Version != 2 {
		t.Fatalf("list = %+v, generation %d, %v", list, g, err)
	}

	if err := s.DeleteFederationRule(ctx, FederationRuleWrite{Name: "ci", Version: 1, Actor: "carol", Time: t1}); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete at a stale version: %v, want ErrConflict", err)
	}
	if err := s.DeleteFederationRule(ctx, FederationRuleWrite{Name: "ci", Version: 2, Actor: "carol", Time: t1}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteFederationRule(ctx, FederationRuleWrite{Name: "ci", Version: 2, Actor: "carol", Time: t1}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v, want ErrNotFound", err)
	}
	if g, err := s.FederationRuleGeneration(ctx); err != nil || g != 5 {
		t.Fatalf("generation = %d, %v; want 5", g, err)
	}
	if g, err := s.RuntimeGeneration(ctx); err != nil || g != 1 {
		t.Fatalf("runtime generation = %d, %v; want 1 (federation writes leave it)", g, err)
	}

	changes, err := s.ListFederationRuleChanges(ctx, "ci", 0)
	if err != nil || len(changes) != 3 {
		t.Fatalf("changes = %+v, %v", changes, err)
	}
	for i, want := range []struct {
		action, actor string
		spec          []byte
		at            time.Time
	}{
		{ChangeDelete, "carol", spec2, t1},
		{ChangeUpdate, "bob", spec2, t1},
		{ChangeCreate, "alice", spec1, t0},
	} {
		c := changes[i]
		if c.Name != "ci" || c.Action != want.action || c.Actor != want.actor || !c.Time.Equal(us(want.at)) ||
			c.Time.Location() != time.UTC || !jsonEqual(t, c.Spec, want.spec) {
			t.Errorf("change %d = %+v, want %+v", i, c, want)
		}
		if i > 0 && c.ID >= changes[i-1].ID {
			t.Errorf("change IDs not newest first: %d then %d", changes[i-1].ID, c.ID)
		}
	}
	if limited, err := s.ListFederationRuleChanges(ctx, "ci", 1); err != nil || len(limited) != 1 || limited[0].Action != ChangeDelete {
		t.Fatalf("limit 1 = %+v, %v", limited, err)
	}
	for _, name := range []string{"never", "bad\x00name"} {
		if none, err := s.ListFederationRuleChanges(ctx, name, 0); err != nil || none == nil || len(none) != 0 {
			t.Fatalf("changes of %q = %#v, %v; want empty", name, none, err)
		}
	}
	if rc, err := s.ListRuntimeRuleChanges(ctx, "ci", 0); err != nil || len(rc) != 0 {
		t.Fatalf("policy rule history holds federation changes: %+v, %v", rc, err)
	}
}

func testFederationRuleValidation(t *testing.T, s Store) {
	ctx := context.Background()
	ok := FederationRuleWrite{Name: "r", Spec: []byte(`{}`), Version: 1, Actor: "a", Time: t0}
	for _, tc := range []struct {
		name string
		mod  func(*FederationRuleWrite)
	}{
		{"no name", func(w *FederationRuleWrite) { w.Name = "" }},
		{"no actor", func(w *FederationRuleWrite) { w.Actor = "" }},
		{"no time", func(w *FederationRuleWrite) { w.Time = time.Time{} }},
		{"spec not JSON", func(w *FederationRuleWrite) { w.Spec = []byte(`{`) }},
		{"spec an array", func(w *FederationRuleWrite) { w.Spec = []byte(`[]`) }},
		{"spec missing", func(w *FederationRuleWrite) { w.Spec = nil }},
		{"spec with NUL", func(w *FederationRuleWrite) { w.Spec = []byte(`{"a": "\u0000"}`) }},
		{"name not storable", func(w *FederationRuleWrite) { w.Name = "a\x00b" }},
		{"actor not UTF-8", func(w *FederationRuleWrite) { w.Actor = "\xff" }},
	} {
		w := ok
		tc.mod(&w)
		if _, err := s.CreateFederationRule(ctx, w); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: create: %v, want ErrInvalid", tc.name, err)
		}
		if _, err := s.UpdateFederationRule(ctx, w); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: update: %v, want ErrInvalid", tc.name, err)
		}
	}
	w := ok
	w.Version = 0
	if _, err := s.UpdateFederationRule(ctx, w); !errors.Is(err, ErrInvalid) {
		t.Errorf("update at version 0: %v, want ErrInvalid", err)
	}
	if err := s.DeleteFederationRule(ctx, w); !errors.Is(err, ErrInvalid) {
		t.Errorf("delete at version 0: %v, want ErrInvalid", err)
	}
	if err := s.DeleteFederationRule(ctx, FederationRuleWrite{Name: "r", Version: 1, Time: t0}); !errors.Is(err, ErrInvalid) {
		t.Errorf("delete without an actor: %v, want ErrInvalid", err)
	}
	if g, err := s.FederationRuleGeneration(ctx); err != nil || g != 0 {
		t.Errorf("generation after only invalid writes = %d, %v; want 0", g, err)
	}
}

// testFederationRuleConcurrent races updates of one rule at the same
// expected version: exactly one wins, the others conflict, and the
// generation counts exactly the successful writes.
func testFederationRuleConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	if _, err := s.CreateFederationRule(ctx, FederationRuleWrite{Name: "race", Spec: []byte(`{}`), Actor: "a", Time: t0}); err != nil {
		t.Fatal(err)
	}
	const writers = 8
	var wins, conflicts atomic.Int32
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			_, err := s.UpdateFederationRule(ctx, FederationRuleWrite{Name: "race",
				Spec: fmt.Appendf(nil, `{"n": %d}`, i), Version: 1, Actor: "a", Time: t0})
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, ErrConflict):
				conflicts.Add(1)
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 || conflicts.Load() != writers-1 {
		t.Fatalf("wins %d, conflicts %d; want 1 and %d", wins.Load(), conflicts.Load(), writers-1)
	}
	if g, err := s.FederationRuleGeneration(ctx); err != nil || g != 2 {
		t.Fatalf("generation = %d, %v; want 2", g, err)
	}
	if c, err := s.ListFederationRuleChanges(ctx, "race", 0); err != nil || len(c) != 2 {
		t.Fatalf("history = %d changes, %v; want 2 (the losers leave none)", len(c), err)
	}
}

// testFederationRuleRecreate shows a version read before a delete cannot
// overwrite a rule recreated under the same name.
func testFederationRuleRecreate(t *testing.T, s Store) {
	ctx := context.Background()
	r, err := s.CreateFederationRule(ctx, FederationRuleWrite{Name: "x", Spec: []byte(`{}`), Actor: "a", Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteFederationRule(ctx, FederationRuleWrite{Name: "x", Version: r.Version, Actor: "a", Time: t0}); err != nil {
		t.Fatal(err)
	}
	again, err := s.CreateFederationRule(ctx, FederationRuleWrite{Name: "x", Spec: []byte(`{"n": 2}`), Actor: "a", Time: t0})
	if err != nil || again.Version == r.Version {
		t.Fatalf("recreated = %+v, %v; want a new version", again, err)
	}
	if _, err := s.UpdateFederationRule(ctx, FederationRuleWrite{Name: "x", Spec: []byte(`{}`), Version: r.Version, Actor: "a", Time: t0}); !errors.Is(err, ErrConflict) {
		t.Fatalf("update with the deleted rule's version: %v, want ErrConflict", err)
	}
}
