package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// jsonEqual reports whether a and b are the same JSON value; the store may
// reorder keys and white space.
func jsonEqual(t *testing.T, a, b []byte) bool {
	t.Helper()
	var va, vb any
	if err := json.Unmarshal(a, &va); err != nil {
		t.Fatalf("%s: %v", a, err)
	}
	if err := json.Unmarshal(b, &vb); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	return reflect.DeepEqual(va, vb)
}

func testRuntimeRepositories(t *testing.T, s Store) {
	ctx := context.Background()
	gen := func() int64 {
		t.Helper()
		g, err := s.RuntimeGeneration(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	if g := gen(); g != 0 {
		t.Fatalf("initial generation = %d, want 0", g)
	}
	if list, g, err := s.ListRuntimeRepositories(ctx); err != nil || len(list) != 0 || g != 0 {
		t.Fatalf("empty list = %v, %d, %v", list, g, err)
	}
	if _, err := s.GetRuntimeRepository(ctx, "npm2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing repository: %v, want ErrNotFound", err)
	}

	spec1 := []byte(`{"name": "npm2", "format": "npm", "upstream": {"url": "https://registry.npmjs.org", "timeout": "1m0s"}}`)
	r, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: spec1, Actor: "alice", Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "npm2" || r.Version != 1 || r.CreatedBy != "alice" || r.UpdatedBy != "alice" ||
		!r.CreatedAt.Equal(us(t0)) || !r.UpdatedAt.Equal(us(t0)) || !jsonEqual(t, r.Spec, spec1) {
		t.Fatalf("created = %+v", r)
	}
	if g := gen(); g != 1 {
		t.Fatalf("generation after create = %d, want 1", g)
	}
	got, err := s.GetRuntimeRepository(ctx, "npm2")
	if err != nil || got.Version != 1 || !jsonEqual(t, got.Spec, spec1) || got.CreatedAt.Location() != time.UTC {
		t.Fatalf("GetRuntimeRepository = %+v, %v", got, err)
	}

	// A second create of the name conflicts and changes nothing.
	if _, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: []byte(`{}`), Actor: "bob", Time: t0}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate create: %v, want ErrConflict", err)
	}
	if g := gen(); g != 1 {
		t.Fatalf("generation after a failed create = %d, want 1", g)
	}

	spec2 := []byte(`{"name": "npm2", "format": "npm", "policy": ["min-age"]}`)
	t1 := t0.Add(time.Hour)
	if _, err := s.UpdateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: spec2, Version: 2, Actor: "bob", Time: t1}); !errors.Is(err, ErrConflict) {
		t.Fatalf("update at a stale version: %v, want ErrConflict", err)
	}
	if _, err := s.UpdateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "nope", Spec: spec2, Version: 1, Actor: "bob", Time: t1}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update of a missing repository: %v, want ErrNotFound", err)
	}
	r, err = s.UpdateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: spec2, Version: 1, Actor: "bob", Time: t1})
	if err != nil {
		t.Fatal(err)
	}
	if r.Version != 2 || r.CreatedBy != "alice" || !r.CreatedAt.Equal(us(t0)) || r.UpdatedBy != "bob" ||
		!r.UpdatedAt.Equal(us(t1)) || !jsonEqual(t, r.Spec, spec2) {
		t.Fatalf("updated = %+v", r)
	}

	spec3 := []byte(`{"name": "a-first"}`)
	if _, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "a-first", Spec: spec3, Actor: "alice", Time: t1}); err != nil {
		t.Fatal(err)
	}
	list, g, err := s.ListRuntimeRepositories(ctx)
	if err != nil || g != 3 || len(list) != 2 || list[0].Name != "a-first" || list[1].Name != "npm2" || list[1].Version != 2 {
		t.Fatalf("list = %+v, generation %d, %v", list, g, err)
	}

	if err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Version: 1, Actor: "carol", Time: t1}); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete at a stale version: %v, want ErrConflict", err)
	}
	if err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Version: 2, Actor: "carol", Time: t1}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Version: 2, Actor: "carol", Time: t1}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v, want ErrNotFound", err)
	}
	if _, err := s.GetRuntimeRepository(ctx, "npm2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted repository: %v, want ErrNotFound", err)
	}
	if g := gen(); g != 4 {
		t.Fatalf("generation after create, update, create, delete = %d, want 4", g)
	}

	// The history holds every successful write, newest first; the delete
	// keeps the removed spec.
	changes, err := s.ListRuntimeRepositoryChanges(ctx, "npm2", 0)
	if err != nil || len(changes) != 3 {
		t.Fatalf("changes = %+v, %v", changes, err)
	}
	for i, want := range []struct {
		action, actor string
		spec          []byte
	}{{ChangeDelete, "carol", spec2}, {ChangeUpdate, "bob", spec2}, {ChangeCreate, "alice", spec1}} {
		c := changes[i]
		if c.Name != "npm2" || c.Action != want.action || c.Actor != want.actor || !jsonEqual(t, c.Spec, want.spec) || c.ID <= 0 {
			t.Errorf("change %d = %+v, want %s by %s", i, c, want.action, want.actor)
		}
		if i > 0 && c.ID >= changes[i-1].ID {
			t.Errorf("changes not newest first: %d then %d", changes[i-1].ID, c.ID)
		}
	}
	if changes, err := s.ListRuntimeRepositoryChanges(ctx, "npm2", 1); err != nil || len(changes) != 1 || changes[0].Action != ChangeDelete {
		t.Fatalf("changes with limit 1 = %+v, %v", changes, err)
	}
	if changes, err := s.ListRuntimeRepositoryChanges(ctx, "never", 0); err != nil || changes == nil || len(changes) != 0 {
		t.Fatalf("changes of an unknown name = %#v, %v", changes, err)
	}

	// A recreated name gets the generation of its create as its version,
	// not 1 again.
	r, err = s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: spec1, Actor: "alice", Time: t1})
	if err != nil || r.Version != 5 {
		t.Fatalf("recreate = %+v, %v; want version 5", r, err)
	}
}

// testRuntimeRepositoryRecreate deletes a repository and creates one of
// the same name: a writer still holding a version read before the delete
// (an HTTP If-Match from a stale page) must conflict, never overwrite or
// delete the new repository, so versions may not repeat for a name.
func testRuntimeRepositoryRecreate(t *testing.T, s Store) {
	ctx := context.Background()
	old := []byte(`{"name": "npm2", "format": "npm"}`)
	r, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: old, Actor: "alice", Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	stale := r.Version
	if err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Version: stale, Actor: "bob", Time: t0}); err != nil {
		t.Fatal(err)
	}
	fresh := []byte(`{"name": "npm2", "format": "npm", "policy": ["min-age"]}`)
	r, err = s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: fresh, Actor: "carol", Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	if r.Version <= stale {
		t.Fatalf("recreated at version %d, not above the deleted repository's %d", r.Version, stale)
	}
	w := RuntimeRepositoryWrite{Name: "npm2", Spec: old, Version: stale, Actor: "dave", Time: t0}
	if _, err := s.UpdateRuntimeRepository(ctx, w); !errors.Is(err, ErrConflict) {
		t.Fatalf("update at the deleted repository's version: %v, want ErrConflict", err)
	}
	if err := s.DeleteRuntimeRepository(ctx, w); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete at the deleted repository's version: %v, want ErrConflict", err)
	}
	got, err := s.GetRuntimeRepository(ctx, "npm2")
	if err != nil || got.Version != r.Version || got.CreatedBy != "carol" || !jsonEqual(t, got.Spec, fresh) {
		t.Fatalf("recreated repository after stale writes = %+v, %v", got, err)
	}
	// An update moves the version on; the version it replaced is stale.
	u, err := s.UpdateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm2", Spec: old, Version: r.Version, Actor: "erin", Time: t0})
	if err != nil || u.Version <= r.Version {
		t.Fatalf("update = %+v, %v; want a version above %d", u, err, r.Version)
	}
}

func testRuntimeRepositoryValidation(t *testing.T, s Store) {
	ctx := context.Background()
	ok := RuntimeRepositoryWrite{Name: "r", Spec: []byte(`{}`), Version: 1, Actor: "a", Time: t0}
	for _, tc := range []struct {
		name string
		mod  func(*RuntimeRepositoryWrite)
	}{
		{"no name", func(w *RuntimeRepositoryWrite) { w.Name = "" }},
		{"no actor", func(w *RuntimeRepositoryWrite) { w.Actor = "" }},
		{"no time", func(w *RuntimeRepositoryWrite) { w.Time = time.Time{} }},
		{"spec not JSON", func(w *RuntimeRepositoryWrite) { w.Spec = []byte(`{`) }},
		{"spec an array", func(w *RuntimeRepositoryWrite) { w.Spec = []byte(`[]`) }},
		{"spec missing", func(w *RuntimeRepositoryWrite) { w.Spec = nil }},
	} {
		w := ok
		tc.mod(&w)
		if _, err := s.CreateRuntimeRepository(ctx, w); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: create: %v, want ErrInvalid", tc.name, err)
		}
	}
	w := ok
	w.Version = 0
	if _, err := s.UpdateRuntimeRepository(ctx, w); !errors.Is(err, ErrInvalid) {
		t.Errorf("update at version 0: %v, want ErrInvalid", err)
	}
	if err := s.DeleteRuntimeRepository(ctx, w); !errors.Is(err, ErrInvalid) {
		t.Errorf("delete at version 0: %v, want ErrInvalid", err)
	}
	if g, err := s.RuntimeGeneration(ctx); err != nil || g != 0 {
		t.Errorf("generation after only invalid writes = %d, %v; want 0", g, err)
	}
}

// testRuntimeRepositoryConcurrent races updates of one repository at the
// same expected version: exactly one wins, the others conflict, and the
// generation counts exactly the successful writes.
func testRuntimeRepositoryConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	if _, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "race", Spec: []byte(`{}`), Actor: "a", Time: t0}); err != nil {
		t.Fatal(err)
	}
	const writers = 8
	var wins, conflicts atomic.Int32
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			_, err := s.UpdateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "race",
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
	if g, err := s.RuntimeGeneration(ctx); err != nil || g != 2 {
		t.Fatalf("generation = %d, %v; want 2", g, err)
	}
}
