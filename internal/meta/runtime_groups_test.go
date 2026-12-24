package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
)

// testRuntimeGroupMembers checks that a runtime repository a runtime group
// names as a member cannot be deleted, and can once no group names it.
func testRuntimeGroupMembers(t *testing.T, s Store) {
	ctx := context.Background()
	create := func(name, spec string) RuntimeRepository {
		t.Helper()
		r, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: name, Spec: []byte(spec), Actor: "a", Time: t0})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	files := create("files", `{"name": "files", "format": "generic", "type": "hosted"}`)
	create("other", `{"name": "other", "format": "generic", "type": "hosted"}`)
	g2 := create("group-b", `{"name": "group-b", "format": "generic", "type": "group", "group": {"members": ["other", "files"]}}`)
	g1 := create("group-a", `{"name": "group-a", "format": "generic", "type": "group", "group": {"members": ["files"]}}`)
	// A specification whose members are not a list names nothing.
	create("odd", `{"name": "odd", "group": {"members": "files"}}`)

	gen := func() int64 {
		g, err := s.RuntimeGeneration(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	g := gen()
	err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "files", Version: files.Version, Actor: "a", Time: t0})
	var inUse *RepositoryInUseError
	if !errors.Is(err, ErrConflict) || !errors.As(err, &inUse) || inUse.Repository != "files" || !slices.Equal(inUse.Groups, []string{"group-a", "group-b"}) {
		t.Fatalf("delete of a group member: %v, want a RepositoryInUseError naming group-a and group-b", err)
	}
	if gen() != g {
		t.Fatal("a refused delete moved the generation")
	}
	// A stale version is still a plain conflict.
	err = s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "files", Version: files.Version + 100, Actor: "a", Time: t0})
	if !errors.Is(err, ErrConflict) || errors.As(err, &inUse) {
		t.Fatalf("delete at a stale version: %v, want ErrConflict without RepositoryInUseError", err)
	}
	// A group itself, which nothing names, can be deleted, and then its
	// members are free.
	for _, r := range []RuntimeRepository{g1, g2} {
		if err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: r.Name, Version: r.Version, Actor: "a", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "files", Version: files.Version, Actor: "a", Time: t0}); err != nil {
		t.Fatalf("delete of a repository no group names: %v", err)
	}
	if got := GroupMembers([]byte(`not json`)); got != nil {
		t.Errorf("GroupMembers of invalid JSON = %v", got)
	}
}

// testRuntimeGroupMemberRefs checks that a group naming runtime members
// (MemberRefs) is stored only while they exist, checked under the write
// lock: a group create racing a member delete leaves either the group and
// its member or neither, never a group naming a deleted repository.
func testRuntimeGroupMemberRefs(t *testing.T, s Store) {
	ctx := context.Background()
	groupSpec := func(name string, members ...string) []byte {
		q := make([]string, len(members))
		for i, m := range members {
			q[i] = fmt.Sprintf("%q", m)
		}
		return []byte(fmt.Sprintf(`{"name": %q, "format": "generic", "type": "group", "group": {"members": [%s]}}`, name, strings.Join(q, ", ")))
	}
	member, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "m1", Spec: []byte(`{"name": "m1"}`), Actor: "a", Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	gen, err := s.RuntimeGeneration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "g", Spec: groupSpec("g", "m1", "gone", "lost"),
		MemberRefs: []string{"m1", "gone", "lost"}, Actor: "a", Time: t0})
	var missing *MissingMembersError
	if !errors.Is(err, ErrConflict) || !errors.As(err, &missing) || missing.Repository != "g" || !slices.Equal(missing.Members, []string{"gone", "lost"}) {
		t.Fatalf("create naming missing members: %v, want a MissingMembersError naming gone and lost", err)
	}
	if g, _ := s.RuntimeGeneration(ctx); g != gen {
		t.Fatal("a refused create moved the generation")
	}
	g, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "g", Spec: groupSpec("g", "m1"), MemberRefs: []string{"m1"}, Actor: "a", Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.UpdateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "g", Version: g.Version, Spec: groupSpec("g", "m1", "gone"),
		MemberRefs: []string{"m1", "gone"}, Actor: "a", Time: t0})
	if !errors.As(err, &missing) || !slices.Equal(missing.Members, []string{"gone"}) {
		t.Fatalf("update naming a missing member: %v", err)
	}
	if _, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "bad", Spec: []byte(`{}`), MemberRefs: []string{""}, Actor: "a", Time: t0}); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty member reference: %v, want ErrInvalid", err)
	}
	if err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "m1", Version: member.Version, Actor: "a", Time: t0}); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete of a member: %v", err)
	}

	for round := range 5 {
		name := fmt.Sprintf("member%d", round)
		m, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: name, Spec: []byte(`{}`), Actor: "a", Time: t0})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Go(func() {
			err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: name, Version: m.Version, Actor: "a", Time: t0})
			if err != nil && !errors.Is(err, ErrConflict) {
				t.Error(err)
			}
		})
		for i := range 4 {
			wg.Go(func() {
				g := fmt.Sprintf("%s-group%d", name, i)
				_, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: g, Spec: groupSpec(g, name),
					MemberRefs: []string{name}, Actor: "a", Time: t0})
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
		exists := slices.ContainsFunc(st.Repositories, func(r RuntimeRepository) bool { return r.Name == name })
		for _, r := range st.Repositories {
			if slices.Contains(GroupMembers(r.Spec), name) && !exists {
				t.Fatalf("round %d: group %s names deleted member %s", round, r.Name, name)
			}
		}
	}
}

// testRuntimeGroupMemberUpdate checks that a runtime repository a runtime
// group names cannot be updated to a format or type the group cannot
// serve, nor its writable member to anything but hosted, and that other
// updates of it go through.
func testRuntimeGroupMemberUpdate(t *testing.T, s Store) {
	ctx := context.Background()
	create := func(name, spec string) RuntimeRepository {
		t.Helper()
		r, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: name, Spec: []byte(spec), Actor: "a", Time: t0})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	member := create("npm-int", `{"name": "npm-int", "format": "npm", "type": "hosted"}`)
	create("npm-all", `{"name": "npm-all", "format": "npm", "type": "group", "group": {"members": ["npm-int"], "writable_member": "npm-int"}}`)
	create("npm-read", `{"name": "npm-read", "format": "npm", "type": "group", "group": {"members": ["npm-int"]}}`)
	create("unrelated", `{"name": "unrelated", "format": "pypi", "type": "group", "group": {"members": ["other"]}}`)

	update := func(spec string) (RuntimeRepository, error) {
		return s.UpdateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm-int", Version: member.Version, Spec: []byte(spec), Actor: "a", Time: t0})
	}
	gen, err := s.RuntimeGeneration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		spec   string
		groups []string
	}{
		// Another format: neither group can serve it.
		{`{"name": "npm-int", "format": "pypi", "type": "hosted"}`, []string{"npm-all", "npm-read"}},
		// A proxy: the read-only group can, the one writing to it cannot.
		{`{"name": "npm-int", "format": "npm", "type": "proxy", "upstream": {"url": "https://registry.npmjs.org"}}`, []string{"npm-all"}},
		// A group: groups do not nest.
		{`{"name": "npm-int", "format": "npm", "type": "group", "group": {"members": ["x"]}}`, []string{"npm-all", "npm-read"}},
	} {
		_, err := update(tc.spec)
		var mismatch *MemberMismatchError
		if !errors.Is(err, ErrConflict) || !errors.As(err, &mismatch) || mismatch.Repository != "npm-int" || !slices.Equal(mismatch.Groups, tc.groups) {
			t.Fatalf("update to %s: %v, want a MemberMismatchError naming %v", tc.spec, err, tc.groups)
		}
	}
	if g, _ := s.RuntimeGeneration(ctx); g != gen {
		t.Fatal("a refused update moved the generation")
	}
	// The same format and type with other settings is an update like any.
	member, err = update(`{"name": "npm-int", "format": "npm", "type": "hosted", "hosted": {"deployment": "allow_redeploy"}}`)
	if err != nil {
		t.Fatalf("compatible update of a group member: %v", err)
	}
	if !strings.Contains((&MemberMismatchError{Repository: "r", Groups: []string{"g"}}).Error(), `"r" is a member of runtime groups "g"`) {
		t.Error("MemberMismatchError message")
	}
}

// TestGroupAccepts checks which member specifications a group accepts.
func TestGroupAccepts(t *testing.T) {
	const group = `{"format": "npm", "group": {"members": ["a", "w"], "writable_member": "w"}}`
	for _, tc := range []struct {
		group, name, member string
		want                bool
	}{
		{group, "a", `{"format": "npm", "type": "proxy"}`, true},
		{group, "a", `{"format": "npm", "type": "hosted"}`, true},
		{group, "a", `{"format": "npm", "type": "group"}`, false},
		{group, "a", `{"format": "pypi", "type": "proxy"}`, false},
		{group, "a", `{"format": "npm"}`, false},
		{group, "w", `{"format": "npm", "type": "hosted"}`, true},
		{group, "w", `{"format": "npm", "type": "proxy"}`, false},
		{`{"format": "npm", "group": null}`, "a", `{"format": "npm", "type": "hosted"}`, true},
		{`not json`, "a", `{"format": "npm", "type": "hosted"}`, false},
		{group, "a", `[]`, false},
	} {
		if got := GroupAccepts([]byte(tc.group), tc.name, []byte(tc.member)); got != tc.want {
			t.Errorf("GroupAccepts(%s, %q, %s) = %v, want %v", tc.group, tc.name, tc.member, got, tc.want)
		}
	}
}

// TestMemberRefsValidation checks the member references a write may carry,
// before any store sees them.
func TestMemberRefsValidation(t *testing.T) {
	w := RuntimeRepositoryWrite{Name: "g", Spec: []byte(`{}`), Actor: "a", Time: t0}
	for _, tc := range []struct {
		refs []string
		ok   bool
	}{
		{nil, true},
		{[]string{"a", "b"}, true},
		{[]string{""}, false},
		{[]string{"bad\x00name"}, false},
	} {
		w.MemberRefs = tc.refs
		if err := w.validate(ChangeCreate); (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrInvalid)) {
			t.Errorf("member refs %q: %v", tc.refs, err)
		}
	}
	err := &MissingMembersError{Repository: "g", Members: []string{"a", "b"}}
	if got := err.Error(); got != `runtime group "g" names member repositories that do not exist: "a", "b"` || !errors.Is(err, ErrConflict) {
		t.Errorf("MissingMembersError: %q", got)
	}
}
