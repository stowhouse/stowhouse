package admin

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestDeleteGroupMember checks that a runtime hosted repository a runtime
// group names cannot be deleted (a *MemberInUseError, not a conflict that
// a fresh version would resolve) and can once the group is gone.
func TestDeleteGroupMember(t *testing.T) {
	s, store, _ := newService(t, "")
	ctx := context.Background()
	h := config.DefaultHosted()
	files, err := s.Create(ctx, "alice", config.Repository{Name: "files", Format: config.FormatGeneric, Type: config.TypeHosted, Hosted: &h})
	if err != nil {
		t.Fatal(err)
	}
	// Creating a group of runtime members through this service is the
	// group handlers' step; the store takes it as written.
	group, err := store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "all",
		Spec: []byte(`{"name": "all", "format": "generic", "type": "group", "group": {"members": ["files"]}}`), Actor: "alice", Time: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	err = s.Delete(ctx, "bob", "files", files.Version)
	var inUse *MemberInUseError
	if !errors.As(err, &inUse) || !errors.Is(err, ErrMemberInUse) || errors.Is(err, ErrConflict) ||
		inUse.Repository != "files" || !slices.Equal(inUse.Groups, []string{"all"}) || !strings.Contains(err.Error(), `"all"`) {
		t.Fatalf("delete of a group member: %v, want a *MemberInUseError naming all", err)
	}
	if _, err := s.Get(ctx, "files"); err != nil {
		t.Fatalf("member after a refused delete: %v", err)
	}
	if err := s.Delete(ctx, "bob", "all", group.Version); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "bob", "files", files.Version); err != nil {
		t.Fatalf("delete of a member no group names: %v", err)
	}
}

// TestUpdateGroupMember checks that a runtime repository a runtime group
// names cannot be updated to another format (a *MemberMismatchError, not a
// conflict a fresh version would resolve), and can be updated otherwise.
func TestUpdateGroupMember(t *testing.T) {
	s, store, _ := newService(t, "")
	ctx := context.Background()
	h := config.DefaultHosted()
	files, err := s.Create(ctx, "alice", config.Repository{Name: "files", Format: config.FormatGeneric, Type: config.TypeHosted, Hosted: &h})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "all",
		Spec: []byte(`{"name": "all", "format": "generic", "type": "group", "group": {"members": ["files"], "writable_member": "files"}}`), Actor: "alice", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	_, err = s.Update(ctx, "bob", "files", files.Version, config.Repository{Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h})
	var mismatch *MemberMismatchError
	if !errors.As(err, &mismatch) || !errors.Is(err, ErrMemberInUse) || errors.Is(err, ErrConflict) ||
		mismatch.Repository != "files" || !slices.Equal(mismatch.Groups, []string{"all"}) || !strings.Contains(err.Error(), `"all"`) {
		t.Fatalf("update of a group member to another format: %v, want a *MemberMismatchError naming all", err)
	}
	h.Deployment = config.DeployAllowRedeploy
	if _, err := s.Update(ctx, "bob", "files", files.Version, config.Repository{Format: config.FormatGeneric, Type: config.TypeHosted, Hosted: &h}); err != nil {
		t.Fatalf("compatible update of a group member: %v", err)
	}
}

// racingStore deletes a repository just before a group's create reaches
// the store, as a concurrent delete on another replica would.
type racingStore struct {
	*testutil.Store
	victim string
}

func (s *racingStore) CreateRuntimeRepository(ctx context.Context, w meta.RuntimeRepositoryWrite) (meta.RuntimeRepository, error) {
	if s.victim != "" {
		v, err := s.GetRuntimeRepository(ctx, s.victim)
		if err == nil {
			_ = s.DeleteRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: v.Name, Version: v.Version, Actor: "race", Time: time.Now()})
		}
	}
	return s.Store.CreateRuntimeRepository(ctx, w)
}

// TestRuntimeGroups creates a runtime group of runtime and file members
// through the service: it validates against the runtime repositories,
// lists and gets without a problem, refuses unknown members and a member
// deleted while it was being saved.
func TestRuntimeGroups(t *testing.T) {
	s, store, _ := newService(t, "")
	ctx := context.Background()
	h := config.DefaultHosted()
	if _, err := s.Create(ctx, "alice", config.Repository{Name: "internal", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h}); err != nil {
		t.Fatal(err)
	}
	group := config.Repository{Name: "all", Format: config.FormatNPM, Type: config.TypeGroup,
		Group: &config.Group{Members: []string{"internal", "npm"}, WritableMember: "internal"}}
	created, err := s.Create(ctx, "alice", group)
	if err != nil {
		t.Fatalf("create a runtime group of a runtime member: %v", err)
	}
	if created.Problem != "" {
		t.Errorf("created group has a problem: %s", created.Problem)
	}
	stored, err := store.GetRuntimeRepository(ctx, "all")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Get(ctx, "all"); err != nil || got.Problem != "" {
		t.Errorf("Get: %+v %v", got, err)
	}
	list, err := s.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		if r.Problem != "" {
			t.Errorf("List: %s has problem %s", r.Name, r.Problem)
		}
	}
	// An update naming an unknown member is a validation error on it.
	group.Group.Members = []string{"internal", "nope"}
	_, err = s.Update(ctx, "bob", "all", stored.Version, group)
	if p := fieldPath(t, err); p != "group.members[1]" {
		t.Errorf("unknown member: path %q (%v)", p, err)
	}
	member, err := store.GetRuntimeRepository(ctx, "internal")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "bob", "internal", member.Version); !errors.Is(err, ErrMemberInUse) {
		t.Errorf("delete of a member: %v", err)
	}

	// A member deleted between validation and the write.
	rs := &racingStore{Store: testutil.NewStore()}
	s2, err := New(Options{Config: s.cfg, Store: rs, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Create(ctx, "alice", config.Repository{Name: "internal", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h}); err != nil {
		t.Fatal(err)
	}
	rs.victim = "internal"
	group.Group.Members = []string{"npm", "internal"}
	_, err = s2.Create(ctx, "alice", group)
	if p := fieldPath(t, err); p != "group.members[1]" || !strings.Contains(err.Error(), "deleted while this group was being saved") {
		t.Errorf("racing delete: path %q (%v)", p, err)
	}
	if _, err := rs.GetRuntimeRepository(ctx, "all"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("a group naming a deleted member was stored: %v", err)
	}
	// Other store errors pass through.
	if err := repositoryWriteError(meta.ErrConflict, "create", group); !errors.Is(err, ErrConflict) {
		t.Errorf("plain conflict: %v", err)
	}
	if err := repositoryWriteError(&meta.MissingMembersError{Repository: "all", Members: []string{"x"}}, "create", group); !errors.Is(err, ErrConflict) {
		t.Errorf("missing member it does not name: %v", err)
	}
}
