package admin

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func TestRestoreRepository(t *testing.T) {
	s, _, ap := newService(t, "")
	ctx := context.Background()
	if _, err := s.Create(ctx, "alice", npmRepo("npm2", "https://registry.example.com")); err != nil {
		t.Fatal(err)
	}
	upd := npmRepo("npm2", "https://registry.example.com")
	upd.Policy = []string{"min-age"}
	if _, err := s.Update(ctx, "bob", "npm2", 1, upd); err != nil {
		t.Fatal(err)
	}
	// Changes: 1 create, 2 update. Restore the create over version 2.
	if _, _, err := s.RestoreRepository(ctx, "carol", "npm2", 1, 0); !errors.Is(err, ErrConflict) {
		t.Errorf("restore over an existing repository without its version: %v, want ErrConflict", err)
	}
	if _, _, err := s.RestoreRepository(ctx, "carol", "npm2", 1, 1); !errors.Is(err, ErrConflict) {
		t.Errorf("restore with a stale version: %v, want ErrConflict", err)
	}
	r, created, err := s.RestoreRepository(ctx, "carol", "npm2", 1, 2)
	if err != nil || created || r.Version != 3 || len(r.Config.Policy) != 0 || r.UpdatedBy != "carol" {
		t.Fatalf("restore = %+v, %v, %v", r, created, err)
	}

	if err := s.Delete(ctx, "dave", "npm2", 3); err != nil {
		t.Fatal(err)
	}
	// Change 4 is the delete; restoring it restores what it removed.
	if _, _, err := s.RestoreRepository(ctx, "carol", "npm2", 4, 3); !errors.Is(err, ErrConflict) {
		t.Errorf("restore of a deleted repository with a version: %v, want ErrConflict", err)
	}
	r, created, err = s.RestoreRepository(ctx, "carol", "npm2", 4, 0)
	// The delete took generation 4.
	if err != nil || !created || r.Version != 5 || r.CreatedBy != "carol" {
		t.Fatalf("restore after delete = %+v, %v, %v", r, created, err)
	}
	if ap.n != 5 {
		t.Errorf("applier called %d times, want 5", ap.n)
	}

	history, err := s.History(ctx, "npm2", 0)
	if err != nil || len(history) != 5 {
		t.Fatalf("history = %+v, %v", history, err)
	}
	if history[0].Action != meta.ChangeRestore || history[0].RestoredFrom != 4 ||
		history[2].Action != meta.ChangeRestore || history[2].RestoredFrom != 1 {
		t.Errorf("history = %+v", history)
	}

	if _, _, err := s.RestoreRepository(ctx, "carol", "npm2", 99, 5); !errors.Is(err, ErrNotFound) {
		t.Errorf("restore of an unknown change: %v, want ErrNotFound", err)
	}
	if _, err := s.Create(ctx, "alice", npmRepo("other", "https://registry.example.com")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.RestoreRepository(ctx, "carol", "npm2", 6, 5); !errors.Is(err, ErrNotFound) {
		t.Errorf("restore of another repository's change: %v, want ErrNotFound", err)
	}
	if _, _, err := s.RestoreRepository(ctx, "carol", "npm", 1, 0); !errors.Is(err, ErrReadOnly) {
		t.Errorf("restore of a file repository: %v, want ErrReadOnly", err)
	}
}

// TestRestoreRevalidates restores a repository version naming a runtime
// rule that has since been deleted: the restore is refused as a write
// would be.
func TestRestoreRevalidates(t *testing.T) {
	s, _, _ := newService(t, "")
	ctx := context.Background()
	if _, err := s.CreateRule(ctx, "alice", weekRule("week")); err != nil {
		t.Fatal(err)
	}
	repo := npmRepo("npm2", "https://registry.example.com")
	repo.Policy = []string{"week"}
	created, err := s.Create(ctx, "alice", repo)
	if err != nil {
		t.Fatal(err)
	}
	repo.Policy = nil
	updated, err := s.Update(ctx, "alice", "npm2", created.Version, repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRule(ctx, "alice", "week", 1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.RestoreRepository(ctx, "bob", "npm2", 1, updated.Version); fieldPath(t, err) != "policy[0]" {
		t.Errorf("restore naming a deleted rule: %v", err)
	}
	// The rule itself comes back from its delete change, then the
	// repository version naming it restores.
	rule, created2, err := s.RestoreRule(ctx, "bob", "week", 2, 0)
	if err != nil || !created2 || rule.Config.MinAge != weekRule("").MinAge {
		t.Fatalf("restore of the deleted rule = %+v, %v, %v", rule, created2, err)
	}
	if r, _, err := s.RestoreRepository(ctx, "bob", "npm2", 1, updated.Version); err != nil || !slices.Equal(r.Config.Policy, []string{"week"}) {
		t.Errorf("restore after the rule came back = %+v, %v", r, err)
	}
}

func TestRestoreRule(t *testing.T) {
	s, _, _ := newService(t, "")
	ctx := context.Background()
	if _, err := s.CreateRule(ctx, "alice", weekRule("week")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateRule(ctx, "alice", "week", 1, config.Rule{Type: config.RuleOSVMalicious}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.RestoreRule(ctx, "bob", "week", 1, 1); !errors.Is(err, ErrRuleConflict) {
		t.Errorf("stale restore: %v, want ErrRuleConflict", err)
	}
	r, created, err := s.RestoreRule(ctx, "bob", "week", 1, 2)
	if err != nil || created || r.Version != 3 || r.Config.Type != config.RuleMinAge {
		t.Fatalf("restore = %+v, %v, %v", r, created, err)
	}
	if _, _, err := s.RestoreRule(ctx, "bob", "other", 1, 0); !errors.Is(err, ErrRuleNotFound) {
		t.Errorf("restore of another rule's change: %v, want ErrRuleNotFound", err)
	}
	h, err := s.RuleHistory(ctx, "week", 1)
	if err != nil || len(h) != 1 || h[0].Action != meta.ChangeRestore || h[0].RestoredFrom != 1 {
		t.Errorf("history = %+v, %v", h, err)
	}
}

func TestChangeDetail(t *testing.T) {
	s, _, _ := newService(t, "")
	ctx := context.Background()
	if _, err := s.Create(ctx, "alice", npmRepo("npm2", "https://registry.example.com")); err != nil {
		t.Fatal(err)
	}
	upd := npmRepo("npm2", "https://registry.example.com")
	upd.Policy = []string{"min-age"}
	if _, err := s.Update(ctx, "bob", "npm2", 1, upd); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "bob", "npm2", 2); err != nil {
		t.Fatal(err)
	}

	first, err := s.ChangeDetail(ctx, meta.ChangeKindRepository, "npm2", 1)
	if err != nil {
		t.Fatal(err)
	}
	if first.PreviousID != 0 || first.Previous != "" || first.Repository == nil || first.Repository.Name != "npm2" ||
		first.Action != meta.ChangeCreate || first.Actor != "alice" {
		t.Errorf("first change = %+v", first)
	}
	if !strings.HasPrefix(first.Spec, "{\n  \"format\": \"npm\",\n  \"name\": \"npm2\",\n") {
		t.Errorf("spec is not indented with sorted keys:\n%s", first.Spec)
	}
	for _, l := range first.Diff {
		if l.Op != DiffAdded {
			t.Fatalf("first change diff has %+v, want only additions", l)
		}
	}

	second, err := s.ChangeDetail(ctx, meta.ChangeKindRepository, "npm2", 2)
	if err != nil {
		t.Fatal(err)
	}
	if second.PreviousID != 1 || second.Previous != first.Spec {
		t.Errorf("second change previous = %d %q", second.PreviousID, second.Previous)
	}
	var added, removed []string
	for _, l := range second.Diff {
		switch l.Op {
		case DiffAdded:
			added = append(added, strings.TrimSpace(l.Text))
		case DiffRemoved:
			removed = append(removed, strings.TrimSpace(l.Text))
		}
	}
	if !slices.Equal(removed, []string{`"policy": [],`}) || !slices.Equal(added, []string{`"policy": [`, `"min-age"`, `],`}) {
		t.Errorf("update diff: removed %q, added %q", removed, added)
	}

	del, err := s.ChangeDetail(ctx, meta.ChangeKindRepository, "npm2", 3)
	if err != nil {
		t.Fatal(err)
	}
	if del.Previous != second.Spec || del.Spec != second.Spec || del.Repository == nil {
		t.Errorf("delete change = %+v", del)
	}
	for _, l := range del.Diff {
		if l.Op != DiffRemoved {
			t.Fatalf("delete diff has %+v, want only removals", l)
		}
	}

	if _, err := s.ChangeDetail(ctx, meta.ChangeKindRepository, "other", 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("change of another repository: %v, want ErrNotFound", err)
	}
	if _, err := s.ChangeDetail(ctx, meta.ChangeKindRule, "npm2", 1); !errors.Is(err, ErrRuleNotFound) {
		t.Errorf("rule change that does not exist: %v, want ErrRuleNotFound", err)
	}
	if _, err := s.ChangeDetail(ctx, "token", "npm2", 1); fieldPath(t, err) != "kind" {
		t.Errorf("unknown kind: %v", err)
	}

	if _, err := s.CreateRule(ctx, "alice", weekRule("week")); err != nil {
		t.Fatal(err)
	}
	rd, err := s.ChangeDetail(ctx, meta.ChangeKindRule, "week", 1)
	if err != nil || rd.Rule == nil || rd.Rule.Name != "week" || rd.Kind != meta.ChangeKindRule || !strings.Contains(rd.Spec, `"min_age": "168h0m0s"`) {
		t.Errorf("rule change = %+v, %v", rd, err)
	}
}

func TestChanges(t *testing.T) {
	s, _, _ := newService(t, "")
	ctx := context.Background()
	if _, err := s.Create(ctx, "alice", npmRepo("npm2", "https://registry.example.com")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateRule(ctx, "alice", weekRule("week")); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "alice", "npm2", 1); err != nil {
		t.Fatal(err)
	}
	all, err := s.Changes(ctx, "", meta.RuntimeChangeCursor{}, 0)
	if err != nil || len(all) != 3 {
		t.Fatalf("Changes = %+v, %v", all, err)
	}
	// All three share the fixed clock, so the log orders by kind, then ID,
	// descending.
	got := make([]string, len(all))
	for i, c := range all {
		got[i] = c.Kind + ":" + c.Name + ":" + c.Action
	}
	if want := []string{"rule:week:create", "repository:npm2:delete", "repository:npm2:create"}; !slices.Equal(got, want) {
		t.Errorf("log = %v, want %v", got, want)
	}

	page, err := s.Changes(ctx, "", meta.RuntimeChangeCursor{}, 2)
	if err != nil || len(page) != 2 {
		t.Fatalf("first page = %+v, %v", page, err)
	}
	rest, err := s.Changes(ctx, "", page[1].Cursor(), 2)
	if err != nil || len(rest) != 1 || rest[0] != all[2] {
		t.Errorf("second page = %+v, %v", rest, err)
	}
	if rules, err := s.Changes(ctx, meta.ChangeKindRule, meta.RuntimeChangeCursor{}, 0); err != nil || len(rules) != 1 || rules[0].Name != "week" {
		t.Errorf("rule changes = %+v, %v", rules, err)
	}
	if _, err := s.Changes(ctx, "tokens", meta.RuntimeChangeCursor{}, 0); fieldPath(t, err) != "kind" {
		t.Errorf("unknown kind: %v", err)
	}
}
