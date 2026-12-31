package admin

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func weekRule(name string) config.Rule {
	return config.Rule{Name: name, Type: config.RuleMinAge, MinAge: config.Duration(7 * 24 * time.Hour)}
}

func TestRulesCreateGetListUpdateDelete(t *testing.T) {
	s, _, ap := newService(t, "")
	ctx := context.Background()

	r, err := s.CreateRule(ctx, "alice", weekRule("week"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Source != SourceRuntime || r.Version != 1 || r.CreatedBy != "alice" || r.Problem != "" ||
		r.Config.OnError != config.FailClosed || r.UsedBy == nil || len(r.UsedBy) != 0 {
		t.Fatalf("created = %+v", r)
	}
	if ap.n != 1 {
		t.Errorf("applier called %d times, want 1", ap.n)
	}
	if _, err := s.CreateRule(ctx, "alice", weekRule("week")); !errors.Is(err, ErrConflict) || !errors.Is(err, ErrRuleConflict) {
		t.Errorf("duplicate create: %v, want ErrRuleConflict", err)
	}

	list, err := s.ListRules(ctx)
	if err != nil || len(list) != 2 || list[0].Name != "min-age" || list[0].Source != SourceFile ||
		!slices.Equal(list[0].UsedBy, []string{}) || list[1].Name != "week" {
		t.Fatalf("ListRules = %+v, %v", list, err)
	}
	if got, err := s.GetRule(ctx, "min-age"); err != nil || got.Source != SourceFile || got.Version != 0 {
		t.Errorf("GetRule(min-age) = %+v, %v", got, err)
	}
	if _, err := s.GetRule(ctx, "nope"); !errors.Is(err, ErrNotFound) || !errors.Is(err, ErrRuleNotFound) {
		t.Errorf("GetRule(nope) = %v, want ErrRuleNotFound", err)
	}

	upd := config.Rule{Type: config.RuleOSVMalicious, OnError: config.FailOpen}
	r, err = s.UpdateRule(ctx, "bob", "week", 1, upd)
	if err != nil {
		t.Fatal(err)
	}
	if r.Version != 2 || r.UpdatedBy != "bob" || r.Config.Name != "week" || r.Config.Type != config.RuleOSVMalicious {
		t.Fatalf("updated = %+v", r)
	}
	if _, err := s.UpdateRule(ctx, "bob", "week", 1, config.Rule{Type: config.RuleOSVMalicious}); !errors.Is(err, ErrRuleConflict) {
		t.Errorf("stale update: %v, want ErrRuleConflict", err)
	}
	if again, err := s.UpdateRule(ctx, "carol", "week", 1, upd); err != nil || again.Version != 2 || again.UpdatedBy != "bob" {
		t.Errorf("stale update already applied = %+v, %v; want version 2 by bob", again, err)
	}
	if _, err := s.UpdateRule(ctx, "bob", "missing", 1, upd); !errors.Is(err, ErrRuleNotFound) {
		t.Errorf("update of a missing rule: %v, want ErrRuleNotFound", err)
	}
	if _, err := s.UpdateRule(ctx, "bob", "week", 2, weekRule("renamed")); fieldPath(t, err) != "name" {
		t.Errorf("rename: %v", err)
	}
	if _, err := s.UpdateRule(ctx, "bob", "week", 2, config.Rule{Type: config.RuleMinAge}); fieldPath(t, err) != "min_age" {
		t.Errorf("invalid update: %v", err)
	}

	if err := s.DeleteRule(ctx, "carol", "week", 1); !errors.Is(err, ErrRuleConflict) {
		t.Errorf("stale delete: %v, want ErrRuleConflict", err)
	}
	if err := s.DeleteRule(ctx, "carol", "week", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetRule(ctx, "week"); !errors.Is(err, ErrRuleNotFound) {
		t.Errorf("GetRule after delete = %v", err)
	}
	if ap.n != 3 {
		t.Errorf("applier called %d times, want 3 (create, update, delete)", ap.n)
	}

	history, err := s.RuleHistory(ctx, "week", 0)
	if err != nil || len(history) != 3 {
		t.Fatalf("history = %+v, %v", history, err)
	}
	if history[0].Action != meta.ChangeDelete || history[0].Actor != "carol" || history[0].Config.Type != config.RuleOSVMalicious ||
		history[2].Action != meta.ChangeCreate || history[2].Config.MinAge.Std() != 7*24*time.Hour {
		t.Errorf("history = %+v", history)
	}
}

func TestFileRulesReadOnly(t *testing.T) {
	s, _, _ := newService(t, "")
	ctx := context.Background()
	if _, err := s.CreateRule(ctx, "alice", weekRule("min-age")); fieldPath(t, err) != "name" {
		t.Errorf("create over a file rule: %v", err)
	}
	if _, err := s.UpdateRule(ctx, "alice", "min-age", 1, weekRule("min-age")); !errors.Is(err, ErrReadOnly) || !errors.Is(err, ErrRuleReadOnly) {
		t.Errorf("update of a file rule: %v, want ErrRuleReadOnly", err)
	}
	if err := s.DeleteRule(ctx, "alice", "min-age", 1); !errors.Is(err, ErrRuleReadOnly) {
		t.Errorf("delete of a file rule: %v, want ErrRuleReadOnly", err)
	}
	if _, _, err := s.RestoreRule(ctx, "alice", "min-age", 1, 1); !errors.Is(err, ErrRuleReadOnly) {
		t.Errorf("restore of a file rule: %v, want ErrRuleReadOnly", err)
	}
}

// TestRepositoryNamesRuntimeRule checks a runtime repository may name a
// runtime rule, stores it as a reference, shows in the rule's UsedBy, and
// keeps the rule from being deleted.
func TestRepositoryNamesRuntimeRule(t *testing.T) {
	s, store, _ := newService(t, "")
	ctx := context.Background()
	repo := npmRepo("npm2", "https://registry.example.com")
	repo.Policy = []string{"min-age", "week"}
	if _, err := s.Create(ctx, "alice", repo); fieldPath(t, err) != "policy[1]" {
		t.Errorf("naming a rule that does not exist yet: %v", err)
	}
	if _, err := s.CreateRule(ctx, "alice", weekRule("week")); err != nil {
		t.Fatal(err)
	}
	r, err := s.Create(ctx, "alice", repo)
	if err != nil {
		t.Fatal(err)
	}
	if r.Problem != "" || !slices.Equal(r.Config.Policy, []string{"min-age", "week"}) {
		t.Fatalf("created = %+v", r)
	}
	m, err := store.GetRuntimeRepository(ctx, "npm2")
	if err != nil || !slices.Equal(m.RuleRefs, []string{"week"}) {
		t.Errorf("stored rule references = %v, %v; want [week]", m.RuleRefs, err)
	}
	if got, err := s.Get(ctx, "npm2"); err != nil || got.Problem != "" {
		t.Errorf("Get = %+v, %v", got, err)
	}
	if list, err := s.List(ctx); err != nil || len(list) != 2 || list[1].Problem != "" {
		t.Errorf("List = %+v, %v", list, err)
	}

	rules, err := s.ListRules(ctx)
	if err != nil || len(rules) != 2 || !slices.Equal(rules[0].UsedBy, []string{"npm2"}) || !slices.Equal(rules[1].UsedBy, []string{"npm2"}) {
		t.Errorf("ListRules = %+v, %v", rules, err)
	}
	if got, err := s.GetRule(ctx, "week"); err != nil || !slices.Equal(got.UsedBy, []string{"npm2"}) {
		t.Errorf("GetRule(week) = %+v, %v", got, err)
	}

	err = s.DeleteRule(ctx, "bob", "week", 1)
	var inUse *InUseError
	if !errors.As(err, &inUse) || !errors.Is(err, ErrInUse) || errors.Is(err, ErrConflict) ||
		!slices.Equal(inUse.Repositories, []string{"npm2"}) || !strings.Contains(err.Error(), `"npm2"`) {
		t.Errorf("delete of a rule in use: %v, want an *InUseError naming npm2", err)
	}

	// Dropping the rule from the repository releases it.
	repo.Policy = []string{"min-age"}
	if _, err := s.Update(ctx, "alice", "npm2", r.Version, repo); err != nil {
		t.Fatal(err)
	}
	if m, _ := store.GetRuntimeRepository(ctx, "npm2"); len(m.RuleRefs) != 0 {
		t.Errorf("rule references after the update = %v", m.RuleRefs)
	}
	if err := s.DeleteRule(ctx, "bob", "week", 1); err != nil {
		t.Errorf("delete of a released rule: %v", err)
	}
}

// TestRuleProblems stores rules this build refuses: one shadowed by a file
// rule, one that does not validate, one that does not decode. Each is
// listed with its Problem, and a repository naming one has a Problem too.
func TestRuleProblems(t *testing.T) {
	s, store, _ := newService(t, "")
	ctx := context.Background()
	now := time.Now()
	for _, w := range []meta.RuntimeRuleWrite{
		{Name: "min-age", Spec: []byte(`{"name": "min-age", "type": "osv-malicious"}`)},
		{Name: "vibes", Spec: []byte(`{"name": "vibes", "type": "vibes"}`)},
		{Name: "future", Spec: []byte(`{"name": "future", "from_the_future": 1}`)},
	} {
		w.Actor, w.Time = "db", now
		if _, err := store.CreateRuntimeRule(ctx, w); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm2", RuleRefs: []string{"vibes"}, Actor: "db", Time: now,
		Spec: []byte(`{"name": "npm2", "format": "npm", "type": "proxy", "upstream": {"url": "https://registry.example.com"}, "policy": ["vibes"]}`)}); err != nil {
		t.Fatal(err)
	}
	rules, err := s.ListRules(ctx)
	if err != nil || len(rules) != 4 {
		t.Fatalf("ListRules = %+v, %v", rules, err)
	}
	for _, r := range rules[1:] {
		if r.Source != SourceRuntime || r.Problem == "" {
			t.Errorf("%s: %+v, want a runtime rule with a Problem", r.Name, r)
		}
	}
	if !strings.Contains(rules[2].Problem, "configuration file") || !slices.Equal(rules[3].UsedBy, []string{"npm2"}) {
		t.Errorf("rules = %+v", rules)
	}
	if got, err := s.GetRule(ctx, "min-age"); err != nil || got.Source != SourceFile {
		t.Errorf("GetRule(min-age) = %+v, %v; want the file's rule", got, err)
	}
	if repo, err := s.Get(ctx, "npm2"); err != nil || !strings.Contains(repo.Problem, "vibes") {
		t.Errorf("repository naming an invalid rule = %+v, %v", repo, err)
	}
	out, err := s.ExportRules(ctx)
	if err != nil || !strings.Contains(string(out), "# not exported: runtime rule \"future\": ") {
		t.Errorf("ExportRules = %s, %v", out, err)
	}
}

// TestListRuleConfigs: it is ListRules but for UsedBy, a rule with a problem
// included.
func TestListRuleConfigs(t *testing.T) {
	s, store, _ := newService(t, "")
	ctx := context.Background()
	if _, err := s.CreateRule(ctx, "alice", weekRule("week")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateRuntimeRule(ctx, meta.RuntimeRuleWrite{Name: "broken", Spec: []byte(`{"name":"broken","type":"nope"}`), Actor: "db", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	repo := npmRepo("npm2", "https://registry.example.com")
	repo.Policy = []string{"min-age", "week"}
	if _, err := s.Create(ctx, "alice", repo); err != nil {
		t.Fatal(err)
	}
	want, err := s.ListRules(ctx)
	if err != nil || len(want) != 3 {
		t.Fatalf("ListRules = %+v, %v", want, err)
	}
	got, err := s.ListRuleConfigs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := range want {
		want[i].UsedBy = nil
	}
	for i := range got {
		got[i].UsedBy = nil
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ListRuleConfigs = %+v\nwant %+v", got, want)
	}
}

// TestUpdateRuleKeepsDependentsValid turns a min-age rule a pypi
// repository names into an osv-malicious one, which OSV (syncing npm only)
// cannot serve: the update is refused.
func TestUpdateRuleKeepsDependentsValid(t *testing.T) {
	s, _, _ := newService(t, "")
	ctx := context.Background()
	if _, err := s.CreateRule(ctx, "alice", weekRule("week")); err != nil {
		t.Fatal(err)
	}
	up := config.DefaultUpstream()
	up.URL = "https://registry.example.com"
	up.ArtifactHosts = []string{}
	if _, err := s.Create(ctx, "alice", config.Repository{Name: "py", Format: config.FormatPyPI, Type: config.TypeProxy,
		Upstream: up, Policy: []string{"week"}}); err != nil {
		t.Fatal(err)
	}
	_, err := s.UpdateRule(ctx, "bob", "week", 1, config.Rule{Type: config.RuleOSVMalicious})
	if fieldPath(t, err) != "type" || !strings.Contains(err.Error(), `"py"`) {
		t.Errorf("update breaking a repository: %v", err)
	}
	if _, err := s.UpdateRule(ctx, "bob", "week", 1, weekRule("")); err != nil {
		t.Errorf("harmless update: %v", err)
	}
}

func TestRepositoryWriteErrorMissingRules(t *testing.T) {
	r := npmRepo("npm2", "https://registry.example.com")
	r.Policy = []string{"min-age", "week", "day"}
	err := repositoryWriteError(&meta.MissingRulesError{Repository: "npm2", Rules: []string{"day"}}, "create", r)
	if fieldPath(t, err) != "policy[2]" || !strings.Contains(err.Error(), "deleted") {
		t.Errorf("missing rules: %v", err)
	}
	if err := repositoryWriteError(meta.ErrConflict, "create", r); !errors.Is(err, ErrConflict) {
		t.Errorf("conflict: %v", err)
	}
}

func TestExportRules(t *testing.T) {
	s, _, _ := newService(t, "")
	ctx := context.Background()
	if out, err := s.ExportRules(ctx); err != nil || string(out) != "policy:\n  rules: []\n" {
		t.Fatalf("empty export = %q, %v", out, err)
	}
	for _, name := range []string{"zeta", "alpha"} {
		if _, err := s.CreateRule(ctx, "alice", weekRule(name)); err != nil {
			t.Fatal(err)
		}
	}
	out, err := s.ExportRules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The exported rules paste into the file's policy block.
	text := strings.TrimPrefix(string(out), "policy:\n  rules:\n")
	file := strings.Replace(base, "  rules:\n", "  rules:\n"+text, 1)
	cfg, err := config.Parse(strings.NewReader(file))
	if err != nil {
		t.Fatalf("file with the export: %v\n%s", err, file)
	}
	if len(cfg.Policy.Rules) != 3 || cfg.Policy.Rules[0].Name != "alpha" || cfg.Policy.Rules[1].Name != "zeta" {
		t.Errorf("rules after export = %+v", cfg.Policy.Rules)
	}
}

func TestRulesDisabled(t *testing.T) {
	cfg, err := config.Parse(strings.NewReader(strings.Replace(base, "runtime_repositories: {enabled: true}\n", "", 1)))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := s.CreateRule(ctx, "alice", weekRule("week")); !errors.Is(err, ErrDisabled) {
		t.Errorf("create: %v, want ErrDisabled", err)
	}
	if list, err := s.ListRules(ctx); err != nil || len(list) != 1 {
		t.Errorf("ListRules = %+v, %v", list, err)
	}
	if _, err := s.GetRule(ctx, "week"); !errors.Is(err, ErrRuleNotFound) {
		t.Errorf("GetRule = %v", err)
	}
	if h, err := s.RuleHistory(ctx, "week", 0); err != nil || len(h) != 0 {
		t.Errorf("RuleHistory = %+v, %v", h, err)
	}
	if c, err := s.Changes(ctx, "", meta.RuntimeChangeCursor{}, 0); err != nil || len(c) != 0 {
		t.Errorf("Changes = %+v, %v", c, err)
	}
	if _, err := s.ChangeDetail(ctx, meta.ChangeKindRule, "week", 1); !errors.Is(err, ErrRuleNotFound) {
		t.Errorf("ChangeDetail = %v", err)
	}
	if _, _, err := s.RestoreRule(ctx, "alice", "week", 1, 0); !errors.Is(err, ErrDisabled) {
		t.Errorf("RestoreRule = %v", err)
	}
	if out, err := s.ExportRules(ctx); err != nil || string(out) != "policy:\n  rules: []\n" {
		t.Errorf("ExportRules = %q, %v", out, err)
	}
}
