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
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestPreviewFileRule checks a proposed edit of a file rule: validated as
// a write would be, returned as the file's YAML with its diff (a parameter
// block included), and neither stored nor applied.
func TestPreviewFileRule(t *testing.T) {
	src := strings.Replace(base, "    - {name: min-age, type: min-age, min_age: 3d}\n",
		"    - {name: min-age, type: min-age, min_age: 3d}\n    - {name: lic, type: admin-test-block, admin_test_block: {allow: [MIT]}}\n", 1)
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	store := testutil.NewStore()
	ap := &countingApplier{}
	s, err := New(Options{Config: cfg, Store: store, Applier: ap, Resolver: resolver, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// A runtime repository naming the file rule min-age, for which OSV
	// has no data.
	repo := npmRepo("oci", "https://registry.example.com")
	repo.Format, repo.Policy = config.FormatOCI, []string{"min-age"}
	if _, err := s.Create(ctx, "alice", repo); err != nil {
		t.Fatal(err)
	}
	applied := ap.n

	e, err := s.PreviewFileRule(ctx, "lic", config.Rule{Type: "admin-test-block", Params: &blockParams{Allow: []string{"MIT", "Apache-2.0"}}})
	if err != nil {
		t.Fatal(err)
	}
	if e.Rule.Name != "lic" || e.Rule.OnError != config.FailClosed || !reflect.DeepEqual(e.Rule.Params, &blockParams{Allow: []string{"MIT", "Apache-2.0"}}) {
		t.Errorf("edited rule = %+v", e.Rule)
	}
	for _, want := range []string{"policy:\n  rules:\n    - name: lic\n", "admin_test_block:", "- Apache-2.0"} {
		if !strings.Contains(e.YAML, want) {
			t.Errorf("YAML lacks %q:\n%s", want, e.YAML)
		}
	}
	// The YAML is what the file's decoder reads back.
	back, err := config.Parse(strings.NewReader(strings.Replace(base, "policy:\n  rules:\n    - {name: min-age, type: min-age, min_age: 3d}\n", e.YAML, 1)))
	if err != nil {
		t.Fatalf("the YAML does not parse as the file's policy block: %v\n%s", err, e.YAML)
	}
	if r, _ := back.Rule("lic"); !reflect.DeepEqual(r, e.Rule) {
		t.Errorf("YAML round trip = %+v, want %+v", r, e.Rule)
	}
	var changed []string
	for _, l := range e.Diff {
		if l.Op != DiffSame {
			changed = append(changed, l.Op+strings.TrimSpace(l.Text))
		}
	}
	if !slices.Equal(changed, []string{"+- Apache-2.0"}) {
		t.Errorf("diff changes = %q, want only the added licence", changed)
	}

	for _, tc := range []struct {
		what, name string
		spec       config.Rule
		path       string
	}{
		{"invalid age", "min-age", config.Rule{Type: config.RuleMinAge}, "min_age"},
		{"rename", "min-age", config.Rule{Name: "other", Type: config.RuleMinAge, MinAge: config.Duration(time.Hour)}, "name"},
		{"breaks a runtime repository", "min-age", config.Rule{Type: config.RuleOSVMalicious}, "type"},
	} {
		if _, err := s.PreviewFileRule(ctx, tc.name, tc.spec); fieldPath(t, err) != tc.path {
			t.Errorf("%s: %v, want an error on %s", tc.what, err, tc.path)
		}
	}
	if _, err := s.PreviewFileRule(ctx, "missing", config.Rule{Type: config.RuleOSVMalicious}); !errors.Is(err, ErrRuleNotFound) {
		t.Errorf("preview of a rule not in the file: %v", err)
	}

	if ap.n != applied {
		t.Errorf("a preview applied runtime state %d times", ap.n-applied)
	}
	if rules, _, err := store.ListRuntimeRules(ctx); err != nil || len(rules) != 0 {
		t.Errorf("a preview stored rules: %+v %v", rules, err)
	}
	if r, _ := s.GetRule(ctx, "lic"); !reflect.DeepEqual(r.Config.Params, &blockParams{Allow: []string{"MIT"}}) || r.Source != SourceFile {
		t.Errorf("the file rule changed: %+v", r)
	}
}
