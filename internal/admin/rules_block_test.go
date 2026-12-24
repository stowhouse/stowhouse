package admin

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// blockParams is the parameter block of a rule type only these tests
// register, standing in for the M4 rule types (ADR 0024).
type blockParams struct {
	Allow []string `yaml:"allow"`
}

func init() {
	config.RegisterRuleType(config.RuleType{
		Name: "admin-test-block", Block: "admin_test_block",
		NewParams: func() any { return &blockParams{} },
		Validate: func(r config.Rule, add func(path, msg string)) {
			if p, _ := r.Params.(*blockParams); p == nil || len(p.Allow) == 0 {
				add("admin_test_block.allow", "must not be empty")
			}
		},
	})
}

// TestRuntimeRuleParameterBlock checks a runtime rule with a parameter
// block is validated by the block's type, stored with it, served back and
// diffed between versions like any other field.
func TestRuntimeRuleParameterBlock(t *testing.T) {
	s, _, _ := newService(t, "")
	ctx := context.Background()
	spec := config.Rule{Name: "lic", Type: "admin-test-block", Params: &blockParams{Allow: []string{"MIT"}}}
	if _, err := s.CreateRule(ctx, "alice", config.Rule{Name: "lic", Type: "admin-test-block", Params: &blockParams{}}); fieldPath(t, err) != "admin_test_block.allow" {
		t.Errorf("invalid block: %v", err)
	}
	r, err := s.CreateRule(ctx, "alice", spec)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.GetRule(ctx, "lic")
	if err != nil || !reflect.DeepEqual(got.Config.Params, &blockParams{Allow: []string{"MIT"}}) {
		t.Fatalf("GetRule = %+v, %v", got, err)
	}
	upd := spec
	upd.Params = &blockParams{Allow: []string{"MIT", "Apache-2.0"}}
	if _, err := s.UpdateRule(ctx, "bob", "lic", r.Version, upd); err != nil {
		t.Fatal(err)
	}
	d, err := s.ChangeDetail(ctx, meta.ChangeKindRule, "lic", 2)
	if err != nil {
		t.Fatal(err)
	}
	var added []string
	for _, l := range d.Diff {
		if l.Op == DiffAdded {
			added = append(added, strings.TrimSpace(l.Text))
		}
	}
	if !slices.Contains(added, `"Apache-2.0"`) || d.Rule == nil || d.Rule.Params == nil {
		t.Errorf("diff added %q; rule %+v", added, d.Rule)
	}
}
