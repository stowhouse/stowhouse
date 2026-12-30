package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Rule is one policy rule as the API and UI show it.
type Rule struct {
	Name   string
	Source string
	// Config is the effective rule, with defaults applied. For a runtime
	// rule with a Problem it is the stored specification as decoded.
	Config config.Rule
	// UsedBy are the repositories whose policy names the rule: the file's
	// in file order, then the runtime ones by name. Never nil.
	UsedBy []string
	// Version, CreatedBy, CreatedAt, UpdatedBy and UpdatedAt are set for a
	// runtime rule only.
	Version   int64
	CreatedBy string
	CreatedAt time.Time
	UpdatedBy string
	UpdatedAt time.Time
	// Replicated is as Repository.Replicated.
	Replicated bool
	// Problem is non-empty for a stored runtime rule that does not
	// validate against the current configuration file (for example, the
	// file now has a rule of its name), and is therefore not applied:
	// runtime repositories naming it do not validate either.
	Problem string
}

// RuleChange is one entry of a runtime rule's history.
type RuleChange struct {
	ID     int64
	Action string // meta.ChangeCreate, ChangeUpdate, ChangeDelete or ChangeRestore
	// RestoredFrom is the ID of the change a restore wrote back, and zero
	// for any other action.
	RestoredFrom int64
	// Config is the rule after a create, update or restore, and the
	// removed rule for a delete.
	Config config.Rule
	Actor  string
	Time   time.Time
}

// ruleSet is the stored runtime rules as one read decoded them, and the
// effective configuration they make with the file.
type ruleSet struct {
	// rules are the stored rules with their Problems, by name.
	rules []Rule
	// cfg is the file configuration with the runtime rules that have no
	// Problem appended.
	cfg *config.Config
}

// ruleSet decodes and validates stored runtime rules.
func (s *Service) ruleSet(stored []meta.RuntimeRule) ruleSet {
	rs := ruleSet{rules: make([]Rule, 0, len(stored))}
	var valid []config.Rule
	for _, m := range stored {
		r := s.runtimeRule(m)
		rs.rules = append(rs.rules, r)
		if r.Problem == "" {
			valid = append(valid, r.Config)
		}
	}
	rs.cfg = s.cfg.WithRuntimeRules(valid)
	return rs
}

// currentRules reads the stored runtime rules as a ruleSet. With runtime
// repositories disabled the set is empty: the effective configuration is
// the file's.
func (s *Service) currentRules(ctx context.Context) (ruleSet, error) {
	if !s.Enabled() {
		return s.ruleSet(nil), nil
	}
	stored, _, err := s.store.ListRuntimeRules(ctx)
	if err != nil {
		return ruleSet{}, fmt.Errorf("admin: list rules: %w", err)
	}
	return s.ruleSet(stored), nil
}

// runtimeRule decodes and validates a stored rule against the file. A
// stored spec that does not validate is returned with its Problem set.
// UsedBy is left for the caller.
func (s *Service) runtimeRule(m meta.RuntimeRule) Rule {
	out := Rule{Name: m.Name, Source: SourceRuntime, UsedBy: []string{}, Version: m.Version,
		CreatedBy: m.CreatedBy, CreatedAt: m.CreatedAt, UpdatedBy: m.UpdatedBy, UpdatedAt: m.UpdatedAt, Replicated: s.followsRule(m)}
	spec, err := config.ParseRuleJSON(m.Spec)
	if err != nil {
		out.Problem = err.Error()
		return out
	}
	out.Config = spec
	eff, err := s.cfg.MergeRuntimeRule(spec)
	switch {
	case err != nil:
		out.Problem = err.Error()
	case eff.Name != m.Name:
		out.Problem = fmt.Sprintf("stored under %q but named %q", m.Name, eff.Name)
	default:
		out.Config = eff
	}
	return out
}

// usedBy maps each rule name to the repositories naming it: the file's in
// file order, then the stored runtime ones (which are by name) whose
// specification decodes.
func (s *Service) usedBy(stored []meta.RuntimeRepository) map[string][]string {
	out := map[string][]string{}
	for _, r := range s.cfg.Repositories {
		for _, name := range r.Policy {
			out[name] = append(out[name], r.Name)
		}
	}
	for _, m := range stored {
		spec, err := config.ParseRepositoryJSON(m.Spec)
		if err != nil {
			continue
		}
		for _, name := range spec.Policy {
			if !slices.Contains(out[name], m.Name) {
				out[name] = append(out[name], m.Name)
			}
		}
	}
	return out
}

func withUsedBy(r Rule, used map[string][]string) Rule {
	r.UsedBy = append([]string{}, used[r.Name]...)
	return r
}

// ListRules returns the file's rules in file order, then the runtime rules
// by name.
func (s *Service) ListRules(ctx context.Context) ([]Rule, error) {
	var state meta.RuntimeState
	if s.Enabled() {
		var err error
		if state, err = s.store.RuntimeSnapshot(ctx); err != nil {
			return nil, fmt.Errorf("admin: list rules: %w", err)
		}
	}
	used := s.usedBy(state.Repositories)
	out := make([]Rule, 0, len(s.cfg.Policy.Rules)+len(state.Rules))
	for _, r := range s.cfg.Policy.Rules {
		out = append(out, withUsedBy(Rule{Name: r.Name, Source: SourceFile, Config: r}, used))
	}
	for _, r := range s.ruleSet(state.Rules).rules {
		out = append(out, withUsedBy(r, used))
	}
	return out, nil
}

// ListRuleConfigs is ListRules without UsedBy, for a caller that needs what
// the rules say and not who names them: it reads no repository, where
// ListRules decodes the specification of every runtime one.
func (s *Service) ListRuleConfigs(ctx context.Context) ([]Rule, error) {
	rs, err := s.currentRules(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Rule, 0, len(s.cfg.Policy.Rules)+len(rs.rules))
	for _, r := range s.cfg.Policy.Rules {
		out = append(out, Rule{Name: r.Name, Source: SourceFile, Config: r})
	}
	return append(out, rs.rules...), nil
}

// GetRule returns one rule, or an error wrapping ErrRuleNotFound. A file
// rule hides a runtime rule of the same name.
func (s *Service) GetRule(ctx context.Context, name string) (Rule, error) {
	var state meta.RuntimeState
	if s.Enabled() {
		var err error
		if state, err = s.store.RuntimeSnapshot(ctx); err != nil {
			return Rule{}, fmt.Errorf("admin: get rule %q: %w", name, err)
		}
	}
	used := s.usedBy(state.Repositories)
	if r, ok := s.cfg.Rule(name); ok {
		return withUsedBy(Rule{Name: r.Name, Source: SourceFile, Config: r}, used), nil
	}
	for _, m := range state.Rules {
		if m.Name == name {
			return withUsedBy(s.runtimeRule(m), used), nil
		}
	}
	return Rule{}, fmt.Errorf("admin: get rule %q: %w", name, ErrRuleNotFound)
}

// CreateRule stores spec as a new runtime rule and applies it. spec is
// validated merged with the file configuration (it may not take the name
// of a file rule); it is stored and returned with its defaults applied.
func (s *Service) CreateRule(ctx context.Context, actor string, spec config.Rule) (Rule, error) {
	if err := s.writable(actor); err != nil {
		return Rule{}, err
	}
	return s.createRule(ctx, actor, spec, origin{})
}

func (s *Service) createRule(ctx context.Context, actor string, spec config.Rule, from origin) (Rule, error) {
	eff, b, err := s.validateRule(spec)
	if err != nil {
		return Rule{}, err
	}
	m, err := s.store.CreateRuntimeRule(ctx, meta.RuntimeRuleWrite{
		Name: eff.Name, Spec: b, RestoredFrom: from.restoredFrom, Replicated: from.replicated, Actor: actor, Time: s.now(),
	})
	if err != nil {
		return Rule{}, ruleStoreError(err, "create", eff.Name)
	}
	s.apply(ctx, "rule", "create", eff.Name)
	return s.ruleWritten(ctx, m), nil
}

// UpdateRule replaces the runtime rule name, which must be at version, with
// spec, and applies it. spec.Name may be empty (it is name) but not another
// name. An update that would make a runtime repository naming the rule
// stop validating (a min-age rule turned osv-malicious for a format OSV
// does not sync, say) is refused with an error on "type".
func (s *Service) UpdateRule(ctx context.Context, actor, name string, version int64, spec config.Rule) (Rule, error) {
	if err := s.writable(actor); err != nil {
		return Rule{}, err
	}
	if _, ok := s.cfg.Rule(name); ok {
		return Rule{}, fmt.Errorf("admin: update rule %q: %w", name, ErrRuleReadOnly)
	}
	if err := s.checkRuleNotReplicated(ctx, "update", name); err != nil {
		return Rule{}, err
	}
	return s.updateRule(ctx, actor, name, version, spec, origin{})
}

func (s *Service) updateRule(ctx context.Context, actor, name string, version int64, spec config.Rule, from origin) (Rule, error) {
	switch spec.Name {
	case "":
		spec.Name = name
	case name:
	default:
		return Rule{}, &config.FieldError{Path: "name", Msg: fmt.Sprintf("%q cannot be renamed to %q; create a new rule and delete this one", name, spec.Name)}
	}
	eff, b, err := s.validateRule(spec)
	if err != nil {
		return Rule{}, err
	}
	if err := s.checkDependents(ctx, eff, s.replacingRuntimeRule(eff)); err != nil {
		return Rule{}, err
	}
	m, err := s.store.UpdateRuntimeRule(ctx, meta.RuntimeRuleWrite{
		Name: name, Spec: b, Version: version, RestoredFrom: from.restoredFrom, Replicated: from.replicated, Actor: actor, Time: s.now(),
	})
	if err != nil && from.restoredFrom == 0 && errors.Is(err, meta.ErrConflict) {
		if cur, gerr := s.store.GetRuntimeRule(ctx, name); gerr == nil && alreadyApplied(version, cur.Version, cur.Spec, b) {
			return s.ruleWritten(ctx, cur), nil
		}
	}
	if err != nil {
		return Rule{}, ruleStoreError(err, "update", name)
	}
	s.apply(ctx, "rule", "update", name)
	return s.ruleWritten(ctx, m), nil
}

// DeleteRule removes the runtime rule name, which must be at version, and
// applies the removal. A rule runtime repositories name is not deleted:
// the error is an *InUseError naming them.
func (s *Service) DeleteRule(ctx context.Context, actor, name string, version int64) error {
	if err := s.writable(actor); err != nil {
		return err
	}
	if _, ok := s.cfg.Rule(name); ok {
		return fmt.Errorf("admin: delete rule %q: %w", name, ErrRuleReadOnly)
	}
	if err := s.checkRuleNotReplicated(ctx, "delete", name); err != nil {
		return err
	}
	return s.deleteRule(ctx, actor, name, version)
}

func (s *Service) deleteRule(ctx context.Context, actor, name string, version int64) error {
	err := s.store.DeleteRuntimeRule(ctx, meta.RuntimeRuleWrite{
		Name: name, Version: version, Actor: actor, Time: s.now(),
	})
	if err != nil {
		return ruleStoreError(err, "delete", name)
	}
	s.apply(ctx, "rule", "delete", name)
	return nil
}

// RuleHistory returns up to limit changes of the runtime rule name, newest
// first, including those of a deleted rule. A file rule has none. A limit
// that is not positive means meta.DefaultChangeLimit.
func (s *Service) RuleHistory(ctx context.Context, name string, limit int) ([]RuleChange, error) {
	out := []RuleChange{}
	if !s.Enabled() {
		return out, nil
	}
	changes, err := s.store.ListRuntimeRuleChanges(ctx, name, limit)
	if err != nil {
		return nil, fmt.Errorf("admin: rule history %q: %w", name, err)
	}
	for _, c := range changes {
		spec, err := config.ParseRuleJSON(c.Spec)
		if err != nil {
			s.log.LogAttrs(ctx, slog.LevelWarn, "admin: undecodable runtime rule history entry",
				slog.String("rule", name), slog.Int64("change", c.ID), slog.String("error", err.Error()))
		}
		out = append(out, RuleChange{ID: c.ID, Action: c.Action, RestoredFrom: c.RestoredFrom, Config: spec, Actor: c.Actor, Time: c.Time})
	}
	return out, nil
}

// ExportRules returns the runtime rules as a YAML document holding one
// policy: block with one rules: list, ready to merge into the
// configuration file's policy block. Undecodable stored rules are left out
// with a comment line after the list, as Export does for repositories.
func (s *Service) ExportRules(ctx context.Context) ([]byte, error) {
	e := specExport[config.Rule]{kind: "rule", attr: "rule", parse: config.ParseRuleJSON, marshal: config.MarshalRulesYAML}
	if s.Enabled() {
		stored, _, err := s.store.ListRuntimeRules(ctx)
		if err != nil {
			return nil, fmt.Errorf("admin: export rules: %w", err)
		}
		for _, m := range stored {
			e.add(ctx, s.log, m.Name, m.Spec)
		}
	}
	out, err := e.yaml()
	if err != nil {
		return nil, fmt.Errorf("admin: export rules: %w", err)
	}
	return out, nil
}

// FileRuleEdit is an edit of a configuration file rule that an admin
// proposes: the file wins (ADR 0017), so it is not applied or stored, only
// shown as the YAML to put in the file.
type FileRuleEdit struct {
	// Rule is the edited rule with its defaults applied.
	Rule config.Rule
	// YAML is Rule as a policy: block holding a one-rule rules: list, as
	// ExportRules writes it; Current is the file's rule now, the same way.
	YAML, Current string
	// Diff turns Current into YAML, line by line.
	Diff []DiffLine
}

// PreviewFileRule validates spec as an edit of the file rule name and
// returns it as the file's YAML with its diff against the rule now. It
// validates as a rule write does: by the file's own validation with spec
// in place of the rule (config.MergeFileRule), and, with runtime state
// enabled, refusing an edit that would make a runtime repository naming
// the rule stop validating. It writes and audits nothing. spec.Name may be
// empty (it is name) but not another name. A name that is not a file rule
// is not found.
func (s *Service) PreviewFileRule(ctx context.Context, name string, spec config.Rule) (FileRuleEdit, error) {
	cur, ok := s.cfg.Rule(name)
	if !ok {
		return FileRuleEdit{}, fmt.Errorf("admin: preview file rule %q: %w", name, ErrRuleNotFound)
	}
	switch spec.Name {
	case "":
		spec.Name = name
	case name:
	default:
		return FileRuleEdit{}, &config.FieldError{Path: "name", Msg: fmt.Sprintf("%q cannot be renamed to %q", name, spec.Name)}
	}
	eff, err := s.cfg.MergeFileRule(spec)
	if err != nil {
		return FileRuleEdit{}, err
	}
	if s.Enabled() {
		if err := s.checkDependents(ctx, eff, s.replacingFileRule(eff)); err != nil {
			return FileRuleEdit{}, err
		}
	}
	next, err := config.MarshalRulesYAML([]config.Rule{eff})
	if err != nil {
		return FileRuleEdit{}, fmt.Errorf("admin: preview file rule %q: %w", name, err)
	}
	now, err := config.MarshalRulesYAML([]config.Rule{cur})
	if err != nil {
		return FileRuleEdit{}, fmt.Errorf("admin: preview file rule %q: %w", name, err)
	}
	e := FileRuleEdit{Rule: eff, YAML: string(next), Current: string(now)}
	e.Diff = diffLines(strings.TrimSuffix(e.Current, "\n"), strings.TrimSuffix(e.YAML, "\n"))
	return e, nil
}

// replacingFileRule builds the effective configuration with the file rule
// eff in place of the file's rule of its name and the valid runtime rules,
// for checkDependents.
func (s *Service) replacingFileRule(eff config.Rule) func(ruleSet) *config.Config {
	return func(now ruleSet) *config.Config {
		file := *s.cfg
		file.Policy.Rules = slices.Clone(s.cfg.Policy.Rules)
		for i, r := range file.Policy.Rules {
			if r.Name == eff.Name {
				file.Policy.Rules[i] = eff
			}
		}
		valid := make([]config.Rule, 0, len(now.rules))
		for _, r := range now.rules {
			if r.Problem == "" {
				valid = append(valid, r.Config)
			}
		}
		return file.WithRuntimeRules(valid)
	}
}

// validateRule merges spec with the file configuration and encodes the
// effective rule for the store.
func (s *Service) validateRule(spec config.Rule) (config.Rule, []byte, error) {
	eff, err := s.cfg.MergeRuntimeRule(spec)
	if err != nil {
		return config.Rule{}, nil, err
	}
	b, err := config.MarshalRuleJSON(eff)
	if err != nil {
		return config.Rule{}, nil, fmt.Errorf("admin: %w", err)
	}
	return eff, b, nil
}

// checkDependents refuses replacing a rule with eff when a runtime
// repository naming it validates now but would not in the effective
// configuration next builds from the current runtime rules. It is a
// courtesy check before the write, not a guarantee: a repository that
// stops validating is shown with its Problem and not served.
func (s *Service) checkDependents(ctx context.Context, eff config.Rule, next func(now ruleSet) *config.Config) error {
	state, err := s.store.RuntimeSnapshot(ctx)
	if err != nil {
		return fmt.Errorf("admin: update rule %q: %w", eff.Name, err)
	}
	now := s.ruleSet(state.Rules)
	nextCfg := next(now)
	var errs []error
	for _, m := range state.Repositories {
		// RuleRefs holds only the runtime rules a repository names; a file
		// rule's dependents are found in the policy itself.
		spec, err := config.ParseRepositoryJSON(m.Spec)
		if err != nil || !slices.Contains(spec.Policy, eff.Name) {
			continue
		}
		if _, err := now.cfg.MergeRuntimeRepository(spec); err != nil {
			continue
		}
		if _, err := nextCfg.MergeRuntimeRepository(spec); err != nil {
			errs = append(errs, &config.FieldError{Path: "type", Msg: fmt.Sprintf(
				"runtime repository %q names this rule and would no longer validate: %s", m.Name, oneLine(err.Error()))})
		}
	}
	return errors.Join(errs...)
}

// replacingRuntimeRule builds the effective configuration with the runtime
// rule eff in place of the stored rule of its name, for checkDependents.
func (s *Service) replacingRuntimeRule(eff config.Rule) func(ruleSet) *config.Config {
	return func(now ruleSet) *config.Config {
		next := make([]config.Rule, 0, len(now.rules))
		for _, r := range now.rules {
			switch {
			case r.Name == eff.Name:
				next = append(next, eff)
			case r.Problem == "":
				next = append(next, r.Config)
			}
		}
		return s.cfg.WithRuntimeRules(next)
	}
}

// ruleWritten returns a rule just written, with its UsedBy. A failure to
// read the repositories for UsedBy leaves it empty rather than failing a
// committed write.
func (s *Service) ruleWritten(ctx context.Context, m meta.RuntimeRule) Rule {
	r := s.runtimeRule(m)
	stored, _, err := s.store.ListRuntimeRepositories(ctx)
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelWarn, "admin: rule written; listing its repositories failed",
			slog.String("rule", m.Name), slog.String("error", err.Error()))
		return r
	}
	return withUsedBy(r, s.usedBy(stored))
}

// ruleStoreError maps the store's errors for a rule to this package's.
func ruleStoreError(err error, action, name string) error {
	var inUse *meta.RuleInUseError
	switch {
	case errors.As(err, &inUse):
		return &InUseError{Rule: name, Repositories: slices.Clone(inUse.Repositories)}
	case errors.Is(err, meta.ErrNotFound):
		return fmt.Errorf("admin: %s rule %q: %w", action, name, ErrRuleNotFound)
	case errors.Is(err, meta.ErrConflict):
		return fmt.Errorf("admin: %s rule %q: %w", action, name, ErrRuleConflict)
	}
	return fmt.Errorf("admin: %s rule %q: %w", action, name, err)
}
