package admin

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Taking over the runtime repositories and rules of a replication source
// (ADR 0125). The source is not trusted with more than this installation's
// file allows: every object goes through the validation of any write here,
// and through config.RuntimeReplication.CheckRepository before.

// Why an object of the source is refused (meta.ConfigRefusal.Reason).
const (
	// RefusedFile: the configuration file here has the name.
	RefusedFile = "file"
	// RefusedLocal: an admin here made the object of that name.
	RefusedLocal = "local"
	// RefusedHosted: a hosted repository, whose content a second writable
	// copy would not have.
	RefusedHosted = "hosted"
	// RefusedNotAllowed: replication.config does not let it in.
	RefusedNotAllowed = "not_allowed"
	// RefusedMember: a group names a repository that is not the source's.
	RefusedMember = "member"
	// RefusedInvalid: it does not validate here: a rule, credential or key
	// it names is missing, or the source's release has a setting this one
	// does not know.
	RefusedInvalid = "invalid"
	// RefusedInUse: something made here names the object the source changed
	// or deleted.
	RefusedInUse = "in_use"
)

// RefusalReasons lists every reason.
var RefusalReasons = []string{RefusedFile, RefusedHosted, RefusedInUse, RefusedInvalid, RefusedLocal, RefusedMember, RefusedNotAllowed}

// ReplicatedObject is one runtime repository or rule as the source stores it.
type ReplicatedObject struct {
	Name string
	Spec []byte
}

// ReplicatedConfig is the whole runtime configuration of the source: what it
// does not list, the source does not have.
type ReplicatedConfig struct {
	Rules, Repositories []ReplicatedObject
}

// ReplicatedReport is what ApplyReplicated did.
type ReplicatedReport struct {
	Changes []ReplicatedChange
	// Refused are the objects not taken, by kind and name. Whatever this
	// installation holds under the name stays as it is.
	Refused []meta.ConfigRefusal
}

// ReplicatedChange is one object created, updated or deleted.
type ReplicatedChange struct {
	Kind, Name string
	Action     string // meta.ChangeCreate, ChangeUpdate or ChangeDelete
}

// maxReplicatedPasses bounds how often ApplyReplicated goes over the
// objects: one pass does in nearly every case, and what a pass leaves for
// want of another change the next one takes.
const maxReplicatedPasses = 4

// maxRefusalMessage bounds a refusal's message, which quotes the source.
const maxRefusalMessage = 1024

// followsRepository reports whether m is the replication source's to
// change, and so read-only here.
func (s *Service) followsRepository(m meta.RuntimeRepository) bool {
	return m.Replicated && s.cfg.Replication.Config.FollowsRepository(m.Name)
}

func (s *Service) followsRule(m meta.RuntimeRule) bool {
	return m.Replicated && s.cfg.Replication.Config.FollowsRule(m.Name)
}

// checkNotReplicated refuses a write by hand of a repository the source
// owns. One that is made the source's after this read has another version
// than the caller's, so the write that follows fails.
func (s *Service) checkNotReplicated(ctx context.Context, action, name string) error {
	if s.cfg.Replication.Config == nil {
		return nil
	}
	m, err := s.store.GetRuntimeRepository(ctx, name)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return nil
	case err != nil:
		return storeError(err, action, name)
	case s.followsRepository(m):
		return fmt.Errorf("admin: %s %q: %w", action, name, ErrReplicated)
	}
	return nil
}

func (s *Service) checkRuleNotReplicated(ctx context.Context, action, name string) error {
	if s.cfg.Replication.Config == nil {
		return nil
	}
	m, err := s.store.GetRuntimeRule(ctx, name)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return nil
	case err != nil:
		return ruleStoreError(err, action, name)
	case s.followsRule(m):
		return fmt.Errorf("admin: %s rule %q: %w", action, name, ErrRuleReplicated)
	}
	return nil
}

// ApplyReplicated makes the runtime repositories and rules that
// replication.config follows those of src: rules first, then proxies, then
// groups, then the deletes the other way round. An object that is refused is
// reported and leaves the others alone. An error is this installation's own
// (its store, a write that lost a race): what was written stays, and the
// next call carries on.
func (s *Service) ApplyReplicated(ctx context.Context, actor string, src ReplicatedConfig) (ReplicatedReport, error) {
	if err := s.writable(actor); err != nil {
		return ReplicatedReport{}, err
	}
	if s.cfg.Replication.Config == nil {
		return ReplicatedReport{}, errors.New("admin: replication.config is not set")
	}
	quiet := *s
	quiet.applier = nil // Applied once, below.
	a := replicatedApply{s: &quiet, rc: s.cfg.Replication.Config, actor: actor, src: src}
	var err error
	for range maxReplicatedPasses {
		before := len(a.report.Changes)
		a.report.Refused = nil
		if err = a.pass(ctx); err != nil || len(a.report.Changes) == before {
			break
		}
	}
	if len(a.report.Changes) > 0 {
		s.apply(ctx, "configuration", "replicate", strconv.Itoa(len(a.report.Changes))+" changes")
	}
	slices.SortFunc(a.report.Refused, func(x, y meta.ConfigRefusal) int {
		return cmp.Or(cmp.Compare(x.Kind, y.Kind), cmp.Compare(x.Name, y.Name))
	})
	return a.report, err
}

// replicatedApply is one ApplyReplicated.
type replicatedApply struct {
	s      *Service
	rc     *config.RuntimeReplication
	actor  string
	src    ReplicatedConfig
	report ReplicatedReport
}

// refusal is an object the source may not write here.
type refusal struct{ reason, message string }

func (e *refusal) Error() string { return e.message }

func refuse(reason, format string, args ...any) error {
	return &refusal{reason, fmt.Sprintf(format, args...)}
}

// done records the outcome of one object: a change, a refusal, or neither
// when action is empty and err nil. It returns the errors that are neither.
func (a *replicatedApply) done(ctx context.Context, kind, name, action string, err error) error {
	var r *refusal
	switch {
	case err == nil && action == "":
		return nil
	case err == nil:
		a.report.Changes = append(a.report.Changes, ReplicatedChange{Kind: kind, Name: name, Action: action})
		a.s.auditReplicated(ctx, a.actor, meta.ActionImport, kind, name, action+"d from the replication source")
		return nil
	case errors.As(err, &r):
	case errors.Is(err, config.ErrInvalid):
		r = &refusal{RefusedInvalid, err.Error()}
	case errors.Is(err, ErrInUse), errors.Is(err, ErrMemberInUse):
		r = &refusal{RefusedInUse, err.Error()}
	default:
		return fmt.Errorf("admin: replicate %s %q: %w", kind, name, err)
	}
	if slices.ContainsFunc(a.report.Refused, func(f meta.ConfigRefusal) bool { return f.Kind == kind && f.Name == name }) {
		return nil
	}
	msg := strings.ReplaceAll(strings.ToValidUTF8(oneLine(r.message), "�"), "\x00", "�")
	if len(msg) > maxRefusalMessage {
		msg = strings.ToValidUTF8(msg[:maxRefusalMessage], "") + "…"
	}
	a.report.Refused = append(a.report.Refused, meta.ConfigRefusal{Kind: kind, Name: name, Reason: r.reason, Message: msg, Since: a.s.now()})
	return nil
}

// pass goes over every object once.
func (a *replicatedApply) pass(ctx context.Context) error {
	if err := a.rules(ctx); err != nil {
		return err
	}
	if err := a.requirePolicy(ctx); err != nil {
		return err
	}
	for _, groups := range []bool{false, true} {
		if err := a.repositories(ctx, groups); err != nil {
			return err
		}
	}
	return a.deletes(ctx)
}

// requirePolicy adds what the file here has come to require to the
// repositories taken over before. It does not wait for the source's version
// to be let in: one that is refused leaves the stored one in service.
func (a *replicatedApply) requirePolicy(ctx context.Context) error {
	state, err := a.s.store.RuntimeSnapshot(ctx)
	if err != nil {
		return fmt.Errorf("admin: replicate policy: %w", err)
	}
	for _, m := range state.Repositories {
		if !a.s.followsRepository(m) {
			continue
		}
		spec, err := config.ParseRepositoryJSON(m.Spec)
		if err != nil || spec.Type != config.TypeProxy {
			continue // One that no longer decodes is not served.
		}
		policy := a.s.cfg.ReplicatedPolicy(spec)
		if !slices.ContainsFunc(policy, func(rule string) bool { return !slices.Contains(spec.Policy, rule) }) {
			continue
		}
		spec.Policy = policy
		_, err = a.s.update(ctx, a.actor, m.Name, m.Version, spec, origin{replicated: true})
		if err := a.done(ctx, meta.ChangeKindRepository, m.Name, meta.ChangeUpdate, err); err != nil {
			return err
		}
	}
	return nil
}

func (a *replicatedApply) rules(ctx context.Context) error {
	state, err := a.s.store.RuntimeSnapshot(ctx)
	if err != nil {
		return fmt.Errorf("admin: replicate rules: %w", err)
	}
	stored := map[string]meta.RuntimeRule{}
	for _, m := range state.Rules {
		stored[m.Name] = m
	}
	for _, o := range a.src.Rules {
		if !a.rc.FollowsRule(o.Name) {
			continue
		}
		m, exists := stored[o.Name]
		action, err := a.rule(ctx, o, m, exists, state)
		if err := a.done(ctx, meta.ChangeKindRule, o.Name, action, err); err != nil {
			return err
		}
	}
	return nil
}

func (a *replicatedApply) rule(ctx context.Context, o ReplicatedObject, m meta.RuntimeRule, exists bool, state meta.RuntimeState) (action string, err error) {
	if _, ok := a.s.cfg.Rule(o.Name); ok {
		return "", refuse(RefusedFile, "the configuration file here has a rule of this name, which stays")
	}
	if exists && !m.Replicated {
		return "", refuse(RefusedLocal, "an admin here made or changed the rule of this name, which stays; delete it here to take the source's")
	}
	spec, err := config.ParseRuleJSON(o.Spec)
	if err != nil {
		return "", err
	}
	if spec.Name != o.Name {
		return "", refuse(RefusedInvalid, "the source stores it under this name, but it is named %q", spec.Name)
	}
	_, want, err := a.s.validateRule(spec)
	if err != nil {
		return "", err
	}
	from := origin{replicated: true}
	if !exists {
		_, err := a.s.createRule(ctx, a.actor, spec, from)
		return meta.ChangeCreate, err
	}
	if sameSpec(m.Spec, want) {
		return "", nil
	}
	if err := a.ruleUsedHere(o.Name, state); err != nil {
		return "", err
	}
	_, err = a.s.updateRule(ctx, a.actor, o.Name, m.Version, spec, from)
	return meta.ChangeUpdate, err
}

// ruleUsedHere refuses changing a rule that a repository made here names:
// its admin relies on the rule as it is, and a weaker one would weaken their
// repository unseen.
func (a *replicatedApply) ruleUsedHere(name string, state meta.RuntimeState) error {
	var used []string
	for _, r := range state.Repositories {
		if !a.s.followsRepository(r) && slices.Contains(r.RuleRefs, name) {
			used = append(used, strconv.Quote(r.Name))
		}
	}
	if len(used) > 0 {
		return refuse(RefusedInUse, "the source changed or deleted it, but repositories made here use it as it is: %s", strings.Join(used, ", "))
	}
	return nil
}

// repositoryUsedHere is ruleUsedHere for a member of a group made here.
func (a *replicatedApply) repositoryUsedHere(name string, state meta.RuntimeState) error {
	var used []string
	for _, r := range state.Repositories {
		if !a.s.followsRepository(r) && slices.Contains(meta.GroupMembers(r.Spec), name) {
			used = append(used, strconv.Quote(r.Name))
		}
	}
	if len(used) > 0 {
		return refuse(RefusedInUse, "the source changed or deleted it, but groups made here have it as a member: %s", strings.Join(used, ", "))
	}
	return nil
}

// repositories takes the source's groups, or everything else.
func (a *replicatedApply) repositories(ctx context.Context, groups bool) error {
	state, err := a.s.store.RuntimeSnapshot(ctx)
	if err != nil {
		return fmt.Errorf("admin: replicate repositories: %w", err)
	}
	rs := a.s.withMembers(a.s.ruleSet(state.Rules), decodeRepositories(state.Repositories))
	for _, o := range a.src.Repositories {
		if !a.rc.FollowsRepository(o.Name) {
			continue
		}
		spec, perr := config.ParseRepositoryJSON(o.Spec)
		if (perr == nil && spec.Type == config.TypeGroup) != groups {
			continue
		}
		action, err := "", perr
		if perr == nil {
			action, err = a.repository(ctx, o.Name, spec, rs, state)
		}
		if err := a.done(ctx, meta.ChangeKindRepository, o.Name, action, err); err != nil {
			return err
		}
	}
	return nil
}

func (a *replicatedApply) repository(ctx context.Context, name string, spec config.Repository, rs ruleSet, state meta.RuntimeState) (action string, err error) {
	if spec.Name != name {
		return "", refuse(RefusedInvalid, "the source stores it under this name, but it is named %q", spec.Name)
	}
	if spec.Type == config.TypeHosted && a.mirrored(name) {
		return "", nil // Its content is replicated already.
	}
	if _, ok := a.s.cfg.Repository(name); ok {
		return "", refuse(RefusedFile, "the configuration file here has a repository of this name, which stays")
	}
	i := slices.IndexFunc(state.Repositories, func(m meta.RuntimeRepository) bool { return m.Name == name })
	if i >= 0 && !state.Repositories[i].Replicated {
		return "", refuse(RefusedLocal, "an admin here made or changed the repository of this name, which stays; delete it here to take the source's")
	}
	if spec.Type == config.TypeHosted {
		return "", refuse(RefusedHosted, "a hosted repository is not taken over: declare it in the configuration file here with a replication block, which copies its content too")
	}
	spec = spec.WithDefaults()
	if err := a.rc.CheckRepository(spec); err != nil {
		return "", refuse(RefusedNotAllowed, "%s", err.Error())
	}
	switch spec.Type {
	case config.TypeProxy:
		spec.Policy = a.s.cfg.ReplicatedPolicy(spec)
	case config.TypeGroup:
		if err := a.members(spec, state); err != nil {
			return "", err
		}
	}
	from := origin{replicated: true}
	if i < 0 {
		_, err := a.s.create(ctx, a.actor, spec, from)
		return meta.ChangeCreate, err
	}
	eff, err := rs.cfg.MergeRuntimeRepository(spec)
	if err != nil {
		return "", err
	}
	want, err := config.MarshalRepositoryJSON(eff)
	if err != nil {
		return "", err
	}
	m := state.Repositories[i]
	if sameSpec(m.Spec, want) {
		return "", nil
	}
	if err := a.repositoryUsedHere(name, state); err != nil {
		return "", err
	}
	_, err = a.s.update(ctx, a.actor, name, m.Version, spec, from)
	return meta.ChangeUpdate, err
}

// mirrored reports whether the file here has the source's hosted repository
// name under the same name, as a mirror of it.
func (a *replicatedApply) mirrored(name string) bool {
	r, ok := a.s.cfg.Repository(name)
	trim := func(u string) string { return strings.TrimSuffix(u, "/") }
	return ok && r.Replication != nil && trim(r.Replication.SourceURL) == trim(a.rc.SourceURL) && r.Replication.Source(name) == name
}

// members refuses a group with a member that is not the source's own
// repository: who may read a group reads all of its members, so the source
// could otherwise open a repository of this installation by its name.
func (a *replicatedApply) members(group config.Repository, state meta.RuntimeState) error {
	if group.Group == nil {
		return nil // Refused by the validation.
	}
	for _, name := range group.Group.Members {
		if a.mirrored(name) || slices.ContainsFunc(state.Repositories, func(m meta.RuntimeRepository) bool {
			return m.Name == name && a.s.followsRepository(m)
		}) {
			continue
		}
		return refuse(RefusedMember, "its member %q is not here as the source's repository: a group taken over serves only repositories that come from the source", name)
	}
	return nil
}

// deletes removes what was taken over and the source no longer has.
func (a *replicatedApply) deletes(ctx context.Context) error {
	state, err := a.s.store.RuntimeSnapshot(ctx)
	if err != nil {
		return fmt.Errorf("admin: replicate deletes: %w", err)
	}
	names := func(os []ReplicatedObject) map[string]bool {
		out := map[string]bool{}
		for _, o := range os {
			out[o.Name] = true
		}
		return out
	}
	repos, rules := names(a.src.Repositories), names(a.src.Rules)
	for _, groups := range []bool{true, false} {
		for _, m := range state.Repositories {
			if repos[m.Name] || !a.s.followsRepository(m) || isGroup(m) != groups {
				continue
			}
			err := a.repositoryUsedHere(m.Name, state)
			if err == nil {
				err = a.s.delete(ctx, a.actor, m.Name, m.Version)
			}
			if err := a.done(ctx, meta.ChangeKindRepository, m.Name, meta.ChangeDelete, err); err != nil {
				return err
			}
		}
	}
	for _, m := range state.Rules {
		if rules[m.Name] || !a.s.followsRule(m) {
			continue
		}
		err := a.ruleUsedHere(m.Name, state)
		if err == nil {
			err = a.s.deleteRule(ctx, a.actor, m.Name, m.Version)
		}
		if err := a.done(ctx, meta.ChangeKindRule, m.Name, meta.ChangeDelete, err); err != nil {
			return err
		}
	}
	return nil
}

// AuditReplicationRefusal records that the replication source's object r was
// not taken.
func (s *Service) AuditReplicationRefusal(ctx context.Context, actor string, r meta.ConfigRefusal) {
	s.auditReplicated(ctx, actor, meta.ActionImportRefuse, r.Kind, r.Name, r.Reason+": "+r.Message)
}

func (s *Service) auditReplicated(ctx context.Context, actor, action, kind, name, reason string) {
	if s.audit == nil {
		return
	}
	req := audit.Request{Principal: actor}
	if kind == meta.ChangeKindRepository {
		req.Repo = name
	}
	if err := s.audit.Activity(ctx, req, audit.Activity{Action: action, Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemRuntime, Name: kind + "/" + name},
		Reason: reason}); err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "admin: audit replicated configuration", slog.String(kind, name), slog.String("error", err.Error()))
	}
}

// sameSpec reports whether two specifications are the same JSON value: the
// store does not keep the order of keys.
func sameSpec(a, b []byte) bool {
	var x, y any
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
}
