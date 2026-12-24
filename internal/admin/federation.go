package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/netguard"
)

// Runtime federation rules (ADR 0023) are workload identity trust rules
// created at runtime, beside the file's auth.federation: the same schema,
// validated by the same code (config.Config.MergeRuntimeFederationRule),
// stored as robot tokens are stored (meta.FederationRules), and applied on
// this replica at once and on every other within the poll interval
// (internal/auth). The file wins: a runtime rule may not take a file
// rule's name, and a file rule is read-only here. Replacements and deletes
// carry the version the caller read, as for runtime rules.

var (
	// ErrFederationNotFound is wrapped by errors for a federation rule
	// that does not exist. It wraps ErrNotFound.
	ErrFederationNotFound error = &kindError{"federation rule not found", ErrNotFound}
	// ErrFederationConflict is wrapped by errors for a federation rule
	// write that lost a race: a create of a name that exists, or a
	// replace or delete at a version no longer current. It wraps
	// ErrConflict.
	ErrFederationConflict error = &kindError{"federation rule changed since it was read", ErrConflict}
	// ErrFederationReadOnly is wrapped by errors for a replace or delete
	// of a federation rule in the configuration file. It wraps
	// ErrReadOnly.
	ErrFederationReadOnly error = &kindError{"federation rule is defined in the configuration file and is read-only here", ErrReadOnly}
	// errNoFederation is the error of a federation rule operation on a
	// Service built without a federation rule store.
	errNoFederation = errors.New("admin: runtime federation rules are not available")
)

// FederationAuthority is the local authenticator's side of runtime
// federation rules, which *auth.Authenticator implements.
type FederationAuthority interface {
	// ApplyFederationRules loads the stored federation rules now.
	ApplyFederationRules(ctx context.Context) error
}

// FederationRule is one federation rule as the API shows it.
type FederationRule struct {
	Name   string
	Source string
	// Config is the effective rule, with defaults applied. For a runtime
	// rule with a Problem it is the stored specification as decoded.
	Config config.FederationRule
	// Version, CreatedBy, CreatedAt, UpdatedBy and UpdatedAt are set for a
	// runtime rule only.
	Version   int64
	CreatedBy string
	CreatedAt time.Time
	UpdatedBy string
	UpdatedAt time.Time
	// Problem is non-empty for a stored runtime rule that does not
	// validate against the current configuration file and the runtime
	// rules before it (for example, the file now has a rule of its name),
	// and is therefore not applied.
	Problem string
	// Shadowed marks a stored runtime rule whose name the file has since
	// taken: it is not applied (Problem says why), GetFederation returns
	// the file's rule for the name, and DeleteFederation removes the
	// stored row, so that it cannot come back when the file rule is
	// removed.
	Shadowed bool
}

// FederationChange is one entry of a runtime federation rule's history.
type FederationChange struct {
	ID     int64
	Action string // meta.ChangeCreate, ChangeUpdate or ChangeDelete
	// Config is the rule after a create or update, and the removed rule
	// for a delete.
	Config config.FederationRule
	Actor  string
	Time   time.Time
}

// federationSet decodes stored rules, in name order, as the authenticator
// does: each validated against the file and the valid rules before it.
func (s *Service) federationSet(stored []meta.FederationRule) []FederationRule {
	out := make([]FederationRule, 0, len(stored))
	var valid []config.FederationRule
	for _, m := range stored {
		r := FederationRule{Name: m.Name, Source: SourceRuntime, Version: m.Version,
			CreatedBy: m.CreatedBy, CreatedAt: m.CreatedAt, UpdatedBy: m.UpdatedBy, UpdatedAt: m.UpdatedAt}
		_, r.Shadowed = s.fileFederationRule(m.Name)
		spec, err := config.ParseFederationRuleJSON(m.Spec)
		switch {
		case err != nil:
			r.Problem = err.Error()
		case spec.Name != m.Name:
			r.Config, r.Problem = spec, fmt.Sprintf("stored under %q but named %q", m.Name, spec.Name)
		default:
			r.Config = spec
			if eff, err := s.cfg.MergeRuntimeFederationRule(valid, spec); err != nil {
				r.Problem = err.Error()
			} else {
				r.Config = eff
				valid = append(valid, eff)
			}
		}
		out = append(out, r)
	}
	return out
}

func (s *Service) fileFederationRule(name string) (config.FederationRule, bool) {
	for _, r := range s.cfg.Auth.Federation {
		if r.Name == name {
			return r, true
		}
	}
	return config.FederationRule{}, false
}

// ListFederation returns the file's federation rules in file order, then
// the runtime ones by name.
func (s *Service) ListFederation(ctx context.Context) ([]FederationRule, error) {
	if s.federation == nil {
		return nil, errNoFederation
	}
	stored, _, err := s.federation.ListFederationRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("admin: list federation rules: %w", err)
	}
	out := make([]FederationRule, 0, len(s.cfg.Auth.Federation)+len(stored))
	for _, r := range s.cfg.Auth.Federation {
		out = append(out, FederationRule{Name: r.Name, Source: SourceFile, Config: r})
	}
	return append(out, s.federationSet(stored)...), nil
}

// GetFederation returns one federation rule, or an error wrapping
// ErrFederationNotFound. A file rule hides a runtime rule of the same
// name.
func (s *Service) GetFederation(ctx context.Context, name string) (FederationRule, error) {
	if s.federation == nil {
		return FederationRule{}, errNoFederation
	}
	if r, ok := s.fileFederationRule(name); ok {
		return FederationRule{Name: r.Name, Source: SourceFile, Config: r}, nil
	}
	stored, _, err := s.federation.ListFederationRules(ctx)
	if err != nil {
		return FederationRule{}, fmt.Errorf("admin: get federation rule %q: %w", name, err)
	}
	for _, r := range s.federationSet(stored) {
		if r.Name == name {
			return r, nil
		}
	}
	return FederationRule{}, fmt.Errorf("admin: get federation rule %q: %w", name, ErrFederationNotFound)
}

// CreateFederation stores spec as a new runtime federation rule and
// applies it. spec is validated merged with the file's rules and the
// valid runtime ones; it is stored and returned with its defaults applied.
// Validation errors join one *config.FieldError per problem ("audience",
// "claims"); a taken name is ErrFederationConflict.
func (s *Service) CreateFederation(ctx context.Context, actor string, spec config.FederationRule) (FederationRule, error) {
	if err := s.federationWritable(actor); err != nil {
		return FederationRule{}, err
	}
	eff, b, err := s.validateFederation(ctx, spec)
	if err != nil {
		return FederationRule{}, err
	}
	m, err := s.federation.CreateFederationRule(ctx, meta.FederationRuleWrite{Name: eff.Name, Spec: b, Actor: actor, Time: s.now()})
	if err != nil {
		return FederationRule{}, federationStoreError(err, "create", eff.Name)
	}
	s.applyFederation(ctx, "create", eff.Name)
	s.auditFederation(ctx, meta.ActionFederationCreate, actor, eff)
	return s.federationWritten(m, eff), nil
}

// UpdateFederation replaces the runtime federation rule name, which must
// be at version, with spec, and applies it. spec.Name may be empty (it is
// name) but not another name.
func (s *Service) UpdateFederation(ctx context.Context, actor, name string, version int64, spec config.FederationRule) (FederationRule, error) {
	if err := s.federationWritable(actor); err != nil {
		return FederationRule{}, err
	}
	if _, ok := s.fileFederationRule(name); ok {
		return FederationRule{}, fmt.Errorf("admin: update federation rule %q: %w", name, ErrFederationReadOnly)
	}
	switch spec.Name {
	case "":
		spec.Name = name
	case name:
	default:
		return FederationRule{}, &config.FieldError{Path: "name", Msg: fmt.Sprintf("%q cannot be renamed to %q; create a new rule and delete this one", name, spec.Name)}
	}
	eff, b, err := s.validateFederation(ctx, spec)
	if err != nil {
		return FederationRule{}, err
	}
	m, err := s.federation.UpdateFederationRule(ctx, meta.FederationRuleWrite{Name: name, Spec: b, Version: version, Actor: actor, Time: s.now()})
	if err != nil && errors.Is(err, meta.ErrConflict) {
		if cur, gerr := s.federation.GetFederationRule(ctx, name); gerr == nil && alreadyApplied(version, cur.Version, cur.Spec, b) {
			return s.federationWritten(cur, eff), nil
		}
	}
	if err != nil {
		return FederationRule{}, federationStoreError(err, "update", name)
	}
	s.applyFederation(ctx, "update", name)
	s.auditFederation(ctx, meta.ActionFederationUpdate, actor, eff)
	return s.federationWritten(m, eff), nil
}

// DeleteFederation removes the runtime federation rule name, which must be
// at version, and applies the removal: tokens it admitted stop working on
// this replica at once and on the others within the poll interval. A
// stored rule the file shadows (Shadowed) is deleted too; a name only the
// file has is ErrFederationReadOnly.
func (s *Service) DeleteFederation(ctx context.Context, actor, name string, version int64) error {
	if err := s.federationWritable(actor); err != nil {
		return err
	}
	err := s.federation.DeleteFederationRule(ctx, meta.FederationRuleWrite{Name: name, Version: version, Actor: actor, Time: s.now()})
	if _, file := s.fileFederationRule(name); file && errors.Is(err, meta.ErrNotFound) {
		return fmt.Errorf("admin: delete federation rule %q: %w", name, ErrFederationReadOnly)
	}
	if err != nil {
		return federationStoreError(err, "delete", name)
	}
	s.applyFederation(ctx, "delete", name)
	s.auditFederation(ctx, meta.ActionFederationDelete, actor, config.FederationRule{Name: name})
	return nil
}

// FederationHistory returns up to limit changes of the runtime federation
// rule name, newest first, including those of a deleted rule. A file rule
// has none. A limit that is not positive means meta.DefaultChangeLimit.
func (s *Service) FederationHistory(ctx context.Context, name string, limit int) ([]FederationChange, error) {
	if s.federation == nil {
		return nil, errNoFederation
	}
	changes, err := s.federation.ListFederationRuleChanges(ctx, name, limit)
	if err != nil {
		return nil, fmt.Errorf("admin: federation rule history %q: %w", name, err)
	}
	out := make([]FederationChange, 0, len(changes))
	for _, c := range changes {
		spec, err := config.ParseFederationRuleJSON(c.Spec)
		if err != nil {
			s.log.LogAttrs(ctx, slog.LevelWarn, "admin: undecodable federation rule history entry",
				slog.String("rule", name), slog.Int64("change", c.ID), slog.String("error", err.Error()))
		}
		out = append(out, FederationChange{ID: c.ID, Action: c.Action, Config: spec, Actor: c.Actor, Time: c.Time})
	}
	return out, nil
}

// ExportFederation returns the runtime federation rules as a YAML document
// holding one auth: block with one federation: list, ready to merge into
// the configuration file. Undecodable stored rules are left out with a
// comment line after the list, as ExportRules does.
func (s *Service) ExportFederation(ctx context.Context) ([]byte, error) {
	if s.federation == nil {
		return nil, errNoFederation
	}
	stored, _, err := s.federation.ListFederationRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("admin: export federation rules: %w", err)
	}
	var rs []config.FederationRule
	var skipped []string
	for _, m := range stored {
		spec, err := config.ParseFederationRuleJSON(m.Spec)
		if err != nil {
			s.log.LogAttrs(ctx, slog.LevelWarn, "admin: export: runtime federation rule left out: its stored specification does not decode",
				slog.String("rule", m.Name), slog.String("error", err.Error()))
			skipped = append(skipped, fmt.Sprintf("# not exported: runtime federation rule %q: stored specification does not decode (%s); as stored: %s\n",
				m.Name, oneLine(err.Error()), oneLine(string(m.Spec))))
			continue
		}
		rs = append(rs, spec)
	}
	out, err := config.MarshalFederationYAML(rs)
	if err != nil {
		return nil, fmt.Errorf("admin: export federation rules: %w", err)
	}
	for _, line := range skipped {
		out = append(out, line...)
	}
	return out, nil
}

// federationWritable checks a federation rule write may be attempted.
func (s *Service) federationWritable(actor string) error {
	if s.federation == nil {
		return errNoFederation
	}
	if actor == "" {
		return errors.New("admin: a write needs an actor")
	}
	return nil
}

// validateFederation merges spec with the file's rules and the stored
// runtime rules that validate (other than spec's own name), checks the
// addresses its keys are fetched from, and encodes the effective rule for
// the store.
func (s *Service) validateFederation(ctx context.Context, spec config.FederationRule) (config.FederationRule, []byte, error) {
	stored, _, err := s.federation.ListFederationRules(ctx)
	if err != nil {
		return config.FederationRule{}, nil, fmt.Errorf("admin: federation rule %q: %w", spec.Name, err)
	}
	var others []config.FederationRule
	for _, r := range s.federationSet(stored) {
		if r.Problem == "" && r.Name != spec.Name {
			others = append(others, r.Config)
		}
	}
	eff, err := s.cfg.MergeRuntimeFederationRule(others, spec)
	if err != nil {
		return config.FederationRule{}, nil, err
	}
	if err := s.checkIssuerAddresses(ctx, eff); err != nil {
		return config.FederationRule{}, nil, err
	}
	b, err := config.MarshalFederationRuleJSON(eff)
	if err != nil {
		return config.FederationRule{}, nil, fmt.Errorf("admin: %w", err)
	}
	return eff, b, nil
}

// checkIssuerAddresses refuses a rule whose keys would be fetched from an
// internal address (see internal/netguard), as checkAddresses does for an
// upstream: the authenticator's guarded client repeats the check for
// every connection. An issuer the file trusts was chosen by the operator
// and is not checked, nor is anything when
// runtime_repositories.allow_private_upstreams is set.
func (s *Service) checkIssuerAddresses(ctx context.Context, r config.FederationRule) error {
	if s.cfg.RuntimeRepositories.AllowPrivateUpstreams ||
		slices.ContainsFunc(s.cfg.Auth.Federation, func(f config.FederationRule) bool { return f.Issuer == r.Issuer }) {
		return nil
	}
	var errs []error
	check := func(path, u string) {
		if u == "" {
			return
		}
		if err := netguard.CheckURL(ctx, s.resolver, u); err != nil {
			errs = append(errs, &config.FieldError{Path: path, Msg: err.Error() +
				"; runtime federation rules may not use internal addresses unless runtime_repositories.allow_private_upstreams is set"})
		}
	}
	check("issuer", r.Issuer)
	check("jwks_url", r.JWKSURL)
	return errors.Join(errs...)
}

// federationWritten returns a rule just written as the API shows it.
func (s *Service) federationWritten(m meta.FederationRule, eff config.FederationRule) FederationRule {
	return FederationRule{Name: m.Name, Source: SourceRuntime, Config: eff, Version: m.Version,
		CreatedBy: m.CreatedBy, CreatedAt: m.CreatedAt, UpdatedBy: m.UpdatedBy, UpdatedAt: m.UpdatedAt}
}

// federationStoreError maps the store's errors for federation rule name.
func federationStoreError(err error, action, name string) error {
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return fmt.Errorf("admin: %s federation rule %q: %w", action, name, ErrFederationNotFound)
	case errors.Is(err, meta.ErrConflict):
		return fmt.Errorf("admin: %s federation rule %q: %w", action, name, ErrFederationConflict)
	}
	return fmt.Errorf("admin: %s federation rule %q: %w", action, name, err)
}

// applyFederation loads the federation rules on this replica after a
// committed write; a failure is logged and left to the next poll.
func (s *Service) applyFederation(ctx context.Context, action, name string) {
	if s.fedAuthority == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
	defer cancel()
	if err := s.fedAuthority.ApplyFederationRules(ctx); err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "admin: federation rule written but not applied yet; the next poll retries",
			slog.String("action", action), slog.String("rule", name), slog.String("error", err.Error()))
	}
}

// auditFederation records a federation rule event: who acted, the rule's
// name and, for a create or update, its issuer, audience, claims and
// grants.
func (s *Service) auditFederation(ctx context.Context, action, actor string, r config.FederationRule) {
	if s.audit == nil {
		return
	}
	var reason string
	var attrs []slog.Attr
	if r.Issuer != "" {
		claims := make([]string, 0, len(r.Claims))
		for _, k := range slices.Sorted(maps.Keys(r.Claims)) {
			claims = append(claims, k+"="+strings.Join(r.Claims[k], "|"))
		}
		reason = fmt.Sprintf("issuer=%s audience=%s claims=%s repositories=%s scopes=%s paths=%s", r.Issuer, r.Audience,
			strings.Join(claims, ","), strings.Join(r.Repositories, ","), strings.Join(r.Scopes, ","), strings.Join(r.Paths, ","))
		attrs = []slog.Attr{slog.String("issuer", r.Issuer), slog.String("audience", r.Audience),
			slog.Any("repositories", r.Repositories), slog.Any("scopes", r.Scopes), slog.Any("paths", r.Paths)}
		if len(r.AllowedCIDRs) > 0 {
			reason += " allowed_cidrs=" + strings.Join(r.AllowedCIDRs, ",")
			attrs = append(attrs, slog.Any("allowed_cidrs", r.AllowedCIDRs))
		}
	}
	err := s.audit.Activity(ctx, audit.Request{Principal: actor}, audit.Activity{
		Action: action, Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemFederation, Name: r.Name},
		Reason: reason, Attrs: attrs,
	})
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "admin: audit federation rule event", slog.String("action", action),
			slog.String("rule", r.Name), slog.String("error", err.Error()))
	}
}
