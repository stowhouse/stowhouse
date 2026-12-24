package meta

import (
	"context"
	"time"
)

// FederationRule is a workload identity federation rule created at runtime
// through the admin API (ADR 0023); the file's rules (auth.federation) stay
// as they are. The store keeps its specification as an opaque JSON object,
// as for RuntimeRule: internal/config owns the schema (the YAML field
// names) and internal/admin validates it.
//
// Invariants: Name is non-empty; Spec is a JSON object; Version is at least
// 1; the times are non-zero.
type FederationRule struct {
	Name string
	// Spec is the rule's JSON form. Read back, it is the same JSON value as
	// written, though key order and white space may differ.
	Spec []byte
	// Version is the federation rule generation of the write that created
	// or last updated the rule. The generation only grows, so a version
	// never repeats for a name, even across a delete and a recreate.
	// Updates and deletes name the version they expect.
	Version   int64
	CreatedBy string
	CreatedAt time.Time
	UpdatedBy string
	UpdatedAt time.Time
}

// FederationRuleWrite is one create, update or delete of a federation rule.
//
// Invariants: Name and Actor are non-empty and storable; Time is non-zero;
// Spec is a JSON object for a create or update (a delete ignores it);
// Version is at least 1 for an update or delete (a create ignores it).
type FederationRuleWrite struct {
	Name string
	Spec []byte
	// Version is the version the writer read, which an update or delete
	// requires to still be current.
	Version int64
	// Actor is who made the change: a session subject or a token name.
	Actor string
	Time  time.Time
}

// FederationRuleChange is one entry of a federation rule's history.
type FederationRuleChange struct {
	// ID grows with every change of any federation rule.
	ID   int64
	Name string
	// Action is ChangeCreate, ChangeUpdate or ChangeDelete.
	Action string
	// Spec is the rule after a create or update, and the removed rule for
	// a delete.
	Spec  []byte
	Actor string
	Time  time.Time
}

// FederationRules stores runtime federation rules. Every write appends a
// FederationRuleChange and increments the federation rule generation in the
// same transaction, so a replica that sees the generation unchanged knows
// its loaded rules are current (as for robot tokens, ADR 0020). The
// generation is its own: repository, policy rule and robot token writes do
// not change it.
type FederationRules interface {
	// ListFederationRules returns every rule ordered by name (byte order),
	// and the generation they are current as of, read in one snapshot.
	ListFederationRules(ctx context.Context) ([]FederationRule, int64, error)
	// GetFederationRule returns the rule, or an error wrapping
	// ErrNotFound.
	GetFederationRule(ctx context.Context, name string) (FederationRule, error)
	// CreateFederationRule stores a new rule, its version the generation
	// of the create. A rule of that name already existing fails with
	// ErrConflict.
	CreateFederationRule(ctx context.Context, w FederationRuleWrite) (FederationRule, error)
	// UpdateFederationRule replaces the spec of the rule at w.Version and
	// sets its version to the generation of the update. A missing rule
	// fails with ErrNotFound, a different current version with
	// ErrConflict.
	UpdateFederationRule(ctx context.Context, w FederationRuleWrite) (FederationRule, error)
	// DeleteFederationRule removes the rule at w.Version, with the same
	// errors as UpdateFederationRule.
	DeleteFederationRule(ctx context.Context, w FederationRuleWrite) error
	// ListFederationRuleChanges returns up to limit changes of the named
	// rule, newest first. A limit that is not positive means
	// DefaultChangeLimit. A name with no changes returns an empty slice.
	ListFederationRuleChanges(ctx context.Context, name string, limit int) ([]FederationRuleChange, error)
	// FederationRuleGeneration returns the generation: 0 before any write,
	// then one more after every successful write.
	FederationRuleGeneration(ctx context.Context) (int64, error)
}

// validate checks w for a create or update (spec) or a delete.
func (w FederationRuleWrite) validate(action string) error {
	return validateRuntimeWrite("federation rule", action, w.Name, w.Actor, w.Time, w.Spec, w.Version, 0)
}
