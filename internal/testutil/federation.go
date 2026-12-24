package testutil

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// federationRules is the in-memory meta.FederationRules of Store, with the
// documented semantics (versions from a generation of its own, conflicts,
// history), so that Servers sharing one Store see one another's rules like
// replicas sharing a database.
type federationRules struct {
	mu      sync.Mutex
	gen     int64
	rules   map[string]meta.FederationRule
	changes []meta.FederationRuleChange // oldest first; ID = index+1
}

const federationKind = "federation rule"

func checkFederationWrite(w meta.FederationRuleWrite, action string) error {
	return checkRuntimeWrite(federationKind, action, w.Name, w.Actor, w.Time, w.Spec, w.Version, 0)
}

func cloneFederationRule(r meta.FederationRule) meta.FederationRule {
	r.Spec = slices.Clone(r.Spec)
	return r
}

// record appends a change; f.mu is held.
func (f *federationRules) record(action string, w meta.FederationRuleWrite, spec []byte) {
	f.changes = append(f.changes, meta.FederationRuleChange{
		ID: int64(len(f.changes) + 1), Name: w.Name, Action: action, Spec: slices.Clone(spec), Actor: w.Actor, Time: dbTime(w.Time),
	})
}

// ListFederationRules implements meta.FederationRules.
func (s *Store) ListFederationRules(context.Context) ([]meta.FederationRule, int64, error) {
	f := &s.federation
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]meta.FederationRule, 0, len(f.rules))
	for _, name := range slices.Sorted(maps.Keys(f.rules)) {
		out = append(out, cloneFederationRule(f.rules[name]))
	}
	return out, f.gen, nil
}

// GetFederationRule implements meta.FederationRules.
func (s *Store) GetFederationRule(_ context.Context, name string) (meta.FederationRule, error) {
	f := &s.federation
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rules[name]
	if !ok {
		return meta.FederationRule{}, notFound("federation rule %q", name)
	}
	return cloneFederationRule(r), nil
}

// CreateFederationRule implements meta.FederationRules.
func (s *Store) CreateFederationRule(_ context.Context, w meta.FederationRuleWrite) (meta.FederationRule, error) {
	if err := checkFederationWrite(w, meta.ChangeCreate); err != nil {
		return meta.FederationRule{}, err
	}
	f := &s.federation
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rules == nil {
		f.rules = map[string]meta.FederationRule{}
	}
	if _, ok := f.rules[w.Name]; ok {
		return meta.FederationRule{}, fmt.Errorf("federation rule create %q: %w", w.Name, meta.ErrConflict)
	}
	f.gen++
	at := dbTime(w.Time)
	r := meta.FederationRule{Name: w.Name, Spec: slices.Clone(w.Spec), Version: f.gen,
		CreatedBy: w.Actor, CreatedAt: at, UpdatedBy: w.Actor, UpdatedAt: at}
	f.rules[w.Name] = r
	f.record(meta.ChangeCreate, w, w.Spec)
	return cloneFederationRule(r), nil
}

// UpdateFederationRule implements meta.FederationRules.
func (s *Store) UpdateFederationRule(_ context.Context, w meta.FederationRuleWrite) (meta.FederationRule, error) {
	if err := checkFederationWrite(w, meta.ChangeUpdate); err != nil {
		return meta.FederationRule{}, err
	}
	f := &s.federation
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rules[w.Name]
	if err := checkVersion(federationKind, meta.ChangeUpdate, w.Name, ok, r.Version, w.Version); err != nil {
		return meta.FederationRule{}, err
	}
	f.gen++
	r.Spec, r.Version, r.UpdatedBy, r.UpdatedAt = slices.Clone(w.Spec), f.gen, w.Actor, dbTime(w.Time)
	f.rules[w.Name] = r
	f.record(meta.ChangeUpdate, w, w.Spec)
	return cloneFederationRule(r), nil
}

// DeleteFederationRule implements meta.FederationRules.
func (s *Store) DeleteFederationRule(_ context.Context, w meta.FederationRuleWrite) error {
	if err := checkFederationWrite(w, meta.ChangeDelete); err != nil {
		return err
	}
	f := &s.federation
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rules[w.Name]
	if err := checkVersion(federationKind, meta.ChangeDelete, w.Name, ok, r.Version, w.Version); err != nil {
		return err
	}
	f.gen++
	delete(f.rules, w.Name)
	f.record(meta.ChangeDelete, w, r.Spec)
	return nil
}

// ListFederationRuleChanges implements meta.FederationRules.
func (s *Store) ListFederationRuleChanges(_ context.Context, name string, limit int) ([]meta.FederationRuleChange, error) {
	if limit <= 0 {
		limit = meta.DefaultChangeLimit
	}
	f := &s.federation
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []meta.FederationRuleChange{}
	for i := len(f.changes) - 1; i >= 0 && len(out) < limit; i-- {
		if c := f.changes[i]; c.Name == name {
			c.Spec = slices.Clone(c.Spec)
			out = append(out, c)
		}
	}
	return out, nil
}

// FederationRuleGeneration implements meta.FederationRules.
func (s *Store) FederationRuleGeneration(context.Context) (int64, error) {
	f := &s.federation
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gen, nil
}
