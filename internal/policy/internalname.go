package policy

import (
	"context"

	"github.com/stowhouse/stowhouse/internal/coord"
)

// InternalNames reports which of names, package names of ecosystem, are
// internal: claimed by a hosted repository of the ecosystem, or matching the
// internal_names of one of the engine's dependency-confusion rules. It is
// for a proxy about to tell its upstream names nobody asked it to fetch
// (an audit, ADR 0069), and so counts every claim, whether or not a rule
// with hosted_claims is on, in dry-run too. A claim made on another replica
// counts within DefaultClaimSetTTL. An error means the claims could not be
// read; the caller must then keep every name to itself.
func (e *Engine) InternalNames(ctx context.Context, ecosystem string, names []string) (map[string]bool, error) {
	var claims *claimSet
	if e.claims != nil {
		var err error
		if claims, err = e.claims.get(ctx, ecosystem); err != nil {
			return nil, err
		}
	}
	out := map[string]bool{}
	for _, name := range names {
		n := normalizeName(ecosystem, name)
		if claims != nil && len(claims.repos[n]) > 0 {
			out[name] = true
			continue
		}
		for _, r := range e.rules {
			if d, ok := r.impl.(*depConf); ok && d.internalPattern(ecosystem, n) {
				out[name] = true
				break
			}
		}
	}
	return out, nil
}

// internalPattern reports whether the normalized name n matches one of the
// rule's internal_names.
func (r *depConf) internalPattern(ecosystem, n string) bool {
	for _, pat := range r.patterns {
		if matchName(ecosystem, pat, n) {
			return true
		}
	}
	return false
}

// RefusedNames reports which of names, package names of ecosystem, one of
// the engine's dependency-confusion rules refuses whatever the version:
// internal names, those claimed where the rule reads the claims, and those
// denied or held for their likeness to one. It is for a proxy that lists the
// names it serves, and says no more than asking for each would: a rule in
// dry-run refuses nothing, and a claim no rule reads is not told. Nothing is
// put in the queue of held names. An approval of single versions (ADR 0052)
// is not looked at. An error means that a rule could not decide.
func (e *Engine) RefusedNames(ctx context.Context, ecosystem string, names []string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, r := range e.rules {
		d, ok := r.impl.(*depConf)
		if !ok || r.cfg.DryRun {
			continue
		}
		for _, name := range names {
			if out[name] {
				continue
			}
			m, err := d.match(ctx, coord.Coordinates{Ecosystem: ecosystem, Name: name})
			if err != nil {
				return nil, err
			}
			if m.outcome.Verdict != Allow {
				out[name] = true
			}
		}
	}
	return out, nil
}
