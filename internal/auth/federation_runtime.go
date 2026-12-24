package auth

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/netguard"
	"github.com/stowhouse/stowhouse/internal/oidc"
)

// runtimeFederation keeps this replica's copy of the runtime federation
// rules in the metadata store (ADR 0023), as robotTokens does for robot
// tokens (ADR 0020): every poll interval it reads the store's federation
// rule generation, one single-row query; only when that changed does it
// list the rules and swap in a new verifier holding the file's rules, in
// file order, then the runtime ones, by name. The replica that writes a
// rule applies it at once (Authenticator.ApplyFederationRules); the others
// within one interval.
//
// The new verifier starts with an empty token cache, so a token verified
// under a rule that was deleted or narrowed is not served from the cache
// past the next load. Key sets outlive the swap: an issuer's keys are not
// fetched again because one of its rules changed.
//
// A stored rule is validated again at every load, against the file and
// the runtime rules before it, and left out (logged) when it no longer
// validates: the file has since taken its name, or names its issuer with
// another key source, say. The file wins.
type runtimeFederation struct {
	a        *Authenticator
	store    meta.FederationRules
	interval time.Duration
	// hc fetches the keys of an issuer only runtime rules name: directly,
	// never through a proxy, and guarded against internal addresses
	// (internal/netguard) at every dial unless
	// runtime_repositories.allow_private_upstreams, since an admin account
	// chose the URL.
	hc *http.Client

	// mu serialises loads; gen, lastErr and keys belong to it.
	mu      sync.Mutex
	gen     int64
	lastErr string
	// keys are the key sets of the issuers only runtime rules name, by
	// where their keys come from.
	keys map[fedKeySource]*oidc.KeySet
}

// directTransport is http.DefaultTransport without a proxy, so that the
// dial-time guard sees, and can refuse, every address a runtime-only
// issuer's keys are fetched from: behind a proxy netguard can only check
// the connection to the proxy, not where the proxy goes.
func directTransport() *http.Transport {
	t := &http.Transport{}
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		t = dt.Clone()
	}
	t.Proxy = nil
	return t
}

// fedKeySource is where a runtime rule's issuer keys come from: runtime
// rules name no files, so the issuer and jwks_url say it all.
type fedKeySource struct{ issuer, jwksURL string }

func newRuntimeFederation(a *Authenticator, o Options, interval time.Duration) *runtimeFederation {
	rf := &runtimeFederation{a: a, store: o.FederationRules, interval: interval, gen: -1,
		hc: &http.Client{}, keys: map[fedKeySource]*oidc.KeySet{}}
	if !o.Config.RuntimeRepositories.AllowPrivateUpstreams {
		rf.hc.Transport = netguard.Transport(directTransport())
	}
	return rf
}

// load installs the store's rules if the generation changed since the
// last load. A failure keeps the current verifier and is logged once per
// distinct error.
func (rf *runtimeFederation) load(ctx context.Context) error {
	rf.mu.Lock()
	defer rf.mu.Unlock()
	err := rf.loadLocked(ctx)
	if err != nil {
		if msg := err.Error(); msg != rf.lastErr && ctx.Err() == nil {
			rf.lastErr = msg
			rf.a.log.LogAttrs(ctx, slog.LevelError, "auth: federation rules: load failed; keeping the previous rules",
				slog.String("error", msg))
		}
		return err
	}
	rf.lastErr = ""
	return nil
}

func (rf *runtimeFederation) loadLocked(ctx context.Context) error {
	gen, err := rf.store.FederationRuleGeneration(ctx)
	if err != nil {
		return err
	}
	if gen == rf.gen {
		return nil
	}
	stored, gen, err := rf.store.ListFederationRules(ctx)
	if err != nil {
		return err
	}
	file := rf.a.cfg.Auth.Federation
	var runtime []config.FederationRule
	issuerKeys := map[string]*oidc.KeySet{}
	used := map[fedKeySource]bool{}
	for _, m := range stored {
		r, ks, err := rf.rule(m, runtime)
		if err != nil {
			rf.a.log.LogAttrs(ctx, slog.LevelWarn, "auth: runtime federation rule is not applied",
				slog.String("rule", m.Name), slog.String("error", err.Error()))
			continue
		}
		runtime = append(runtime, r)
		if _, ok := issuerKeys[r.Issuer]; !ok {
			issuerKeys[r.Issuer] = ks
		}
		used[fedKeySource{r.Issuer, r.JWKSURL}] = true
	}
	rules := append(slices.Clip(file), runtime...)
	// Every key set is at hand, so keys never fails and neither does
	// newFederation.
	fed, _ := newFederation(rf.a, rules, func(r config.FederationRule) (*oidc.KeySet, error) {
		if ks, ok := rf.a.fileKeys[r.Issuer]; ok {
			return ks, nil
		}
		return issuerKeys[r.Issuer], nil
	})
	rf.a.fed.Store(fed)
	for src := range rf.keys {
		if !used[src] {
			delete(rf.keys, src)
		}
	}
	first := rf.gen < 0
	rf.gen = gen
	if !first {
		rf.a.log.LogAttrs(ctx, slog.LevelInfo, "auth: federation rules loaded",
			slog.Int64("generation", gen), slog.Int("runtime", len(runtime)), slog.Int("file", len(file)))
	}
	return nil
}

// rule decodes and validates the stored rule m, after the runtime rules
// before (all valid), and returns it with its issuer's key set: the file's
// for an issuer the file names, otherwise the one kept for its key
// source, made now if there is none.
func (rf *runtimeFederation) rule(m meta.FederationRule, before []config.FederationRule) (config.FederationRule, *oidc.KeySet, error) {
	spec, err := config.ParseFederationRuleJSON(m.Spec)
	if err != nil {
		return config.FederationRule{}, nil, err
	}
	if spec.Name != m.Name {
		return config.FederationRule{}, nil, fmt.Errorf("stored under %q but named %q", m.Name, spec.Name)
	}
	r, err := rf.a.cfg.MergeRuntimeFederationRule(before, spec)
	if err != nil {
		return config.FederationRule{}, nil, err
	}
	if ks, ok := rf.a.fileKeys[r.Issuer]; ok {
		return r, ks, nil
	}
	src := fedKeySource{r.Issuer, r.JWKSURL}
	if ks, ok := rf.keys[src]; ok {
		return r, ks, nil
	}
	ks, err := oidc.NewKeySet(oidc.KeySetOptions{Issuer: r.Issuer, JWKSURL: r.JWKSURL, HTTPClient: rf.hc, Now: rf.a.now, Logger: rf.a.log})
	if err != nil {
		return config.FederationRule{}, nil, err
	}
	rf.keys[src] = ks
	return r, ks, nil
}

// ApplyFederationRules loads the runtime federation rules from the store
// if they changed since the last load, so that this replica applies a rule
// it just wrote at once rather than at its next poll. Without a federation
// rule store it does nothing.
func (a *Authenticator) ApplyFederationRules(ctx context.Context) error {
	if a.fedRules == nil {
		return nil
	}
	return a.fedRules.load(ctx)
}
