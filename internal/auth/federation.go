package auth

import (
	"container/list"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/oidc"
)

// Workload identity federation (ADR 0023). A credential shaped like a JWT
// that is no configuration or robot token is checked against
// auth.federation: its issuer must be one a rule trusts, its signature
// must verify with a key the issuer publishes (oidc.KeySet), its times
// must hold, and then the rules for that issuer are tried in order: the
// first whose audience the token carries, whose lifetime cap it meets and
// whose claims match decides, and the request proceeds as
// "oidc:<rule>:<sub>" with the rule's grants. A token that is valid for a
// rule's audience and lifetime but matches no rule's claims is
// authenticated with no grants under the first such rule's name, so it is
// refused 403 (and logged with the rule) rather than 401: it is a real
// workload that is not allowed, not a bad credential. Such a token still
// charges the client's failure budget, is not cached, and is logged at
// most once a minute, because any account of a shared issuer can mint
// one.
//
// A verified token that matches a rule is cached by its SHA-256 until it
// expires, for at most FederationCacheTTL, so a busy push does not verify
// every request; the cache is a bounded LRU. The rules are the file's and
// the runtime ones in the metadata store (federation_runtime.go); when
// those change, a new federation with an empty cache replaces this one.

const (
	// FederationCacheTTL bounds how long a verified token is reused
	// without verifying it again.
	FederationCacheTTL = 5 * time.Minute
	// FederationCacheSize bounds the verified tokens kept.
	FederationCacheSize = 4096
	// maxSubject bounds the sub claim that goes into a principal.
	maxSubject = 255
)

// PrincipalPrefix starts the principal of a federated workload. No token
// name can start with it (token names have no ':').
const PrincipalPrefix = "oidc:"

// federation verifies workload tokens against the configured rules. It is
// immutable once built, but for the caches.
type federation struct {
	a       *Authenticator
	issuers map[string]*fedIssuer
	// byName are the rules by name, which is unique among them.
	byName   map[string]*fedRule
	cacheTTL time.Duration

	mu    sync.Mutex // guards lru, byKey and the unmatched log state
	lru   *list.List // of *fedCached, most recently used first
	byKey map[[sha256.Size]byte]*list.Element
	// unmatchedAt is when an unmatched token was last logged;
	// unmatchedSuppressed counts those not logged since.
	unmatchedAt         time.Time
	unmatchedSuppressed int
}

// fedIssuer is the key set of one issuer and its rules, in file order.
type fedIssuer struct {
	keys  *oidc.KeySet
	rules []*fedRule
}

// fedRule is one compiled rule.
type fedRule struct {
	name, audience string
	maxLifetime    time.Duration
	claims         map[string]config.ClaimPatterns
	repos, scopes  []string
	paths          []string
	from           sources
	// fp identifies what the rule admits and what the rules of its issuer
	// ahead of it admit (see fingerprint): an exchanged token names it, so
	// that it stops working when the rule that admitted its platform token
	// admits something else, or may no longer be the rule that decides for
	// that platform token (exchange.go).
	fp string
}

// fedCached is a verified token in the cache.
type fedCached struct {
	key   [sha256.Size]byte
	e     *entry
	until time.Time
}

// newFederation builds the verifier of rules, in order, taking each
// issuer's key set from keys (called once per issuer, with its first
// rule). Nil when there are no rules.
func newFederation(a *Authenticator, rules []config.FederationRule, keys func(config.FederationRule) (*oidc.KeySet, error)) (*federation, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	f := &federation{a: a, issuers: map[string]*fedIssuer{}, byName: map[string]*fedRule{}, cacheTTL: FederationCacheTTL,
		lru: list.New(), byKey: map[[sha256.Size]byte]*list.Element{}}
	for _, r := range rules {
		is := f.issuers[r.Issuer]
		if is == nil {
			ks, err := keys(r)
			if err != nil {
				return nil, fmt.Errorf("auth: federation rule %q: %w", r.Name, err)
			}
			is = &fedIssuer{keys: ks}
			f.issuers[r.Issuer] = is
		}
		fr := &fedRule{
			name: r.Name, audience: r.Audience, maxLifetime: r.MaxTokenLifetime.Std(), claims: r.Claims,
			repos: r.Repositories, scopes: r.Scopes, paths: r.Paths, from: newSources(r.AllowedCIDRs),
		}
		// Chained: the rules of this issuer ahead of fr are tried before
		// it, so they are part of what decides for a token.
		ahead := ""
		if n := len(is.rules); n > 0 {
			ahead = is.rules[n-1].fp
		}
		fr.fp = fingerprint(r, fr, ahead)
		is.rules = append(is.rules, fr)
		if _, dup := f.byName[r.Name]; !dup {
			f.byName[r.Name] = fr
		}
	}
	return f, nil
}

// fileKeySet returns a new key set for the issuer of r, a rule in the
// file, reading its jwks_file and ca_file now, so that a node never starts
// with an issuer it cannot use. It records the set as the issuer's, for
// the runtime rules that share the issuer (see federation_runtime.go).
func (a *Authenticator) fileKeySet(r config.FederationRule) (*oidc.KeySet, error) {
	ks, err := oidc.NewKeySet(oidc.KeySetOptions{
		Issuer: r.Issuer, JWKSURL: r.JWKSURL, JWKSFile: r.JWKSFile, CAFile: r.CAFile,
		BearerTokenFile: r.BearerTokenFile, Now: a.now, Logger: a.log,
	})
	if err != nil {
		return nil, err
	}
	a.fileKeys[r.Issuer] = ks
	return ks, nil
}

// errFederation wraps the refusals verify makes itself, beside the ones
// from oidc (oidc.ErrJWT, oidc.ErrProvider).
var errFederation = errors.New("auth: workload token refused")

// verify returns the entry tok authenticates, or an error saying why it
// does not. unmatched reports a token that verified but matched no rule's
// claims: its entry has no grants, it is not cached, and the caller
// charges the client's failure budget for it, since any account of a
// shared issuer (any GitHub repository) can mint one. The error never
// holds the token, and quotes what the client controls through
// oidc.Printable.
func (f *federation) verify(ctx context.Context, tok string) (_ *entry, unmatched bool, _ error) {
	key := sha256.Sum256([]byte(tok))
	now := f.a.now()
	if e := f.cached(key, now); e != nil {
		return e, false, nil
	}
	t, rule, matched, err := f.check(ctx, tok, now)
	if err != nil {
		return nil, false, err
	}
	if !matched {
		f.logUnmatched(ctx, now, fedLogAttrs(rule, t))
		return newEntry(PrincipalPrefix+rule.name+":"+t.Subject, nil, nil, nil), true, nil
	}
	e := rule.entry(t.Subject)
	e.platform = &platformToken{rule: rule, expires: t.ExpiresAt}
	f.a.log.LogAttrs(ctx, slog.LevelInfo, "auth: workload token verified", fedLogAttrs(rule, t)...)
	until := now.Add(f.cacheTTL)
	if t.ExpiresAt.Before(until) {
		until = t.ExpiresAt
	}
	f.store(key, e, until)
	return e, false, nil
}

// platformToken is the rule that admitted a platform token, and when the
// token expires: what a registry token issued for it refers to (registry.go).
type platformToken struct {
	rule    *fedRule
	expires time.Time
}

// fedLogAttrs are what a log line says of token t under rule: never the
// token.
func fedLogAttrs(rule *fedRule, t *oidc.JWT) []slog.Attr {
	return []slog.Attr{slog.String("rule", rule.name), slog.String("iss", t.Issuer),
		slog.String("sub", t.Subject), slog.String("jti", oidc.Printable(t.ID))}
}

// entry is the identity r grants the workload whose subject is sub.
func (r *fedRule) entry(sub string) *entry {
	e := newEntry(PrincipalPrefix+r.name+":"+sub, r.repos, r.scopes, r.paths)
	e.from = r.from
	return e
}

// check verifies tok in full, with no cache: issuer, times, signature,
// subject, audience and lifetime. It returns the parsed token and the
// rule that decides: the first whose audience, lifetime cap and claims it
// meets (matched), or, when no rule's claims match, the first whose
// audience and lifetime cap it meets. It is the one verification path of
// a platform token, for a request that presents one (verify) and for the
// exchange endpoint (exchange.go).
func (f *federation) check(ctx context.Context, tok string, now time.Time) (_ *oidc.JWT, _ *fedRule, matched bool, _ error) {
	t, err := oidc.ParseJWT(tok)
	if err != nil {
		return nil, nil, false, err
	}
	is := f.issuers[t.Issuer]
	if is == nil {
		return nil, nil, false, fmt.Errorf("%w: no federation rule trusts issuer %q", errFederation, oidc.Printable(t.Issuer))
	}
	if err := t.CheckTime(now); err != nil {
		return nil, nil, false, err
	}
	keys, err := is.keys.Keys(ctx, t.Kid, t.Alg)
	if err != nil {
		return nil, nil, false, err
	}
	if !slices.ContainsFunc(keys, func(k oidc.JWK) bool { return t.Verify(&k) == nil }) {
		return nil, nil, false, fmt.Errorf("%w: signature does not verify with issuer %q key %q", oidc.ErrJWT,
			oidc.Printable(t.Issuer), oidc.Printable(t.Kid))
	}
	if !validSubject(t.Subject) {
		return nil, nil, false, fmt.Errorf("%w: sub is missing, longer than %d bytes or not printable", errFederation, maxSubject)
	}
	var candidates []*fedRule
	audOK := false
	for _, r := range is.rules {
		if !slices.Contains(t.Audience, r.audience) {
			continue
		}
		audOK = true
		if t.Lifetime() <= r.maxLifetime {
			candidates = append(candidates, r)
		}
	}
	switch {
	case !audOK:
		auds := make([]string, 0, min(len(t.Audience), 4))
		for _, a := range t.Audience[:min(len(t.Audience), 4)] {
			auds = append(auds, oidc.Printable(a))
		}
		return nil, nil, false, fmt.Errorf("%w: aud %q holds no audience a rule for issuer %q expects", errFederation, auds, oidc.Printable(t.Issuer))
	case len(candidates) == 0:
		return nil, nil, false, fmt.Errorf("%w: lifetime %s is longer than max_token_lifetime", errFederation, t.Lifetime())
	}
	for _, r := range candidates {
		if r.matches(t) {
			return t, r, true, nil
		}
	}
	return t, candidates[0], false, nil
}

// unmatchedLogInterval is the least time between two log lines for tokens
// that match no rule's claims; the ones between are counted.
const unmatchedLogInterval = time.Minute

// logUnmatched logs a token that matched no rule's claims, at most once
// per unmatchedLogInterval, with the number suppressed since the last
// line: anyone with an account at a shared issuer can mint such tokens,
// so they must not flood the log.
func (f *federation) logUnmatched(ctx context.Context, now time.Time, attrs []slog.Attr) {
	f.mu.Lock()
	if !f.unmatchedAt.IsZero() && now.Sub(f.unmatchedAt) < unmatchedLogInterval {
		f.unmatchedSuppressed++
		f.mu.Unlock()
		return
	}
	suppressed := f.unmatchedSuppressed
	f.unmatchedAt, f.unmatchedSuppressed = now, 0
	f.mu.Unlock()
	attrs = append(attrs, slog.Int("suppressed_since_last", suppressed))
	f.a.log.LogAttrs(ctx, slog.LevelInfo, "auth: workload token matches no rule's claims; it is granted nothing", attrs...)
}

// validSubject reports whether sub may go into a principal: 1 to
// maxSubject bytes of valid UTF-8 whose every character is graphic, so no
// control, format (bidi overrides, zero-width characters) or unassigned
// character can disguise a principal in a log or the UI.
func validSubject(sub string) bool {
	return sub != "" && len(sub) <= maxSubject && utf8.ValidString(sub) &&
		!strings.ContainsFunc(sub, func(r rune) bool { return !unicode.IsGraphic(r) || unicode.Is(unicode.Cf, r) })
}

// matches reports whether every claim r lists is a string in t matching
// one of its patterns.
func (r *fedRule) matches(t *oidc.JWT) bool {
	for name, pats := range r.claims {
		v, ok := t.StringClaim(name)
		if !ok || !slices.ContainsFunc(pats, func(p string) bool { return config.MatchClaimPattern(p, v) }) {
			return false
		}
	}
	return true
}

// cached returns the entry cached for key if it is still valid at now.
func (f *federation) cached(key [sha256.Size]byte, now time.Time) *entry {
	f.mu.Lock()
	defer f.mu.Unlock()
	el, ok := f.byKey[key]
	if !ok {
		return nil
	}
	c := el.Value.(*fedCached) //nolint:forcetypeassert // Only *fedCached is stored.
	if !now.Before(c.until) {
		f.lru.Remove(el)
		delete(f.byKey, key)
		return nil
	}
	f.lru.MoveToFront(el)
	return c.e
}

// store caches e for key until until, evicting the least recently used
// entry when the cache is full.
func (f *federation) store(key [sha256.Size]byte, e *entry, until time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if el, ok := f.byKey[key]; ok {
		f.lru.Remove(el)
	}
	f.byKey[key] = f.lru.PushFront(&fedCached{key: key, e: e, until: until})
	for f.lru.Len() > FederationCacheSize {
		old := f.lru.Back()
		f.lru.Remove(old)
		delete(f.byKey, old.Value.(*fedCached).key) //nolint:forcetypeassert // Only *fedCached is stored.
	}
}
