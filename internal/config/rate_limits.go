package config

import (
	"fmt"
	"slices"
	"strings"
)

// Opt-in limits on the rate of requests (ADR 0128).

// Bounds of RateLimit and RateLimits. The upper ones are sanity checks
// against typos, far above what one replica serves.
const (
	MinRequestsPerSecond     = 0.01
	MaxRequestsPerSecond     = 100_000
	MaxRateLimitBurst        = 1_000_000
	MaxRateLimitOverrides    = 100
	MaxRateLimitPrincipals   = 100 // names and patterns of one override
	federatedPrincipalPrefix = "oidc:"
)

// RateLimit is a token bucket: Burst requests at once, refilled at
// RequestsPerSecond.
type RateLimit struct {
	// RequestsPerSecond is the rate that can be kept up, from 0.01 to 100000.
	// Required.
	RequestsPerSecond float64 `yaml:"requests_per_second"`
	// Burst is how many requests may come at once after a pause, from 1 to
	// 1000000. Package managers send hundreds at a time. Required.
	Burst int `yaml:"burst"`
}

// RateLimits limits how many requests a principal or an anonymous client may
// make (ADR 0128). Each replica counts for itself, so N replicas allow up to
// N times as much. Nothing is limited that is not named here.
type RateLimits struct {
	// PerPrincipal is the limit of each authenticated principal: a token, a
	// workload identity, or a user with all of the user's personal tokens
	// together. Unset means no limit.
	PerPrincipal *RateLimit `yaml:"per_principal,omitempty"`
	// Anonymous is the limit of each client address (an IPv6 /64) for
	// requests served without credentials. Unset means no limit. Behind a
	// reverse proxy it needs Server.TrustedProxies: without it all clients
	// have the proxy's address.
	Anonymous *RateLimit `yaml:"anonymous,omitempty"`
	// PerAgentRun is the limit of each agent run (Auth.AgentRuns), beside the
	// one of the principal it runs for, which counts its requests too. Unset
	// means no limit of its own.
	PerAgentRun *RateLimit `yaml:"per_agent_run,omitempty"`
	// Overrides give some principals another limit than PerPrincipal, or
	// none. The first that names a principal applies.
	Overrides []RateLimitOverride `yaml:"overrides,omitempty"`
}

// RateLimitOverride is the limit of the principals it names: either
// Unlimited, or RequestsPerSecond and Burst with the bounds of RateLimit.
type RateLimitOverride struct {
	// Principals are principal names as the access log shows them, or
	// patterns of them with the syntax of Token.Paths ("ci-*",
	// "oidc:github:repo:acme/**"). Required, at most 100.
	Principals []string `yaml:"principals"`
	// Unlimited takes the principals out of every limit.
	Unlimited         bool    `yaml:"unlimited,omitempty"`
	RequestsPerSecond float64 `yaml:"requests_per_second,omitempty"`
	Burst             int     `yaml:"burst,omitempty"`
}

// Matches reports whether o names principal.
func (o *RateLimitOverride) Matches(principal string) bool {
	return slices.ContainsFunc(o.Principals, func(p string) bool {
		return p == principal || isPrincipalPattern(p) && MatchPathPattern(p, principal)
	})
}

// Names returns the entries of Principals that are names, not patterns.
func (o *RateLimitOverride) Names() []string {
	return slices.DeleteFunc(slices.Clone(o.Principals), isPrincipalPattern)
}

// isPrincipalPattern reports whether p is a pattern rather than a name.
func isPrincipalPattern(p string) bool { return strings.ContainsAny(p, `*?[\`) }

func (v *validator) rateLimits(r *RateLimits) {
	const p = "server.rate_limits"
	if r == nil {
		return
	}
	if r.PerPrincipal == nil && r.Anonymous == nil && r.PerAgentRun == nil && len(r.Overrides) == 0 {
		v.add(p, "limits nothing: set per_principal, anonymous, per_agent_run or overrides, or leave the block out")
	}
	if l := r.PerPrincipal; l != nil {
		v.rateLimit(p+".per_principal", l.RequestsPerSecond, l.Burst)
	}
	if l := r.Anonymous; l != nil {
		v.rateLimit(p+".anonymous", l.RequestsPerSecond, l.Burst)
	}
	if l := r.PerAgentRun; l != nil {
		v.rateLimit(p+".per_agent_run", l.RequestsPerSecond, l.Burst)
	}
	if n := len(r.Overrides); n > MaxRateLimitOverrides {
		v.add(p+".overrides", "at most %d, got %d", MaxRateLimitOverrides, n)
		return
	}
	seen := map[string]string{}
	for i := range r.Overrides {
		o, op := &r.Overrides[i], fmt.Sprintf("%s.overrides[%d]", p, i)
		switch {
		case !o.Unlimited:
			v.rateLimit(op, o.RequestsPerSecond, o.Burst)
		case o.RequestsPerSecond != 0 || o.Burst != 0:
			v.add(op, "set either unlimited, or requests_per_second and burst")
		}
		switch n := len(o.Principals); {
		case n == 0:
			v.add(op+".principals", "required: names of tokens, or patterns")
		case n > MaxRateLimitPrincipals:
			v.add(op+".principals", "at most %d, got %d", MaxRateLimitPrincipals, n)
			continue
		}
		for j, name := range o.Principals {
			np := fmt.Sprintf("%s.principals[%d]", op, j)
			if msg := checkPrincipal(name); msg != "" {
				v.add(np, "%s", msg)
			} else if at, dup := seen[name]; dup {
				v.add(np, "%q is already in %s, which applies", name, at)
			} else {
				seen[name] = np
			}
		}
	}
	if r.PerPrincipal == nil && len(r.Overrides) > 0 &&
		!slices.ContainsFunc(r.Overrides, func(o RateLimitOverride) bool { return !o.Unlimited }) {
		v.add(p+".overrides", "without per_principal no principal is limited, so unlimited changes nothing")
	}
}

func (v *validator) rateLimit(p string, rps float64, burst int) {
	// Written so that NaN is refused too.
	if !(rps >= MinRequestsPerSecond && rps <= MaxRequestsPerSecond) {
		v.add(p+".requests_per_second", "must be from %v to %d, got %v", MinRequestsPerSecond, MaxRequestsPerSecond, rps)
	}
	if burst < 1 || burst > MaxRateLimitBurst {
		v.add(p+".burst", "must be from 1 to %d, got %d", MaxRateLimitBurst, burst)
	}
}

// checkPrincipal returns "" if s can be the name of a principal or is a
// pattern of names, and a message otherwise. That a token of that name
// exists cannot be asked of the file: robot tokens are in the database.
func checkPrincipal(s string) string {
	switch {
	case s == "anonymous":
		return "requests without credentials are limited by address: set server.rate_limits.anonymous"
	case isPrincipalPattern(s):
		return checkPathPattern(s)
	case strings.HasPrefix(s, federatedPrincipalPrefix):
		if rule, sub, _ := strings.Cut(strings.TrimPrefix(s, federatedPrincipalPrefix), ":"); checkName(rule) != "" || sub == "" {
			return fmt.Sprintf("%q: a workload identity is oidc:<rule>:<subject>", s)
		}
		return ""
	}
	return checkName(s)
}
