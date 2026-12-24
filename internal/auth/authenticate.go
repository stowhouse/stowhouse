package auth

import "net/http"

// Authenticate resolves the credentials r presents to the Identity
// Authorize decides on, for an endpoint that acts on several repositories
// at once rather than being one repository's (promotion, ADR 0035): it
// calls Authorize for each repository, action and path it touches. Any
// credential a repository accepts is accepted (a configuration or robot
// token, a workload identity token), with the same failure budget.
//
// It returns ErrNoCredentials when r presents none, whatever anonymous read
// says (such an endpoint writes, and anonymous clients never write), a
// *RateLimitedError for a client that has failed too often or a token past its
// request limit, and ErrInvalidToken for credentials that are malformed or match no token. The
// failures are observed under repo "", as Identify's are. A nil
// Authenticator authenticates nothing: it returns the anonymous Identity,
// which a nil Authenticator's Authorize allows everything.
func (a *Authenticator) Authenticate(r *http.Request) (Identity, error) {
	if a == nil {
		return Identity{}, nil
	}
	e, reason, wait, limited := a.check(r, "")
	switch {
	case limited != nil:
		return Identity{}, limited
	case reason == ReasonMissing:
		a.obs.ObserveAuthFailure("", reason)
		return Identity{}, ErrNoCredentials
	case reason == ReasonRateLimited:
		a.obs.ObserveAuthFailure("", reason)
		return Identity{}, &RateLimitedError{Wait: wait}
	case e == nil:
		a.obs.ObserveAuthFailure("", reason)
		return Identity{}, ErrInvalidToken
	}
	return Identity{e: e}, nil
}
