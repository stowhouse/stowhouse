// Package urlguard decides which URLs stowhouse may fetch on behalf of a
// repository, so the upstream client (for the first request and every
// redirect it follows) and the format handlers (for URLs taken from
// upstream metadata) apply one rule.
//
// The threat is server-side request forgery: an upstream document, or a
// redirect, is data a hostile or compromised registry controls. Left
// unchecked it could steer stowhouse into requests its clients could not
// make themselves: to an internal address, a cloud metadata endpoint, or a
// plain-http mirror an attacker on the path controls. The rule is therefore
// an allowlist, never a denylist: the upstream's own origin, plus https on
// the default port to hosts the operator listed in upstream.artifact_hosts.
//
// The package has no dependencies inside stowhouse, so both upstream and
// format can import it.
package urlguard

import (
	"net/url"
	"slices"
	"strings"
)

// SameOrigin reports whether a and b are absolute URLs with the same scheme
// and host (including any port, compared as written), ignoring case. Either
// failing to parse, lacking a host or carrying user info makes it false.
func SameOrigin(a, b string) bool {
	ua, ok := parse(a)
	if !ok {
		return false
	}
	ub, ok := parse(b)
	if !ok {
		return false
	}
	return sameOrigin(ua, ub)
}

// ArtifactAllowed reports whether stowhouse may fetch an artifact from
// rawURL: an absolute URL with the same scheme and host as upstreamBase (the
// repository's upstream URL), or an https URL on the default port whose host
// is one of hosts (config upstream.artifact_hosts, lower case). URLs with
// user info are never allowed.
func ArtifactAllowed(rawURL, upstreamBase string, hosts []string) bool {
	u, ok := parse(rawURL)
	if !ok {
		return false
	}
	if base, ok := parse(upstreamBase); ok && sameOrigin(u, base) {
		return true
	}
	if !strings.EqualFold(u.Scheme, "https") || (u.Port() != "" && u.Port() != "443") {
		return false
	}
	return slices.Contains(hosts, strings.ToLower(u.Hostname()))
}

// Downgrade reports whether following a redirect from one URL to another
// moves from https to anything else. Such a redirect is never followed,
// whatever the allowlist says, because the bytes would then cross the
// network unauthenticated.
func Downgrade(from, to *url.URL) bool {
	return strings.EqualFold(from.Scheme, "https") && !strings.EqualFold(to.Scheme, "https")
}

func parse(s string) (*url.URL, bool) {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, false
	}
	return u, true
}

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}
