package config

import (
	"fmt"
	"net/netip"
)

// MaxAllowedCIDRs bounds Token.AllowedCIDRs: a download link (ADR 0097)
// carries the ranges of the token it was given to in its URL.
const MaxAllowedCIDRs = 32

// prefix validates s, an address range at path, and returns it parsed.
func (v *validator) prefix(path, s string) (_ netip.Prefix, ok bool) {
	pfx, err := netip.ParsePrefix(s)
	switch {
	case err != nil:
		v.add(path, "%q must be a CIDR prefix such as 10.0.0.0/8 or 192.0.2.1/32", s)
		return netip.Prefix{}, false
	case pfx != pfx.Masked():
		v.add(path, "%q has host bits set; did you mean %s?", s, pfx.Masked())
		return netip.Prefix{}, false
	}
	return pfx, true
}

// allowedCIDRs validates the allowed_cidrs of a token or federation rule at
// path p.
func (v *validator) allowedCIDRs(p string, list []string) {
	if list == nil {
		return
	}
	switch {
	case len(list) == 0:
		// A list that came out empty by mistake must not lift the limit.
		v.add(p, "must not be empty; omit it to accept the token from every address")
	case len(list) > MaxAllowedCIDRs:
		v.add(p, "has %d entries; at most %d are allowed", len(list), MaxAllowedCIDRs)
		return
	}
	seen := map[netip.Prefix]bool{}
	for j, s := range list {
		path := fmt.Sprintf("%s[%d]", p, j)
		pfx, ok := v.prefix(path, s)
		switch {
		case !ok:
		case pfx.Addr().Is4In6():
			// Clients are compared as IPv4, so it would match none.
			v.add(path, "%q is a range of IPv4-mapped addresses; write it as an IPv4 range", s)
		case seen[pfx]:
			v.add(path, "%q is listed twice", s)
		}
		seen[pfx] = true
	}
}
