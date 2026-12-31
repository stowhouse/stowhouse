// Package netguard keeps runtime repositories (ADR 0014) from reaching
// internal addresses: loopback, private, link-local, unique-local,
// unspecified, multicast and shared (CGNAT, 100.64.0.0/10) ranges, and a
// few reserved ones besides.
//
// The threat is server-side request forgery by an admin account: a
// repository created through the admin API makes the server fetch from a
// URL the admin chose, and without a guard that URL could be a cloud
// metadata endpoint, the database or a cluster-internal service. Unlike
// internal/urlguard, which allowlists the hosts a repository's own
// configuration names, this is necessarily a denylist of address ranges:
// the point of a runtime repository is that its host is not known in
// advance. Repositories in the configuration file are not guarded: the
// operator owns the file and may well proxy an internal registry.
//
// The guard runs twice. CheckHost resolves a host when the repository is
// written, so the admin gets a clear error; Transport checks every address
// actually dialled, because DNS can change after the write (DNS rebinding)
// and redirects lead to other hosts. The dial-time check sees the resolved
// IP the socket connects to, so no name trick gets past it.
//
// When the base transport sends requests through an HTTP proxy, the
// connection goes to the proxy, which resolves the upstream host itself;
// the proxy's own address (the operator's choice, usually internal) is not
// checked, and the dial-time check cannot see what the proxy connects to.
// The write-time check still applies, and the proxy's own egress policy is
// the remaining control.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"syscall"
	"time"
)

// ErrBlocked is wrapped by errors for an address the guard refuses.
var ErrBlocked = errors.New("address not allowed for a runtime repository")

// blockedPrefixes are refused in addition to what netip.Addr's predicates
// cover (loopback, private, link-local, multicast, unspecified).
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("::/96"),           // deprecated IPv4-compatible
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space (CGNAT, Tailscale)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, and broadcast
	netip.MustParsePrefix("fec0::/10"),       // deprecated site-local
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("100::/64"),        // discard-only
	netip.MustParsePrefix("2001:10::/28"),    // deprecated ORCHID
	netip.MustParsePrefix("2001:20::/28"),    // ORCHIDv2
	netip.MustParsePrefix("::ffff:0:0:0/96"), // IPv4-translated
	// Transition mechanisms that tunnel to an IPv4 address carried in the
	// IPv6 one (or, for the 6to4 relay anycast, to whichever relay is
	// near): an internal IPv4 address could hide inside, so the whole
	// ranges are refused rather than decoded; no registry is served only
	// over them.
	netip.MustParsePrefix("2002::/16"),      // 6to4
	netip.MustParsePrefix("2001::/32"),      // Teredo
	netip.MustParsePrefix("192.88.99.0/24"), // deprecated 6to4 relay anycast
}

// nat64 is the well-known NAT64 prefix, whose addresses embed an IPv4
// address in their last 32 bits: they are judged by that address.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Allowed reports whether a runtime repository may connect to ip.
// IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) and well-known NAT64
// addresses are judged by the IPv4 address they carry.
func Allowed(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if ip.Is6() && nat64.Contains(ip) {
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte(b[12:]))
	}
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// Resolver looks up a host's addresses. *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// CheckHost resolves host (a hostname or IP literal, without port or
// brackets) and returns an error wrapping ErrBlocked when any of its
// addresses is not Allowed, naming that address. Every address must pass,
// because the dialer may use any of them. A host that does not resolve is
// an error too (not wrapping ErrBlocked). Nil r means net.DefaultResolver.
func CheckHost(ctx context.Context, r Resolver, host string) error {
	if ip, err := netip.ParseAddr(host); err == nil {
		if !Allowed(ip) {
			return fmt.Errorf("%w: %s is a loopback, private, link-local, shared or other internal address", ErrBlocked, ip)
		}
		return nil
	}
	if r == nil {
		r = net.DefaultResolver
	}
	addrs, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("resolve %s: no addresses", host)
	}
	for _, ip := range addrs {
		if !Allowed(ip) {
			return fmt.Errorf("%w: %s resolves to %s, a loopback, private, link-local, shared or other internal address", ErrBlocked, host, ip.Unmap())
		}
	}
	return nil
}

// CheckURL is CheckHost for the host of an absolute URL.
func CheckURL(ctx context.Context, r Resolver, rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("%q is not an absolute URL", rawURL)
	}
	return CheckHost(ctx, r, u.Hostname())
}

// Control is a net.Dialer Control function that refuses a connection to an
// address that is not Allowed. It runs after the name is resolved and
// before the socket connects, so it judges the address actually used.
func Control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: cannot parse dial address %q", ErrBlocked, address)
	}
	if !Allowed(ap.Addr()) {
		return fmt.Errorf("%w: refusing to connect to %s", ErrBlocked, ap.Addr().Unmap())
	}
	return nil
}

// dialTimeout and keepAlive match http.DefaultTransport's dialer.
const (
	dialTimeout = 30 * time.Second
	keepAlive   = 30 * time.Second
)

// Transport returns a clone of base (nil means http.DefaultTransport) whose
// every direct connection passes Control. Any dial function base had is
// replaced. Connections to the proxy base.Proxy chooses are made without
// the check (see the package documentation).
func Transport(base *http.Transport) *http.Transport {
	if base == nil {
		dt, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			dt = &http.Transport{}
		}
		base = dt
	}
	t := base.Clone()
	guarded := &net.Dialer{Timeout: dialTimeout, KeepAlive: keepAlive, Control: Control}
	plain := &net.Dialer{Timeout: dialTimeout, KeepAlive: keepAlive}
	var proxies sync.Map // set of canonical proxy addresses
	if next := t.Proxy; next != nil {
		t.Proxy = func(r *http.Request) (*url.URL, error) {
			u, err := next(r)
			if u != nil && err == nil {
				proxies.Store(proxyAddr(u), true)
			}
			return u, err
		}
	}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if _, ok := proxies.Load(addr); ok {
			return plain.DialContext(ctx, network, addr)
		}
		return guarded.DialContext(ctx, network, addr)
	}
	t.DialTLSContext = nil
	t.DialTLS = nil //nolint:staticcheck // Cleared so that it cannot bypass DialContext.
	return t
}

// proxyAddr returns the host:port net/http dials for proxy URL u, with the
// scheme's default port when u has none.
func proxyAddr(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// ec2IPv6 is the unique-local range AWS serves instance metadata
// (fd00:ec2::254) and the EKS Pod Identity agent (fd00:ec2::23) on.
var ec2IPv6 = netip.MustParsePrefix("fd00:ec2::/32")

// MetadataAllowed reports whether ip is an address a cloud credential
// endpoint is served on: link-local (169.254.0.0/16, fe80::/10), the AWS
// range fd00:ec2::/32, or loopback. It is the opposite list from Allowed:
// the blob store's credential client (ADR 0010) may reach only these, and
// a runtime repository may never reach them.
func MetadataAllowed(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	return ip.IsValid() && (ip.IsLinkLocalUnicast() || ip.IsLoopback() || ec2IPv6.Contains(ip))
}

// MetadataControl is a net.Dialer Control function that refuses a
// connection to an address that is not MetadataAllowed.
func MetadataControl(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: cannot parse dial address %q", ErrMetadataBlocked, address)
	}
	if !MetadataAllowed(ap.Addr()) {
		return fmt.Errorf("%w: refusing to connect to %s", ErrMetadataBlocked, ap.Addr().Unmap())
	}
	return nil
}

// ErrMetadataBlocked is wrapped by errors for an address MetadataControl
// refuses.
var ErrMetadataBlocked = errors.New("address is not a link-local, fd00:ec2::/32 or loopback credential endpoint")

// MetadataTransport returns a transport for a credential endpoint on the
// instance or node: every connection passes MetadataControl, and no proxy
// is used, whatever the environment says, because the endpoint answers
// with credentials and exists only on the local link.
func MetadataTransport() *http.Transport {
	d := &net.Dialer{Timeout: 2 * time.Second, KeepAlive: keepAlive, Control: MetadataControl}
	return &http.Transport{
		DialContext:           d.DialContext,
		MaxIdleConns:          2,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
	}
}
