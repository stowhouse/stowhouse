package audit

import (
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
)

// OpenOutput opens the audit log destination named by config.Audit.Output:
// config.AuditStderr, config.AuditStdout, or an absolute file path, which is
// created with mode 0600 if missing and always appended to. Closing the
// result closes the file; it does not close stderr or stdout.
func OpenOutput(output string) (io.WriteCloser, error) {
	switch output {
	case config.AuditStderr:
		return nopCloser{os.Stderr}, nil
	case config.AuditStdout:
		return nopCloser{os.Stdout}, nil
	}
	if !filepath.IsAbs(output) {
		return nil, fmt.Errorf("audit: output %q must be %s, %s or an absolute file path",
			output, config.AuditStderr, config.AuditStdout)
	}
	f, err := os.OpenFile(output, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) //nolint:gosec // The operator names the audit file.
	if err != nil {
		return nil, fmt.Errorf("audit: open output: %w", err)
	}
	return f, nil
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

// ClientIP returns the address of the client that sent r, for the audit
// log.
//
// Without trusted proxies it is the connection's peer address, which the
// client cannot forge. When the peer is inside one of trusted, the
// X-Forwarded-For header (all occurrences, comma separated, nearest proxy
// last) is walked from the right: each hop is believed only while the
// address that reported it is trusted, so the result is the nearest address
// not inside trusted, or the leftmost one if every hop is trusted. A hop
// that is not an IP address (optionally with a port) stops the walk at the
// last address reached. IPv4-mapped IPv6 addresses are reported as IPv4.
// If the peer address cannot be parsed, RemoteAddr is returned as is.
func ClientIP(r *http.Request, trusted []netip.Prefix) string {
	addr, ok := parseHop(r.RemoteAddr)
	if !ok {
		return r.RemoteAddr
	}
	if !isTrusted(addr, trusted) {
		return addr.String()
	}
	var hops []string
	for _, h := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(h, ",")...)
	}
	for i := len(hops) - 1; i >= 0 && isTrusted(addr, trusted); i-- {
		next, ok := parseHop(strings.TrimSpace(hops[i]))
		if !ok {
			break
		}
		addr = next
	}
	return addr.String()
}

// parseHop parses an address with or without a port.
func parseHop(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return netip.Addr{}, false
		}
		a = ap.Addr()
	}
	return a.Unmap(), true
}

func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
