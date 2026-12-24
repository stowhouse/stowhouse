package audit

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestClientIP(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	tests := []struct {
		name    string
		remote  string
		xff     []string
		trusted []netip.Prefix
		want    string
	}{
		{"no proxies ignores header", "203.0.113.5:4000", []string{"1.2.3.4"}, nil, "203.0.113.5"},
		{"untrusted peer ignores header", "203.0.113.5:4000", []string{"1.2.3.4"}, proxies, "203.0.113.5"},
		{"trusted peer, one hop", "10.0.0.2:80", []string{"198.51.100.7"}, proxies, "198.51.100.7"},
		{"trusted chain", "10.0.0.2:80", []string{"198.51.100.7, 10.1.1.1"}, proxies, "198.51.100.7"},
		{"spoofed left entries ignored", "10.0.0.2:80", []string{"6.6.6.6, 198.51.100.7"}, proxies, "198.51.100.7"},
		{"multiple header lines", "10.0.0.2:80", []string{"6.6.6.6", "198.51.100.7, 10.0.0.9"}, proxies, "198.51.100.7"},
		{"all trusted gives leftmost", "10.0.0.2:80", []string{"10.0.0.3, 10.0.0.4"}, proxies, "10.0.0.3"},
		{"garbage hop stops walk", "10.0.0.2:80", []string{"198.51.100.7, garbage"}, proxies, "10.0.0.2"},
		{"empty hop stops walk", "10.0.0.2:80", []string{"198.51.100.7,"}, proxies, "10.0.0.2"},
		{"no header", "10.0.0.2:80", nil, proxies, "10.0.0.2"},
		{"hop with port", "10.0.0.2:80", []string{"198.51.100.7:5555"}, proxies, "198.51.100.7"},
		{"ipv6 peer and hop", "[::1]:80", []string{"2001:db8::1"}, proxies, "2001:db8::1"},
		{"ipv6 hop with port", "[::1]:80", []string{"[2001:db8::1]:443"}, proxies, "2001:db8::1"},
		{"mapped ipv4 peer", "[::ffff:10.0.0.2]:80", []string{"198.51.100.7"}, proxies, "198.51.100.7"},
		{"unparseable remote", "pipe", []string{"1.2.3.4"}, proxies, "pipe"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
			r.RemoteAddr = tt.remote
			for _, v := range tt.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			if got := ClientIP(r, tt.trusted); got != tt.want {
				t.Errorf("ClientIP = %q, want %q", got, tt.want)
			}
		})
	}
}

// FuzzClientIP checks that an arbitrary X-Forwarded-For never yields
// anything but a valid IP address (the peer's, which is parseable here) and
// is ignored entirely when the peer is untrusted.
func FuzzClientIP(f *testing.F) {
	for _, s := range []string{"", "1.2.3.4", "1.2.3.4, 10.0.0.1", "[::1]:80", ",,,", "garbage", "2001:db8::1%eth0"} {
		f.Add(s, true)
	}
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	f.Fuzz(func(t *testing.T, xff string, peerTrusted bool) {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
		r.RemoteAddr = "203.0.113.9:1"
		if peerTrusted {
			r.RemoteAddr = "10.0.0.2:1"
		}
		r.Header.Set("X-Forwarded-For", xff)
		got := ClientIP(r, trusted)
		if _, err := netip.ParseAddr(got); err != nil {
			t.Fatalf("ClientIP = %q, not an address", got)
		}
		if !peerTrusted && got != "203.0.113.9" {
			t.Fatalf("untrusted peer: ClientIP = %q", got)
		}
	})
}
