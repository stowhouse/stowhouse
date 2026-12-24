package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
)

func TestAllowed(t *testing.T) {
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"93.184.215.14", true},
		{"8.8.8.8", true},
		{"2606:4700::6810:84e5", true},
		{"::ffff:93.184.215.14", true},
		{"64:ff9b::808:808", true}, // NAT64 of 8.8.8.8

		{"127.0.0.1", false},
		{"127.1.2.3", false},
		{"::1", false},
		{"10.1.2.3", false},
		{"172.16.0.1", false},
		{"172.31.255.255", false},
		{"192.168.1.1", false},
		{"fd00::1", false},
		{"fc00::1", false},
		{"169.254.169.254", false}, // cloud metadata
		{"fe80::1", false},
		{"fe80::1%eth0", false},
		{"0.0.0.0", false},
		{"0.1.2.3", false},
		{"::", false},
		{"224.0.0.1", false},
		{"239.255.255.250", false},
		{"ff02::1", false},
		{"ff05::2", false},
		{"100.64.0.1", false},
		{"100.100.100.100", false}, // Tailscale's resolver
		{"100.127.255.255", false},
		{"255.255.255.255", false},
		{"::ffff:127.0.0.1", false},
		{"::ffff:10.0.0.1", false},
		{"::ffff:100.64.0.1", false},
		{"64:ff9b::a00:1", false}, // NAT64 of 10.0.0.1
		{"::10.0.0.1", false},
		{"fec0::1", false},
		{"2002:a00:1::1", false},       // 6to4 of 10.0.0.1
		{"2002:5db8:d70e::1", false},   // 6to4 of a public address: the whole range is refused
		{"2001:0:4136:e378::1", false}, // Teredo
		{"2001:0:ffff:ffff::1", false}, // Teredo
		{"192.88.99.1", false},         // 6to4 relay anycast
		{"2001:4860:4860::8888", true}, // just past Teredo's 2001::/32
		{"2003::1", true},              // just past 6to4's 2002::/16
		{"192.88.98.1", true},          // beside the relay range
	} {
		if got := Allowed(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("Allowed(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	// 100.63.x and 100.128.x are outside the shared range.
	for _, ip := range []string{"100.63.255.255", "100.128.0.0"} {
		if !Allowed(netip.MustParseAddr(ip)) {
			t.Errorf("Allowed(%s) = false, want true", ip)
		}
	}
	if Allowed(netip.Addr{}) {
		t.Error("the zero Addr is allowed")
	}
}

type fakeResolver map[string][]string

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	ss, ok := f[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

func TestCheckHost(t *testing.T) {
	r := fakeResolver{
		"registry.example.com": {"93.184.215.14", "2606:4700::6810:84e5"},
		"internal.example.com": {"10.0.0.5"},
		"mixed.example.com":    {"93.184.215.14", "fd12::1"},
		"cgnat.example.com":    {"100.64.1.1"},
		"v6loop.example.com":   {"::1"},
	}
	ctx := context.Background()
	for _, tc := range []struct {
		host    string
		blocked bool
		err     bool
	}{
		{"registry.example.com", false, false},
		{"93.184.215.14", false, false},
		{"2606:4700::6810:84e5", false, false},
		{"internal.example.com", true, true},
		{"mixed.example.com", true, true},
		{"cgnat.example.com", true, true},
		{"v6loop.example.com", true, true},
		{"127.0.0.1", true, true},
		{"::1", true, true},
		{"169.254.169.254", true, true},
		{"100.64.0.1", true, true},
		{"missing.example.com", false, true},
	} {
		err := CheckHost(ctx, r, tc.host)
		if (err != nil) != tc.err || errors.Is(err, ErrBlocked) != tc.blocked {
			t.Errorf("CheckHost(%s) = %v; want error %v, blocked %v", tc.host, err, tc.err, tc.blocked)
		}
	}
	if err := CheckURL(ctx, r, "https://internal.example.com:8443/npm/"); !errors.Is(err, ErrBlocked) {
		t.Errorf("CheckURL internal = %v", err)
	}
	if err := CheckURL(ctx, r, "http://[::1]:8080/"); !errors.Is(err, ErrBlocked) {
		t.Errorf("CheckURL [::1] = %v", err)
	}
	if err := CheckURL(ctx, r, "https://registry.example.com"); err != nil {
		t.Errorf("CheckURL public = %v", err)
	}
}

func TestControl(t *testing.T) {
	for _, tc := range []struct {
		addr string
		ok   bool
	}{
		{"93.184.215.14:443", true},
		{"[2606:4700::6810:84e5]:443", true},
		{"127.0.0.1:80", false},
		{"[::1]:80", false},
		{"10.0.0.1:443", false},
		{"[fd00::1]:443", false},
		{"100.64.0.1:443", false},
		{"[::ffff:192.168.0.1]:443", false},
		{"not-an-address", false},
	} {
		err := Control("tcp", tc.addr, nil)
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrBlocked)) {
			t.Errorf("Control(%s) = %v, want ok %v", tc.addr, err, tc.ok)
		}
	}
}

// TestTransportRefusesInternal dials loopback servers (IPv4 and IPv6)
// through the guarded transport: the connection is refused before it is
// made, whatever name leads there. A plain transport reaches them, so the
// refusal is the guard's.
func TestTransportRefusesInternal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	urls := []string{srv.URL, "http://localhost:" + u.Port() + "/"}
	if ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp6", "[::1]:0"); err == nil {
		srv6 := httptest.NewUnstartedServer(srv.Config.Handler)
		srv6.Listener = ln
		srv6.Start()
		defer srv6.Close()
		urls = append(urls, srv6.URL)
	}
	guarded := &http.Client{Transport: Transport(&http.Transport{})}
	plain := &http.Client{Transport: &http.Transport{}}
	for _, target := range urls {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
		resp, err := plain.Do(req)
		if err != nil {
			t.Fatalf("plain GET %s: %v", target, err)
		}
		_ = resp.Body.Close()
		resp, err = guarded.Do(req) //nolint:bodyclose // Closed below when it unexpectedly succeeds.
		if err == nil {
			_ = resp.Body.Close()
			t.Errorf("guarded GET %s succeeded", target)
			continue
		}
		if !errors.Is(err, ErrBlocked) {
			t.Errorf("guarded GET %s: %v, want ErrBlocked", target, err)
		}
	}
	// A CGNAT address is refused before any packet is sent.
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://100.64.0.1:9/", nil)
	if resp, err := guarded.Do(req); err == nil || !errors.Is(err, ErrBlocked) { //nolint:bodyclose // Closed when it unexpectedly succeeds.
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Errorf("guarded GET 100.64.0.1: %v, want ErrBlocked", err)
	}
}

// TestTransportProxyUnchecked checks the proxy itself (an internal
// address) is reachable: requests through it are the proxy's to police.
func TestTransportProxyUnchecked(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Proxied-Host", r.URL.Host)
		_, _ = w.Write([]byte("via proxy"))
	}))
	defer proxy.Close()
	pu, _ := url.Parse(proxy.URL)
	c := &http.Client{Transport: Transport(&http.Transport{Proxy: http.ProxyURL(pu)})}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://registry.example.com/x", nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("GET through proxy: %v", err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("X-Proxied-Host"); got != "registry.example.com" {
		t.Errorf("the proxy saw host %q", got)
	}
}

func TestMetadataAllowed(t *testing.T) {
	for addr, want := range map[string]bool{
		"169.254.169.254":        true,
		"169.254.170.23":         true,
		"fd00:ec2::254":          true,
		"fd00:ec2::23":           true,
		"fe80::1":                true,
		"127.0.0.1":              true,
		"::1":                    true,
		"::ffff:169.254.169.254": true,
		"10.0.0.1":               false,
		"192.168.1.1":            false,
		"fd00:ec3::254":          false,
		"8.8.8.8":                false,
		"0.0.0.0":                false,
	} {
		if got := MetadataAllowed(netip.MustParseAddr(addr)); got != want {
			t.Errorf("MetadataAllowed(%s) = %v, want %v", addr, got, want)
		}
		// The two lists never overlap: no address is open to both a
		// runtime repository and the credential client.
		if ip := netip.MustParseAddr(addr); MetadataAllowed(ip) && Allowed(ip) {
			t.Errorf("%s passes both Allowed and MetadataAllowed", addr)
		}
	}
}

func TestMetadataControl(t *testing.T) {
	if err := MetadataControl("tcp4", "169.254.169.254:80", nil); err != nil {
		t.Errorf("metadata address refused: %v", err)
	}
	for _, addr := range []string{"10.1.2.3:80", "93.184.216.34:443", "not an address"} {
		if err := MetadataControl("tcp4", addr, nil); !errors.Is(err, ErrMetadataBlocked) {
			t.Errorf("MetadataControl(%q) = %v, want ErrMetadataBlocked", addr, err)
		}
	}
	if tr := MetadataTransport(); tr.Proxy != nil {
		t.Error("MetadataTransport uses a proxy")
	}
}
