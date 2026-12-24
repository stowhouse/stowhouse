package upstream

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/urlguard"
)

// How a repository reaches its upstream (ADR 0076).
//
// upstream.proxy_url, ca_file and client_cert_file give a Client a
// transport of its own. What each applies to:
//
//   - The proxy, to every connection: the upstream, artifact hosts,
//     redirects, token realms. Its credentials travel in
//     Proxy-Authorization, which net/http sends to the proxy alone.
//   - The CA bundle, to every TLS connection, that to an https proxy
//     included. It is added to the system's roots.
//   - The client certificate, to the upstream URL's own origin alone, as
//     the credentials of ADR 0022: not to an artifact host, a redirect's
//     target or a realm elsewhere, nor to the proxy.
//
// None of it decides where a request may go. urlguard's allowlist judges
// every URL and every redirect before a request reaches the transport, so
// a proxy does not widen it. With a proxy the address dialled is the
// proxy's; a guarded base transport (internal/netguard, for a runtime
// repository) would check that address like any other, since a proxy set
// here is not one netguard was told of. Runtime repositories cannot set one
// (config.MergeRuntimeRepository), so that is a second line only.

const (
	// networkReload is how often, at most, the files of a transport in use
	// are read again, so a renewed certificate needs no restart.
	networkReload = 10 * time.Second
	// maxNetworkFile bounds a CA bundle, certificate or key file.
	maxNetworkFile = 4 << 20
)

// networkTransport returns the transport opts.Config asks for: base itself
// unless it names a proxy, a CA bundle or a client certificate, and one
// that refuses every request for an offline repository, whose other
// settings are checked all the same.
func networkTransport(opts Options, base http.RoundTripper, getenv func(string) string, now func() time.Time) (http.RoundTripper, error) {
	rt := base
	if u := opts.Config; u.ProxyURL != "" || u.CAFile != "" || u.ClientCertFile != "" || u.ClientKeyFile != "" {
		t, ok := base.(*http.Transport)
		if base == nil {
			t, ok = Transport(), true
		}
		if !ok || t == nil {
			return nil, errors.New("the HTTP client's transport is not an *http.Transport, so proxy_url, ca_file and client_cert_file cannot be applied")
		}
		n, err := newNetwork(opts.Repo, u, t, getenv, now, opts.Logger)
		if err != nil {
			return nil, err
		}
		rt = n
	}
	if opts.Config.Offline {
		rt = offlineTransport{}
	}
	return rt, nil
}

// offlineTransport is the transport of an offline repository. The Client
// answers from the cache before it gets here; this makes "never contacts
// the upstream" hold whatever path a request takes.
type offlineTransport struct{}

func (offlineTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
	return nil, ErrOffline
}

// CheckNetworkFiles reports whether the CA bundle and the client
// certificate u names can be read and used, for check-config.
func CheckNetworkFiles(u config.Upstream) error {
	f, err := readNetworkFiles(u)
	if err != nil {
		return err
	}
	_, _, err = f.parse(u, x509.NewCertPool())
	return err
}

// networkFiles are the contents of the files an upstream block names.
type networkFiles struct{ ca, cert, key []byte }

func (f networkFiles) equal(g networkFiles) bool {
	return bytes.Equal(f.ca, g.ca) && bytes.Equal(f.cert, g.cert) && bytes.Equal(f.key, g.key)
}

func readNetworkFiles(u config.Upstream) (f networkFiles, err error) {
	for _, x := range []struct {
		field, path string
		dst         *[]byte
	}{{"ca_file", u.CAFile, &f.ca}, {"client_cert_file", u.ClientCertFile, &f.cert}, {"client_key_file", u.ClientKeyFile, &f.key}} {
		if x.path == "" {
			continue
		}
		if *x.dst, err = readBounded(x.path); err != nil {
			return networkFiles{}, fmt.Errorf("%s: %w", x.field, err)
		}
	}
	return f, nil
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // A path the operator configured.
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxNetworkFile+1))
	switch {
	case err != nil:
		return nil, err
	case len(b) > maxNetworkFile:
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxNetworkFile)
	}
	return b, nil
}

// parse adds the CA bundle to roots and returns it, nil without a bundle,
// and the client certificate, nil without one. Errors name the files, never
// their content.
func (f networkFiles) parse(u config.Upstream, roots *x509.CertPool) (*x509.CertPool, *tls.Certificate, error) {
	if u.CAFile == "" {
		roots = nil
	} else if !roots.AppendCertsFromPEM(f.ca) {
		return nil, nil, fmt.Errorf("ca_file: %s holds no PEM certificate", u.CAFile)
	}
	if u.ClientCertFile == "" && u.ClientKeyFile == "" {
		return roots, nil, nil
	}
	cert, err := tls.X509KeyPair(f.cert, f.key)
	if err != nil {
		return nil, nil, fmt.Errorf("client_cert_file %s with client_key_file %s: %w", u.ClientCertFile, u.ClientKeyFile, err)
	}
	return roots, &cert, nil
}

// network is the http.RoundTripper of a Client whose upstream block names
// a proxy, a CA bundle or a client certificate. While it is in use it reads
// the files again every networkReload and, when they changed, sends new
// requests through new connections; requests under way finish on theirs.
// Files that cannot be used leave the last good ones in force.
type network struct {
	repo   string
	cfg    config.Upstream
	base   *http.Transport
	proxy  *url.URL // with its credentials; nil: base's choice
	getNow func() time.Time
	log    *slog.Logger
	cur    atomic.Pointer[networkState]

	mu      sync.Mutex // held to reload
	checked time.Time
	lastErr string
}

// networkState is what one content of the files gives.
type networkState struct {
	files networkFiles
	// all serves every host. origin, nil without a client certificate,
	// serves the upstream's own origin and presents it.
	all, origin *http.Transport
}

func newNetwork(repo string, u config.Upstream, base *http.Transport, getenv func(string) string, now func() time.Time, log *slog.Logger) (*network, error) {
	n := &network{repo: repo, cfg: u, base: base, getNow: now, log: log}
	if n.log == nil {
		n.log = slog.New(slog.DiscardHandler)
	}
	if u.ProxyURL != "" {
		p, err := url.Parse(u.ProxyURL)
		if err != nil || (p.Scheme != "http" && p.Scheme != "https") || p.Hostname() == "" || p.User != nil {
			return nil, errors.New("proxy_url must be an http or https URL without user info")
		}
		if u.ProxyUsernameEnv != "" || u.ProxyPasswordEnv != "" {
			user, pass, err := readBasic("proxy", u.ProxyUsernameEnv, u.ProxyPasswordEnv, getenv)
			if err != nil {
				return nil, fmt.Errorf("proxy_url: %w", err)
			}
			p.User = url.UserPassword(user, pass)
		}
		n.proxy = p
	}
	if o, err := url.Parse(u.URL); u.ClientCertFile != "" && (err != nil || o.Scheme != "https") {
		return nil, errors.New("client_cert_file needs an https upstream URL")
	}
	f, err := readNetworkFiles(u)
	if err != nil {
		return nil, err
	}
	st, err := n.build(f)
	if err != nil {
		return nil, err
	}
	n.checked = now()
	n.cur.Store(st)
	return n, nil
}

// build makes the transports for the content f of the files.
func (n *network) build(f networkFiles) (*networkState, error) {
	var roots *x509.CertPool
	if c := n.base.TLSClientConfig; c != nil && c.RootCAs != nil {
		roots = c.RootCAs.Clone()
	} else if sys, err := x509.SystemCertPool(); err == nil {
		roots = sys
	} else {
		roots = x509.NewCertPool()
	}
	roots, cert, err := f.parse(n.cfg, roots)
	if err != nil {
		return nil, err
	}
	st := &networkState{files: f, all: n.base.Clone()}
	if st.all.TLSClientConfig == nil {
		st.all.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if roots != nil {
		st.all.TLSClientConfig.RootCAs = roots
	}
	if n.proxy != nil {
		st.all.Proxy = http.ProxyURL(n.proxy)
	}
	if cert == nil {
		return st, nil
	}
	if leaf := cert.Leaf; leaf != nil && n.getNow().After(leaf.NotAfter) {
		n.log.Warn("upstream: the client certificate has expired", "repo", n.repo, "client_cert_file", n.cfg.ClientCertFile, "not_after", leaf.NotAfter)
	}
	st.origin = st.all.Clone()
	keepFromProxy(st.origin)
	// Sent whenever the upstream asks, also when the authorities it names
	// do not include the issuer: some servers name them incompletely, and
	// Certificates would then send nothing.
	st.origin.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
	return st, nil
}

// keepFromProxy makes t do the TLS handshake with an https proxy with t's
// present TLS configuration, before a client certificate is added to it:
// net/http uses one configuration for the proxy and for the host behind it,
// and so would present the certificate to a proxy that asks. The handshake
// moves into the dial, and net/http is told the proxy is a plain one, which
// it then speaks to in the same way over the connection it gets.
func keepFromProxy(t *http.Transport) {
	next := t.Proxy
	if next == nil {
		return
	}
	conf := t.TLSClientConfig.Clone()
	conf.NextProtos = []string{"http/1.1"}
	dial := t.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	timeout := t.TLSHandshakeTimeout
	var tlsProxies sync.Map // host:port -> true
	t.Proxy = func(r *http.Request) (*url.URL, error) {
		u, err := next(r)
		if err != nil || u == nil || u.Scheme != "https" {
			return u, err
		}
		// net/http dials an ASCII host as it stands. Another it would
		// spell differently, and the dial below, not knowing the address,
		// would then speak to the proxy without TLS.
		if strings.ContainsFunc(u.Hostname(), func(r rune) bool { return r > unicode.MaxASCII }) {
			return nil, errors.New("the proxy's host name must be ASCII (punycode)")
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		p := *u
		p.Scheme, p.Host = "http", net.JoinHostPort(u.Hostname(), port)
		tlsProxies.Store(p.Host, true)
		return &p, nil
	}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if _, ok := tlsProxies.Load(addr); !ok {
			return conn, nil
		}
		c := conf.Clone()
		if c.ServerName, _, err = net.SplitHostPort(addr); err != nil {
			_ = conn.Close()
			return nil, err
		}
		if timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
		tc := tls.Client(conn, c)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("TLS handshake with the proxy: %w", err)
		}
		return tc, nil
	}
}

// RoundTrip implements http.RoundTripper.
func (n *network) RoundTrip(req *http.Request) (*http.Response, error) {
	n.reload(req.Context())
	st := n.cur.Load()
	if st.origin != nil && urlguard.SameOrigin(req.URL.String(), n.cfg.URL) {
		return st.origin.RoundTrip(req)
	}
	return st.all.RoundTrip(req)
}

// CloseIdleConnections implements the interface http.Client's method of
// that name looks for.
func (n *network) CloseIdleConnections() { n.cur.Load().closeIdle() }

func (st *networkState) closeIdle() {
	st.all.CloseIdleConnections()
	if st.origin != nil {
		st.origin.CloseIdleConnections()
	}
}

// reload reads the files again when networkReload has passed since they
// were last read. One request does it while others go on with what is
// loaded.
func (n *network) reload(ctx context.Context) {
	if n.cfg.CAFile == "" && n.cfg.ClientCertFile == "" || !n.mu.TryLock() {
		return
	}
	defer n.mu.Unlock()
	now := n.getNow()
	if now.Sub(n.checked) < networkReload {
		return
	}
	n.checked = now
	f, err := readNetworkFiles(n.cfg)
	old := n.cur.Load()
	if err == nil && f.equal(old.files) {
		n.lastErr = ""
		return
	}
	var st *networkState
	if err == nil {
		st, err = n.build(f)
	}
	if err != nil {
		// Also what a certificate and key replaced one after the other
		// look like in between.
		if msg := err.Error(); msg != n.lastErr {
			n.lastErr = msg
			n.log.WarnContext(ctx, "upstream: the changed CA bundle or client certificate cannot be used; keeping the previous one", "repo", n.repo, "error", msg)
		}
		return
	}
	n.lastErr = ""
	n.cur.Store(st)
	// Idle connections go now, those in use when they become idle.
	old.closeIdle()
	n.log.InfoContext(ctx, "upstream: loaded the changed CA bundle or client certificate", "repo", n.repo)
}
