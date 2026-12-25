package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/stowhouse/stowhouse/internal/clientcert"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

// The listener's own TLS (server.tls, ADR 0093).
//
// The certificate and key are read when the server is built, which fails if
// they cannot be used, and again every tlsReload. A handshake takes the pair
// in use at that moment, so a renewed one is presented to new connections
// and those that are open go on. Files that cannot be used, such as a
// certificate whose key has not followed yet, leave the pair before them in
// force, and so does an expired certificate while that pair is valid.

const (
	// tlsReload is how often the files of server.tls are read again. They
	// are polled, not watched, as the other files are: a Kubernetes Secret
	// changes by a renamed link, others by a write or a rename.
	tlsReload = 10 * time.Second
	// maxTLSFile bounds a certificate or key file.
	maxTLSFile = 1 << 20
	// http2Streams is how many requests one HTTP/2 connection may have in
	// progress. A client that wants more waits, or opens another.
	http2Streams = 100
	// http2Window is how much of the request bodies of one HTTP/2 stream,
	// and of one connection, may be under way or waiting to be read. It
	// bounds the memory a connection takes, and an upload's speed to this
	// much per round trip: 80 MB/s at 50 ms. net/http takes less than 4
	// MiB; its default is 1 MiB.
	http2Window = 4<<20 - 1
)

// keyPair is one content of the files of server.tls. It never prints its
// key.
type keyPair struct {
	cert tls.Certificate
	// sum tells whether the files changed.
	sum [2][sha256.Size]byte
	// keyShared is whether every user of the machine may read the key.
	keyShared bool
}

// String keeps the key out of anything that formats a keyPair.
func (p *keyPair) String() string { return "certificate for " + strings.Join(p.names(), ", ") }

// GoString is String, for %#v.
func (p *keyPair) GoString() string { return p.String() }

func (p *keyPair) leaf() *x509.Certificate { return p.cert.Leaf }

// names are the host names and addresses the certificate is for.
func (p *keyPair) names() []string {
	names := append([]string{}, p.leaf().DNSNames...)
	for _, ip := range p.leaf().IPAddresses {
		names = append(names, ip.String())
	}
	return names
}

// loadKeyPair reads the files of c, and returns was when they are what it
// holds. The errors name the files, never what is in them.
func loadKeyPair(c config.TLS, was *keyPair) (*keyPair, error) {
	p, err := readKeyPair(c, was)
	if err != nil {
		// The files may have been replaced between the two reads.
		p, err = readKeyPair(c, was)
	}
	return p, err
}

func readKeyPair(c config.TLS, was *keyPair) (*keyPair, error) {
	certPEM, _, err := readTLSFile(c.CertFile)
	if err != nil {
		return nil, fmt.Errorf("cert_file: %w", err)
	}
	keyPEM, mode, err := readTLSFile(c.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("key_file: %w", err)
	}
	p := &keyPair{sum: [2][sha256.Size]byte{sha256.Sum256(certPEM), sha256.Sum256(keyPEM)}, keyShared: mode.Perm()&0o004 != 0}
	if was != nil && was.sum == p.sum {
		return was, nil
	}
	// A file that is being written can have the certificate and not all of
	// its intermediates. The parser passes over a block without an end.
	if bytes.Count(certPEM, []byte("-----BEGIN ")) != bytes.Count(certPEM, []byte("-----END ")) {
		return nil, fmt.Errorf("cert_file %s: a PEM block is cut short", c.CertFile)
	}
	if p.cert, err = tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return nil, fmt.Errorf("cert_file %s with key_file %s: %w", c.CertFile, c.KeyFile, err)
	}
	if p.cert.Leaf == nil { // Set by X509KeyPair unless GODEBUG says otherwise.
		if p.cert.Leaf, err = x509.ParseCertificate(p.cert.Certificate[0]); err != nil {
			return nil, fmt.Errorf("cert_file %s: %w", c.CertFile, err)
		}
	}
	return p, nil
}

func readTLSFile(path string) ([]byte, os.FileMode, error) {
	// Not blocking, so that a named pipe cannot hold up the reload.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // A path the operator configured.
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !st.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%s is not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxTLSFile+1))
	switch {
	case err != nil:
		return nil, 0, err
	case len(b) > maxTLSFile:
		return nil, 0, fmt.Errorf("%s is larger than %d bytes", path, maxTLSFile)
	}
	return b, st.Mode(), nil
}

// DescribeTLS reads the files of server.tls as the server would at start and
// describes the certificate, for check-config.
func DescribeTLS(c config.TLS) (string, error) {
	p, err := loadKeyPair(c, nil)
	if err != nil {
		return "", err
	}
	s := fmt.Sprintf("%s, valid until %s", p, p.leaf().NotAfter.UTC().Format(time.RFC3339))
	if msg := p.outside(time.Now()); msg != "" {
		s += "; " + msg
	}
	if p.keyShared {
		s += "; every user of this machine may read the key"
	}
	return s, nil
}

// outside says that now is outside the certificate's validity, or "".
func (p *keyPair) outside(now time.Time) string {
	switch {
	case now.After(p.leaf().NotAfter):
		return "the certificate has expired"
	case now.Before(p.leaf().NotBefore):
		return "the certificate is not valid yet"
	}
	return ""
}

// certificate is the certificate the listener presents. A nil one, of a
// server without server.tls, does nothing.
type certificate struct {
	cfg     config.TLS
	log     *slog.Logger
	metrics *metrics.Metrics
	now     func() time.Time
	cur     atomic.Pointer[keyPair]
	// lastErr is the problem last logged; Run's goroutine alone uses it.
	lastErr string
}

// newCertificate reads the files of c, and fails if they cannot be used. It
// returns nil for a nil c.
func newCertificate(ctx context.Context, c *config.TLS, log *slog.Logger) (*certificate, error) {
	if c == nil {
		return nil, nil
	}
	p, err := loadKeyPair(*c, nil)
	if err != nil {
		return nil, fmt.Errorf("server.tls: %w", err)
	}
	t := &certificate{cfg: *c, log: log, now: time.Now}
	t.use(ctx, p)
	return t, nil
}

// observe sets the metrics that show the certificate.
func (t *certificate) observe(m *metrics.Metrics) {
	if t == nil {
		return
	}
	t.metrics = m
	m.SetTLSCertificateExpiry(t.cur.Load().leaf().NotAfter)
}

func (t *certificate) use(ctx context.Context, p *keyPair) {
	t.cur.Store(p)
	t.log.InfoContext(ctx, "tls: certificate loaded", "names", p.names(), "serial", fmt.Sprintf("%x", p.leaf().SerialNumber), "not_after", p.leaf().NotAfter)
	if msg := p.outside(t.now()); msg != "" {
		t.log.WarnContext(ctx, "tls: "+msg+"; clients refuse it", "not_before", p.leaf().NotBefore, "not_after", p.leaf().NotAfter)
	}
	if p.keyShared {
		t.log.WarnContext(ctx, "tls: every user of this machine may read the key; take the read permission of others away", "key_file", t.cfg.KeyFile)
	}
}

// run reads the files again every interval until ctx ends.
func (t *certificate) run(ctx context.Context, interval time.Duration) {
	if t == nil {
		return
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			t.reload(ctx)
		}
	}
}

func (t *certificate) reload(ctx context.Context) {
	was := t.cur.Load()
	p, err := loadKeyPair(t.cfg, was)
	if err == nil && p != was && was.outside(t.now()) == "" {
		// A later reading takes it, once it is valid or was is not.
		if msg := p.outside(t.now()); msg != "" {
			err = fmt.Errorf("cert_file %s: %s", t.cfg.CertFile, msg)
		}
	}
	switch {
	case err != nil:
		if msg := err.Error(); msg != t.lastErr {
			t.lastErr = msg
			t.log.ErrorContext(ctx, "tls: the changed certificate or key cannot be used; keeping the previous one", "error", msg, "not_after", was.leaf().NotAfter)
		}
	case p == was:
		t.lastErr = ""
		return
	default:
		t.lastErr = ""
		t.use(ctx, p)
	}
	t.metrics.ObserveTLSCertificate(err == nil, t.cur.Load().leaf().NotAfter)
}

// configure makes srv, which is then served with ServeTLS, present t. TLS
// 1.2 is the least, with Go's choice of cipher suites: package clients
// linked with older OpenSSL releases have nothing newer.
//
// With server.tls.client_auth, clients is not nil and the listener asks for a
// client certificate as well (ADR 0142).
func (t *certificate) configure(srv *http.Server, clients *clientcert.Authority) {
	srv.TLSConfig = &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &t.cur.Load().cert, nil },
	}
	if clients != nil {
		clients.Configure(srv.TLSConfig)
	}
	srv.HTTP2 = &http.HTTP2Config{
		MaxConcurrentStreams:          http2Streams,
		MaxReceiveBufferPerConnection: http2Window,
		MaxReceiveBufferPerStream:     http2Window,
	}
	srv.ErrorLog = slog.NewLogLogger(quietHandshakes{t.log.Handler()}, slog.LevelWarn)
}

// quietHandshakes drops the line net/http logs for a connection that ends
// before its handshake: what a load balancer's TCP check looks like, every
// few seconds. A handshake that fails says why, and is logged.
type quietHandshakes struct{ slog.Handler }

func (h quietHandshakes) Handle(ctx context.Context, r slog.Record) error {
	if strings.HasPrefix(r.Message, "http: TLS handshake error from ") &&
		(strings.HasSuffix(r.Message, ": "+io.EOF.Error()) || strings.HasSuffix(r.Message, ": "+syscall.ECONNRESET.Error())) {
		return nil
	}
	return h.Handler.Handle(ctx, r)
}
