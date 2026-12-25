// Package clientcert verifies the TLS client certificates of
// server.tls.client_auth (ADR 0142) and matches them against the rules of
// the configuration.
//
// An Authority holds the certificate authorities of ca_file and the
// revocation lists of crl_file, and reads both again while the server runs.
// The listener asks it for the pool a handshake verifies against, so a
// certificate that does not verify never gets a connection. A handshake is
// not what decides a request, though: a connection, or a resumed session,
// can be older than the files as they are now. Whoever acts on a certificate
// calls Verify for each request, which checks it against the authorities and
// lists in force at that moment, and the time.
//
// Invariants:
//   - Only the connection's own certificate counts (r.TLS). No header is
//     read, so a reverse proxy that ends TLS cannot pass one on.
//   - Files that cannot be used leave the ones before them in force. With
//     crl_file set, a certificate whose issuer has no list there, or only one
//     past its next update, is refused: a list that says nothing is not taken
//     for one that says "not revoked".
package clientcert

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

const (
	// maxFile bounds ca_file and crl_file.
	maxFile = 16 << 20
	// CacheTTL bounds how long a verified certificate is taken as verified
	// without verifying it again. A change of the files ends it at once.
	CacheTTL = 5 * time.Minute
	// cacheSize bounds the verified certificates kept.
	cacheSize = 4096
)

// ErrNoCertificate is returned by Verify for a request that came without a
// client certificate, or not over the listener's own TLS.
var ErrNoCertificate = errors.New("clientcert: no client certificate")

// ErrRefused wraps every reason Verify refuses a certificate for.
var ErrRefused = errors.New("clientcert: certificate refused")

// Reload outcomes, for Observer.
const (
	ReloadOK    = "ok"
	ReloadError = "error"
)

// Observer receives events, for metrics. Methods must be fast.
type Observer interface {
	// ObserveClientCAReload is called for each reading of the files that
	// changed something or failed.
	ObserveClientCAReload(outcome string)
}

// Certificate is a verified client certificate.
type Certificate struct {
	// Leaf is the client's certificate, and Chains the verified chains
	// from it to an authority of ca_file that passed the revocation lists.
	Leaf   *x509.Certificate
	Chains [][]*x509.Certificate
	// SHA256 is the fingerprint of Leaf, in lower-case hex.
	SHA256 string
}

// Subject is the subject of the certificate as RFC 2253 writes it.
func (c *Certificate) Subject() string { return c.Leaf.Subject.String() }

// Serial is the serial number in hex.
func (c *Certificate) Serial() string { return fmt.Sprintf("%x", c.Leaf.SerialNumber) }

// Describe names the certificate for an audit event.
func (c *Certificate) Describe() string {
	return fmt.Sprintf("subject=%q serial=%s sha256=%s", printable(c.Subject()), c.Serial(), c.SHA256)
}

// Attrs are the fields that name the certificate in a log line.
func (c *Certificate) Attrs() []slog.Attr {
	return []slog.Attr{slog.String("cert_subject", printable(c.Subject())), slog.String("cert_serial", c.Serial()),
		slog.String("cert_sha256", c.SHA256), slog.Time("cert_not_after", c.Leaf.NotAfter)}
}

// printable is s with every character that is not printable replaced, cut to
// a length a log line can take.
func printable(s string) string {
	const limit = 512
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if len(out) == limit {
			break
		}
		if r < ' ' || r == 0x7f || r == '\uFFFD' || (r >= 0x80 && r < 0xa0) || r == '\u2028' || r == '\u2029' ||
			(r >= '\u200b' && r <= '\u200f') || (r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069') {
			r = '?'
		}
		out = append(out, r)
	}
	return string(out)
}

// bundle is one content of the files. Immutable.
type bundle struct {
	pool *x509.CertPool
	cas  int
	// crls are the lists of crl_file by the raw name of their issuer; nil
	// without crl_file.
	crls    map[string][]*x509.RevocationList
	checked bool // crl_file is set
	sum     [2][sha256.Size]byte
}

// Authority verifies client certificates. It is safe for concurrent use.
type Authority struct {
	cfg config.ClientAuth
	log *slog.Logger
	now func() time.Time
	obs Observer
	cur atomic.Pointer[bundle]

	mu    sync.Mutex // guards lru, byKey and lastErr
	lru   *list.List // of *cached, most recently used first
	byKey map[cacheKey]*list.Element
	// lastErr is the reload problem last logged.
	lastErr string
}

type cacheKey struct {
	leaf [sha256.Size]byte
	// b is the bundle the certificate was verified with: one verified with
	// files that are no longer in force is verified again.
	b *bundle
}

type cached struct {
	key   cacheKey
	cert  *Certificate
	until time.Time
}

// Options configure an Authority.
type Options struct {
	// Config is server.tls.client_auth, validated, with a mode other than
	// "off".
	Config config.ClientAuth
	// Logger receives reloads. Nil discards.
	Logger *slog.Logger
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
}

// New reads the files of o.Config and fails if they cannot be used, so that
// a server never starts trusting fewer or more authorities than intended.
func New(o Options) (*Authority, error) {
	if !o.Config.On() {
		return nil, errors.New("clientcert: server.tls.client_auth.mode is off")
	}
	a := &Authority{cfg: o.Config, log: o.Logger, now: o.Now, lru: list.New(), byKey: map[cacheKey]*list.Element{}}
	if a.log == nil {
		a.log = slog.New(slog.DiscardHandler)
	}
	if a.now == nil {
		a.now = time.Now
	}
	b, err := load(a.cfg, nil)
	if err != nil {
		return nil, fmt.Errorf("server.tls.client_auth: %w", err)
	}
	a.cur.Store(b)
	a.log.LogAttrs(context.Background(), slog.LevelInfo, "tls: client certificate authorities loaded", b.attrs(a.cfg)...)
	return a, nil
}

func (b *bundle) attrs(c config.ClientAuth) []slog.Attr {
	n := 0
	for _, l := range b.crls {
		n += len(l)
	}
	return []slog.Attr{slog.String("mode", c.Mode), slog.Int("authorities", b.cas), slog.Bool("revocation_lists", b.checked), slog.Int("lists", n)}
}

// Describe says what is in force, for check-config.
func (a *Authority) Describe() string {
	b := a.cur.Load()
	s := fmt.Sprintf("mode %s, %d authorities in %s", a.cfg.Mode, b.cas, a.cfg.CAFile)
	if b.checked {
		n := 0
		for _, l := range b.crls {
			n += len(l)
		}
		s += fmt.Sprintf(", %d revocation lists in %s", n, a.cfg.CRLFile)
	}
	return s
}

// Observe sets where reload outcomes go. Call it before Run.
func (a *Authority) Observe(o Observer) { a.obs = o }

// Mode is the configured mode, config.ClientAuthRequest or
// config.ClientAuthRequire.
func (a *Authority) Mode() string { return a.cfg.Mode }

// Configure makes a listener's base ask for client certificates and verify
// them against the authorities in force at each handshake.
func (a *Authority) Configure(base *tls.Config) {
	auth := tls.VerifyClientCertIfGiven
	if a.cfg.Mode == config.ClientAuthRequire {
		auth = tls.RequireAndVerifyClientCert
	}
	base.ClientAuth = auth
	base.ClientCAs = a.cur.Load().pool
	// The copy is made of base as it is now: without GetConfigForClient.
	each := base.Clone()
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		c := each.Clone()
		c.ClientCAs = a.cur.Load().pool
		return c, nil
	}
}

// Run reads the files again every interval until ctx ends.
func (a *Authority) Run(ctx context.Context, interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			_, _ = a.Reload(ctx) // Logged and counted there.
		}
	}
}

// Reload reads the files now and reports whether their content changed and
// is in force. Files that cannot be used leave the ones before in force.
func (a *Authority) Reload(ctx context.Context) (bool, error) {
	was := a.cur.Load()
	b, err := load(a.cfg, was)
	if err != nil {
		// The files may have been replaced between the reads.
		b, err = load(a.cfg, was)
	}
	switch {
	case err != nil:
		a.mu.Lock()
		repeat := a.lastErr == err.Error()
		a.lastErr = err.Error()
		a.mu.Unlock()
		if !repeat {
			a.log.LogAttrs(ctx, slog.LevelError, "tls: the changed client certificate authorities or revocation lists cannot be used; keeping the previous ones",
				slog.String("error", err.Error()))
		}
		if a.obs != nil {
			a.obs.ObserveClientCAReload(ReloadError)
		}
		return false, err
	case b == was:
		a.mu.Lock()
		a.lastErr = ""
		a.mu.Unlock()
		return false, nil
	}
	a.cur.Store(b)
	a.mu.Lock()
	a.lastErr = ""
	a.lru.Init()
	clear(a.byKey)
	a.mu.Unlock()
	a.log.LogAttrs(ctx, slog.LevelInfo, "tls: client certificate authorities loaded", b.attrs(a.cfg)...)
	if a.obs != nil {
		a.obs.ObserveClientCAReload(ReloadOK)
	}
	return true, nil
}

// load reads the files of c, and returns was when they are what it holds.
// The errors name the files.
func load(c config.ClientAuth, was *bundle) (*bundle, error) {
	caPEM, err := readFile(c.CAFile)
	if err != nil {
		return nil, fmt.Errorf("ca_file: %w", err)
	}
	b := &bundle{checked: c.CRLFile != ""}
	b.sum[0] = sha256.Sum256(caPEM)
	var crlPEM []byte
	if b.checked {
		if crlPEM, err = readFile(c.CRLFile); err != nil {
			return nil, fmt.Errorf("crl_file: %w", err)
		}
		b.sum[1] = sha256.Sum256(crlPEM)
	}
	if was != nil && was.sum == b.sum && was.checked == b.checked {
		return was, nil
	}
	cas, err := parseCertificates(caPEM)
	if err != nil {
		return nil, fmt.Errorf("ca_file %s: %w", c.CAFile, err)
	}
	b.pool, b.cas = x509.NewCertPool(), len(cas)
	for _, ca := range cas {
		b.pool.AddCert(ca)
	}
	if b.checked {
		if b.crls, err = parseCRLs(crlPEM); err != nil {
			return nil, fmt.Errorf("crl_file %s: %w", c.CRLFile, err)
		}
	}
	return b, nil
}

func readFile(path string) ([]byte, error) {
	// Not blocking, so that a named pipe cannot hold up the reload.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // A path the operator configured.
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	switch {
	case err != nil:
		return nil, err
	case len(data) > maxFile:
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxFile)
	}
	return data, nil
}

// blocks returns the DER of every PEM block of kind in data. A file that is
// being written can end in a block without an end, which the parser passes
// over; it is refused.
func blocks(data []byte, kind string) ([][]byte, error) {
	if bytes.Count(data, []byte("-----BEGIN ")) != bytes.Count(data, []byte("-----END ")) {
		return nil, errors.New("a PEM block is cut short")
	}
	var out [][]byte
	for {
		var blk *pem.Block
		blk, data = pem.Decode(data)
		if blk == nil {
			break
		}
		if blk.Type != kind {
			return nil, fmt.Errorf("has a %q PEM block; only %q blocks belong here", blk.Type, kind)
		}
		out = append(out, blk.Bytes)
	}
	if len(bytes.TrimSpace(data)) != 0 && len(out) == 0 {
		return nil, errors.New("holds no PEM block")
	}
	return out, nil
}

func parseCertificates(data []byte) ([]*x509.Certificate, error) {
	ders, err := blocks(data, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	if len(ders) == 0 {
		return nil, errors.New("holds no certificate")
	}
	out := make([]*x509.Certificate, 0, len(ders))
	for i, der := range ders {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %w", i+1, err)
		}
		if !c.IsCA || !c.BasicConstraintsValid {
			return nil, fmt.Errorf("certificate %d (%s) is not a certificate authority's: every holder of its key could sign certificates that are accepted",
				i+1, printable(c.Subject.String()))
		}
		out = append(out, c)
	}
	return out, nil
}

// Extensions of a revocation list that change which certificates it speaks
// for. A list with one of them, or with any other critical extension, is
// refused: read as a plain list it would clear certificates it does not
// cover.
var (
	oidDeltaCRL          = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistPoint  = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidCertificateIssuer = asn1.ObjectIdentifier{2, 5, 29, 29}
)

func parseCRLs(data []byte) (map[string][]*x509.RevocationList, error) {
	ders, err := blocks(data, "X509 CRL")
	if err != nil {
		return nil, err
	}
	out := map[string][]*x509.RevocationList{}
	for i, der := range ders {
		l, err := x509.ParseRevocationList(der)
		if err != nil {
			return nil, fmt.Errorf("list %d: %w", i+1, err)
		}
		issuer := printable(l.Issuer.String())
		for _, e := range l.Extensions {
			switch {
			case e.Id.Equal(oidDeltaCRL), e.Id.Equal(oidIssuingDistPoint):
				return nil, fmt.Errorf("list %d (%s) is a delta, partitioned or indirect list; only complete lists are supported", i+1, issuer)
			case e.Critical:
				return nil, fmt.Errorf("list %d (%s) has the critical extension %s, which is not supported", i+1, issuer, e.Id)
			}
		}
		for _, r := range l.RevokedCertificateEntries {
			for _, e := range r.Extensions {
				if e.Critical || e.Id.Equal(oidCertificateIssuer) {
					return nil, fmt.Errorf("list %d (%s) has an entry with the extension %s, which is not supported", i+1, issuer, e.Id)
				}
			}
		}
		if l.NextUpdate.IsZero() {
			return nil, fmt.Errorf("list %d (%s) has no next update", i+1, issuer)
		}
		out[string(l.RawIssuer)] = append(out[string(l.RawIssuer)], l)
	}
	return out, nil
}

// Verify returns the client certificate of r's connection, verified against
// the authorities and revocation lists in force now. ErrNoCertificate
// without one; any other error wraps ErrRefused and says why, without
// quoting more of the certificate than its printable subject.
func (a *Authority) Verify(r *http.Request) (*Certificate, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, ErrNoCertificate
	}
	return a.VerifyChain(r.TLS.PeerCertificates)
}

// VerifyChain is Verify for the certificates a client presented, its own
// first.
func (a *Authority) VerifyChain(presented []*x509.Certificate) (*Certificate, error) {
	if len(presented) == 0 {
		return nil, ErrNoCertificate
	}
	leaf, b, now := presented[0], a.cur.Load(), a.now()
	key := cacheKey{leaf: sha256.Sum256(leaf.Raw), b: b}
	if c := a.cached(key, now); c != nil {
		return c, nil
	}
	c, until, err := b.verify(presented, now)
	if err != nil {
		return nil, err
	}
	c.SHA256 = hex.EncodeToString(key.leaf[:])
	a.store(key, c, min(until.UnixNano(), now.Add(CacheTTL).UnixNano()))
	return c, nil
}

// verify checks presented against b at now. until is when the answer stops
// holding: the first certificate of an accepted chain to expire, or the
// first list to pass its next update.
func (b *bundle) verify(presented []*x509.Certificate, now time.Time) (_ *Certificate, until time.Time, _ error) {
	leaf := presented[0]
	if leaf.IsCA {
		return nil, time.Time{}, fmt.Errorf("%w: it is a certificate authority's own certificate", ErrRefused)
	}
	inter := x509.NewCertPool()
	for _, c := range presented[1:] {
		inter.AddCert(c)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: b.pool, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	var ok [][]*x509.Certificate
	var why error
	for _, chain := range chains {
		end, err := b.unrevoked(chain, now)
		if err != nil {
			why = err
			continue
		}
		for _, c := range chain {
			if end.IsZero() || c.NotAfter.Before(end) {
				end = c.NotAfter
			}
		}
		if until.IsZero() || end.Before(until) {
			until = end
		}
		ok = append(ok, chain)
	}
	if len(ok) == 0 {
		return nil, time.Time{}, fmt.Errorf("%w: %w", ErrRefused, why)
	}
	return &Certificate{Leaf: leaf, Chains: ok}, until, nil
}

// unrevoked checks every certificate of chain below its last, the authority
// of ca_file, against the lists of its issuer. end is the earliest next
// update of the lists it relied on, zero without crl_file.
func (b *bundle) unrevoked(chain []*x509.Certificate, now time.Time) (end time.Time, _ error) {
	if !b.checked {
		return time.Time{}, nil
	}
	for i := 0; i+1 < len(chain); i++ {
		c, issuer := chain[i], chain[i+1]
		var current *x509.RevocationList
		stale := false
		for _, l := range b.crls[string(c.RawIssuer)] {
			if l.CheckSignatureFrom(issuer) != nil {
				continue // Of another authority with the same name.
			}
			if now.Before(l.ThisUpdate) || !now.Before(l.NextUpdate) {
				stale = true
				continue
			}
			// Every current list counts, not only the newest: a certificate
			// on any of them is revoked.
			for _, e := range l.RevokedCertificateEntries {
				if e.SerialNumber != nil && e.SerialNumber.Cmp(c.SerialNumber) == 0 {
					return time.Time{}, fmt.Errorf("the certificate with serial %x of %q is revoked", c.SerialNumber, printable(c.Issuer.String()))
				}
			}
			if current == nil || l.NextUpdate.Before(current.NextUpdate) {
				current = l
			}
		}
		switch {
		case current != nil:
			if end.IsZero() || current.NextUpdate.Before(end) {
				end = current.NextUpdate
			}
		case stale:
			return time.Time{}, fmt.Errorf("the revocation list of %q in crl_file is past its next update, or not valid yet", printable(c.Issuer.String()))
		default:
			return time.Time{}, fmt.Errorf("crl_file has no revocation list signed by %q", printable(c.Issuer.String()))
		}
	}
	return end, nil
}

func (a *Authority) cached(key cacheKey, now time.Time) *Certificate {
	a.mu.Lock()
	defer a.mu.Unlock()
	el, ok := a.byKey[key]
	if !ok {
		return nil
	}
	c := el.Value.(*cached) //nolint:forcetypeassert // Only *cached is stored.
	if !now.Before(c.until) {
		a.lru.Remove(el)
		delete(a.byKey, key)
		return nil
	}
	a.lru.MoveToFront(el)
	return c.cert
}

func (a *Authority) store(key cacheKey, c *Certificate, untilNano int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if key.b != a.cur.Load() {
		return // The files changed meanwhile.
	}
	if el, ok := a.byKey[key]; ok {
		a.lru.Remove(el)
	}
	a.byKey[key] = a.lru.PushFront(&cached{key: key, cert: c, until: time.Unix(0, untilNano)})
	for a.lru.Len() > cacheSize {
		old := a.lru.Back()
		a.lru.Remove(old)
		delete(a.byKey, old.Value.(*cached).key) //nolint:forcetypeassert // Only *cached is stored.
	}
}

// Fingerprint is the SHA-256 of c in lower-case hex.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}
