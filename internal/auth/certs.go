package auth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/clientcert"
	"github.com/stowhouse/stowhouse/internal/config"
)

// TLS client certificates (auth.client_certificates, ADR 0142).
//
// A request without credentials in its Authorization header, on a
// connection whose client presented a certificate, is the certificate's:
// the first rule that matches it decides, and the request proceeds as
// "cert:<rule>:<name>" with the rule's grants, where a token's would be. A
// request with a token is the token's, whatever the connection has.
//
// Invariants:
//   - The certificate is verified at each request (clientcert.Authority),
//     not taken from the handshake: the authorities, the revocation lists
//     and the time may have changed since.
//   - A verified certificate that matches no rule is authenticated with no
//     grants, so it is refused 403 and named in the log, not 401: it is a
//     real client that is not allowed. It charges no failure budget, since
//     only an authority of ca_file can make one.
//   - A rule's allowed_cidrs is checked here, as authenticated does for a
//     token (ranges.go).
//   - Nothing is read from a header: behind a proxy that ends TLS there is
//     no certificate.

// CertificatePrincipalPrefix starts the principal of a client certificate.
const CertificatePrincipalPrefix = config.CertificatePrincipalPrefix

// Results of a request that presented a client certificate, the result
// label of CertificateObserver.
const (
	CertificateAccepted  = "accepted"  // a rule matched
	CertificateUnmatched = "unmatched" // verified, and no rule matched
	CertificateRefused   = "refused"   // not verified now: revoked, expired, of an authority no longer trusted
	CertificateAddress   = "address"   // a rule matched, from outside its allowed_cidrs
)

// CertificateObserver is an Observer that also counts requests that
// presented a client certificate and no token.
type CertificateObserver interface {
	ObserveClientCertificate(result string)
}

// CertificateUse is a client certificate that authenticated requests, or was
// refused, for Options.OnCertificate.
type CertificateUse struct {
	// Principal is "cert:<rule>:<name>", or "cert::<sha256>" for a
	// certificate no rule matches or that did not verify.
	Principal string
	// Rule is the rule that matched, "" for none.
	Rule string
	// Result is one of the Certificate* constants.
	Result string
	// Certificate describes it (clientcert.Certificate.Describe); empty for
	// one that did not verify, whose Reason says why.
	Certificate string
	Reason      string
	Repo        string
	ClientIP    string
	Attrs       []slog.Attr
}

const (
	// certNoteInterval is the least time between two reports of one
	// certificate with one result.
	certNoteInterval = clientcert.CacheTTL
	maxCertNotes     = 4096
)

type certNote struct {
	sha256, result string
}

// certRules are the compiled rules of auth.client_certificates. Immutable
// but for notes.
type certRules struct {
	authority *clientcert.Authority
	rules     []*certRule
	notes     *tokenBuckets[certNote]
	on        func(ctx context.Context, use CertificateUse)
}

type certRule struct {
	name, kind string
	match      clientcert.Matcher
	rights     rights
	paths      []string
	from       sources
}

func newCertRules(o Options, now func() time.Time) (*certRules, error) {
	rules := o.Config.Auth.ClientCertificates
	if len(rules) == 0 {
		return nil, nil
	}
	if o.ClientCertificates == nil {
		return nil, errors.New("auth: Options.ClientCertificates is required with auth.client_certificates")
	}
	c := &certRules{authority: o.ClientCertificates, on: o.OnCertificate,
		notes: newTokenBuckets[certNote](1, certNoteInterval, maxCertNotes, now)}
	for _, r := range rules {
		c.rules = append(c.rules, &certRule{name: r.Name, kind: r.PrincipalKind(), match: clientcert.NewMatcher(r.Match),
			rights: newRights([]grant{{repositories: r.Repositories, scopes: r.Scopes}}), paths: r.Paths, from: newSources(r.AllowedCIDRs)})
	}
	return c, nil
}

// resolve returns the entry cert authenticates and the rule that gave it,
// nil for a certificate no rule matches, which holds nothing.
func (c *certRules) resolve(cert *clientcert.Certificate) (*entry, *certRule) {
	for _, r := range c.rules {
		if !r.match.Match(cert) {
			continue
		}
		name := r.match.Name(cert, r.kind)
		if !validSubject(name) {
			// Matched, and nothing to call it by that a log line can show.
			continue
		}
		e := newRightsEntry(CertificatePrincipalPrefix+r.name+":"+name, r.rights, r.paths)
		e.from, e.cert = r.from, true
		return e, r
	}
	e := newRightsEntry(unmatchedCertificate(cert.SHA256), rights{}, nil)
	e.cert = true
	return e, nil
}

// unmatchedCertificate is the principal of a certificate without a rule. A
// rule's name is never empty, so it is no rule's principal.
func unmatchedCertificate(sha256 string) string { return CertificatePrincipalPrefix + ":" + sha256 }

// certified is authenticated for a request without credentials in its
// headers: the entry of the certificate its connection presented, or nil and
// the reason, which is ReasonMissing without one.
func (a *Authenticator) certified(r *http.Request, repo string) (_ *entry, reason string, wait time.Duration) {
	c := a.certs
	if c == nil {
		return nil, ReasonMissing, 0
	}
	cert, err := c.authority.Verify(r)
	if errors.Is(err, clientcert.ErrNoCertificate) {
		return nil, ReasonMissing, 0
	}
	ip := audit.ClientIP(r, a.trusted)
	if blocked, wait := a.limit.Blocked(ip); blocked {
		return nil, ReasonRateLimited, wait
	}
	if err != nil {
		// The handshake took it, and it does not hold now.
		sum := clientcert.Fingerprint(r.TLS.PeerCertificates[0])
		a.noteCertificate(r, CertificateUse{Principal: unmatchedCertificate(sum), Result: CertificateRefused, Reason: err.Error(),
			Repo: repo, ClientIP: ip, Attrs: []slog.Attr{slog.String("cert_sha256", sum)}}, sum)
		a.failed(r, repo, ip, ReasonInvalid)
		return nil, ReasonInvalid, 0
	}
	e, rule := c.resolve(cert)
	use := CertificateUse{Principal: e.name, Result: CertificateAccepted, Certificate: cert.Describe(), Repo: repo, ClientIP: ip, Attrs: cert.Attrs()}
	switch {
	case rule == nil:
		use.Result, use.Reason = CertificateUnmatched, "no rule of auth.client_certificates matches it; it is granted nothing"
	case !e.from.allow(ip):
		use.Rule, use.Result, use.Reason = rule.name, CertificateAddress, "the client's address is not in the rule's allowed_cidrs"
		a.noteCertificate(r, use, cert.SHA256)
		a.noteAddress(r, repo, ip, e)
		a.failed(r, repo, ip, ReasonAddress)
		return nil, ReasonAddress, 0
	default:
		use.Rule = rule.name
	}
	a.noteCertificate(r, use, cert.SHA256)
	return e, "", 0
}

// failed charges the failure budget of the client at ip and logs the
// refusal, as authenticated does for a token.
func (a *Authenticator) failed(r *http.Request, repo, ip, reason string) {
	if a.limit.Fail(ip) {
		a.log.LogAttrs(r.Context(), slog.LevelWarn, "auth: client rate-limited after repeated failures",
			slog.String("client_ip", ip), slog.String("repo", repo))
	}
	a.log.LogAttrs(r.Context(), slog.LevelInfo, "auth: refused",
		slog.String("repo", repo), slog.String("client_ip", ip), slog.String("reason", reason))
}

// noteCertificate counts use, and tells the log and OnCertificate of it at
// most once per certNoteInterval for a certificate and result: the audit log
// then names the certificate behind a principal without a row per request.
func (a *Authenticator) noteCertificate(r *http.Request, use CertificateUse, sha256 string) {
	if o, ok := a.obs.(CertificateObserver); ok {
		o.ObserveClientCertificate(use.Result)
	}
	if ok, _ := a.certs.notes.take(certNote{sha256, use.Result}); !ok {
		return
	}
	level, msg := slog.LevelInfo, "auth: client certificate accepted"
	if use.Result != CertificateAccepted {
		level, msg = slog.LevelWarn, "auth: client certificate "+use.Result
	}
	attrs := append([]slog.Attr{slog.String("principal", use.Principal), slog.String("rule", use.Rule), slog.String("repo", use.Repo),
		slog.String("client_ip", use.ClientIP), slog.String("reason", use.Reason)}, use.Attrs...)
	a.log.LogAttrs(r.Context(), level, msg, attrs...)
	if a.certs.on != nil {
		a.certs.on(r.Context(), use)
	}
}
