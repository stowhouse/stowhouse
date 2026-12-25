package clientcert

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"slices"

	"github.com/stowhouse/stowhouse/internal/config"
)

// Matcher is a compiled config.CertificateMatch. The zero Matcher matches
// every verified certificate.
type Matcher struct {
	spki     [][sha256.Size]byte
	subjects []string
	m        config.CertificateMatch
}

// NewMatcher compiles m, which was validated. A digest that does not parse
// matches nothing, rather than lifting the limit.
func NewMatcher(m config.CertificateMatch) Matcher {
	out := Matcher{subjects: m.IssuerSubject, m: m}
	for _, s := range m.IssuerSPKISHA256 {
		var d [sha256.Size]byte
		if b, err := hex.DecodeString(s); err == nil && len(b) == len(d) {
			copy(d[:], b)
		}
		out.spki = append(out.spki, d)
	}
	return out
}

// Names returns the names of kind (config.CertName*) that c carries: its
// alternative names of that kind, or its one common name.
func (c *Certificate) Names(kind string) []string {
	switch kind {
	case config.CertNameURI:
		out := make([]string, 0, len(c.Leaf.URIs))
		for _, u := range c.Leaf.URIs {
			out = append(out, u.String())
		}
		return out
	case config.CertNameDNS:
		return c.Leaf.DNSNames
	case config.CertNameEmail:
		return c.Leaf.EmailAddresses
	case config.CertNameCommonName:
		if cn := c.Leaf.Subject.CommonName; cn != "" {
			return []string{cn}
		}
	}
	return nil
}

// Match reports whether c is one m is for.
func (m Matcher) Match(c *Certificate) bool {
	if len(m.subjects) > 0 && !slices.Contains(m.subjects, c.Leaf.Issuer.String()) {
		return false
	}
	if len(m.spki) > 0 && !slices.ContainsFunc(c.Chains, func(chain []*x509.Certificate) bool { return m.pinned(chain) }) {
		return false
	}
	for _, kind := range []string{config.CertNameURI, config.CertNameDNS, config.CertNameEmail, config.CertNameCommonName} {
		if pats := m.m.Patterns(kind); pats != nil && m.Name(c, kind) == "" {
			return false
		}
	}
	return true
}

// pinned reports whether a certificate of chain above its first has one of
// the listed public keys.
func (m Matcher) pinned(chain []*x509.Certificate) bool {
	for _, ca := range chain[min(1, len(chain)):] {
		if slices.Contains(m.spki, sha256.Sum256(ca.RawSubjectPublicKeyInfo)) {
			return true
		}
	}
	return false
}

// Name returns the first name of kind that c carries and that matches one of
// m's patterns for the kind, or "". Without patterns for the kind it is the
// first such name.
func (m Matcher) Name(c *Certificate, kind string) string {
	pats := m.m.Patterns(kind)
	for _, name := range c.Names(kind) {
		if name == "" {
			continue
		}
		if pats == nil || slices.ContainsFunc(pats, func(p string) bool { return config.MatchClaimPattern(p, name) }) {
			return name
		}
	}
	return ""
}
