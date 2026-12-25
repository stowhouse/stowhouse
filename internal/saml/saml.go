// Package saml is the SAML 2.0 service provider behind web UI sign-in (ADR
// 0138): the Web Browser SSO profile with the request in the HTTP-Redirect
// binding and the response in the HTTP-POST binding, the identity provider's
// metadata, and this service provider's own.
//
// XML signatures are verified by github.com/russellhaering/goxmldsig, the one
// part that is not written here (ADR 0138 says why). Everything around it is
// (response.go): which element must be signed, what a signature may look
// like, and every check of the profile. Nothing of an answer is used that was
// not inside a verified signature: the library returns the canonical bytes it
// hashed, parsed again, and the assertion is read from those alone.
//
// Invariants: a Provider is safe for concurrent use; the identity provider's
// metadata is cached for MetadataTTL and replaced whole; no error or log line
// carries an assertion or the request signing key.
package saml

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

// Namespaces and identifiers of SAML 2.0 and XML Signature.
const (
	nsProtocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsMetadata  = "urn:oasis:names:tc:SAML:2.0:metadata"
	nsDSig      = "http://www.w3.org/2000/09/xmldsig#"
	nsExcC14N   = "http://www.w3.org/2001/10/xml-exc-c14n#"

	bindingRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	bindingPOST     = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	statusSuccess   = "urn:oasis:names:tc:SAML:2.0:status:Success"
	methodBearer    = "urn:oasis:names:tc:SAML:2.0:cm:bearer" //nolint:gosec // The name of a confirmation method.
	formatEntity    = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"
	// FormatTransient is the NameID format of an identifier that is new at
	// every sign-in, so it cannot be who a person is.
	FormatTransient = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"

	sigRSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
)

const (
	// MetadataTTL is how long metadata fetched from a URL is used before it
	// is fetched again.
	MetadataTTL = time.Hour
	// metadataRetry is how long a failed refresh keeps the previous metadata
	// before trying again.
	metadataRetry = time.Minute
	// requestTimeout bounds one metadata request.
	requestTimeout = 15 * time.Second
	// MaxMetadata bounds a metadata document, in bytes. A federation's
	// aggregate of thousands of providers is larger: give the one entity's.
	MaxMetadata = 1 << 20
	// MaxResponse bounds a decoded response, in bytes. An assertion with a
	// thousand groups is about a tenth of it.
	MaxResponse = 512 << 10
	// MaxEncodedResponse bounds the SAMLResponse form field: MaxResponse in
	// base64, with room for line breaks.
	MaxEncodedResponse = MaxResponse/3*4 + MaxResponse/32 + 16
	// MinRSABits is the smallest RSA key a signature is accepted from, and
	// the smallest that signs requests.
	MinRSABits = 2048
	// maxCertificates bounds the signing certificates taken from metadata.
	maxCertificates = 10
	// DefaultSkew is the clock skew allowed where Options.Skew is zero.
	DefaultSkew = time.Minute
)

var (
	// ErrResponse is wrapped by every error for a response that is refused:
	// malformed, unsigned, signed by another key, for another service
	// provider, expired, or an answer to another request.
	ErrResponse = errors.New("saml: response rejected")
	// ErrStatus is wrapped, with ErrResponse, when the identity provider
	// answered that it did not sign the person in.
	ErrStatus = errors.New("saml: the identity provider refused")
	// ErrProvider is wrapped by errors about the identity provider's
	// metadata: it cannot be fetched or does not describe the provider.
	ErrProvider = errors.New("saml: identity provider")
)

// Options configure a Provider.
type Options struct {
	// EntityID names this service provider: the Issuer of its requests and
	// the audience an assertion must be for. Required.
	EntityID string
	// ACSURL is the assertion consumer service: where the identity provider
	// posts its answer, and what an assertion's Recipient must be. Required.
	ACSURL string
	// IDPEntityID is the identity provider's entity ID: the entity looked
	// for in the metadata and the Issuer an assertion must have. Required.
	IDPEntityID string
	// Metadata is the identity provider's metadata document, read from a
	// file. MetadataURL is where to fetch it: https, or http for a loopback
	// host. At least one is required. With both, Metadata is used until the
	// first fetch succeeds.
	Metadata    []byte
	MetadataURL string
	// SigningKey signs requests (RSA with SHA-256, in the query string as
	// the HTTP-Redirect binding has it). Nil sends them unsigned.
	SigningKey *rsa.PrivateKey
	// Skew is the clock skew allowed in every time check. Zero means
	// DefaultSkew.
	Skew time.Duration
	// HTTPClient fetches MetadataURL. Nil means a client of its own.
	// Redirects are never followed, whatever the client says.
	HTTPClient *http.Client
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// Logger receives metadata refresh failures. Nil discards.
	Logger *slog.Logger
}

// Provider is a SAML service provider for one identity provider. Build it
// with New.
type Provider struct {
	entityID, acs, idpEntityID, metadataURL string
	key                                     *rsa.PrivateKey
	cert                                    []byte // DER, of key; nil without one
	skew                                    time.Duration
	hc                                      *http.Client
	now                                     func() time.Time
	log                                     *slog.Logger

	mu        sync.Mutex // guards idp and nextFetch, and serialises fetches
	idp       *idpMetadata
	nextFetch time.Time
}

// New checks o and returns a Provider. It reads o.Metadata, which must be
// good, but does not contact the identity provider: MetadataURL is fetched at
// the first sign-in, so an outage there never keeps a node from starting.
func New(o Options) (*Provider, error) {
	switch {
	case o.EntityID == "":
		return nil, errors.New("saml: the service provider's entity ID is required")
	case !secureURL(o.ACSURL):
		return nil, fmt.Errorf("saml: assertion consumer service URL %q must be an https URL (http only for a loopback host)", o.ACSURL)
	case o.IDPEntityID == "":
		return nil, errors.New("saml: the identity provider's entity ID is required")
	case len(o.Metadata) == 0 && o.MetadataURL == "":
		return nil, errors.New("saml: the identity provider's metadata is required, from a file or a URL")
	case o.MetadataURL != "" && !secureURL(o.MetadataURL):
		return nil, fmt.Errorf("saml: metadata URL %q must be an https URL (http only for a loopback host)", o.MetadataURL)
	case o.Skew < 0:
		return nil, errors.New("saml: clock skew must not be negative")
	}
	p := &Provider{entityID: o.EntityID, acs: o.ACSURL, idpEntityID: o.IDPEntityID, metadataURL: o.MetadataURL,
		key: o.SigningKey, skew: o.Skew, now: o.Now, log: o.Logger}
	if p.skew == 0 {
		p.skew = DefaultSkew
	}
	if p.now == nil {
		p.now = time.Now
	}
	if p.log == nil {
		p.log = slog.New(slog.DiscardHandler)
	}
	hc := &http.Client{}
	if o.HTTPClient != nil {
		cp := *o.HTTPClient
		hc = &cp
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	p.hc = hc
	if p.key != nil {
		if p.key.N.BitLen() < MinRSABits {
			return nil, fmt.Errorf("saml: the request signing key has %d bits; at least %d are required", p.key.N.BitLen(), MinRSABits)
		}
		cert, err := selfSigned(p.key)
		if err != nil {
			return nil, err
		}
		p.cert = cert
	}
	if len(o.Metadata) > 0 {
		m, err := parseMetadata(o.Metadata, o.IDPEntityID, p.now())
		if err != nil {
			return nil, err
		}
		p.idp = m
		// With a URL the file only bridges the time to the first fetch.
		p.nextFetch = p.now()
	}
	return p, nil
}

// secureURL reports whether s is an absolute https URL, or an http URL on a
// loopback host (tests), with no user info or fragment.
func secureURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && config.IsLoopbackHost(u.Hostname())
}

// ParseSigningKey reads the PEM of an RSA private key, PKCS #8 or PKCS #1,
// that signs requests. The error does not quote the input.
func ParseSigningKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, rest := pem.Decode(bytes.TrimSpace(pemBytes))
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("is not one PEM block")
	}
	var key *rsa.PrivateKey
	switch block.Type {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("is not a PKCS #8 private key")
		}
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("is not an RSA key; requests are signed with RSA and SHA-256")
		}
		key = rk
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("is not a PKCS #1 RSA private key")
		}
		key = k
	default:
		return nil, errors.New("is not a PEM private key (PRIVATE KEY or RSA PRIVATE KEY)")
	}
	if key.N.BitLen() < MinRSABits {
		return nil, fmt.Errorf("has %d bits; at least %d are required", key.N.BitLen(), MinRSABits)
	}
	if err := key.Validate(); err != nil {
		return nil, errors.New("is not a valid RSA key")
	}
	return key, nil
}

// selfSigned returns a certificate of key for the service provider's
// metadata. Identity providers take a key as a certificate and look at
// nothing of it but the key, so its fields are fixed: every replica, and
// every start, publishes the same one.
func selfSigned(key *rsa.PrivateKey) ([]byte, error) {
	sum := sha256.Sum256(key.N.Bytes())
	tmpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(sum[:8]),
		Subject:      pkix.Name{CommonName: "stowhouse SAML request signing"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2126, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("saml: certificate of the request signing key: %w", err)
	}
	return der, nil
}

// NewID returns a new identifier for a request: 128 random bits as an XML
// ID, which may not start with a digit.
func NewID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("saml: random: %w", err)
	}
	return "_" + hex.EncodeToString(b), nil
}

// AuthnRequestURL returns the address to send the browser to, which carries
// an authentication request with the identifier id (NewID) and relayState in
// the HTTP-Redirect binding, signed if there is a key. The answer's
// InResponseTo must be id.
func (p *Provider) AuthnRequestURL(ctx context.Context, id, relayState string) (string, error) {
	m, err := p.metadata(ctx)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(`<samlp:AuthnRequest xmlns:samlp="` + nsProtocol + `" xmlns:saml="` + nsAssertion + `" ID="`)
	escape(&b, id)
	b.WriteString(`" Version="2.0" IssueInstant="` + p.now().UTC().Format("2006-01-02T15:04:05Z") + `" Destination="`)
	escape(&b, m.sso)
	b.WriteString(`" ProtocolBinding="` + bindingPOST + `" AssertionConsumerServiceURL="`)
	escape(&b, p.acs)
	b.WriteString(`"><saml:Issuer>`)
	escape(&b, p.entityID)
	b.WriteString(`</saml:Issuer></samlp:AuthnRequest>`)

	var deflated bytes.Buffer
	w, err := flate.NewWriter(&deflated, flate.BestCompression)
	if err != nil {
		return "", fmt.Errorf("saml: request: %w", err)
	}
	if _, err := w.Write([]byte(b.String())); err != nil {
		return "", fmt.Errorf("saml: request: %w", err)
	}
	if err := w.Close(); err != nil {
		return "", fmt.Errorf("saml: request: %w", err)
	}
	// The signature is over these octets as they are sent, in this order
	// (Bindings 3.4.4.1), so the query is not built with url.Values.
	q := "SAMLRequest=" + url.QueryEscape(base64.StdEncoding.EncodeToString(deflated.Bytes()))
	if relayState != "" {
		q += "&RelayState=" + url.QueryEscape(relayState)
	}
	if p.key != nil {
		q += "&SigAlg=" + url.QueryEscape(sigRSASHA256)
		sum := sha256.Sum256([]byte(q))
		sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
		if err != nil {
			return "", fmt.Errorf("saml: sign request: %w", err)
		}
		q += "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig))
	}
	sep := "?"
	if strings.Contains(m.sso, "?") {
		sep = "&"
	}
	return m.sso + sep + q, nil
}

func escape(b *strings.Builder, s string) {
	// EscapeText fails only when the writer does.
	_ = xml.EscapeText(b, []byte(s))
}

// Metadata returns this service provider's metadata document: its entity ID,
// the assertion consumer service, that assertions must be signed, and the
// certificate of the request signing key if there is one.
func (p *Provider) Metadata() []byte {
	var b strings.Builder
	b.WriteString(xml.Header + `<md:EntityDescriptor xmlns:md="` + nsMetadata + `" entityID="`)
	escape(&b, p.entityID)
	fmt.Fprintf(&b, `"><md:SPSSODescriptor AuthnRequestsSigned="%t" WantAssertionsSigned="true" protocolSupportEnumeration="%s">`, p.key != nil, nsProtocol)
	if p.cert != nil {
		b.WriteString(`<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="` + nsDSig + `"><ds:X509Data><ds:X509Certificate>` +
			base64.StdEncoding.EncodeToString(p.cert) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`)
	}
	b.WriteString(`<md:AssertionConsumerService Binding="` + bindingPOST + `" Location="`)
	escape(&b, p.acs)
	b.WriteString(`" index="0" isDefault="true"/></md:SPSSODescriptor></md:EntityDescriptor>` + "\n")
	return []byte(b.String())
}

// EntityID returns this service provider's entity ID.
func (p *Provider) EntityID() string { return p.entityID }

// ACSURL returns the assertion consumer service URL.
func (p *Provider) ACSURL() string { return p.acs }
