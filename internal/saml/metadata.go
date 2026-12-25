package saml

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/beevik/etree"
)

// idpMetadata is what the service provider takes from the identity
// provider's metadata.
type idpMetadata struct {
	// sso is the single sign-on service in the HTTP-Redirect binding.
	sso string
	// certs are the certificates a signature may be made with. A
	// certificate is a way to name a key here: nothing is chained to it.
	certs []*x509.Certificate
}

// metadata returns the identity provider's metadata. From a URL it is
// fetched when it is not at hand or older than MetadataTTL. When a refresh
// fails and there is metadata already, from before or from the file, that is
// returned (and the failure logged), and the refresh is retried a minute
// later.
func (p *Provider) metadata(ctx context.Context) (*idpMetadata, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.metadataURL == "" {
		return p.idp, nil
	}
	now := p.now()
	if p.idp != nil && now.Before(p.nextFetch) {
		return p.idp, nil
	}
	m, err := p.fetchMetadata(ctx)
	if err != nil {
		if p.idp != nil {
			p.log.LogAttrs(ctx, slog.LevelWarn, "saml: metadata refresh failed; using the previous metadata",
				slog.String("idp", p.idpEntityID), slog.String("error", err.Error()))
			p.nextFetch = now.Add(metadataRetry)
			return p.idp, nil
		}
		return nil, err
	}
	p.idp, p.nextFetch = m, now.Add(MetadataTTL)
	return m, nil
}

// fetchMetadata reads and checks the metadata at the URL.
func (p *Provider) fetchMetadata(ctx context.Context) (*idpMetadata, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.metadataURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: metadata: %w", ErrProvider, err)
	}
	req.Header.Set("Accept", "application/samlmetadata+xml, application/xml, text/xml")
	resp, err := p.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: metadata %s: %w", ErrProvider, p.metadataURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: metadata %s: status %d", ErrProvider, p.metadataURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxMetadata+1))
	if err != nil {
		return nil, fmt.Errorf("%w: metadata %s: %w", ErrProvider, p.metadataURL, err)
	}
	m, err := parseMetadata(body, p.idpEntityID, p.now())
	if err != nil {
		return nil, fmt.Errorf("%w (from %s)", err, p.metadataURL)
	}
	return m, nil
}

// parseMetadata reads the identity provider entityID out of a metadata
// document: an EntityDescriptor, or an EntitiesDescriptor that has it. The
// document's own signature, if it has one, is not looked at: a file is the
// operator's, and a URL is https. The error wraps ErrProvider.
func parseMetadata(data []byte, entityID string, now time.Time) (*idpMetadata, error) {
	fail := func(format string, args ...any) (*idpMetadata, error) {
		return nil, fmt.Errorf("%w: metadata: %s", ErrProvider, fmt.Sprintf(format, args...))
	}
	if len(data) > MaxMetadata {
		return fail("it is larger than %d bytes; give the metadata of the one identity provider, not of a federation", MaxMetadata)
	}
	root, err := parse(data, true, maxMetadataElements)
	if err != nil {
		return fail("%v", err)
	}
	var entity *etree.Element
	_ = walk(root, func(el *etree.Element) error {
		if id, _ := attr(el, "entityID"); is(el, nsMetadata, "EntityDescriptor") && id == entityID && entity == nil {
			entity = el
		}
		return nil
	})
	if entity == nil {
		return fail("it does not describe the entity %q", entityID)
	}
	for el := entity; el != nil; el = el.Parent() {
		until, ok := attr(el, "validUntil")
		if !ok {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, until)
		if err != nil {
			return fail("validUntil %q is not a time", printable(until))
		}
		if !now.Before(t) {
			return fail("it was valid until %s", t.UTC().Format(time.RFC3339))
		}
	}
	var idp *etree.Element
	for _, d := range children(entity, nsMetadata, "IDPSSODescriptor") {
		if protocols, _ := attr(d, "protocolSupportEnumeration"); slices.Contains(strings.Fields(protocols), nsProtocol) {
			idp = d
			break
		}
	}
	if idp == nil {
		return fail("entity %q is not a SAML 2.0 identity provider (it has no IDPSSODescriptor for %s)", entityID, nsProtocol)
	}
	m := &idpMetadata{}
	for _, s := range children(idp, nsMetadata, "SingleSignOnService") {
		binding, _ := attr(s, "Binding")
		location, _ := attr(s, "Location")
		if binding != bindingRedirect {
			continue
		}
		if !secureURL(location) {
			return fail("the single sign-on service %q is not an https URL", printable(location))
		}
		m.sso = location
		break
	}
	if m.sso == "" {
		return fail("the identity provider has no single sign-on service in the HTTP-Redirect binding")
	}
	var refused []string
	for _, kd := range children(idp, nsMetadata, "KeyDescriptor") {
		if use, _ := attr(kd, "use"); use != "" && use != "signing" {
			continue
		}
		for _, ki := range children(kd, nsDSig, "KeyInfo") {
			for _, xd := range children(ki, nsDSig, "X509Data") {
				for _, xc := range children(xd, nsDSig, "X509Certificate") {
					cert, err := metadataCertificate(xc)
					if err != nil {
						refused = append(refused, err.Error())
						continue
					}
					if !slices.ContainsFunc(m.certs, cert.Equal) {
						m.certs = append(m.certs, cert)
					}
				}
			}
		}
	}
	switch {
	case len(m.certs) == 0 && len(refused) > 0:
		return fail("no signing certificate can be used: %s", strings.Join(refused, "; "))
	case len(m.certs) == 0:
		return fail("the identity provider has no signing certificate")
	case len(m.certs) > maxCertificates:
		return fail("the identity provider has %d signing certificates, more than %d", len(m.certs), maxCertificates)
	}
	return m, nil
}

// metadataCertificate reads one X509Certificate element. A key that is too
// weak to trust a signature of is refused here, so that no signature is ever
// checked with it: RSA below MinRSABits, an elliptic curve other than P-256,
// P-384 and P-521, or any other kind of key.
func metadataCertificate(el *etree.Element) (*x509.Certificate, error) {
	s, err := text(el)
	if err != nil {
		return nil, err
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		return nil, errors.New("a certificate is not base64")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("a certificate does not parse: %w", err)
	}
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < MinRSABits {
			return nil, fmt.Errorf("a certificate has an RSA key of %d bits, fewer than %d", k.N.BitLen(), MinRSABits)
		}
	case *ecdsa.PublicKey:
		if n := k.Curve.Params().BitSize; n != 256 && n != 384 && n != 521 {
			return nil, fmt.Errorf("a certificate has an elliptic curve key of %d bits", n)
		}
	default:
		return nil, errors.New("a certificate has a key that is neither RSA nor ECDSA")
	}
	return cert, nil
}
