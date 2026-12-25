// Package samltest is a SAML 2.0 identity provider for tests: it builds
// responses, signs them with a key of its own and publishes metadata, so
// that tests of internal/saml and of sign-in verify real signatures. Tests
// take the documents apart and put them together wrongly; nothing here is
// for anything but tests.
package samltest

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"
)

// Namespaces and identifiers.
const (
	NSProtocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	NSAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	NSMetadata  = "urn:oasis:names:tc:SAML:2.0:metadata"
	NSDSig      = "http://www.w3.org/2000/09/xmldsig#"

	StatusSuccess    = "urn:oasis:names:tc:SAML:2.0:status:Success"
	FormatPersistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
)

// IDP is an identity provider.
type IDP struct {
	EntityID, SSOURL string
	Key              crypto.Signer
	Cert             *x509.Certificate
	// Now is the clock of what it issues.
	Now func() time.Time

	mu  sync.Mutex
	seq int
}

var (
	keyOnce sync.Once
	rsaKey  *rsa.PrivateKey
)

// sharedKey is one RSA key for every IDP of a test binary: making one takes
// longer than a test.
func sharedKey() *rsa.PrivateKey {
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		rsaKey = k
	})
	return rsaKey
}

// NewIDP returns an identity provider with an RSA key of 2048 bits.
func NewIDP(entityID, ssoURL string) *IDP {
	key := sharedKey()
	return &IDP{EntityID: entityID, SSOURL: ssoURL, Key: key, Cert: Certificate(key, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)), Now: time.Now}
}

// Certificate returns a self-signed certificate of key.
func Certificate(key crypto.Signer, notBefore, notAfter time.Time) *x509.Certificate {
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test idp"},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return cert
}

// Metadata returns the provider's metadata document.
func (i *IDP) Metadata() []byte {
	var sso strings.Builder
	_ = xml.EscapeText(&sso, []byte(i.SSOURL))
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!-- metadata may have comments -->
<md:EntityDescriptor xmlns:md="` + NSMetadata + `" xmlns:ds="` + NSDSig + `" entityID="` + i.EntityID + `">
  <md:IDPSSODescriptor protocolSupportEnumeration="` + NSProtocol + `">
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` +
		base64.StdEncoding.EncodeToString(i.Cert.Raw) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="` + sso.String() + `"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="` + sso.String() + `"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>
`)
}

// Attribute is an attribute of an assertion.
type Attribute struct {
	Name   string
	Values []string
}

// Spec says what a response is to be.
type Spec struct {
	// Audience is the service provider's entity ID and Recipient its
	// assertion consumer service. InResponseTo is the request answered;
	// empty for an unsolicited response.
	Audience, Recipient, InResponseTo string
	// NameID is the subject; NameIDFormat defaults to FormatPersistent.
	NameID, NameIDFormat string
	Attributes           []Attribute
	// SignAssertion and SignResponse say what Signed signs.
	SignAssertion, SignResponse bool
	// Lifetime is how long the assertion is good for. Default 5 minutes.
	Lifetime time.Duration
}

func (i *IDP) id() string {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.seq++
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return fmt.Sprintf("_%x%d", b, i.seq)
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// Response builds an unsigned response. The namespaces are declared on the
// Response alone, as several identity providers do, so the assertion's
// signature depends on declarations above it.
func (i *IDP) Response(s Spec) *etree.Document {
	now := i.Now()
	if s.Lifetime == 0 {
		s.Lifetime = 5 * time.Minute
	}
	if s.NameIDFormat == "" {
		s.NameIDFormat = FormatPersistent
	}
	doc := etree.NewDocument()
	r := doc.CreateElement("samlp:Response")
	r.CreateAttr("xmlns:samlp", NSProtocol)
	r.CreateAttr("xmlns:saml", NSAssertion)
	r.CreateAttr("ID", i.id())
	r.CreateAttr("Version", "2.0")
	r.CreateAttr("IssueInstant", stamp(now))
	r.CreateAttr("Destination", s.Recipient)
	if s.InResponseTo != "" {
		r.CreateAttr("InResponseTo", s.InResponseTo)
	}
	r.CreateElement("saml:Issuer").SetText(i.EntityID)
	r.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", StatusSuccess)

	a := r.CreateElement("saml:Assertion")
	a.CreateAttr("ID", i.id())
	a.CreateAttr("Version", "2.0")
	a.CreateAttr("IssueInstant", stamp(now))
	a.CreateElement("saml:Issuer").SetText(i.EntityID)
	subject := a.CreateElement("saml:Subject")
	nameID := subject.CreateElement("saml:NameID")
	nameID.CreateAttr("Format", s.NameIDFormat)
	nameID.SetText(s.NameID)
	sc := subject.CreateElement("saml:SubjectConfirmation")
	sc.CreateAttr("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
	scd := sc.CreateElement("saml:SubjectConfirmationData")
	if s.InResponseTo != "" {
		scd.CreateAttr("InResponseTo", s.InResponseTo)
	}
	scd.CreateAttr("Recipient", s.Recipient)
	scd.CreateAttr("NotOnOrAfter", stamp(now.Add(s.Lifetime)))
	cond := a.CreateElement("saml:Conditions")
	cond.CreateAttr("NotBefore", stamp(now))
	cond.CreateAttr("NotOnOrAfter", stamp(now.Add(s.Lifetime)))
	cond.CreateElement("saml:AudienceRestriction").CreateElement("saml:Audience").SetText(s.Audience)
	as := a.CreateElement("saml:AuthnStatement")
	as.CreateAttr("AuthnInstant", stamp(now))
	as.CreateAttr("SessionIndex", i.id())
	as.CreateElement("saml:AuthnContext").CreateElement("saml:AuthnContextClassRef").
		SetText("urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport")
	if len(s.Attributes) > 0 {
		st := a.CreateElement("saml:AttributeStatement")
		for _, at := range s.Attributes {
			e := st.CreateElement("saml:Attribute")
			e.CreateAttr("Name", at.Name)
			for _, v := range at.Values {
				e.CreateElement("saml:AttributeValue").SetText(v)
			}
		}
	}
	return doc
}

// Assertion returns the Assertion that is the child of doc's root.
func Assertion(doc *etree.Document) *etree.Element { return doc.Root().FindElement("./Assertion") }

// SignOptions change how SignWith signs.
type SignOptions struct {
	// Key and Cert sign instead of the provider's own.
	Key  crypto.Signer
	Cert *x509.Certificate
	// SHA1 signs with SHA-1 for the digest and the signature.
	SHA1 bool
	// Canonicalizer replaces exclusive canonicalization.
	Canonicalizer dsig.Canonicalizer
	// NoKeyInfo leaves the certificate out of the signature.
	NoKeyInfo bool
	// PrefixList signs as the providers built on OpenSAML do (Okta,
	// Shibboleth): exclusive canonicalization with an InclusiveNamespaces
	// list of these prefixes, which must be declared at or above the
	// element. The other options do not apply with it.
	PrefixList string
}

// Sign puts an enveloped signature of the provider into el, in place. Sign
// an assertion before the response around it.
func (i *IDP) Sign(el *etree.Element) { i.SignWith(el, SignOptions{}) }

// SignWith is Sign with o.
func (i *IDP) SignWith(el *etree.Element, o SignOptions) {
	key, cert := i.Key, i.Cert
	if o.Key != nil {
		key, cert = o.Key, o.Cert
	}
	ctx, err := dsig.NewSigningContext(key, [][]byte{cert.Raw})
	if err != nil {
		panic(err)
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if o.Canonicalizer != nil {
		ctx.Canonicalizer = o.Canonicalizer
	}
	if o.SHA1 {
		ctx.Hash = crypto.SHA1
	}
	// The library signs an element as if it stood alone, so one that uses
	// namespaces declared above it is signed as a copy that declares them
	// itself: in exclusive canonicalization the two are the same bytes.
	nsCtx, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		panic(err)
	}
	alone, err := etreeutils.NSDetatch(nsCtx, el)
	if err != nil {
		panic(err)
	}
	if o.PrefixList != "" {
		el.AddChild(i.signListed(alone, o.PrefixList))
		return
	}
	sig, err := ctx.ConstructSignature(alone, true)
	if err != nil {
		panic(err)
	}
	if o.NoKeyInfo {
		sig.RemoveChild(sig.FindElement("./KeyInfo"))
	}
	el.AddChild(sig)
}

// signListed returns a signature of el, which stands alone, whose transform
// has the prefix list. The library's signer cannot write one.
func (i *IDP) signListed(el *etree.Element, list string) *etree.Element {
	const exc = "http://www.w3.org/2001/10/xml-exc-c14n#"
	canonical, err := dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList(list).Canonicalize(el)
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256(canonical)
	doc := etree.NewDocument()
	err = doc.ReadFromString(`<ds:Signature xmlns:ds="` + dsig.Namespace + `"><ds:SignedInfo>` +
		`<ds:CanonicalizationMethod Algorithm="` + exc + `"/>` +
		`<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>` +
		`<ds:Reference URI="#` + el.SelectAttrValue("ID", "") + `"><ds:Transforms>` +
		`<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>` +
		`<ds:Transform Algorithm="` + exc + `"><ec:InclusiveNamespaces xmlns:ec="` + exc + `" PrefixList="` + list + `"/></ds:Transform>` +
		`</ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>` +
		`<ds:DigestValue>` + base64.StdEncoding.EncodeToString(digest[:]) + `</ds:DigestValue></ds:Reference></ds:SignedInfo>` +
		`<ds:SignatureValue/></ds:Signature>`)
	if err != nil {
		panic(err)
	}
	sig := doc.Root()
	nsCtx, err := etreeutils.NSBuildParentContext(sig.FindElement("./SignedInfo"))
	if err != nil {
		panic(err)
	}
	info, err := etreeutils.NSDetatch(nsCtx, sig.FindElement("./SignedInfo"))
	if err != nil {
		panic(err)
	}
	signed, err := dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("").Canonicalize(info)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(signed)
	value, err := i.Key.Sign(rand.Reader, sum[:], crypto.SHA256)
	if err != nil {
		panic(err)
	}
	sig.FindElement("./SignatureValue").SetText(base64.StdEncoding.EncodeToString(value))
	return sig
}

// Signed builds the response of s and signs what s says.
func (i *IDP) Signed(s Spec) *etree.Document {
	doc := i.Response(s)
	if s.SignAssertion {
		i.Sign(Assertion(doc))
	}
	if s.SignResponse {
		i.Sign(doc.Root())
	}
	return doc
}

// Encode returns doc as the SAMLResponse form field has it.
func Encode(doc *etree.Document) string {
	b, err := doc.WriteToBytes()
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// EncodeXML is Encode for a document given as text.
func EncodeXML(xml string) string { return base64.StdEncoding.EncodeToString([]byte(xml)) }

// Request is an authentication request as the identity provider received
// it.
type Request struct {
	ID, Issuer, ACS, Destination string
	RelayState, SigAlg           string
	// Signature is the decoded signature and Signed the octets it is over;
	// both are empty for an unsigned request.
	Signature []byte
	Signed    string
}

// ParseRequest reads the request out of the address a service provider
// sends the browser to.
func ParseRequest(rawURL string) (Request, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return Request{}, err
	}
	q := u.Query()
	raw, err := base64.StdEncoding.DecodeString(q.Get("SAMLRequest"))
	if err != nil {
		return Request{}, fmt.Errorf("SAMLRequest: %w", err)
	}
	inflated, err := io.ReadAll(flate.NewReader(bytes.NewReader(raw)))
	if err != nil {
		return Request{}, fmt.Errorf("SAMLRequest: %w", err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(inflated); err != nil {
		return Request{}, err
	}
	root := doc.Root()
	if root == nil || root.Tag != "AuthnRequest" || root.NamespaceURI() != NSProtocol {
		return Request{}, fmt.Errorf("not an AuthnRequest: %s", inflated)
	}
	r := Request{ID: root.SelectAttrValue("ID", ""), ACS: root.SelectAttrValue("AssertionConsumerServiceURL", ""),
		Destination: root.SelectAttrValue("Destination", ""), RelayState: q.Get("RelayState"), SigAlg: q.Get("SigAlg")}
	if iss := root.FindElement("./Issuer"); iss != nil {
		r.Issuer = iss.Text()
	}
	if q.Has("Signature") {
		if r.Signature, err = base64.StdEncoding.DecodeString(q.Get("Signature")); err != nil {
			return Request{}, fmt.Errorf("the Signature: %w", err)
		}
		// The octets as sent, up to the signature.
		r.Signed, _, _ = strings.Cut(u.RawQuery, "&Signature=")
		if i := strings.Index(r.Signed, "SAMLRequest="); i > 0 {
			r.Signed = r.Signed[i:]
		}
	}
	return r, nil
}
