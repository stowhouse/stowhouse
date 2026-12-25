package saml

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"
)

// Assertion is what a verified answer says about the person.
type Assertion struct {
	// ID is the assertion's identifier, for the replay cache: one assertion
	// signs a person in once.
	ID string
	// NameID is the subject's name identifier and NameIDFormat its Format;
	// both are empty for an assertion without one.
	NameID, NameIDFormat string
	// Attributes are the values of the assertion's attributes, by Name.
	Attributes map[string][]string
	// Expires is when the assertion is refused for its age at the latest,
	// the allowed skew included. Remember ID until then.
	Expires time.Time
}

// Signature and digest algorithms a signature may use. SHA-1 is not among
// them, nor is anything keyed by a shared secret.
var (
	signatureMethods = map[string]bool{
		sigRSASHA256: true,
		"http://www.w3.org/2001/04/xmldsig-more#rsa-sha384":   true,
		"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512":   true,
		"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": true,
		"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384": true,
		"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": true,
	}
	digestMethods = map[string]bool{
		"http://www.w3.org/2001/04/xmlenc#sha256":       true,
		"http://www.w3.org/2001/04/xmldsig-more#sha384": true,
		"http://www.w3.org/2001/04/xmlenc#sha512":       true,
	}
)

const transformEnveloped = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"

// xmlID is what an ID a signature refers to must look like.
var xmlID = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,255}$`)

// ParseResponse checks the SAMLResponse form field of a request to the
// assertion consumer service and returns the assertion it carries. requestID
// is the ID of the request this must answer; empty, the answer must be
// unsolicited (a sign-in started at the identity provider) and say so by
// answering none.
//
// Every refusal wraps ErrResponse. In order:
//
//   - the field is base64 of at most MaxResponse bytes of XML that parse
//     accepts: no document type, entity, processing instruction or comment,
//     and at most MaxResponseElements elements;
//   - the root is a Response with exactly one Assertion as its child, and
//     there is no other Assertion and no EncryptedAssertion anywhere in it.
//     Every ID in the document is there once;
//   - a Signature is the child of the Response or of the Assertion and
//     nowhere else, and each of the two has at most one. Each has the shape
//     checkSignature asks for: one Reference, to the element it is the child
//     of, exclusive canonicalization, and SHA-256 or better;
//   - the Response's status is Success (otherwise the error wraps ErrStatus
//     too);
//   - the Assertion is signed, or the Response is. Each signature there is
//     must verify with a certificate of the identity provider's metadata
//     that is valid now. From here on the assertion is read only from what
//     the verified signature covers, as the library returns it;
//   - the Response's Destination, InResponseTo and Issuer, where present,
//     are this assertion consumer service, requestID and the identity
//     provider;
//   - the checks of checkAssertion.
//
// A failure to fetch the identity provider's metadata wraps ErrProvider
// instead.
func (p *Provider) ParseResponse(ctx context.Context, encoded, requestID string) (*Assertion, error) {
	fail := func(format string, args ...any) (*Assertion, error) {
		return nil, fmt.Errorf("%w: %s", ErrResponse, fmt.Sprintf(format, args...))
	}
	if len(encoded) > MaxEncodedResponse {
		return fail("it is larger than %d bytes", MaxResponse)
	}
	data, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(encoded), ""))
	if err != nil || len(data) == 0 {
		return fail("it is not base64")
	}
	if len(data) > MaxResponse {
		return fail("it is larger than %d bytes", MaxResponse)
	}
	root, err := parse(data, false, MaxResponseElements)
	if err != nil {
		return fail("%v", err)
	}
	if !is(root, nsProtocol, "Response") {
		return fail("the document is not a SAML 2.0 Response")
	}
	assertion, signed, err := layout(root)
	if err != nil {
		return fail("%v", err)
	}
	if err := checkStatus(root); err != nil {
		return nil, err
	}
	if assertion == nil {
		return fail("it has no assertion")
	}
	if signed[root] == nil && signed[assertion] == nil {
		return fail("neither the response nor the assertion is signed")
	}
	m, err := p.metadata(ctx)
	if err != nil {
		return nil, err
	}
	now := p.now()
	response := root
	if signed[root] != nil {
		if response, err = verify(root, m.certs, now); err != nil {
			return fail("the signature of the response: %v", err)
		}
		// What the signature covers has the one assertion too.
		a, _, err := layout(response)
		if err != nil || a == nil {
			return fail("the signed response has no assertion")
		}
		if signed[assertion] == nil {
			assertion = a
		}
	}
	if signed[assertion] != nil {
		if assertion, err = verify(assertion, m.certs, now); err != nil {
			return fail("the signature of the assertion: %v", err)
		}
		if a, _, err := layout(assertion); err != nil || a != nil {
			return fail("the signed assertion has another assertion in it")
		}
	}
	if !is(response, nsProtocol, "Response") || !is(assertion, nsAssertion, "Assertion") {
		return fail("what the signature covers is not the response or the assertion")
	}
	if err := p.checkResponse(response, requestID); err != nil {
		return fail("%v", err)
	}
	out, err := p.checkAssertion(assertion, requestID, now)
	if err != nil {
		return fail("%v", err)
	}
	return out, nil
}

// layout checks where the assertions, signatures and IDs of a document are,
// and returns the Assertion that is the child of root, nil if root is a
// Response without one, and the Signature of each element that has one. root
// is a Response, or an Assertion, which must have no other in it.
func layout(root *etree.Element) (assertion *etree.Element, signed map[*etree.Element]*etree.Element, err error) {
	ids := map[string]bool{}
	signed = map[*etree.Element]*etree.Element{}
	err = walk(root, func(el *etree.Element) error {
		for _, a := range el.Attr {
			switch {
			case a.Key != "ID":
			case a.Space != "":
				return errors.New("an ID attribute has a namespace prefix")
			case ids[a.Value]:
				return errors.New("an ID is there twice")
			default:
				ids[a.Value] = true
			}
		}
		parent := el.Parent()
		switch {
		case is(el, nsAssertion, "EncryptedAssertion"):
			return errors.New("the assertion is encrypted, which is not supported: turn assertion encryption off at the identity provider")
		case el.Tag == "Assertion" && el != root:
			if !is(el, nsAssertion, "Assertion") || parent != root || !is(root, nsProtocol, "Response") {
				return errors.New("an Assertion element is somewhere other than directly in the Response")
			}
			if assertion != nil {
				return errors.New("it has more than one assertion")
			}
			assertion = el
		case el.Tag == "Signature":
			if !is(el, nsDSig, "Signature") || parent == nil ||
				!is(parent, nsProtocol, "Response") && !is(parent, nsAssertion, "Assertion") ||
				parent != root && parent.Parent() != root {
				return errors.New("a Signature element is somewhere other than directly in the Response or the Assertion")
			}
			if signed[parent] != nil {
				return errors.New("an element has two signatures")
			}
			id, _ := attr(parent, "ID")
			if err := checkSignature(el, id); err != nil {
				return err
			}
			signed[parent] = el
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return assertion, signed, nil
}

// checkSignature refuses a Signature that is not what an identity provider
// writes for the element with the ID id it is the child of. The library
// would accept more than this, so everything it reads is pinned here first:
//
//   - the children are one SignedInfo, one SignatureValue and at most one
//     KeyInfo, of the XML Signature namespace, and nothing else (no Object,
//     which could hold a second document);
//   - SignedInfo has one CanonicalizationMethod, exclusive canonicalization
//     without comments; one SignatureMethod from signatureMethods; and one
//     Reference, whose URI is "#" and id;
//   - the Reference's transforms are the enveloped signature and exclusive
//     canonicalization without comments, in this order, and its
//     DigestMethod is one of digestMethods;
//   - no attribute in it has a namespace prefix.
func checkSignature(sig *etree.Element, id string) error {
	if !xmlID.MatchString(id) {
		return errors.New("a signed element has no usable ID")
	}
	err := walk(sig, func(el *etree.Element) error {
		for _, a := range el.Attr {
			if a.Space != "" && a.Space != "xmlns" {
				return errors.New("a signature has an attribute with a namespace prefix")
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	only := func(el *etree.Element, want map[string]int) error {
		got := map[string]int{}
		for c := range el.ChildElementsSeq() {
			if _, ok := want[c.Tag]; !ok || c.NamespaceURI() != nsDSig {
				return fmt.Errorf("a signature's %s has a %s element", el.Tag, printable(c.Tag))
			}
			got[c.Tag]++
		}
		for tag, n := range want {
			// n is how many there must be; 0 stands for at most one.
			if got[tag] != n && (n != 0 || got[tag] > 1) {
				return fmt.Errorf("a signature's %s has %d %s elements", el.Tag, got[tag], tag)
			}
		}
		return nil
	}
	algorithm := func(el *etree.Element) string {
		a, _ := attr(el, "Algorithm")
		return a
	}
	// c14n is whether el names exclusive canonicalization and has nothing
	// in it but the list of prefixes that algorithm takes.
	c14n := func(el *etree.Element) bool {
		for c := range el.ChildElementsSeq() {
			if !is(c, nsExcC14N, "InclusiveNamespaces") || len(c.ChildElements()) != 0 {
				return false
			}
		}
		return algorithm(el) == nsExcC14N
	}
	if err := only(sig, map[string]int{"SignedInfo": 1, "SignatureValue": 1, "KeyInfo": 0}); err != nil {
		return err
	}
	info := children(sig, nsDSig, "SignedInfo")[0]
	if err := only(info, map[string]int{"CanonicalizationMethod": 1, "SignatureMethod": 1, "Reference": 1}); err != nil {
		return err
	}
	if !c14n(children(info, nsDSig, "CanonicalizationMethod")[0]) {
		return errors.New("a signature's canonicalization is not exclusive canonicalization without comments")
	}
	method := children(info, nsDSig, "SignatureMethod")[0]
	if !signatureMethods[algorithm(method)] || len(method.ChildElements()) != 0 {
		return fmt.Errorf("the signature algorithm %q is not allowed: RSA or ECDSA with SHA-256, SHA-384 or SHA-512 is", printable(algorithm(method)))
	}
	ref := children(info, nsDSig, "Reference")[0]
	if uri, _ := attr(ref, "URI"); uri != "#"+id {
		return errors.New("a signature does not refer to the element it is in")
	}
	if err := only(ref, map[string]int{"Transforms": 1, "DigestMethod": 1, "DigestValue": 1}); err != nil {
		return err
	}
	transforms := children(ref, nsDSig, "Transforms")[0]
	if err := only(transforms, map[string]int{"Transform": 2}); err != nil {
		return err
	}
	ts := children(transforms, nsDSig, "Transform")
	if len(ts) != 2 || algorithm(ts[0]) != transformEnveloped || len(ts[0].ChildElements()) != 0 || !c14n(ts[1]) {
		return errors.New("a signature's transforms are not the enveloped signature and then exclusive canonicalization without comments")
	}
	digest := children(ref, nsDSig, "DigestMethod")[0]
	if !digestMethods[algorithm(digest)] || len(digest.ChildElements()) != 0 {
		return fmt.Errorf("the digest algorithm %q is not allowed: SHA-256, SHA-384 or SHA-512 is", printable(algorithm(digest)))
	}
	return nil
}

// verify checks the enveloped signature of el, which checkSignature has
// accepted, with each of certs that is valid now, and returns what the
// signature covers: the canonical bytes that were hashed, parsed again.
// Nothing else of the document may be believed.
func verify(el *etree.Element, certs []*x509.Certificate, now time.Time) (_ *etree.Element, err error) {
	// The library has dereferenced nil on odd input before (CVE-2020-7711).
	defer func() {
		if r := recover(); r != nil {
			err = errors.New("it cannot be read")
		}
	}()
	// Namespaces declared above el are part of what was signed.
	nsCtx, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return nil, errors.New("its namespaces cannot be read")
	}
	detached, err := etreeutils.NSDetatch(nsCtx, el)
	if err != nil {
		return nil, errors.New("its namespaces cannot be read")
	}
	var last error
	current := 0
	for _, c := range certs {
		if now.Before(c.NotBefore) || now.After(c.NotAfter) {
			continue
		}
		current++
		// One certificate at a time: the library then takes it whether or
		// not the signature names one, and refuses a KeyInfo with another.
		vc := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{c}})
		vc.Clock = dsig.NewFakeClockAt(now)
		out, err := vc.Validate(detached)
		if err == nil && out != nil {
			return out, nil
		}
		last = err
	}
	if current == 0 {
		return nil, errors.New("no signing certificate in the identity provider's metadata is valid now (expired?)")
	}
	return nil, fmt.Errorf("it does not verify with a certificate of the identity provider's metadata (%s)", printable(strings.ReplaceAll(fmt.Sprint(last), " ", "_")))
}

// checkStatus refuses a Response whose status is not Success. The status is
// outside any signature when only the assertion is signed, so it can only
// refuse.
func checkStatus(response *etree.Element) error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrResponse, fmt.Sprintf(format, args...))
	}
	status, err := one(response, nsProtocol, "Status")
	if err != nil {
		return bad("%v", err)
	}
	code, err := one(status, nsProtocol, "StatusCode")
	if err != nil {
		return bad("%v", err)
	}
	if v, _ := attr(code, "Value"); v != statusSuccess {
		v = strings.TrimPrefix(v, "urn:oasis:names:tc:SAML:2.0:status:")
		if sub := children(code, nsProtocol, "StatusCode"); len(sub) > 0 {
			s, _ := attr(sub[0], "Value")
			v += "/" + strings.TrimPrefix(s, "urn:oasis:names:tc:SAML:2.0:status:")
		}
		return fmt.Errorf("%w: %w: status %s", ErrResponse, ErrStatus, printable(v))
	}
	return nil
}

// checkResponse checks the Response element itself. Where only the assertion
// is signed these attributes are not covered, and the assertion's own, which
// checkAssertion checks, are what counts; a response that contradicts them
// is refused all the same.
func (p *Provider) checkResponse(response *etree.Element, requestID string) error {
	if v, _ := attr(response, "Version"); v != "2.0" {
		return errors.New("the response is not version 2.0")
	}
	if err := checkStatus(response); err != nil {
		return errors.New("the signed response's status is not Success")
	}
	if d, ok := attr(response, "Destination"); ok && d != p.acs {
		return errors.New("the response's Destination is not this assertion consumer service")
	}
	switch irt, ok := attr(response, "InResponseTo"); {
	case requestID == "" && ok:
		return errors.New("the response answers a request, and none was made in this browser")
	case requestID != "" && irt != requestID:
		return errors.New("the response's InResponseTo is not the request of this sign-in")
	}
	switch issuers := children(response, nsAssertion, "Issuer"); len(issuers) {
	case 0:
	case 1:
		if err := p.checkIssuer(issuers[0]); err != nil {
			return fmt.Errorf("the response's %w", err)
		}
	default:
		return errors.New("the response has several Issuer elements")
	}
	return nil
}

func (p *Provider) checkIssuer(el *etree.Element) error {
	v, err := text(el)
	if err != nil {
		return err
	}
	if f, ok := attr(el, "Format"); ok && f != formatEntity {
		return errors.New("the Issuer is not an entity")
	}
	if v != p.idpEntityID {
		return fmt.Errorf("the Issuer %q is not the identity provider %q", printable(v), p.idpEntityID)
	}
	return nil
}

// checkAssertion checks a verified assertion and returns what it says. now
// is compared with every time in it, with the skew allowed on either side:
//
//   - it is version 2.0, has an ID, and was not issued in the future;
//   - its Issuer is the identity provider's entity ID exactly;
//   - its Subject has at most one NameID (and no BaseID or EncryptedID),
//     and a bearer SubjectConfirmation whose data has this assertion
//     consumer service as Recipient, a NotOnOrAfter that has not passed, no
//     NotBefore that has not come, and requestID as InResponseTo: none at
//     all for an unsolicited answer;
//   - it has Conditions, whose NotBefore has come and whose NotOnOrAfter has
//     not passed, with at least one AudienceRestriction, each of which
//     names this service provider's entity ID. OneTimeUse and
//     ProxyRestriction are allowed; any other condition is not understood
//     and so refuses the assertion, as the standard says;
//   - it has an AuthnStatement, and none whose SessionNotOnOrAfter has
//     passed;
//   - its attributes are read with every value whole: a value with an
//     element in it is refused.
func (p *Provider) checkAssertion(a *etree.Element, requestID string, now time.Time) (*Assertion, error) {
	out := &Assertion{Attributes: map[string][]string{}}
	if v, _ := attr(a, "Version"); v != "2.0" {
		return nil, errors.New("the assertion is not version 2.0")
	}
	if out.ID, _ = attr(a, "ID"); !xmlID.MatchString(out.ID) {
		return nil, errors.New("the assertion has no usable ID")
	}
	if issued, ok, err := p.instant(a, "IssueInstant"); err != nil || !ok || issued.After(now.Add(p.skew)) {
		return nil, errors.New("the assertion has no IssueInstant, or one in the future")
	}
	issuer, err := one(a, nsAssertion, "Issuer")
	if err != nil {
		return nil, err
	}
	if err := p.checkIssuer(issuer); err != nil {
		return nil, fmt.Errorf("the assertion's %w", err)
	}

	subject, err := one(a, nsAssertion, "Subject")
	if err != nil {
		return nil, err
	}
	if len(children(subject, nsAssertion, "EncryptedID")) > 0 || len(children(subject, nsAssertion, "BaseID")) > 0 {
		return nil, errors.New("the subject's identifier is encrypted or of an unknown kind")
	}
	switch ids := children(subject, nsAssertion, "NameID"); len(ids) {
	case 0:
	case 1:
		if out.NameID, err = text(ids[0]); err != nil {
			return nil, err
		}
		out.NameIDFormat, _ = attr(ids[0], "Format")
	default:
		return nil, errors.New("the subject has several NameID elements")
	}
	var confirmed bool
	var why error
	for _, sc := range children(subject, nsAssertion, "SubjectConfirmation") {
		until, err := p.checkConfirmation(sc, requestID, now)
		if err != nil {
			why = err
			continue
		}
		confirmed = true
		if until.After(out.Expires) {
			out.Expires = until
		}
	}
	if !confirmed {
		if why == nil {
			why = errors.New("the subject has no SubjectConfirmation")
		}
		return nil, why
	}

	conditions, err := one(a, nsAssertion, "Conditions")
	if err != nil {
		return nil, err
	}
	if nb, ok, err := p.instant(conditions, "NotBefore"); err != nil {
		return nil, err
	} else if ok && now.Add(p.skew).Before(nb) {
		return nil, fmt.Errorf("the assertion is not valid before %s", nb.UTC().Format(time.RFC3339))
	}
	if noa, ok, err := p.instant(conditions, "NotOnOrAfter"); err != nil {
		return nil, err
	} else if ok {
		if !now.Before(noa.Add(p.skew)) {
			return nil, fmt.Errorf("the assertion expired at %s", noa.UTC().Format(time.RFC3339))
		}
		if noa.After(out.Expires) {
			out.Expires = noa
		}
	}
	audiences := 0
	for c := range conditions.ChildElementsSeq() {
		switch {
		case is(c, nsAssertion, "AudienceRestriction"):
			audiences++
			ok := false
			for _, aud := range children(c, nsAssertion, "Audience") {
				if v, err := text(aud); err == nil && v == p.entityID {
					ok = true
				}
			}
			if !ok {
				return nil, fmt.Errorf("the assertion is for another audience than %q", p.entityID)
			}
		case is(c, nsAssertion, "OneTimeUse"), is(c, nsAssertion, "ProxyRestriction"):
		default:
			return nil, fmt.Errorf("the assertion has a condition %q that is not understood", printable(c.Tag))
		}
	}
	if audiences == 0 {
		return nil, errors.New("the assertion has no AudienceRestriction")
	}

	statements := children(a, nsAssertion, "AuthnStatement")
	if len(statements) == 0 {
		return nil, errors.New("the assertion has no AuthnStatement")
	}
	for _, s := range statements {
		if end, ok, err := p.instant(s, "SessionNotOnOrAfter"); err != nil {
			return nil, err
		} else if ok && !now.Before(end.Add(p.skew)) {
			return nil, errors.New("the session at the identity provider has ended")
		}
	}
	for _, st := range children(a, nsAssertion, "AttributeStatement") {
		for _, at := range children(st, nsAssertion, "Attribute") {
			name, _ := attr(at, "Name")
			if name == "" {
				return nil, errors.New("an attribute has no Name")
			}
			for _, av := range children(at, nsAssertion, "AttributeValue") {
				v, err := text(av)
				if err != nil {
					return nil, fmt.Errorf("a value of attribute %q is not text", printable(name))
				}
				out.Attributes[name] = append(out.Attributes[name], v)
			}
		}
	}
	out.Expires = out.Expires.Add(p.skew)
	return out, nil
}

// checkConfirmation checks one SubjectConfirmation and returns its
// NotOnOrAfter.
func (p *Provider) checkConfirmation(sc *etree.Element, requestID string, now time.Time) (time.Time, error) {
	if m, _ := attr(sc, "Method"); m != methodBearer {
		return time.Time{}, errors.New("the subject is not confirmed as a bearer")
	}
	data, err := one(sc, nsAssertion, "SubjectConfirmationData")
	if err != nil {
		return time.Time{}, err
	}
	if r, _ := attr(data, "Recipient"); r != p.acs {
		return time.Time{}, errors.New("the assertion's Recipient is not this assertion consumer service")
	}
	noa, ok, err := p.instant(data, "NotOnOrAfter")
	switch {
	case err != nil:
		return time.Time{}, err
	case !ok:
		return time.Time{}, errors.New("the subject confirmation has no NotOnOrAfter")
	case !now.Before(noa.Add(p.skew)):
		return time.Time{}, fmt.Errorf("the assertion expired at %s", noa.UTC().Format(time.RFC3339))
	}
	if nb, ok, err := p.instant(data, "NotBefore"); err != nil {
		return time.Time{}, err
	} else if ok && now.Add(p.skew).Before(nb) {
		return time.Time{}, fmt.Errorf("the assertion is not valid before %s", nb.UTC().Format(time.RFC3339))
	}
	switch irt, ok := attr(data, "InResponseTo"); {
	case requestID == "" && ok:
		return time.Time{}, errors.New("the assertion answers a request, and none was made in this browser")
	case requestID != "" && irt != requestID:
		return time.Time{}, errors.New("the assertion's InResponseTo is not the request of this sign-in")
	}
	return noa, nil
}

// instant reads the time attribute key of el. ok is false without one.
func (p *Provider) instant(el *etree.Element, key string) (_ time.Time, ok bool, _ error) {
	v, ok := attr(el, key)
	if !ok {
		return time.Time{}, false, nil
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("%s %q is not a time", key, printable(v))
	}
	return t, true, nil
}
