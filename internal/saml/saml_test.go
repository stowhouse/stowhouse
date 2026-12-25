package saml

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/stowhouse/stowhouse/internal/saml/samltest"
)

const (
	spEntity  = "https://stowhouse.example/ui/auth/saml/corp/metadata"
	spACS     = "https://stowhouse.example/ui/auth/saml/corp/acs"
	idpEntity = "https://idp.example/saml"
	idpSSO    = "https://idp.example/sso"
	requestID = "_request1"
)

// world is an identity provider and a service provider that trusts it, with
// one clock.
type world struct {
	idp *samltest.IDP
	sp  *Provider
	now time.Time
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{now: time.Now().Truncate(time.Second)}
	w.idp = samltest.NewIDP(idpEntity, idpSSO)
	w.idp.Now = func() time.Time { return w.now }
	sp, err := New(Options{EntityID: spEntity, ACSURL: spACS, IDPEntityID: idpEntity, Metadata: w.idp.Metadata(),
		Now: func() time.Time { return w.now }})
	if err != nil {
		t.Fatal(err)
	}
	w.sp = sp
	return w
}

func (w *world) spec() samltest.Spec {
	return samltest.Spec{Audience: spEntity, Recipient: spACS, InResponseTo: requestID, NameID: "ada@example.com",
		Attributes:    []samltest.Attribute{{Name: "groups", Values: []string{"stowhouse-admins", "staff"}}, {Name: "email", Values: []string{"ada@example.com"}}},
		SignAssertion: true}
}

func (w *world) parse(doc *etree.Document) (*Assertion, error) {
	return w.sp.ParseResponse(context.Background(), samltest.Encode(doc), requestID)
}

// refused fails the test unless doc is refused with an error that wraps
// ErrResponse and mentions want.
func (w *world) refused(t *testing.T, doc *etree.Document, want string) {
	t.Helper()
	w.refusedXML(t, samltest.Encode(doc), requestID, want)
}

func (w *world) refusedXML(t *testing.T, encoded, request, want string) {
	t.Helper()
	a, err := w.sp.ParseResponse(context.Background(), encoded, request)
	if err == nil {
		t.Fatalf("accepted, as %q with %v; want a refusal about %q", a.NameID, a.Attributes, want)
	}
	if !errors.Is(err, ErrResponse) {
		t.Fatalf("error %v does not wrap ErrResponse", err)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not mention %q", err, want)
	}
}

func TestAcceptsWhatIsSigned(t *testing.T) {
	for name, sign := range map[string][2]bool{"assertion": {true, false}, "response": {false, true}, "both": {true, true}} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			s := w.spec()
			s.SignAssertion, s.SignResponse = sign[0], sign[1]
			a, err := w.parse(w.idp.Signed(s))
			if err != nil {
				t.Fatal(err)
			}
			if a.NameID != "ada@example.com" || a.NameIDFormat != samltest.FormatPersistent {
				t.Errorf("NameID = %q (%s)", a.NameID, a.NameIDFormat)
			}
			if g := a.Attributes["groups"]; len(g) != 2 || g[0] != "stowhouse-admins" || g[1] != "staff" {
				t.Errorf("groups = %q", g)
			}
			if a.ID == "" || !a.Expires.Equal(w.now.Add(5*time.Minute+DefaultSkew)) {
				t.Errorf("ID %q, expires %s; want in %s", a.ID, a.Expires, 5*time.Minute+DefaultSkew)
			}
		})
	}
}

// TestAcceptsPrefixList: the signature of a provider built on OpenSAML, as
// Okta and Shibboleth are, lists the prefixes that values use (xs in
// xsi:type="xs:string"), and those count as part of what was signed.
func TestAcceptsPrefixList(t *testing.T) {
	build := func(w *world, assertion bool) *etree.Document {
		s := w.spec()
		s.SignAssertion = false
		doc := w.idp.Signed(s)
		doc.Root().CreateAttr("xmlns:xs", "http://www.w3.org/2001/XMLSchema")
		doc.Root().CreateAttr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance")
		for _, v := range doc.FindElements("//AttributeValue") {
			v.CreateAttr("xsi:type", "xs:string")
		}
		el := doc.Root()
		if assertion {
			el = samltest.Assertion(doc)
		}
		w.idp.SignWith(el, samltest.SignOptions{PrefixList: "xs"})
		return doc
	}
	for _, assertion := range []bool{true, false} {
		w := newWorld(t)
		a, err := w.parse(build(w, assertion))
		if err != nil || a.NameID != "ada@example.com" || len(a.Attributes["groups"]) != 2 {
			t.Fatalf("assertion signed %t: %+v, %v", assertion, a, err)
		}
		// The listed prefix is signed: another namespace for it is another
		// document.
		doc := build(w, assertion)
		doc.Root().CreateAttr("xmlns:xs", "urn:other")
		w.refused(t, doc, "does not verify")
		doc = build(w, assertion)
		samltest.Assertion(doc).FindElement("./Subject/NameID").SetText("root@example.com")
		w.refused(t, doc, "does not verify")
	}
}

func TestAcceptsSignatureWithoutKeyInfoAndSecondCertificate(t *testing.T) {
	w := newWorld(t)
	// Metadata with an old certificate before the current one, as during a
	// rotation.
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	old := samltest.Certificate(other, w.now.Add(-time.Hour), w.now.Add(time.Hour))
	md := strings.Replace(string(w.idp.Metadata()), "<md:KeyDescriptor use=\"signing\">",
		`<md:KeyDescriptor><ds:KeyInfo><ds:X509Data><ds:X509Certificate>`+base64.StdEncoding.EncodeToString(old.Raw)+
			`</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:KeyDescriptor use="signing">`, 1)
	sp, err := New(Options{EntityID: spEntity, ACSURL: spACS, IDPEntityID: idpEntity, Metadata: []byte(md), Now: func() time.Time { return w.now }})
	if err != nil {
		t.Fatal(err)
	}
	doc := w.idp.Response(w.spec())
	w.idp.SignWith(samltest.Assertion(doc), samltest.SignOptions{NoKeyInfo: true})
	if _, err := sp.ParseResponse(context.Background(), samltest.Encode(doc), requestID); err != nil {
		t.Fatal(err)
	}
}

func TestRefusesUnsigned(t *testing.T) {
	w := newWorld(t)
	s := w.spec()
	s.SignAssertion = false
	w.refused(t, w.idp.Signed(s), "neither the response nor the assertion is signed")
}

// evil returns a copy of the assertion a, without its signature, for another
// person.
func evil(a *etree.Element) *etree.Element {
	e := a.Copy()
	if sig := e.FindElement("./Signature"); sig != nil {
		e.RemoveChild(sig)
	}
	e.FindElement("./Subject/NameID").SetText("root@example.com")
	return e
}

// Signature wrapping: the signed assertion stays in the document, so its
// signature verifies, and another assertion is put where a careless reader
// looks for one.
func TestRefusesSignatureWrapping(t *testing.T) {
	type move func(w *world, doc *etree.Document)
	cases := map[string]struct {
		move move
		want string
	}{
		"forged assertion before the signed one": {func(_ *world, doc *etree.Document) {
			a := samltest.Assertion(doc)
			e := evil(a)
			e.CreateAttr("ID", "_evil")
			doc.Root().InsertChildAt(a.Index(), e)
		}, "more than one assertion"},
		"forged assertion after the signed one": {func(_ *world, doc *etree.Document) {
			e := evil(samltest.Assertion(doc))
			e.CreateAttr("ID", "_evil")
			doc.Root().AddChild(e)
		}, "more than one assertion"},
		"signed assertion moved into an extension": {func(_ *world, doc *etree.Document) {
			a := samltest.Assertion(doc)
			e := evil(a)
			e.CreateAttr("ID", "_evil")
			doc.Root().RemoveChild(a)
			doc.Root().CreateElement("samlp:Extensions").AddChild(a)
			doc.Root().AddChild(e)
		}, "somewhere other than directly in the Response"},
		"signed assertion wrapped inside the forged one": {func(_ *world, doc *etree.Document) {
			a := samltest.Assertion(doc)
			e := evil(a)
			e.CreateAttr("ID", "_evil")
			doc.Root().RemoveChild(a)
			e.CreateElement("saml:Advice").AddChild(a)
			doc.Root().AddChild(e)
		}, "somewhere other than directly in the Response"},
		"signed assertion hidden in the forged one's signature": {func(_ *world, doc *etree.Document) {
			a := samltest.Assertion(doc)
			e := evil(a)
			doc.Root().RemoveChild(a)
			sig := a.FindElement("./Signature").Copy()
			sig.CreateElement("ds:Object").AddChild(a)
			e.AddChild(sig)
			doc.Root().AddChild(e)
		}, "has a Object element"},
		"signature moved onto a forged assertion with the same ID": {func(_ *world, doc *etree.Document) {
			a := samltest.Assertion(doc)
			e := evil(a)
			e.AddChild(a.FindElement("./Signature").Copy())
			doc.Root().RemoveChild(a)
			doc.Root().AddChild(e)
		}, "does not verify"},
		"two assertions with one ID": {func(_ *world, doc *etree.Document) {
			a := samltest.Assertion(doc)
			doc.Root().InsertChildAt(a.Index(), evil(a))
		}, "an ID is there twice"},
		"forged assertion in a namespace of its own": {func(_ *world, doc *etree.Document) {
			a := samltest.Assertion(doc)
			e := evil(a)
			e.CreateAttr("ID", "_evil")
			e.Space = "x"
			e.CreateAttr("xmlns:x", "urn:example:not-saml")
			doc.Root().InsertChildAt(a.Index(), e)
		}, "somewhere other than directly in the Response"},
		"response signature that refers to the assertion": {func(_ *world, doc *etree.Document) {
			// The assertion's own signature, valid, as the response's.
			a := samltest.Assertion(doc)
			sig := a.FindElement("./Signature")
			a.RemoveChild(sig)
			doc.Root().AddChild(sig)
			a.FindElement("./Subject/NameID").SetText("root@example.com")
		}, "does not refer to the element it is in"},
		"signature in the status": {func(_ *world, doc *etree.Document) {
			a := samltest.Assertion(doc)
			sig := a.FindElement("./Signature")
			a.RemoveChild(sig)
			doc.Root().FindElement("./Status").AddChild(sig)
		}, "somewhere other than directly in the Response or the Assertion"},
		"second signature in the assertion": {func(w *world, doc *etree.Document) {
			w.idp.Sign(samltest.Assertion(doc))
		}, "two signatures"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			doc := w.idp.Signed(w.spec())
			c.move(w, doc)
			w.refused(t, doc, c.want)
		})
	}
}

func TestRefusesTampering(t *testing.T) {
	for name, sign := range map[string][2]bool{"assertion": {true, false}, "response": {false, true}, "both": {true, true}} {
		t.Run(name+" signed, name changed", func(t *testing.T) {
			w := newWorld(t)
			s := w.spec()
			s.SignAssertion, s.SignResponse = sign[0], sign[1]
			doc := w.idp.Signed(s)
			samltest.Assertion(doc).FindElement("./Subject/NameID").SetText("root@example.com")
			w.refused(t, doc, "does not verify")
		})
		t.Run(name+" signed, group added", func(t *testing.T) {
			w := newWorld(t)
			s := w.spec()
			s.SignAssertion, s.SignResponse = sign[0], sign[1]
			doc := w.idp.Signed(s)
			samltest.Assertion(doc).FindElement("./AttributeStatement/Attribute").CreateElement("saml:AttributeValue").SetText("stowhouse-owners")
			w.refused(t, doc, "does not verify")
		})
	}
	t.Run("response signed, then an unsigned assertion put in", func(t *testing.T) {
		w := newWorld(t)
		s := w.spec()
		s.SignAssertion, s.SignResponse = false, true
		doc := w.idp.Signed(s)
		a := samltest.Assertion(doc)
		doc.Root().RemoveChild(a)
		doc.Root().AddChild(evil(a))
		w.refused(t, doc, "does not verify")
	})
	t.Run("signature value changed", func(t *testing.T) {
		w := newWorld(t)
		doc := w.idp.Signed(w.spec())
		v := samltest.Assertion(doc).FindElement("./Signature/SignatureValue")
		raw, _ := base64.StdEncoding.DecodeString(v.Text())
		raw[10] ^= 1
		v.SetText(base64.StdEncoding.EncodeToString(raw))
		w.refused(t, doc, "does not verify")
	})
}

// A comment inside a value survives a signature made without comments. A
// reader that stops at it sees "admin@example.com".
func TestCommentInNameID(t *testing.T) {
	w := newWorld(t)
	s := w.spec()
	s.NameID = "admin@example.com.evil.example"
	doc := w.idp.Signed(s)
	raw, err := doc.WriteToString()
	if err != nil {
		t.Fatal(err)
	}
	cut := strings.Replace(raw, "admin@example.com.evil.example", "admin@example.com<!---->.evil.example", 1)
	if cut == raw {
		t.Fatal("the name was not found")
	}
	w.refusedXML(t, samltest.EncodeXML(cut), requestID, "it has a comment")

	// And below that check: what the signature covers has the whole name.
	tree := etree.NewDocument()
	if err := tree.ReadFromString(cut); err != nil {
		t.Fatal(err)
	}
	m, err := w.sp.metadata(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verify(samltest.Assertion(tree), m.certs, w.now)
	if err != nil {
		t.Fatal(err)
	}
	a, err := w.sp.checkAssertion(verified, requestID, w.now)
	if err != nil {
		t.Fatal(err)
	}
	if a.NameID != "admin@example.com.evil.example" {
		t.Fatalf("NameID = %q; the comment cut it", a.NameID)
	}
	// A value that still has something in it is refused, not cut.
	id := samltest.Assertion(tree).FindElement("./Subject/NameID")
	if _, err := text(id); err == nil {
		t.Fatal("text accepted a value with a comment in it")
	}
}

func TestRefusesDocumentTypesAndEntities(t *testing.T) {
	w := newWorld(t)
	raw, err := w.idp.Signed(w.spec()).WriteToString()
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ doc, want string }{
		"external entity": {`<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>` + raw, "document type declaration"},
		"entity expansion": {`<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>` +
			strings.Replace(raw, "ada@example.com", "&b;", 1), "document type declaration"},
		"undeclared entity":      {strings.Replace(raw, "ada@example.com", "&xxe;", 1), "not well-formed"},
		"processing instruction": {strings.Replace(raw, "<saml:Issuer>", `<?xml-stylesheet href="x"?><saml:Issuer>`, 1), "processing instruction"},
		"another encoding":       {`<?xml version="1.0" encoding="UTF-16"?>` + raw, "not UTF-8"},
		"two roots":              {raw + raw, "more than one root"},
		"text after the root":    {raw + "x", "text outside the root"},
		"attribute twice":        {strings.Replace(raw, `Version="2.0"`, `Version="2.0" Version="2.0"`, 1), "twice"},
		"too deep":               {strings.Repeat("<a>", maxDepth+1) + strings.Repeat("</a>", maxDepth+1), "nested deeper"},
		"not XML":                {"hello", "text outside the root"},
		"not closed":             {"<a>", "not well-formed"},
		"not a response":         {`<a/>`, "not a SAML 2.0 Response"},
		"response of another namespace": {strings.Replace(raw, `xmlns:samlp="`+nsProtocol+`"`, `xmlns:samlp="urn:example"`, 1),
			"not a SAML 2.0 Response"},
	} {
		t.Run(name, func(t *testing.T) { w.refusedXML(t, samltest.EncodeXML(c.doc), requestID, c.want) })
	}
	t.Run("too many elements", func(t *testing.T) {
		w.refusedXML(t, samltest.EncodeXML("<a>"+strings.Repeat("<b/>", MaxResponseElements)+"</a>"), requestID, "more than")
	})
	t.Run("too large", func(t *testing.T) {
		w.refusedXML(t, samltest.EncodeXML("<a>"+strings.Repeat("x", MaxResponse)+"</a>"), requestID, "larger than")
	})
	t.Run("not base64", func(t *testing.T) { w.refusedXML(t, "<samlp:Response/>", requestID, "not base64") })
	t.Run("empty", func(t *testing.T) { w.refusedXML(t, "", requestID, "not base64") })
}

func TestRefusesWeakAlgorithms(t *testing.T) {
	t.Run("SHA-1", func(t *testing.T) {
		w := newWorld(t)
		doc := w.idp.Response(w.spec())
		w.idp.SignWith(samltest.Assertion(doc), samltest.SignOptions{SHA1: true})
		w.refused(t, doc, "is not allowed")
	})
	t.Run("SHA-1 digest under a SHA-256 signature", func(t *testing.T) {
		w := newWorld(t)
		doc := w.idp.Signed(w.spec())
		samltest.Assertion(doc).FindElement("./Signature/SignedInfo/Reference/DigestMethod").CreateAttr("Algorithm", "http://www.w3.org/2000/09/xmldsig#sha1")
		w.refused(t, doc, "digest algorithm")
	})
	t.Run("HMAC", func(t *testing.T) {
		w := newWorld(t)
		doc := w.idp.Signed(w.spec())
		samltest.Assertion(doc).FindElement("./Signature/SignedInfo/SignatureMethod").CreateAttr("Algorithm", "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256")
		w.refused(t, doc, "signature algorithm")
	})
	t.Run("RSA of 1024 bits in the metadata", func(t *testing.T) {
		w := newWorld(t)
		small, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // A key that must be refused.
		if err != nil {
			t.Fatal(err)
		}
		w.idp.Key, w.idp.Cert = small, samltest.Certificate(small, w.now.Add(-time.Hour), w.now.Add(time.Hour))
		_, err = New(Options{EntityID: spEntity, ACSURL: spACS, IDPEntityID: idpEntity, Metadata: w.idp.Metadata()})
		if !errors.Is(err, ErrProvider) || !strings.Contains(err.Error(), "1024 bits") {
			t.Fatalf("err = %v; want the 1024-bit key refused", err)
		}
		// And a response signed with it is refused by a provider that
		// trusts only the strong key.
		doc := w.idp.Signed(w.spec())
		w.refused(t, doc, "does not verify")
	})
}

func TestRefusesOtherSignatureShapes(t *testing.T) {
	cases := map[string]struct {
		change func(sig *etree.Element)
		want   string
	}{
		"empty reference": {func(sig *etree.Element) {
			sig.FindElement("./SignedInfo/Reference").CreateAttr("URI", "")
		}, "does not refer to the element it is in"},
		"second reference": {func(sig *etree.Element) {
			info := sig.FindElement("./SignedInfo")
			info.AddChild(info.FindElement("./Reference").Copy())
		}, "2 Reference elements"},
		"object": {func(sig *etree.Element) { sig.CreateElement("ds:Object") }, "has a Object element"},
		"no enveloped transform": {func(sig *etree.Element) {
			ts := sig.FindElement("./SignedInfo/Reference/Transforms")
			ts.RemoveChildAt(0)
		}, "1 Transform elements"},
		"canonicalization with comments": {func(sig *etree.Element) {
			sig.FindElement("./SignedInfo/CanonicalizationMethod").CreateAttr("Algorithm", nsExcC14N+"WithComments")
		}, "canonicalization"},
		"prefixed algorithm attribute": {func(sig *etree.Element) {
			sig.CreateAttr("xmlns:x", "urn:example")
			sig.FindElement("./SignedInfo/SignatureMethod").CreateAttr("x:Algorithm", "http://www.w3.org/2000/09/xmldsig#rsa-sha1")
		}, "attribute with a namespace prefix"},
		"signed info twice": {func(sig *etree.Element) {
			sig.AddChild(sig.FindElement("./SignedInfo").Copy())
		}, "2 SignedInfo elements"},
		"no signature value": {func(sig *etree.Element) {
			sig.RemoveChild(sig.FindElement("./SignatureValue"))
		}, "0 SignatureValue elements"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			doc := w.idp.Signed(w.spec())
			c.change(samltest.Assertion(doc).FindElement("./Signature"))
			w.refused(t, doc, c.want)
		})
	}
	t.Run("inclusive canonicalization", func(t *testing.T) {
		w := newWorld(t)
		doc := w.idp.Response(w.spec())
		// Signed in earnest that way, so only the rule refuses it.
		w.idp.SignWith(samltest.Assertion(doc), samltest.SignOptions{Canonicalizer: dsig.MakeC14N10RecCanonicalizer()})
		w.refused(t, doc, "canonicalization")
	})
	t.Run("signed element without an ID", func(t *testing.T) {
		w := newWorld(t)
		doc := w.idp.Response(w.spec())
		a := samltest.Assertion(doc)
		a.RemoveAttr("ID")
		w.idp.Sign(a)
		w.refused(t, doc, "no usable ID")
	})
	t.Run("prefixed ID", func(t *testing.T) {
		w := newWorld(t)
		doc := w.idp.Signed(w.spec())
		doc.Root().CreateAttr("xmlns:x", "urn:example")
		samltest.Assertion(doc).CreateAttr("x:ID", "_other")
		w.refused(t, doc, "ID attribute has a namespace prefix")
	})
}

func TestRefusesOtherKeys(t *testing.T) {
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("signed by a stranger, who says so", func(t *testing.T) {
		w := newWorld(t)
		doc := w.idp.Response(w.spec())
		w.idp.SignWith(samltest.Assertion(doc), samltest.SignOptions{Key: other, Cert: samltest.Certificate(other, w.now.Add(-time.Hour), w.now.Add(time.Hour))})
		w.refused(t, doc, "does not verify")
	})
	t.Run("signed by a stranger, with the provider's certificate attached", func(t *testing.T) {
		w := newWorld(t)
		doc := w.idp.Response(w.spec())
		w.idp.SignWith(samltest.Assertion(doc), samltest.SignOptions{Key: other, Cert: w.idp.Cert})
		w.refused(t, doc, "does not verify")
	})
	t.Run("signed by a stranger, without a certificate", func(t *testing.T) {
		w := newWorld(t)
		doc := w.idp.Response(w.spec())
		w.idp.SignWith(samltest.Assertion(doc), samltest.SignOptions{Key: other, Cert: w.idp.Cert, NoKeyInfo: true})
		w.refused(t, doc, "does not verify")
	})
	t.Run("the certificate has expired", func(t *testing.T) {
		w := newWorld(t)
		w.now = w.now.Add(48 * time.Hour)
		w.refused(t, w.idp.Signed(w.spec()), "valid now")
	})
}

func TestRefusesWhatIsForSomebodyElse(t *testing.T) {
	cases := map[string]struct {
		spec   func(s *samltest.Spec)
		change func(doc *etree.Document)
		want   string
	}{
		"another audience":   {spec: func(s *samltest.Spec) { s.Audience = "https://other.example/sp" }, want: "another audience"},
		"audience as prefix": {spec: func(s *samltest.Spec) { s.Audience = spEntity + "/x" }, want: "another audience"},
		"another recipient": {change: func(doc *etree.Document) {
			samltest.Assertion(doc).FindElement("./Subject/SubjectConfirmation/SubjectConfirmationData").CreateAttr("Recipient", "https://other.example/acs")
		}, want: "Recipient"},
		"recipient and destination of another": {spec: func(s *samltest.Spec) { s.Recipient = "https://other.example/acs" }, want: "Destination"},
		"another request":                      {spec: func(s *samltest.Spec) { s.InResponseTo = "_another" }, want: "InResponseTo"},
		"no request named":                     {spec: func(s *samltest.Spec) { s.InResponseTo = "" }, want: "InResponseTo"},
		"another issuer": {change: func(doc *etree.Document) {
			samltest.Assertion(doc).FindElement("./Issuer").SetText("https://other.example/idp")
		}, want: "is not the identity provider"},
		"issuer with white space": {change: func(doc *etree.Document) {
			samltest.Assertion(doc).FindElement("./Issuer").SetText(" " + idpEntity)
		}, want: "is not the identity provider"},
		"response of another issuer": {change: func(doc *etree.Document) {
			doc.Root().FindElement("./Issuer").SetText("https://other.example/idp")
		}, want: "is not the identity provider"},
		"another destination": {change: func(doc *etree.Document) {
			doc.Root().CreateAttr("Destination", "https://other.example/acs")
		}, want: "Destination"},
		"response for another request": {change: func(doc *etree.Document) {
			doc.Root().CreateAttr("InResponseTo", "_another")
		}, want: "InResponseTo"},
		"no audience": {change: func(doc *etree.Document) {
			c := samltest.Assertion(doc).FindElement("./Conditions")
			c.RemoveChild(c.FindElement("./AudienceRestriction"))
		}, want: "no AudienceRestriction"},
		"a second audience restriction for somebody else": {change: func(doc *etree.Document) {
			samltest.Assertion(doc).FindElement("./Conditions").CreateElement("saml:AudienceRestriction").CreateElement("saml:Audience").SetText("https://other.example/sp")
		}, want: "another audience"},
		"a condition nobody knows": {change: func(doc *etree.Document) {
			samltest.Assertion(doc).FindElement("./Conditions").CreateElement("saml:Condition")
		}, want: "not understood"},
		"no conditions": {change: func(doc *etree.Document) {
			a := samltest.Assertion(doc)
			a.RemoveChild(a.FindElement("./Conditions"))
		}, want: "no Conditions"},
		"no subject confirmation": {change: func(doc *etree.Document) {
			s := samltest.Assertion(doc).FindElement("./Subject")
			s.RemoveChild(s.FindElement("./SubjectConfirmation"))
		}, want: "no SubjectConfirmation"},
		"holder of key": {change: func(doc *etree.Document) {
			samltest.Assertion(doc).FindElement("./Subject/SubjectConfirmation").CreateAttr("Method", "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key")
		}, want: "bearer"},
		"no expiry of the confirmation": {change: func(doc *etree.Document) {
			samltest.Assertion(doc).FindElement("./Subject/SubjectConfirmation/SubjectConfirmationData").RemoveAttr("NotOnOrAfter")
		}, want: "no NotOnOrAfter"},
		"no authentication statement": {change: func(doc *etree.Document) {
			a := samltest.Assertion(doc)
			a.RemoveChild(a.FindElement("./AuthnStatement"))
		}, want: "no AuthnStatement"},
		"version 1.1": {change: func(doc *etree.Document) { samltest.Assertion(doc).CreateAttr("Version", "1.1") }, want: "version 2.0"},
		"two name IDs": {change: func(doc *etree.Document) {
			samltest.Assertion(doc).FindElement("./Subject").CreateElement("saml:NameID").SetText("root@example.com")
		}, want: "several NameID"},
		"encrypted ID": {change: func(doc *etree.Document) {
			samltest.Assertion(doc).FindElement("./Subject").CreateElement("saml:EncryptedID")
		}, want: "encrypted"},
		"element in a group's value": {change: func(doc *etree.Document) {
			samltest.Assertion(doc).FindElement("./AttributeStatement/Attribute/AttributeValue").CreateElement("x")
		}, want: "not text"},
		"status not success": {change: func(doc *etree.Document) {
			doc.Root().FindElement("./Status/StatusCode").CreateAttr("Value", "urn:oasis:names:tc:SAML:2.0:status:Responder")
		}, want: "status Responder"},
		"encrypted assertion": {change: func(doc *etree.Document) {
			doc.Root().CreateElement("saml:EncryptedAssertion")
		}, want: "encrypted"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			s := w.spec()
			s.SignAssertion = false
			if c.spec != nil {
				c.spec(&s)
			}
			// Changed before it is signed: only the rule can refuse it.
			doc := w.idp.Response(s)
			if c.change != nil {
				c.change(doc)
			}
			w.idp.Sign(samltest.Assertion(doc))
			w.idp.Sign(doc.Root())
			w.refused(t, doc, c.want)
		})
	}
}

// TestManyGroups: the largest answer that is taken verifies, signed either
// way: the library's own bound is not below MaxResponseElements.
func TestManyGroups(t *testing.T) {
	count := func(doc *etree.Document) int {
		n := 0
		_ = walk(doc.Root(), func(*etree.Element) error { n++; return nil })
		return n
	}
	for name, sign := range map[string][2]bool{"assertion": {true, false}, "response": {false, true}, "both": {true, true}} {
		w := newWorld(t)
		s := w.spec()
		s.SignAssertion, s.SignResponse = sign[0], sign[1]
		s.Attributes = []samltest.Attribute{{Name: "groups"}}
		groups := MaxResponseElements - count(w.idp.Signed(s))
		for i := range groups {
			s.Attributes[0].Values = append(s.Attributes[0].Values, "group-"+strconv.Itoa(i))
		}
		doc := w.idp.Signed(s)
		if n := count(doc); n != MaxResponseElements {
			t.Fatalf("%s: the answer has %d elements, not %d", name, n, MaxResponseElements)
		}
		a, err := w.parse(doc)
		if err != nil || len(a.Attributes["groups"]) != groups {
			t.Errorf("%s: %d groups: %v", name, groups, err)
		}
		s.Attributes[0].Values = append(s.Attributes[0].Values, "one-more")
		w.refused(t, w.idp.Signed(s), "have the identity provider send fewer")
	}
}

func TestStatusError(t *testing.T) {
	w := newWorld(t)
	doc := w.idp.Response(w.spec())
	doc.Root().RemoveChild(samltest.Assertion(doc))
	code := doc.Root().FindElement("./Status/StatusCode")
	code.CreateAttr("Value", "urn:oasis:names:tc:SAML:2.0:status:Requester")
	code.CreateElement("samlp:StatusCode").CreateAttr("Value", "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed")
	_, err := w.parse(doc)
	if !errors.Is(err, ErrStatus) || !errors.Is(err, ErrResponse) || !strings.Contains(err.Error(), "Requester/AuthnFailed") {
		t.Fatalf("err = %v", err)
	}
}

func TestTimes(t *testing.T) {
	t.Run("expired", func(t *testing.T) {
		w := newWorld(t)
		doc := w.idp.Signed(w.spec())
		w.now = w.now.Add(5*time.Minute + DefaultSkew)
		w.refused(t, doc, "expired")
	})
	t.Run("within the skew after expiry", func(t *testing.T) {
		w := newWorld(t)
		doc := w.idp.Signed(w.spec())
		w.now = w.now.Add(5*time.Minute + DefaultSkew - time.Second)
		if _, err := w.parse(doc); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("not yet valid", func(t *testing.T) {
		w := newWorld(t)
		doc := w.idp.Signed(w.spec())
		w.now = w.now.Add(-DefaultSkew - time.Second)
		w.refused(t, doc, "")
	})
	t.Run("within the skew before it is valid", func(t *testing.T) {
		w := newWorld(t)
		doc := w.idp.Signed(w.spec())
		w.now = w.now.Add(-DefaultSkew)
		if _, err := w.parse(doc); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("confirmation expired while the conditions are not", func(t *testing.T) {
		w := newWorld(t)
		doc := w.idp.Response(w.spec())
		samltest.Assertion(doc).FindElement("./Subject/SubjectConfirmation/SubjectConfirmationData").
			CreateAttr("NotOnOrAfter", w.now.Add(-2*DefaultSkew).UTC().Format(time.RFC3339))
		w.idp.Sign(samltest.Assertion(doc))
		w.refused(t, doc, "expired")
	})
	t.Run("session at the provider ended", func(t *testing.T) {
		w := newWorld(t)
		doc := w.idp.Response(w.spec())
		samltest.Assertion(doc).FindElement("./AuthnStatement").CreateAttr("SessionNotOnOrAfter", w.now.Add(-time.Hour).UTC().Format(time.RFC3339))
		w.idp.Sign(samltest.Assertion(doc))
		w.refused(t, doc, "session at the identity provider has ended")
	})
	t.Run("a time that is none", func(t *testing.T) {
		w := newWorld(t)
		doc := w.idp.Response(w.spec())
		samltest.Assertion(doc).FindElement("./Conditions").CreateAttr("NotOnOrAfter", "tomorrow")
		w.idp.Sign(samltest.Assertion(doc))
		w.refused(t, doc, "is not a time")
	})
}

func TestUnsolicited(t *testing.T) {
	w := newWorld(t)
	s := w.spec()
	s.InResponseTo = ""
	doc := w.idp.Signed(s)
	if _, err := w.sp.ParseResponse(context.Background(), samltest.Encode(doc), ""); err != nil {
		t.Fatal(err)
	}
	// An answer to somebody's request is not unsolicited.
	w.refusedXML(t, samltest.Encode(w.idp.Signed(w.spec())), "", "answers a request")
	s.SignAssertion, s.SignResponse = false, true
	doc = w.idp.Response(s)
	samltest.Assertion(doc).FindElement("./Subject/SubjectConfirmation/SubjectConfirmationData").CreateAttr("InResponseTo", requestID)
	w.idp.Sign(doc.Root())
	w.refusedXML(t, samltest.Encode(doc), "", "answers a request")
}

func TestAuthnRequest(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := samltest.NewIDP(idpEntity, idpSSO+"?tenant=a&b")
	for _, signed := range []bool{false, true} {
		o := Options{EntityID: spEntity, ACSURL: spACS, IDPEntityID: idpEntity, Metadata: idp.Metadata()}
		if signed {
			o.SigningKey = key
		}
		sp, err := New(o)
		if err != nil {
			t.Fatal(err)
		}
		id, err := NewID()
		if err != nil {
			t.Fatal(err)
		}
		u, err := sp.AuthnRequestURL(context.Background(), id, "relay state&=")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(u, idpSSO+"?tenant=a&b&SAMLRequest=") {
			t.Fatalf("URL %q does not keep the provider's query", u)
		}
		r, err := samltest.ParseRequest(u)
		if err != nil {
			t.Fatal(err)
		}
		if r.ID != id || r.Issuer != spEntity || r.ACS != spACS || r.Destination != idpSSO+"?tenant=a&b" || r.RelayState != "relay state&=" {
			t.Errorf("request = %+v", r)
		}
		md := string(sp.Metadata())
		if !strings.Contains(md, `entityID="`+spEntity+`"`) || !strings.Contains(md, `Location="`+spACS+`"`) || !strings.Contains(md, `WantAssertionsSigned="true"`) {
			t.Errorf("metadata = %s", md)
		}
		if _, err := parse([]byte(md), false, 100); err != nil {
			t.Errorf("metadata does not parse: %v", err)
		}
		if !signed {
			if r.Signature != nil || r.SigAlg != "" || strings.Contains(md, "KeyDescriptor") || !strings.Contains(md, `AuthnRequestsSigned="false"`) {
				t.Errorf("unsigned request has a signature, or the metadata a key: %+v", r)
			}
			continue
		}
		if r.SigAlg != sigRSASHA256 || !strings.Contains(md, `AuthnRequestsSigned="true"`) {
			t.Errorf("SigAlg = %q", r.SigAlg)
		}
		// With the certificate the metadata publishes.
		_, rest, _ := strings.Cut(md, "<ds:X509Certificate>")
		b64, _, _ := strings.Cut(rest, "</ds:X509Certificate>")
		der, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(r.Signed))
		if err := rsa.VerifyPKCS1v15(cert.PublicKey.(*rsa.PublicKey), crypto.SHA256, sum[:], r.Signature); err != nil {
			t.Errorf("signature over %q: %v", r.Signed, err)
		}
		// Every replica publishes the same certificate.
		again, err := New(o)
		if err != nil {
			t.Fatal(err)
		}
		if string(again.Metadata()) != md {
			t.Error("the metadata differs between two providers with one key")
		}
	}
}

func TestParseSigningKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, good := range [][]byte{
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
	} {
		if got, err := ParseSigningKey(good); err != nil || !got.Equal(key) {
			t.Errorf("ParseSigningKey: %v", err)
		}
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // A key that must be refused.
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]byte{
		"empty":   nil,
		"text":    []byte("secret"),
		"small":   pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(small)}),
		"public":  pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: p8}),
		"garbage": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("secret")}),
		"two":     append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})...),
	} {
		if _, err := ParseSigningKey(bad); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestMetadata(t *testing.T) {
	now := time.Now()
	idp := samltest.NewIDP(idpEntity, idpSSO)
	good := string(idp.Metadata())
	for name, c := range map[string]struct{ doc, want string }{
		"another entity":       {strings.Replace(good, idpEntity, "https://other.example/idp", 1), "does not describe the entity"},
		"no redirect binding":  {strings.Replace(good, "HTTP-Redirect", "HTTP-Artifact", 1), "HTTP-Redirect"},
		"http sign-on service": {strings.ReplaceAll(good, idpSSO, "http://idp.example/sso"), "not an https URL"},
		"no certificate":       {strings.Replace(good, `use="signing"`, `use="encryption"`, 1), "no signing certificate"},
		"valid until yesterday": {strings.Replace(good, "entityID=", `validUntil="`+now.Add(-24*time.Hour).UTC().Format(time.RFC3339)+`" entityID=`, 1),
			"was valid until"},
		"document type":      {`<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>` + good, "document type"},
		"a service provider": {strings.ReplaceAll(good, "IDPSSODescriptor", "SPSSODescriptor"), "not a SAML 2.0 identity provider"},
		"not a certificate":  {strings.Replace(good, "<ds:X509Certificate>", "<ds:X509Certificate>AAAA", 1), "no signing certificate can be used"},
		"metadata namespace": {strings.Replace(good, nsMetadata, "urn:example", 1), "does not describe the entity"},
		"too large":          {good + strings.Repeat(" ", MaxMetadata), "larger than"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseMetadata([]byte(c.doc), idpEntity, now)
			if !errors.Is(err, ErrProvider) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v; want one about %q", err, c.want)
			}
		})
	}
	t.Run("among others", func(t *testing.T) {
		_, body, _ := strings.Cut(good, "<!-- metadata may have comments -->")
		all := `<md:EntitiesDescriptor xmlns:md="` + nsMetadata + `">` +
			strings.Replace(strings.ReplaceAll(body, idpSSO, "https://other.example/sso"), idpEntity, "https://other.example/idp", 1) + body + `</md:EntitiesDescriptor>`
		m, err := parseMetadata([]byte(all), idpEntity, now)
		if err != nil {
			t.Fatal(err)
		}
		if m.sso != idpSSO || len(m.certs) != 1 {
			t.Errorf("sso %q, %d certificates", m.sso, len(m.certs))
		}
	})
}

func TestMetadataFromURL(t *testing.T) {
	idp := samltest.NewIDP(idpEntity, idpSSO)
	var down, moved atomic.Bool
	var fetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		switch {
		case down.Load():
			http.Error(w, "down", http.StatusServiceUnavailable)
		case moved.Load():
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case r.URL.Path == "/elsewhere":
			t.Error("a redirect was followed")
		default:
			_, _ = w.Write(idp.Metadata())
		}
	}))
	defer srv.Close()
	now := time.Now()
	clock := func() time.Time { return now }
	sp, err := New(Options{EntityID: spEntity, ACSURL: spACS, IDPEntityID: idpEntity, MetadataURL: srv.URL + "/metadata", Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if fetches.Load() != 0 {
		t.Fatal("New fetched the metadata")
	}
	ctx := context.Background()
	down.Store(true)
	if _, err := sp.AuthnRequestURL(ctx, "_a", "s"); !errors.Is(err, ErrProvider) {
		t.Fatalf("err = %v; want ErrProvider while the provider is down", err)
	}
	down.Store(false)
	for range 3 {
		if _, err := sp.AuthnRequestURL(ctx, "_a", "s"); err != nil {
			t.Fatal(err)
		}
	}
	if n := fetches.Load(); n != 2 {
		t.Fatalf("%d fetches; want 2 (one failed, one cached)", n)
	}
	// A failed refresh keeps what there was, and is tried again a minute
	// later, not at once.
	now = now.Add(MetadataTTL)
	moved.Store(true)
	for range 2 {
		if _, err := sp.AuthnRequestURL(ctx, "_a", "s"); err != nil {
			t.Fatal(err)
		}
	}
	if n := fetches.Load(); n != 3 {
		t.Fatalf("%d fetches; want 3", n)
	}
	now = now.Add(metadataRetry)
	moved.Store(false)
	if _, err := sp.AuthnRequestURL(ctx, "_a", "s"); err != nil || fetches.Load() != 4 {
		t.Fatalf("err %v, %d fetches; want 4", err, fetches.Load())
	}

	// With a file too, the file serves until the URL answers.
	down.Store(true)
	sp, err = New(Options{EntityID: spEntity, ACSURL: spACS, IDPEntityID: idpEntity, Metadata: idp.Metadata(), MetadataURL: srv.URL + "/metadata", Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.AuthnRequestURL(ctx, "_a", "s"); err != nil {
		t.Fatalf("with the file: %v", err)
	}
}

func TestNewRefuses(t *testing.T) {
	idp := samltest.NewIDP(idpEntity, idpSSO)
	good := Options{EntityID: spEntity, ACSURL: spACS, IDPEntityID: idpEntity, Metadata: idp.Metadata()}
	small, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // A key that must be refused.
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(o *Options){
		"no entity ID":      func(o *Options) { o.EntityID = "" },
		"http ACS":          func(o *Options) { o.ACSURL = "http://stowhouse.example/acs" },
		"no IdP entity ID":  func(o *Options) { o.IDPEntityID = "" },
		"no metadata":       func(o *Options) { o.Metadata = nil },
		"http metadata URL": func(o *Options) { o.MetadataURL = "http://idp.example/metadata" },
		"bad metadata":      func(o *Options) { o.Metadata = []byte("<a/>") },
		"small key":         func(o *Options) { o.SigningKey = small },
		"negative skew":     func(o *Options) { o.Skew = -time.Second },
	} {
		o := good
		change(&o)
		if _, err := New(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
