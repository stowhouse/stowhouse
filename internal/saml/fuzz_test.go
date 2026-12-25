package saml

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/beevik/etree"

	"github.com/stowhouse/stowhouse/internal/saml/samltest"
)

// FuzzParseResponse changes an answer that the identity provider signed for
// ada and checks that ParseResponse never panics, refuses with ErrResponse,
// and accepts nothing that says anything but what was signed: whatever the
// change, the person is ada with her groups, or nobody.
//
// The input is a change and not a whole answer because every fuzzing
// process has an identity provider with a key of its own: an answer from
// the corpus would verify in none of them.
func FuzzParseResponse(f *testing.F) {
	now := time.Now().Truncate(time.Second)
	idp := samltest.NewIDP(idpEntity, idpSSO)
	idp.Now = func() time.Time { return now }
	sp, err := New(Options{EntityID: spEntity, ACSURL: spACS, IDPEntityID: idpEntity, Metadata: idp.Metadata(), Now: func() time.Time { return now }})
	if err != nil {
		f.Fatal(err)
	}
	groups := []string{"stowhouse-viewers", "staff"}
	var signed [3][]byte
	for i, sign := range [][2]bool{{true, false}, {false, true}, {true, true}} {
		doc := idp.Signed(samltest.Spec{Audience: spEntity, Recipient: spACS, InResponseTo: requestID, NameID: "ada@example.com",
			Attributes: []samltest.Attribute{{Name: "groups", Values: groups}}, SignAssertion: sign[0], SignResponse: sign[1]})
		if signed[i], err = doc.WriteToBytes(); err != nil {
			f.Fatal(err)
		}
	}
	f.Add(uint8(0), uint16(0), uint16(0), []byte(nil))
	f.Add(uint8(1), uint16(700), uint16(0), []byte("<!--x-->"))
	f.Add(uint8(0), uint16(900), uint16(15), []byte("root@example.com"))
	f.Add(uint8(2), uint16(40), uint16(0), []byte(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a"><saml:Issuer>`+idpEntity+`</saml:Issuer></saml:Assertion>`))
	f.Add(uint8(1), uint16(1200), uint16(17), []byte("stowhouse-admins"))
	f.Add(uint8(0), uint16(0), uint16(0), []byte(`<!DOCTYPE r [<!ENTITY a "stowhouse-admins">]>`))
	f.Add(uint8(2), uint16(300), uint16(4), []byte("sha1"))
	f.Fuzz(func(t *testing.T, which uint8, at, cut uint16, put []byte) {
		doc := signed[int(which)%len(signed)]
		i := int(at) % (len(doc) + 1)
		j := min(i+int(cut), len(doc))
		changed := slices.Concat(doc[:i], put, doc[j:])
		a, err := sp.ParseResponse(context.Background(), samltest.EncodeXML(string(changed)), requestID)
		if err != nil {
			if !errors.Is(err, ErrResponse) && !errors.Is(err, ErrStatus) {
				t.Fatalf("error wraps neither ErrResponse nor ErrStatus: %v", err)
			}
			return
		}
		if a.NameID != "ada@example.com" || !slices.Equal(a.Attributes["groups"], groups) || len(a.Attributes) != 1 {
			t.Fatalf("accepted %q with %v, which nobody signed:\n%s", a.NameID, a.Attributes, changed)
		}
	})
}

// FuzzParse checks that the scan before the XML parser never panics, and
// that what it accepts has no document type, processing instruction or
// comment left in it.
func FuzzParse(f *testing.F) {
	f.Add([]byte(`<a xmlns="urn:x" b="c"><d>text</d></a>`))
	f.Add([]byte(`<?xml version="1.0"?><!DOCTYPE a [<!ENTITY e "x">]><a>&e;</a>`))
	f.Add([]byte(`<a><!-- c --><?pi x?></a>`))
	f.Add([]byte(`<a b="1" b="2"/>`))
	f.Add([]byte("<a>\xff</a>"))
	f.Fuzz(func(t *testing.T, data []byte) {
		root, err := parse(data, false, MaxResponseElements)
		if err != nil {
			return
		}
		n := 0
		_ = walk(root, func(*etree.Element) error { n++; return nil })
		if n > MaxResponseElements {
			t.Fatalf("accepted %d elements", n)
		}
		out, err := docOf(root)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"<!DOCTYPE", "<!--", "<?"} {
			if bytes.Contains(out, []byte(bad)) {
				t.Fatalf("accepted a document with %s: %q", bad, data)
			}
		}
	})
}

func docOf(root *etree.Element) ([]byte, error) {
	d := etree.NewDocument()
	d.SetRoot(root.Copy())
	return d.WriteToBytes()
}
