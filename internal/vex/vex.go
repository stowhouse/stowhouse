// Package vex reads and writes VEX documents (Vulnerability Exploitability
// eXchange, ADR 0101): statements that a product is, or is not, affected by a
// vulnerability. It knows two formats, OpenVEX 0.2.0 and the vulnerability
// analyses of CycloneDX JSON, through one model, Statement.
//
// It decides nothing: whether a statement counts is the policy's to say.
package vex

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Formats.
const (
	FormatOpenVEX   = "openvex"
	FormatCycloneDX = "cyclonedx"
)

// Media types of the formats.
const (
	MediaTypeOpenVEX   = "application/openvex+json"
	MediaTypeCycloneDX = "application/vnd.cyclonedx+json"
)

// Versions of the formats written.
const (
	OpenVEXContext       = "https://openvex.dev/ns/v0.2.0"
	CycloneDXSpecVersion = "1.6"
)

// Status is what a statement says about a product, in OpenVEX's words.
type Status string

// Statuses.
const (
	// Affected: the product is affected. A waiver is this: the risk is
	// accepted, not gone.
	Affected           Status = "affected"
	NotAffected        Status = "not_affected"
	Fixed              Status = "fixed"
	UnderInvestigation Status = "under_investigation"
)

// OpenVEX's justifications of NotAffected.
const (
	ComponentNotPresent  = "component_not_present"
	CodeNotPresent       = "vulnerable_code_not_present"
	CodeNotInExecutePath = "vulnerable_code_not_in_execute_path"
	CodeNotControllable  = "vulnerable_code_cannot_be_controlled_by_adversary"
	MitigationsExist     = "inline_mitigations_already_exist"
)

// Statement says what one vulnerability means for some products.
type Statement struct {
	// Vulnerability is its ID and Aliases its other ones.
	Vulnerability string
	Aliases       []string
	Status        Status
	// Justification is one of OpenVEX's, for NotAffected; "" for none.
	Justification string
	// Impact says why it is not affected, and Action, which Affected needs,
	// what is done or to be done about it.
	Impact, Action string
	// Notes say how the status was found.
	Notes string
	// Timestamp is when it was stated; zero for the document's own.
	Timestamp time.Time
	Products  []Product
}

// Product is what a statement is about: a package version, or the bytes with
// a hash, and in it the components the vulnerability is in.
type Product struct {
	// PURL is its package URL, or "".
	PURL string
	// SHA256 is the lowercase hex hash of its bytes, or "".
	SHA256 string
	// Subcomponents are the package URLs of the components; none means the
	// product as a whole.
	Subcomponents []string
}

// Document is a VEX document to write.
type Document struct {
	// Author is who states it.
	Author     string
	Time       time.Time
	Statements []Statement
}

// id returns a UUID (RFC 9562, version 8) of the document's content, so that
// one written twice is recognised as the same.
func (d Document) id() string {
	b, _ := json.Marshal(d)
	h := sha256.Sum256(b)
	h[6], h[8] = h[6]&0x0f|0x80, h[8]&0x3f|0x80
	s := hex.EncodeToString(h[:16])
	return strings.Join([]string{s[:8], s[8:12], s[12:16], s[16:20], s[20:]}, "-")
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// Marshal returns d in format, one of the constants, valid against the
// format's published schema when d has a statement and an author, every
// Affected statement an Action, and every NotAffected one a Justification or
// an Impact. The media type goes with it.
func (d Document) Marshal(format string) (body []byte, mediaType string, err error) {
	var v any
	switch format {
	case FormatOpenVEX:
		v, mediaType = d.openVEX(), MediaTypeOpenVEX
	case FormatCycloneDX:
		v, mediaType = d.cycloneDX(), MediaTypeCycloneDX
	default:
		return nil, "", fmt.Errorf("vex: format %q is not %q or %q", format, FormatOpenVEX, FormatCycloneDX)
	}
	body, err = json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, "", fmt.Errorf("vex: %w", err)
	}
	return append(body, '\n'), mediaType, nil
}
