package sigstore

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/sigstore/sigstore-go/pkg/bundle"
)

// MaxBundleBytes bounds the bundle JSON ParseBundle reads. Real bundles are
// a few kilobytes (a certificate, a log entry, a statement); the bound only
// keeps a hostile upload from costing the parser unbounded memory.
const MaxBundleBytes = 4 << 20

// Bundle kinds.
const (
	KindDSSE             = "dsse"
	KindMessageSignature = "message_signature"
)

// InTotoPayloadType is the DSSE payload type of an in-toto statement, the
// only payload a DSSE bundle may carry here.
const InTotoPayloadType = "application/vnd.in-toto+json"

// Bundle is a parsed, not yet verified, sigstore bundle.
type Bundle struct {
	b *bundle.Bundle
	// Version is the bundle format version, "v0.1" to "v0.3".
	Version string
	// MediaType is the bundle's media type as written.
	MediaType string
	// Kind is KindDSSE, KindMessageSignature or KindCosignSignature.
	Kind string
	// payload is a cosign signature's simple signing payload, and image
	// the manifest digest it names.
	payload []byte
	image   Digest
}

// ParseBundle parses a bundle's protobuf JSON (media types v0.1 to v0.3)
// and checks its structure: content and verification material present, the
// inclusion proof or promise its version requires, no certificate chain in a
// v0.3 bundle, and, for a DSSE envelope, exactly one signature over an
// in-toto payload. It also reads a cosign signature document
// (CosignSignatureMediaType, see CosignLayer) as a bundle of
// KindCosignSignature. It verifies nothing.
func ParseBundle(data []byte) (*Bundle, error) {
	if len(data) > MaxBundleBytes {
		return nil, fmt.Errorf("%w: %d bytes, more than %d", ErrInvalidBundle, len(data), MaxBundleBytes)
	}
	if isCosignDocument(data) {
		return parseCosignDocument(data)
	}
	var b bundle.Bundle
	if err := b.UnmarshalJSON(data); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidBundle, err)
	}
	v, err := b.Version()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidBundle, err)
	}
	out := &Bundle{b: &b, Version: v, MediaType: b.MediaType, Kind: KindMessageSignature}
	if env := b.GetDsseEnvelope(); env != nil {
		out.Kind = KindDSSE
		if n := len(env.GetSignatures()); n != 1 {
			return nil, fmt.Errorf("%w: DSSE envelope has %d signatures, want 1", ErrInvalidBundle, n)
		}
		if env.GetPayloadType() != InTotoPayloadType {
			return nil, fmt.Errorf("%w: DSSE payload type %q, want %q", ErrInvalidBundle, env.GetPayloadType(), InTotoPayloadType)
		}
	} else if b.GetMessageSignature().GetMessageDigest() == nil {
		return nil, fmt.Errorf("%w: message signature has no digest", ErrInvalidBundle)
	}
	return out, nil
}

// Statement parses the DSSE payload as an in-toto statement. The statement
// is unverified: use it only as a hint (what the bundle claims to cover)
// until a Verify method has returned it.
func (b *Bundle) Statement() (*Statement, error) {
	env := b.b.GetDsseEnvelope()
	if env == nil {
		return nil, fmt.Errorf("%w: a message signature carries no statement", ErrInvalidBundle)
	}
	return ParseStatement(env.GetPayload())
}

// In-toto statement types this package reads.
const (
	StatementTypeV1  = "https://in-toto.io/Statement/v1"
	StatementTypeV01 = "https://in-toto.io/Statement/v0.1"
)

// Statement is an in-toto statement: what a DSSE attestation says about
// which artifacts.
type Statement struct {
	Type          string          `json:"_type"` //nolint:tagliatelle // The in-toto field name.
	Subjects      []Subject       `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate,omitempty"`
}

// Subject is one artifact a statement is about: its name and its digests,
// algorithm to lowercase hex.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// ParseStatement parses and checks an in-toto v1 or v0.1 statement: a known
// _type, at least one subject, every subject with at least one digest whose
// algorithm is non-empty and whose value is lowercase hex, and a non-empty
// predicate type. Strings must be valid UTF-8.
func ParseStatement(payload []byte) (*Statement, error) {
	if !utf8.Valid(payload) {
		return nil, fmt.Errorf("%w: statement is not UTF-8", ErrInvalidBundle)
	}
	var s Statement
	if err := json.Unmarshal(payload, &s); err != nil {
		return nil, fmt.Errorf("%w: statement: %w", ErrInvalidBundle, err)
	}
	switch {
	case s.Type != StatementTypeV1 && s.Type != StatementTypeV01:
		return nil, fmt.Errorf("%w: statement type %q is not in-toto v1 or v0.1", ErrInvalidBundle, s.Type)
	case len(s.Subjects) == 0:
		return nil, fmt.Errorf("%w: statement has no subject", ErrInvalidBundle)
	case s.PredicateType == "":
		return nil, fmt.Errorf("%w: statement has no predicate type", ErrInvalidBundle)
	}
	for i, sub := range s.Subjects {
		if len(sub.Digest) == 0 {
			return nil, fmt.Errorf("%w: statement subject %d has no digest", ErrInvalidBundle, i)
		}
		for alg, h := range sub.Digest {
			if _, err := hex.DecodeString(h); alg == "" || h == "" || err != nil || h != strings.ToLower(h) {
				return nil, fmt.Errorf("%w: statement subject %d: digest %q=%q is not lowercase hex", ErrInvalidBundle, i, alg, h)
			}
		}
	}
	return &s, nil
}

// HasSubject reports whether a subject of s has digest d.
func (s *Statement) HasSubject(d Digest) bool {
	want := hex.EncodeToString(d.Value)
	for _, sub := range s.Subjects {
		if sub.Digest[d.Algorithm] == want {
			return true
		}
	}
	return false
}
