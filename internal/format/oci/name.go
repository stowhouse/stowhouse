package oci

import (
	"errors"
	"net/http"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
)

// MaxNameLen bounds an image name (the part of the client's repository
// name after the stowhouse repository), as many clients bound the whole
// reference.
const MaxNameLen = 255

// maxTagLen is the longest tag the spec allows.
const maxTagLen = 128

// ValidName reports whether name is an image name as the distribution spec
// defines it: path components (config.ValidOCIComponent) separated by
// '/', at most MaxNameLen bytes.
func ValidName(name string) bool {
	if name == "" || len(name) > MaxNameLen {
		return false
	}
	for c := range strings.SplitSeq(name, "/") {
		if !config.ValidOCIComponent(c) {
			return false
		}
	}
	return true
}

// ValidTag reports whether tag is a tag as the distribution spec defines
// it: [a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}.
func ValidTag(tag string) bool {
	if tag == "" || len(tag) > maxTagLen {
		return false
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_':
		case (c == '.' || c == '-') && i > 0:
		default:
			return false
		}
	}
	return true
}

// ParseDigest parses a digest in the spec's grammar
// (algorithm ":" encoded). stowhouse stores content under SHA-256 only: a
// well-formed digest of another algorithm is an *Error UNSUPPORTED, and
// anything else that is not a SHA-256 digest of 64 lowercase hex digits is
// an *Error DIGEST_INVALID; both are 400.
func ParseDigest(s string) (blob.Digest, error) {
	alg, enc, ok := strings.Cut(s, ":")
	if !ok || !validAlgorithm(alg) || !validEncoded(enc) {
		return blob.Digest{}, errorf(http.StatusBadRequest, CodeDigestInvalid, "invalid digest "+quote(s))
	}
	if alg != blob.Algorithm {
		return blob.Digest{}, errorf(http.StatusBadRequest, CodeUnsupported,
			"digest algorithm "+quote(alg)+" is not supported; stowhouse stores sha256 content only")
	}
	d, err := blob.ParseHex(enc)
	if err != nil {
		return blob.Digest{}, errorf(http.StatusBadRequest, CodeDigestInvalid, "invalid sha256 digest "+quote(s))
	}
	return d, nil
}

// validAlgorithm reports whether s is an algorithm in the digest grammar:
// [a-z0-9]+([+._-][a-z0-9]+)*.
func validAlgorithm(s string) bool {
	prevSep := true
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			prevSep = false
		case (c == '+' || c == '.' || c == '_' || c == '-') && !prevSep:
			prevSep = true
		default:
			return false
		}
	}
	return !prevSep
}

// validEncoded reports whether s is an encoded part in the digest grammar:
// [a-zA-Z0-9=_-]+.
func validEncoded(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '=', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// Reference is a manifest reference: a tag, or a digest.
type Reference struct {
	// Tag is the tag, or "" for a digest.
	Tag string
	// Digest is the digest, zero for a tag.
	Digest blob.Digest
}

// ParseReference parses the reference of a manifest request: a digest
// when it contains ':', otherwise a tag. A malformed digest is ParseDigest's
// DIGEST_INVALID (400). A well-formed digest of another algorithm, and a
// string that is neither digest nor tag, is an *Error MANIFEST_UNKNOWN
// (404): no manifest stowhouse holds can have it, and a client asking for
// one is told the manifest is not here rather than that its request is
// unsupported.
func ParseReference(s string) (Reference, error) {
	if strings.Contains(s, ":") {
		d, err := ParseDigest(s)
		var e *Error
		if errors.As(err, &e) && e.Code == CodeUnsupported {
			return Reference{}, errorf(http.StatusNotFound, CodeManifestUnknown, "manifest unknown: "+quote(s)+" is not a sha256 digest")
		}
		return Reference{Digest: d}, err
	}
	if !ValidTag(s) {
		return Reference{}, errorf(http.StatusNotFound, CodeManifestUnknown, "invalid tag "+quote(s))
	}
	return Reference{Tag: s}, nil
}

// quote quotes s for an error message, bounded so a long path does not
// make a long answer.
func quote(s string) string {
	const maxQuoted = 200
	if len(s) > maxQuoted {
		s = s[:maxQuoted] + "..."
	}
	return `"` + strings.ToValidUTF8(s, "?") + `"`
}
