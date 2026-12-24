package npm

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"time"
)

// errMalformed is wrapped by errors for an upstream packument that is not
// the JSON object shape npm documents.
var errMalformed = errors.New("npm: malformed packument")

// newDecoder returns the decoder every pass uses. jsontext's defaults reject
// duplicate object member names and invalid UTF-8, so stowhouse and the
// client can never read different values from one document (a client that
// keeps the last duplicate "versions" entry while stowhouse evaluated the
// first).
func newDecoder(r io.Reader) *jsontext.Decoder { return jsontext.NewDecoder(r) }

// summary is what the first pass over a packument learns. Its size is
// proportional to the number of versions (their names and publish times),
// never to the document's size: version manifests, the readme and every
// other member are skipped token by token without being held.
type summary struct {
	// name is the top-level "name" member when it is a string, else "".
	name string
	// versions are the keys of "versions", in document order.
	versions []string
	// mismatched are the keys of "versions" whose manifest has a "version"
	// member that is not a string equal to the key. The rewrite drops those
	// manifests, so they must count as refused everywhere else (dist-tags,
	// the "latest" choice).
	mismatched map[string]bool
	// published maps a version to its "time" entry. A version with no
	// entry, or one that does not parse as RFC 3339, is absent.
	published map[string]time.Time
	// licences maps a version to its manifest's declared licence
	// (licenceFields.licences); a version declaring none is absent.
	licences map[string][]string
	// attested are the versions whose manifest's dist has an
	// "attestations" object: the registry lists provenance or publish
	// attestations for them (the provenance rules' metadata hint).
	attested map[string]bool
	// modified is the raw time.modified string, or "".
	modified string
	// unpublished is set when time.unpublished is present.
	unpublished *unpublished
}

// unpublished is the registry's record of an unpublished package.
type unpublished struct {
	Time     string   `json:"time"`
	Versions []string `json:"versions"`
}

// scan reads a whole packument and returns its summary. It also checks the
// document is well formed: a JSON object with nothing after it, whose
// "versions" (if present) is an object of objects and whose "time" (if
// present) is an object. Because the second pass reads the same bytes
// (verified against the same digest), a document scan accepts cannot fail
// to parse in the second pass.
//
// "time" may come before or after "versions"; the npm registry writes it
// after, other registries do not promise an order. Collecting both here is
// why the rewrite takes two passes over the cached document instead of
// buffering one part of it.
func scan(r io.Reader) (*summary, error) {
	dec := newDecoder(r)
	s := &summary{published: map[string]time.Time{}, mismatched: map[string]bool{}, licences: map[string][]string{}, attested: map[string]bool{}}
	err := members(dec, func(name string) error {
		switch name {
		case "name":
			var err error
			s.name, err = readName(dec)
			return err
		case "versions":
			return s.scanVersions(dec)
		case "time":
			return s.scanTime(dec, "")
		default:
			return dec.SkipValue()
		}
	})
	if err != nil {
		return nil, err
	}
	return s, end(dec)
}

func (s *summary) scanVersions(dec *jsontext.Decoder) error {
	if dec.PeekKind() == 'n' {
		return dec.SkipValue()
	}
	return members(dec, func(v string) error {
		if dec.PeekKind() != '{' {
			return fmt.Errorf("%w: versions[%q] is not an object", errMalformed, v)
		}
		s.versions = append(s.versions, v)
		var lf licenceFields
		err := members(dec, func(field string) error {
			if ok, err := lf.read(dec, field); ok {
				return err
			}
			if field == "dist" {
				has, err := hasAttestations(dec)
				s.attested[v] = s.attested[v] || has
				return err
			}
			if field != "version" {
				return dec.SkipValue()
			}
			if dec.PeekKind() != '"' {
				s.mismatched[v] = true
				return dec.SkipValue()
			}
			tok, err := dec.ReadToken()
			if err != nil {
				return err
			}
			if tok.String() != v {
				s.mismatched[v] = true
			}
			return nil
		})
		if l := lf.licences(); l != nil {
			s.licences[v] = l
		}
		return err
	})
}

// hasAttestations reads a manifest's "dist" value and reports whether it
// is an object with an "attestations" member that is an object.
func hasAttestations(dec *jsontext.Decoder) (bool, error) {
	if dec.PeekKind() != '{' {
		return false, dec.SkipValue()
	}
	has := false
	err := members(dec, func(name string) error {
		has = has || (name == "attestations" && dec.PeekKind() == '{')
		return dec.SkipValue()
	})
	return has, err
}

// manifestMismatched reports whether the manifest raw (an object) has a
// "version" member, by exact name, that is not a string equal to key.
func manifestMismatched(raw jsontext.Value, key string) (bool, error) {
	dec := newDecoder(bytes.NewReader(raw))
	mismatched := false
	err := members(dec, func(field string) error {
		if field != "version" {
			return dec.SkipValue()
		}
		if dec.PeekKind() != '"' {
			mismatched = true
			return dec.SkipValue()
		}
		tok, err := dec.ReadToken()
		if err != nil {
			return err
		}
		mismatched = tok.String() != key
		return nil
	})
	return mismatched, err
}

// readName reads the top-level "name" member: its string value, or "" for
// any other JSON value.
func readName(dec *jsontext.Decoder) (string, error) {
	if dec.PeekKind() != '"' {
		return "", dec.SkipValue()
	}
	tok, err := dec.ReadToken()
	if err != nil {
		return "", err
	}
	return tok.String(), nil
}

// scanTime reads the "time" object. With only set, it keeps that one
// version's entry and skips the rest, so the tarball path holds one time,
// not one per version.
func (s *summary) scanTime(dec *jsontext.Decoder, only string) error {
	if dec.PeekKind() == 'n' {
		return dec.SkipValue()
	}
	return members(dec, func(k string) error {
		switch {
		case k == "unpublished":
			if dec.PeekKind() != '{' {
				return dec.SkipValue()
			}
			raw, err := dec.ReadValue()
			if err != nil {
				return err
			}
			var u unpublished
			if err := json.Unmarshal(raw, &u); err != nil {
				return fmt.Errorf("%w: time.unpublished: %w", errMalformed, err)
			}
			s.unpublished = &u
			return nil
		case dec.PeekKind() != '"', only != "" && k != only:
			return dec.SkipValue()
		}
		tok, err := dec.ReadToken()
		if err != nil {
			return err
		}
		switch k {
		case "modified":
			s.modified = tok.String()
		case "created":
		default:
			if t, err := time.Parse(time.RFC3339Nano, tok.String()); err == nil {
				s.published[k] = t
			}
		}
		return nil
	})
}

// versionFacts is what the tarball path needs about one version.
type versionFacts struct {
	// name is the top-level "name" member when it is a string, else "".
	name string
	// found reports the version is in "versions".
	found bool
	// mismatched reports that the manifest has a "version" member that is
	// not a string equal to its key; the packument rewrite drops such a
	// manifest, so the tarball path refuses it too.
	mismatched bool
	// published is its "time" entry, or zero.
	published time.Time
	// licences is its manifest's declared licence, or nil.
	licences []string
	// dist is its manifest's "dist" object.
	dist dist
	// stale is set by upstreamVersion when the packument was served past
	// its TTL because upstream failed (upstream.Document.Stale).
	stale bool
	// unpublished is set when time.unpublished is present.
	unpublished *unpublished
}

// dist is the part of a version manifest's "dist" the tarball and
// attestation paths use.
type dist struct {
	Tarball   string `json:"tarball"`
	Integrity string `json:"integrity"`
	Shasum    string `json:"shasum"`
	// Attestations is dist.attestations as sent, read with
	// attestationsURL: a value of another shape must not make the
	// manifest unreadable, so it is not decoded here.
	Attestations json.RawMessage `json:"attestations"`
	// Signatures is dist.signatures as sent, the registry's signatures of
	// the version (registrySignatures), undecoded for the same reason.
	Signatures json.RawMessage `json:"signatures"`
}

// attestationsURL is dist.attestations.url, and whether dist.attestations
// is an object at all (the registry lists attestations for the version).
// A url that is not a string is "".
func (d dist) attestationsURL() (string, bool) {
	var a map[string]json.RawMessage
	if len(d.Attestations) == 0 || d.Attestations[0] != '{' || json.Unmarshal(d.Attestations, &a) != nil {
		return "", false
	}
	var u string
	_ = json.Unmarshal(a["url"], &u)
	return u, true
}

// lookup streams a packument for one version's facts. Only that version's
// manifest is decoded; every other member is skipped token by token.
func lookup(r io.Reader, version string) (versionFacts, error) {
	dec := newDecoder(r)
	var f versionFacts
	err := members(dec, func(name string) error {
		switch name {
		case "name":
			var err error
			f.name, err = readName(dec)
			return err
		case "versions":
			if dec.PeekKind() == 'n' {
				return dec.SkipValue()
			}
			return members(dec, func(v string) error {
				if v != version {
					return dec.SkipValue()
				}
				raw, err := dec.ReadValue()
				if err != nil {
					return err
				}
				var m struct {
					Dist dist `json:"dist"`
				}
				if err := json.Unmarshal(raw, &m); err != nil {
					return fmt.Errorf("%w: versions[%q]: %w", errMalformed, v, err)
				}
				f.found, f.dist = true, m.Dist
				f.licences = manifestLicences(raw)
				// Read "version" by exact member name, as the rewrite
				// does: encoding/json would also match "Version".
				mismatched, err := manifestMismatched(raw, v)
				f.mismatched = mismatched
				return err
			})
		case "time":
			s := &summary{published: map[string]time.Time{}}
			if err := s.scanTime(dec, version); err != nil {
				return err
			}
			f.published, f.unpublished = s.published[version], s.unpublished
			return nil
		default:
			return dec.SkipValue()
		}
	})
	if err != nil {
		return versionFacts{}, err
	}
	return f, end(dec)
}

// members reads one JSON object, calling fn with each member name while the
// decoder is positioned at that member's value. fn must consume the value
// exactly. A value that is not an object fails with errMalformed.
func members(dec *jsontext.Decoder, fn func(name string) error) error {
	tok, err := dec.ReadToken()
	if err != nil {
		return wrapSyntax(err)
	}
	if tok.Kind() != '{' {
		return fmt.Errorf("%w: %s is a JSON %s, want an object", errMalformed, pointer(dec), tok.Kind())
	}
	for dec.PeekKind() != '}' {
		tok, err := dec.ReadToken()
		if err != nil {
			return wrapSyntax(err)
		}
		if err := fn(tok.String()); err != nil {
			return wrapSyntax(err)
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return wrapSyntax(err)
	}
	return nil
}

func pointer(dec *jsontext.Decoder) string {
	if p := dec.StackPointer(); p != "" {
		return string(p)
	}
	return "document"
}

// end checks nothing follows the top-level value.
func end(dec *jsontext.Decoder) error {
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("%w: data after the top-level object", errMalformed)
		}
		return wrapSyntax(err)
	}
	return nil
}

// wrapSyntax marks JSON syntax errors as errMalformed so callers can tell a
// bad document from an I/O failure. An I/O error (including a blob digest
// mismatch) passes through.
func wrapSyntax(err error) error {
	var se *jsontext.SyntacticError
	if errors.As(err, &se) && !errors.Is(err, errMalformed) {
		return fmt.Errorf("%w: %w", errMalformed, err)
	}
	if (errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)) && !errors.Is(err, errMalformed) {
		return fmt.Errorf("%w: %w", errMalformed, err)
	}
	return err
}
