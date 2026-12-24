package npm

import (
	"bytes"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
)

// errBadBody is wrapped by the errors of a PUT body that is not the
// packument shape npm sends.
var errBadBody = errors.New("npm: malformed publish body")

// putBody is a packument as npm PUTs it: to publish (one version and its
// tarball in "_attachments"), or, without attachments, to deprecate or to
// unpublish versions (the packument npm fetched, changed).
type putBody struct {
	// name is the top-level "name", or "" when absent.
	name string
	// versions are the manifests of "versions" by version, each a JSON
	// object as sent, or nil when the body has no "versions" (or null);
	// order is their document order.
	versions map[string]jsontext.Value
	order    []string
	// distTags are "dist-tags", tag to version, or nil when absent.
	distTags map[string]string
	// attachments are the entries of "_attachments".
	attachments []attachment
}

// attachment is one "_attachments" entry: a tarball, base64-encoded in
// its "data", which parsePutBody hands to its dataSink, not kept here.
type attachment struct {
	// name is the entry's key, the tarball's file name as npm names it.
	name string
	// length is the declared decoded length, or -1 when absent.
	length int64
}

// base64Reader turns a base64 decoding error into errBadBody.
type base64Reader struct{ r io.Reader }

func (b *base64Reader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	var ce base64.CorruptInputError
	switch {
	case errors.As(err, &ce):
		return n, fmt.Errorf("%w: _attachments data is not base64 (at byte %d)", errBadBody, int64(ce))
	case errors.Is(err, io.ErrUnexpectedEOF):
		return n, fmt.Errorf("%w: _attachments data is truncated base64", errBadBody)
	}
	return n, err
}

// parsePutBody reads a PUT packument from r. Like every packument pass, it
// rejects duplicate member names and invalid UTF-8, so the manifest stored
// is the manifest checked. Only the members a hosted repository uses are
// kept; the rest (readme, maintainers, time, _rev, ...) are skipped. The
// caller bounds r. Errors wrap errBadBody, except an error reading r or
// from sink, which passes through (a *http.MaxBytesError for a body over
// the limit, an upload's error).
//
// Each attachment's base64 "data" goes to sink as it is read
// (attachmentFilter), never held whole: memory is bounded by the rest of
// the document, whatever the tarball's size.
func parsePutBody(r io.Reader, sink dataSink) (b *putBody, err error) {
	filter := newAttachmentFilter(r, sink)
	defer func() {
		if err != nil {
			filter.close(err)
		}
	}()
	er := &errReader{r: filter}
	dec := newDecoder(er)
	b = &putBody{}
	err = members(dec, func(name string) error {
		switch name {
		case "name":
			if dec.PeekKind() != '"' {
				return fmt.Errorf("%w: name is not a string", errBadBody)
			}
			tok, err := dec.ReadToken()
			b.name = tok.String()
			return err
		case "versions":
			return b.readVersions(dec)
		case "dist-tags":
			return b.readDistTags(dec)
		case "_attachments":
			return b.readAttachments(dec)
		default:
			return dec.SkipValue()
		}
	})
	if err == nil {
		err = end(dec)
	}
	switch {
	case er.err != nil:
		// The body failed to arrive (or was over the limit), whatever
		// the parser made of the part it got.
		return nil, er.err
	case err != nil:
		return nil, badBody(err)
	}
	return b, nil
}

// errReader records the first error of r other than io.EOF.
type errReader struct {
	r   io.Reader
	err error
}

func (e *errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && e.err == nil {
		e.err = err
	}
	return n, err
}

// badBody marks a malformed document (errMalformed, which members and end
// return for JSON errors) as errBadBody; I/O errors pass through.
func badBody(err error) error {
	if errors.Is(err, errMalformed) && !errors.Is(err, errBadBody) {
		return fmt.Errorf("%w: %w", errBadBody, err)
	}
	return err
}

func (b *putBody) readVersions(dec *jsontext.Decoder) error {
	if dec.PeekKind() == 'n' {
		return dec.SkipValue()
	}
	b.versions = map[string]jsontext.Value{}
	return members(dec, func(v string) error {
		if dec.PeekKind() != '{' {
			return fmt.Errorf("%w: versions[%q] is not an object", errBadBody, v)
		}
		raw, err := dec.ReadValue()
		if err != nil {
			return err
		}
		b.versions[v] = bytes.Clone(raw)
		b.order = append(b.order, v)
		return nil
	})
}

func (b *putBody) readDistTags(dec *jsontext.Decoder) error {
	if dec.PeekKind() == 'n' {
		return dec.SkipValue()
	}
	b.distTags = map[string]string{}
	return members(dec, func(tag string) error {
		if dec.PeekKind() != '"' {
			return fmt.Errorf("%w: dist-tags[%q] is not a string", errBadBody, tag)
		}
		tok, err := dec.ReadToken()
		b.distTags[tag] = tok.String()
		return err
	})
}

func (b *putBody) readAttachments(dec *jsontext.Decoder) error {
	if dec.PeekKind() == 'n' {
		return dec.SkipValue()
	}
	return members(dec, func(file string) error {
		a := attachment{name: file, length: -1}
		data := false
		err := members(dec, func(field string) error {
			switch field {
			case "data":
				if dec.PeekKind() != '"' {
					return fmt.Errorf("%w: _attachments[%q].data is not a string", errBadBody, file)
				}
				// The filter passed the string on as "".
				data = true
				return dec.SkipValue()
			case "length":
				if dec.PeekKind() != '0' {
					return fmt.Errorf("%w: _attachments[%q].length is not a number", errBadBody, file)
				}
				tok, err := dec.ReadToken()
				if err != nil {
					return err
				}
				n, err := tok.Int()
				if err != nil || n < 0 {
					return fmt.Errorf("%w: _attachments[%q].length is not a byte count", errBadBody, file)
				}
				a.length = n
				return nil
			default:
				return dec.SkipValue()
			}
		})
		if err != nil {
			return err
		}
		if !data {
			return fmt.Errorf("%w: _attachments[%q] has no data", errBadBody, file)
		}
		b.attachments = append(b.attachments, a)
		return nil
	})
}

// manifest is what a hosted repository reads from a version manifest.
type manifest struct {
	name, version string
	// deprecated is the "deprecated" message, "" when absent or not a
	// string.
	deprecated string
	// shasum and integrity are dist.shasum and dist.integrity, or "".
	shasum, integrity string
}

// readManifest reads raw, a manifest parsePutBody kept, by exact member
// names (encoding/json would also match "Version").
func readManifest(raw jsontext.Value) (manifest, error) {
	var m manifest
	dec := newDecoder(bytes.NewReader(raw))
	str := func(dst *string) error {
		if dec.PeekKind() != '"' {
			return dec.SkipValue()
		}
		tok, err := dec.ReadToken()
		*dst = tok.String()
		return err
	}
	err := members(dec, func(field string) error {
		switch field {
		case "name":
			return str(&m.name)
		case "version":
			return str(&m.version)
		case "deprecated":
			return str(&m.deprecated)
		case "dist":
			if dec.PeekKind() != '{' {
				return dec.SkipValue()
			}
			return members(dec, func(k string) error {
				switch k {
				case "shasum":
					return str(&m.shasum)
				case "integrity":
					return str(&m.integrity)
				}
				return dec.SkipValue()
			})
		}
		return dec.SkipValue()
	})
	return m, badBody(err)
}
