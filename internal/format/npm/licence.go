package npm

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"strings"

	"github.com/stowhouse/stowhouse/internal/licence"
)

// licenceFields holds a version manifest's "license" and "licenses"
// members, by exact name, as the licence rule reads them (ADR 0031).
type licenceFields struct {
	license, licenses jsontext.Value
	// oversized is set when either member is longer than
	// maxLicenceBytes: it is not kept, so that a packument's summary stays
	// proportional to its number of versions, and the licence is unknown.
	oversized bool
}

// maxLicenceBytes bounds a kept "license" or "licenses" member: a real
// one is a few dozen bytes, and an SPDX expression may not exceed
// licence.MaxExpressionLen anyway.
const maxLicenceBytes = licence.MaxExpressionLen

// read consumes the value of member field into f when it is one of the
// licence members, and reports whether it was.
func (f *licenceFields) read(dec *jsontext.Decoder, field string) (bool, error) {
	var dst *jsontext.Value
	switch field {
	case "license":
		dst = &f.license
	case "licenses":
		dst = &f.licenses
	default:
		return false, nil
	}
	v, err := dec.ReadValue()
	switch {
	case err != nil:
		return true, err
	case len(v) > maxLicenceBytes:
		f.oversized = true
	default:
		*dst = bytes.Clone(v)
	}
	return true, nil
}

// licences returns the manifest's declared licence as the licence rule
// takes it, or nil when it declares none it can use:
//
//   - "license" as a string (an SPDX expression, or "UNLICENSED" or
//     "SEE LICENSE IN <file>", which the rule reports as not an SPDX
//     expression), or the legacy object form's "type";
//   - otherwise the legacy "licenses" array of such objects (or strings),
//     which meant a choice between them: one expression joining them with
//     OR. An entry without a usable type makes the whole licence unknown.
func (f licenceFields) licences() []string {
	if f.oversized {
		return []string{fmt.Sprintf("(a license member of more than %d bytes)", maxLicenceBytes)}
	}
	if s := licenceValue(f.license); s != "" {
		return []string{s}
	}
	var list []json.RawMessage
	if len(f.licenses) == 0 || json.Unmarshal(f.licenses, &list) != nil || len(list) == 0 {
		return nil
	}
	types := make([]string, len(list))
	for i, raw := range list {
		if types[i] = licenceValue(raw); types[i] == "" {
			return nil
		}
	}
	if len(types) == 1 {
		return types
	}
	return []string{"(" + strings.Join(types, ") OR (") + ")"}
}

// licenceValue is a "license" value: a non-empty string, or an object's
// "type" member (by exact name) when it is one; "" otherwise.
func licenceValue(raw []byte) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return ""
	}
	if json.Unmarshal(obj["type"], &s) == nil {
		return strings.TrimSpace(s)
	}
	return ""
}

// StoredLicences returns the declared licence in a hosted version's
// stored manifest (meta.HostedVersion.Metadata), or nil: what its publish
// was judged by, and so what its promotion (internal/promote) is judged by.
func StoredLicences(metadata []byte) []string { return manifestLicences(metadata) }

// manifestLicences reads the declared licence of the version manifest raw
// (a JSON object): see licenceFields.licences. A manifest that is not an
// object declares none.
func manifestLicences(raw []byte) []string {
	var f licenceFields
	dec := newDecoder(bytes.NewReader(raw))
	err := members(dec, func(field string) error {
		ok, err := f.read(dec, field)
		if !ok {
			return dec.SkipValue()
		}
		return err
	})
	if err != nil {
		return nil
	}
	return f.licences()
}
