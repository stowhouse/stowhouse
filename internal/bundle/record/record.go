// Package record is the bundle record format of ADR 0039: the NDJSON
// line that carries one row of stowhouse's state between installations.
// Bundles (internal/bundle) store these lines in a signed tar; replication
// (M5-REPL-1) streams the same lines over HTTP, so the format lives here,
// apart from the container.
//
// A line is an Envelope: the record's kind, the kind's version, an
// operation and the record itself. Every field added to or changed in a
// kind bumps its version. Decode is strict: unknown fields, unknown kinds
// and unknown versions are refused, because silently dropping a newer
// field could drop a security fact. A decoder is kept for every version
// ever shipped, so an older line always decodes.
package record

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// ErrInvalid is wrapped by every error for a line or record that breaks
// the format.
var ErrInvalid = errors.New("invalid bundle record")

// MaxLine is the largest encoded line, without its newline: a safety bound
// under ADR 0008, not a product limit. An npm version's metadata may carry
// a 32 MiB readme and an SBOM up to 50 000 components.
const MaxLine = 64 << 20

// Operations.
const (
	// OpPut writes the record. A bundle holds only puts.
	OpPut = "put"
	// OpDelete removes the record named by its key fields. Replication
	// sends it; a bundle reader refuses it.
	OpDelete = "delete"
)

// Kind names, in the dependency order bundles write them (ADR 0039
// section 2).
const (
	KindRuntimeRule       = "runtime_rule"
	KindRuntimeRepository = "runtime_repository"
	KindFederationRule    = "federation_rule"
	KindAttestation       = "attestation"
	KindSBOM              = "sbom"
	KindHostedName        = "hosted_name"
	KindHostedVersion     = "hosted_version"
	KindHostedFile        = "hosted_file"
	KindHostedDistTag     = "hosted_dist_tag"
	KindOCIBlobLink       = "oci_blob_link"
	KindOCIManifest       = "oci_manifest"
	KindOCITag            = "oci_tag"
	KindPromotion         = "promotion"
	KindDocument          = "document"
	KindArtifact          = "artifact"
	KindOSVFeed           = "osv_feed"
)

// Kind describes one record kind.
type Kind struct {
	// Name is the kind's name, as envelopes and bundle paths carry it.
	Name string
	// V is the version this build writes.
	V int
	// Table is the table the kind carries; child tables nested in it are
	// in Nested.
	Table  string
	Nested []string
	// decoders decode rec for each version this build reads.
	decoders map[int]func([]byte) (Record, error)
}

// Kinds lists every kind in dependency order: a kind comes after the kinds
// its records name. Attestations and SBOMs come before the hosted and OCI kinds so
// that an importer's publish-stage rules see them.
var Kinds = []Kind{
	{Name: KindRuntimeRule, V: 1, Table: "runtime_rules", decoders: decoderFor[RuntimeRule]()},
	{Name: KindRuntimeRepository, V: 1, Table: "runtime_repositories", decoders: decoderFor[RuntimeRepository]()},
	{Name: KindFederationRule, V: 1, Table: "federation_rules", decoders: decoderFor[FederationRule]()},
	{Name: KindAttestation, V: 1, Table: "attestations", decoders: decoderFor[Attestation]()},
	{Name: KindSBOM, V: 1, Table: "sboms", Nested: []string{"sbom_components"}, decoders: decoderFor[SBOM]()},
	{Name: KindHostedName, V: 1, Table: "hosted_names", decoders: decoderFor[HostedName]()},
	{Name: KindHostedVersion, V: 1, Table: "hosted_versions", Nested: []string{"hosted_files"}, decoders: decoderFor[HostedVersion]()},
	{Name: KindHostedFile, V: 1, Table: "hosted_files", decoders: decoderFor[HostedFile]()},
	{Name: KindHostedDistTag, V: 1, Table: "hosted_dist_tags", decoders: decoderFor[HostedDistTag]()},
	{Name: KindOCIBlobLink, V: 1, Table: "oci_blob_links", decoders: decoderFor[OCIBlobLink]()},
	{Name: KindOCIManifest, V: 1, Table: "oci_manifests", Nested: []string{"oci_manifest_refs"}, decoders: decoderFor[OCIManifest]()},
	{Name: KindOCITag, V: 2, Table: "oci_tags", decoders: ociTagDecoders()},
	{Name: KindPromotion, V: 1, Table: "promotions", decoders: decoderFor[Promotion]()},
	{Name: KindDocument, V: 1, Table: "documents", decoders: decoderFor[Document]()},
	{Name: KindArtifact, V: 1, Table: "artifacts", decoders: decoderFor[Artifact]()},
	{Name: KindOSVFeed, V: 1, Table: "osv_feeds", Nested: []string{"osv_malicious"}, decoders: decoderFor[OSVFeed]()},
}

// LookupKind returns the kind named name and its position in Kinds.
func LookupKind(name string) (Kind, int, bool) {
	for i, k := range Kinds {
		if k.Name == name {
			return k, i, true
		}
	}
	return Kind{}, -1, false
}

// Record is one decoded record of any kind.
type Record interface {
	// Kind is the record's kind name.
	Kind() string
	// Key is the record's key: the fields that identify it in every
	// installation, in order. Records of a kind are ordered by Key,
	// compared field by field in byte order (CompareKeys).
	Key() []string
	// Digests are the blobs the record references, which a bundle must
	// carry.
	Digests() []blob.Digest
	// Validate checks the record's invariants, as the store would on
	// writing it, and returns an error wrapping ErrInvalid.
	Validate() error
}

// recordPtr is a pointer to a record value that decodes into itself.
type recordPtr[T any] interface {
	*T
	Record
}

// decoderFor returns the version-1 decoder of record type T.
func decoderFor[T any, P recordPtr[T]]() map[int]func([]byte) (Record, error) {
	return map[int]func([]byte) (Record, error){
		1: func(b []byte) (Record, error) {
			var v T
			if err := strictUnmarshal(b, &v); err != nil {
				return nil, err
			}
			return P(&v), nil
		},
	}
}

// Envelope is one line of the record format.
type Envelope struct {
	Kind string          `json:"kind"`
	V    int             `json:"v"`
	Op   string          `json:"op"`
	Rec  json.RawMessage `json:"rec"`
}

// Line is a decoded line: its envelope fields and the record.
type Line struct {
	Kind string
	V    int
	Op   string
	Rec  Record
}

// Encode returns the line of rec (an OpPut at its kind's current version)
// with its trailing newline. Encoding is deterministic: the same record
// always gives the same bytes.
func Encode(rec Record) ([]byte, error) {
	k, _, ok := LookupKind(rec.Kind())
	if !ok {
		return nil, fmt.Errorf("%w: unknown kind %q", ErrInvalid, rec.Kind())
	}
	line, err := encodeEnvelope(k, OpPut, rec)
	if err != nil {
		return nil, fmt.Errorf("record: encode %s: %w", k.Name, err)
	}
	if n := len(line) - 1; n > MaxLine {
		return nil, fmt.Errorf("%w: %s: line of %d bytes is over %d", ErrInvalid, ident(k.Name, rec.Key()...), n, MaxLine)
	}
	return line, nil
}

// encodeEnvelope returns the line of the Envelope that carries rec, with its
// newline: compact JSON without HTML escaping. The envelope is written
// around the record rather than marshalled with it, which would scan and
// copy the record, up to MaxLine bytes, once more. Kind and operation names
// need no escaping.
func encodeEnvelope(k Kind, op string, rec Record) ([]byte, error) {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, `{"kind":"%s","v":%d,"op":"%s","rec":`, k.Name, k.V, op)
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rec); err != nil {
		return nil, err
	}
	buf.Truncate(buf.Len() - 1) // Encode ends with a newline.
	buf.WriteString("}\n")
	return buf.Bytes(), nil
}

// Decode decodes one line (without its newline) strictly and validates
// its record. ops lists the operations the caller accepts.
func Decode(line []byte, ops ...string) (Line, error) {
	if len(line) > MaxLine {
		return Line{}, fmt.Errorf("%w: line of %d bytes is over %d", ErrInvalid, len(line), MaxLine)
	}
	var env Envelope
	if err := strictUnmarshal(line, &env); err != nil {
		return Line{}, err
	}
	k, _, ok := LookupKind(env.Kind)
	if !ok {
		return Line{}, fmt.Errorf("%w: unknown kind %q", ErrInvalid, env.Kind)
	}
	dec, ok := k.decoders[env.V]
	if !ok {
		return Line{}, fmt.Errorf("%w: kind %s version %d is not known to this build (it reads up to %d)", ErrInvalid, k.Name, env.V, k.V)
	}
	if !slices.Contains(ops, env.Op) {
		return Line{}, fmt.Errorf("%w: %s operation %q is not accepted here", ErrInvalid, k.Name, env.Op)
	}
	if env.Op == OpDelete {
		d, err := decodeDelete(k.Name, env.Rec)
		if err != nil {
			return Line{}, err
		}
		return Line{Kind: env.Kind, V: env.V, Op: env.Op, Rec: d}, nil
	}
	if env.Op != OpPut {
		return Line{}, fmt.Errorf("%w: %s operation %q is not supported by this build", ErrInvalid, k.Name, env.Op)
	}
	rec, err := dec(env.Rec)
	if err != nil {
		return Line{}, fmt.Errorf("%s: %w", k.Name, err)
	}
	if err := rec.Validate(); err != nil {
		return Line{}, err
	}
	return Line{Kind: env.Kind, V: env.V, Op: env.Op, Rec: rec}, nil
}

// strictUnmarshal decodes exactly one JSON value from b into v, refusing
// unknown fields and trailing data.
func strictUnmarshal(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data after the JSON value", ErrInvalid)
	}
	return nil
}

// CompareKeys compares two keys field by field in byte order, a shorter
// key first when one is a prefix of the other.
func CompareKeys(a, b []string) int {
	return slices.Compare(a, b)
}

// storable reports whether s fits a Postgres text column.
func storable(s string) bool { return utf8.ValidString(s) && strings.IndexByte(s, 0) < 0 }

// invalid returns an ErrInvalid error.
func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// ident names a record in messages: its kind and its quoted key fields,
// which come from untrusted input.
func ident(kind string, fields ...string) string {
	var b strings.Builder
	b.WriteString(kind)
	for _, f := range fields {
		b.WriteByte(' ')
		b.WriteString(strconv.Quote(f))
	}
	return b.String()
}

// checkFields returns an error naming the first field that is empty
// (when required) or not storable. fields alternates names and values; a
// name ending in "?" is optional.
func checkFields(what string, fields ...string) error {
	for i := 0; i+1 < len(fields); i += 2 {
		name, v := fields[i], fields[i+1]
		optional := strings.HasSuffix(name, "?")
		name = strings.TrimSuffix(name, "?")
		if v == "" && !optional {
			return invalid("%s: %s is required", what, name)
		}
		if !storable(v) {
			return invalid("%s: %s is not valid UTF-8 or contains NUL", what, name)
		}
	}
	return nil
}
