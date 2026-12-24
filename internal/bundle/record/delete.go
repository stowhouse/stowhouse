package record

import (
	"fmt"
	"slices"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// Deleted is the record of a delete line (ADR 0045 section 4): replication
// sends it for a key whose row no longer exists on the source. Its rec is
// {"key": [...]}, the removed record's Key in its kind's order, one shape
// for every kind. Only the kinds a repository's change feed carries may
// be deleted (Deletable); attestations, SBOMs and the rest never are.
type Deleted struct {
	kind string
	// Fields is the removed record's key.
	Fields []string `json:"key"`
}

// deletableKeys maps each kind a delete line may name to its key's field
// names, in Key order; a field named "digest" holds a digest's text form.
var deletableKeys = map[string][]string{
	KindHostedName:    {"repo", "name"},
	KindHostedVersion: {"repo", "name", "version"},
	KindHostedFile:    {"repo", "path"},
	KindHostedDistTag: {"repo", "name", "tag"},
	KindOCIBlobLink:   {"repo", "name", "digest"},
	KindOCIManifest:   {"repo", "name", "digest"},
	KindOCITag:        {"repo", "name", "tag"},
}

// Deletable reports whether a delete line may name kind: the kinds of a
// repository's change feed (ADR 0045 section 1).
func Deletable(kind string) bool {
	_, ok := deletableKeys[kind]
	return ok
}

// NewDeleted returns the delete record of kind's record with key, or an
// error wrapping ErrInvalid when kind is not Deletable or key is not one
// of its keys.
func NewDeleted(kind string, key []string) (*Deleted, error) {
	d := &Deleted{kind: kind, Fields: slices.Clone(key)}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return d, nil
}

// Kind implements Record.
func (d *Deleted) Kind() string { return d.kind }

// Key implements Record: the removed record's key.
func (d *Deleted) Key() []string { return d.Fields }

// Digests implements Record: a delete references no blob.
func (*Deleted) Digests() []blob.Digest { return nil }

// Validate implements Record: the kind is Deletable, the key has its
// kind's fields, each non-empty and storable, and a digest field is a
// digest's text form.
func (d *Deleted) Validate() error {
	names, ok := deletableKeys[d.kind]
	if !ok {
		return invalid("kind %q cannot be deleted by a delete line", d.kind)
	}
	if len(d.Fields) != len(names) {
		return invalid("%s delete: key has %d fields, want %d %v", d.kind, len(d.Fields), len(names), names)
	}
	for i, name := range names {
		f := d.Fields[i]
		if err := checkFields(d.kind+" delete", name, f); err != nil {
			return err
		}
		if name == "digest" {
			if pd, err := blob.ParseDigest(f); err != nil || pd.String() != f {
				return invalid("%s delete: %s %q is not a digest", d.kind, name, f)
			}
		}
	}
	return nil
}

// decodeDelete decodes the rec of a delete line of kind strictly.
func decodeDelete(kind string, rec []byte) (*Deleted, error) {
	d := &Deleted{kind: kind}
	if err := strictUnmarshal(rec, d); err != nil {
		return nil, fmt.Errorf("%s delete: %w", kind, err)
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return d, nil
}

// EncodeDelete returns the delete line of d at its kind's current
// version, with its trailing newline.
func EncodeDelete(d *Deleted) ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	k, _, _ := LookupKind(d.kind)
	body, err := marshal(d)
	if err != nil {
		return nil, fmt.Errorf("record: encode %s delete: %w", d.kind, err)
	}
	line, err := marshal(Envelope{Kind: k.Name, V: k.V, Op: OpDelete, Rec: body})
	if err != nil {
		return nil, fmt.Errorf("record: encode %s delete: %w", d.kind, err)
	}
	if len(line) > MaxLine {
		return nil, invalid("%s: delete line of %d bytes is over %d", ident(d.kind, d.Fields...), len(line), MaxLine)
	}
	return append(line, '\n'), nil
}

// EncodeLine encodes l: a put with Encode, a delete with EncodeDelete.
func EncodeLine(l Line) ([]byte, error) {
	d, isDelete := l.Rec.(*Deleted)
	switch {
	case l.Op == OpDelete && isDelete:
		return EncodeDelete(d)
	case l.Op == OpPut && !isDelete && l.Rec != nil:
		return Encode(l.Rec)
	}
	return nil, invalid("line operation %q does not match its record", l.Op)
}
