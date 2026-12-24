package record

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
)

// deleteSamples returns one delete record of every Deletable kind.
func deleteSamples() []*Deleted {
	d := dg("blob").String()
	keys := map[string][]string{
		KindHostedName:    {"npm-internal", "left-pad"},
		KindHostedVersion: {"npm-internal", "left-pad", "1.3.0"},
		KindHostedFile:    {"files", "a/b.txt"},
		KindHostedDistTag: {"npm-internal", "left-pad", "latest"},
		KindOCIBlobLink:   {"oci", "app", d},
		KindOCIManifest:   {"oci", "app", d},
		KindOCITag:        {"oci", "app", "v1"},
	}
	var out []*Deleted
	for _, k := range Kinds {
		if key, ok := keys[k.Name]; ok {
			out = append(out, &Deleted{kind: k.Name, Fields: key})
		}
	}
	return out
}

// TestDeleteLines checks the delete line of every deletable kind: it
// encodes as {"key": [...]}, decodes back where deletes are accepted, and
// is refused where only puts are (a bundle).
func TestDeleteLines(t *testing.T) {
	samples := deleteSamples()
	if len(samples) != len(deletableKeys) {
		t.Fatalf("%d samples for %d deletable kinds", len(samples), len(deletableKeys))
	}
	for _, d := range samples {
		line, err := EncodeDelete(d)
		if err != nil {
			t.Fatalf("%s: %v", d.Kind(), err)
		}
		if !bytes.Contains(line, []byte(`"op":"delete","rec":{"key":[`)) || !bytes.HasSuffix(line, []byte("\n")) {
			t.Errorf("%s: line %s", d.Kind(), line)
		}
		raw := bytes.TrimSuffix(line, []byte("\n"))
		l, err := Decode(raw, OpPut, OpDelete)
		if err != nil {
			t.Fatalf("%s: decode: %v", d.Kind(), err)
		}
		got, ok := l.Rec.(*Deleted)
		if !ok || l.Op != OpDelete || l.Kind != d.Kind() || got.Kind() != d.Kind() || !slices.Equal(got.Key(), d.Key()) || got.Digests() != nil {
			t.Errorf("%s: decoded %+v", d.Kind(), l)
		}
		if _, err := Decode(raw, OpPut); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "not accepted") {
			t.Errorf("%s: a put-only reader took a delete: %v", d.Kind(), err)
		}
		again, err := EncodeLine(l)
		if err != nil || !bytes.Equal(again, line) {
			t.Errorf("%s: EncodeLine = %s, %v", d.Kind(), again, err)
		}
	}
}

// TestDeleteRefusals checks each way a delete record is refused.
func TestDeleteRefusals(t *testing.T) {
	d := dg("x").String()
	for name, tc := range map[string]struct {
		kind string
		key  []string
		want string
	}{
		"kind not deletable": {KindAttestation, []string{"npm", "a", "1", "x", d}, "cannot be deleted"},
		"runtime rule":       {KindRuntimeRule, []string{"r"}, "cannot be deleted"},
		"short key":          {KindHostedVersion, []string{"r", "n"}, "2 fields, want 3"},
		"long key":           {KindHostedName, []string{"r", "n", "x"}, "3 fields, want 2"},
		"empty field":        {KindHostedVersion, []string{"r", "", "1"}, "name is required"},
		"nul":                {KindHostedFile, []string{"r", "a\x00b"}, "path is not valid"},
		"bad utf-8":          {KindOCITag, []string{"r", "n", "\xff"}, "tag is not valid"},
		"bad digest":         {KindOCIManifest, []string{"r", "n", "sha256:xyz"}, "is not a digest"},
		"upper-case digest":  {KindOCIBlobLink, []string{"r", "n", strings.ToUpper(d)}, "is not a digest"},
	} {
		if _, err := NewDeleted(tc.kind, tc.key); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: NewDeleted: %v, want %q", name, err, tc.want)
		}
		if _, err := EncodeDelete(&Deleted{kind: tc.kind, Fields: tc.key}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: EncodeDelete: %v", name, err)
		}
	}
	ok, err := NewDeleted(KindHostedName, []string{"r", "n"})
	if err != nil || !Deletable(KindHostedName) || Deletable(KindSBOM) {
		t.Fatalf("NewDeleted = %v, %v", ok, err)
	}
	for name, tc := range map[string]struct{ line, want string }{
		"unknown field":   {`{"kind":"hosted_name","v":1,"op":"delete","rec":{"key":["r","n"],"x":1}}`, "unknown field"},
		"not an array":    {`{"kind":"hosted_name","v":1,"op":"delete","rec":{"key":"r"}}`, "invalid"},
		"no key":          {`{"kind":"hosted_name","v":1,"op":"delete","rec":{}}`, "0 fields"},
		"kind not listed": {`{"kind":"document","v":1,"op":"delete","rec":{"key":["r","k"]}}`, "cannot be deleted"},
	} {
		if _, err := Decode([]byte(tc.line), OpPut, OpDelete); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	if _, err := EncodeLine(Line{Op: OpDelete, Rec: samples()[0]}); !errors.Is(err, ErrInvalid) {
		t.Errorf("delete op with a put record: %v", err)
	}
	if _, err := EncodeLine(Line{Op: OpPut, Rec: ok}); !errors.Is(err, ErrInvalid) {
		t.Errorf("put op with a delete record: %v", err)
	}
	if _, err := EncodeLine(Line{Op: OpPut, Rec: samples()[0]}); err != nil {
		t.Errorf("put line: %v", err)
	}
}
