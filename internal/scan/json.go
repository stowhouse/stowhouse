package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// maxDepth bounds how deeply a scanner's JSON may nest.
const maxDepth = 64

// ErrInvalid is wrapped by the error for scanner output that is not a
// report stowhouse accepts (ADR 0042): malformed or ambiguous JSON, a
// wrong shape, a value outside the bounds.
var ErrInvalid = errors.New("scan: invalid scanner output")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// decodeStrict decodes one JSON value from data into v, a pointer to a
// struct, after checking that data is valid UTF-8, holds exactly one
// value, nests at most maxDepth deep and repeats no object key. A key
// that v reads is compared ignoring case: encoding/json matches field
// names without regard to case and keeps the last of duplicates, so a
// report with {"Severity": "LOW", "severity": "CRITICAL"} would be read
// differently by two readers. Other keys (image labels, say) are compared
// exactly. Fields v does not name are ignored, so a scanner release that
// adds fields still parses.
func decodeStrict(data []byte, v any) error {
	if !utf8.Valid(data) {
		return invalid("not valid UTF-8")
	}
	if err := checkStructure(data, readFields(reflect.TypeOf(v))); err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return invalid("%v", err)
	}
	return nil
}

// fieldCache holds readFields' answers by type.
var fieldCache sync.Map

// readFields returns the folded (see fold) JSON names of the fields t (a struct,
// or a pointer, slice, array or map of one, at any depth) decodes.
func readFields(t reflect.Type) map[string]bool {
	if m, ok := fieldCache.Load(t); ok {
		return m.(map[string]bool)
	}
	m := map[string]bool{}
	var walk func(t reflect.Type)
	walk = func(t reflect.Type) {
		for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Array || t.Kind() == reflect.Map {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct {
			return
		}
		for f := range t.Fields() {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "" {
				name = f.Name
			}
			m[fold(name)] = true
			walk(f.Type)
		}
	}
	walk(t)
	fieldCache.Store(t, m)
	return m
}

// checkStructure walks data's tokens for decodeStrict's rules; folded are
// the folded keys compared ignoring case.
func checkStructure(data []byte, folded map[string]bool) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		object bool
		keys   map[string]struct{}
		// wantKey is set in an object when the next token is a key.
		wantKey bool
	}
	var stack []*frame
	values := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return invalid("%v", err)
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.wantKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				continue
			}
			k := tok.(string) // The decoder only yields string keys.
			if l := fold(k); folded[l] {
				k = l
			}
			if _, dup := top.keys[k]; dup {
				return invalid("object key %q repeated", clip(tok.(string)))
			}
			top.keys[k] = struct{}{}
			top.wantKey = false
			continue
		}
		if top == nil {
			values++
			if values > 1 {
				return invalid("more than one JSON value")
			}
		} else if top.object {
			top.wantKey = true
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				if len(stack) == maxDepth {
					return invalid("nested more than %d deep", maxDepth)
				}
				stack = append(stack, &frame{object: d == '{', keys: map[string]struct{}{}, wantKey: d == '{'})
			case ']':
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].object {
					stack[len(stack)-1].wantKey = true
				}
			}
		}
	}
	if values == 0 {
		return invalid("empty output")
	}
	return nil
}

// fold maps each rune of s to the smallest rune of its Unicode simple case
// folding orbit, so that fold(a) == fold(b) exactly when
// strings.EqualFold(a, b), which is how encoding/json matches field names
// ("ſeverity" matches Severity).
func fold(s string) string {
	var b strings.Builder
	for _, r := range s {
		low := r
		for x := unicode.SimpleFold(r); x != r; x = unicode.SimpleFold(x) {
			low = min(low, x)
		}
		b.WriteRune(low)
	}
	return b.String()
}

// clip shortens s for an error message.
func clip(s string) string {
	if len(s) <= 64 {
		return s
	}
	return strings.ToValidUTF8(s[:64], "") + "..."
}
