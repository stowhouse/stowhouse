package properties

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
)

func TestDecodePatch(t *testing.T) {
	c, err := decodePatch([]byte(` {"build": "7", "note": "a\"b \u00e9", "old": null, "empty": ""} ` + "\n"))
	if err != nil || !maps.Equal(c.Set, meta.Properties{"build": "7", "note": `a"b é`, "empty": ""}) || !slices.Equal(c.Remove, []string{"old"}) || c.Replace {
		t.Errorf("decodePatch = %+v, %v", c, err)
	}
	if c, err := decodePatch([]byte(`{}`)); err != nil || len(c.Set)+len(c.Remove) != 0 {
		t.Errorf("{} = %+v, %v", c, err)
	}
	for _, b := range []string{``, `null`, `[]`, `"a"`, `{`, `{"a"`, `{"a":`, `{"a":"b"`, `{"a":"b",}`, `{"a":"b"} x`, `{"a":"b"}{}`, `{"a":1}`, `{"a":true}`,
		`{"a":{}}`, `{"a":["s3cret"]}`, `{"a":"b","a":"c"}`, `{"a":"b","a":null}`, `{"a b":"c"}`, `{"":"c"}`, `{"a b":null}`, "{\"a\":\"\xff\"}"} {
		if _, err := decodePatch([]byte(b)); !errors.Is(err, meta.ErrInvalid) || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%q: %v, want ErrInvalid without the value", b, err)
		}
	}
}

func FuzzDecodePatch(f *testing.F) {
	f.Add([]byte(`{"a":"b","c":null}`))
	f.Add([]byte(`{"a":"b"`))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := decodePatch(b)
		if err != nil && !errors.Is(err, meta.ErrInvalid) {
			t.Fatal(err)
		}
		if err != nil {
			return
		}
		for _, k := range append(c.Remove, c.Set.Keys()...) {
			if meta.CheckPropertyKey(k) != nil {
				t.Fatalf("%q was taken as a key", k)
			}
		}
	})
}
