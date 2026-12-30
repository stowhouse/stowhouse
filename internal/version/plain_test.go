package version

import (
	"reflect"
	"testing"
)

// TestPlain checks the parsers of plain spellings against the regexps they
// save, over every string of up to five of the parts versions are made of:
// what they accept, they must read the same.
func TestPlain(t *testing.T) {
	parts := []string{"0", "7", "01", "123456", ".", "a", "b", "rc", "c", ".post", ".dev", "-", "v", "+", "x", " "}
	var pep, composer int
	var walk func(s string, more int)
	walk = func(s string, more int) {
		if got, ok := parsePlainPEP440(s); ok {
			pep++
			if want, err := parseAnyPEP440(s); err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("PEP 440 %q = %+v, want %+v, %v", s, got, want, err)
			}
		}
		if s != "" {
			if got, ok := normalizePlainComposer(s); ok {
				composer++
				if want, err := normalizeAnyComposer(s, s); err != nil || got != want {
					t.Errorf("Composer %q = %q, want %q, %v", s, got, want, err)
				}
			}
		}
		if more == 0 {
			return
		}
		for _, p := range parts {
			walk(s+p, more-1)
		}
	}
	walk("", 5)
	for _, s := range []string{"1.2.3.4", "v1.2.3.4", "1.2.3.4.5", "1.2.3.", "1.0rc1.post2.dev3", "1.0.post1rc1", "2024.10.1.dev20240101"} {
		walk(s, 0)
	}
	if pep == 0 || composer == 0 {
		t.Errorf("%d PEP 440 and %d Composer versions were plain", pep, composer)
	}
}
