package format

import "testing"

func TestETagMatches(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header string
		tag    string
		want   bool
	}{
		{name: "empty header", header: "", tag: `"a"`, want: false},
		{name: "empty header and tag", header: "", tag: "", want: false},
		{name: "whitespace header and empty tag", header: "  ,  ", tag: "", want: false},
		{name: "exact match", header: `"a"`, tag: `"a"`, want: true},
		{name: "weak header strong tag", header: `W/"a"`, tag: `"a"`, want: true},
		{name: "strong header weak tag", header: `"a"`, tag: `W/"a"`, want: true},
		{name: "weak header weak tag", header: `W/"a"`, tag: `W/"a"`, want: true},
		{name: "wildcard", header: "*", tag: `"a"`, want: true},
		{name: "wildcard with whitespace", header: "  *  ", tag: `"a"`, want: true},
		{name: "list match second", header: `"b", "a"`, tag: `"a"`, want: true},
		{name: "list match weak first", header: `W/"a", "b"`, tag: `"a"`, want: true},
		{name: "list mismatch", header: `"b", "c"`, tag: `"a"`, want: false},
		{name: "single mismatch", header: `"b"`, tag: `"a"`, want: false},
		{name: "non-empty header empty tag", header: `"a"`, tag: "", want: false},
	} {
		if got := ETagMatches(tc.header, tc.tag); got != tc.want {
			t.Errorf("%s: ETagMatches(%q, %q) = %v, want %v", tc.name, tc.header, tc.tag, got, tc.want)
		}
	}
}
