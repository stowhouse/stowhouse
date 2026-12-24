package generic

import (
	"errors"
	"strings"
	"testing"
)

func TestParsePath(t *testing.T) {
	long := strings.Repeat("a/", MaxPathLen/2) + "b"
	for _, tc := range []struct {
		in   string
		want Path
		ok   bool
	}{
		{"", Path{Dir: true}, true},
		{"a.txt", Path{Name: "a.txt"}, true},
		{"releases/v1/tool.tar.gz", Path{Name: "releases/v1/tool.tar.gz"}, true},
		{"releases/", Path{Name: "releases", Dir: true}, true},
		{"a%2Bb/c%25d", Path{Name: "a+b/c%d"}, true},
		{"@scope/x", Path{Name: "@scope/x"}, true},
		{"caf%C3%A9", Path{Name: "café"}, true},
		{"/a", Path{}, false},
		{"a//b", Path{}, false},
		{"a//", Path{}, false},
		{"/", Path{}, false},
		{".", Path{}, false},
		{"a/../b", Path{}, false},
		{"a/%2e%2E/b", Path{}, false},
		{"a/./b", Path{}, false},
		{"a%2Fb", Path{}, false},
		{"a%5Cb", Path{}, false},
		{`a\b`, Path{}, false},
		{"a%zz", Path{}, false},
		{"a%20b", Path{}, false},
		{"a%00b", Path{}, false},
		{"a%0Ab", Path{}, false},
		{"a@b", Path{}, false},
		{"%ff", Path{}, false},
		{long, Path{}, false},
		{strings.Repeat("%61", MaxPathLen+1), Path{}, false},
		{strings.Repeat("%61", MaxPathLen), Path{Name: strings.Repeat("a", MaxPathLen)}, true},
	} {
		got, err := ParsePath(tc.in)
		if tc.ok {
			if err != nil || got != tc.want {
				t.Errorf("ParsePath(%.40q) = %+v, %v; want %+v", tc.in, got, err, tc.want)
			}
			continue
		}
		if !errors.Is(err, ErrInvalidPath) {
			t.Errorf("ParsePath(%.40q) = %+v, %v; want ErrInvalidPath", tc.in, got, err)
		}
	}
}
