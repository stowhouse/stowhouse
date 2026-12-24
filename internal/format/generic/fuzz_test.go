package generic

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// FuzzParsePath checks that an accepted path is a valid audit name of at
// most MaxPathLen bytes with no empty, "." or ".." segment, and that
// escaping it again parses back to the same path.
func FuzzParsePath(f *testing.F) {
	for _, s := range []string{"", "a", "a/b/", "a//b", "%2e%2e", "a%2Fb", "caf%C3%A9", "@x/y", "a/./b", "%zz"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		p, err := ParsePath(in)
		if err != nil {
			return
		}
		if p.Name == "" {
			if !p.Dir || in != "" {
				t.Fatalf("ParsePath(%q) = %+v", in, p)
			}
			return
		}
		if len(p.Name) > MaxPathLen || !utf8.ValidString(p.Name) || strings.ContainsAny(p.Name, `\`) {
			t.Fatalf("ParsePath(%q) accepted %q", in, p.Name)
		}
		if err := (coord.Coordinates{Ecosystem: config.FormatGeneric, Name: p.Name}).Validate(); err != nil {
			t.Fatalf("ParsePath(%q) = %q, not a valid name: %v", in, p.Name, err)
		}
		for seg := range strings.SplitSeq(p.Name, "/") {
			if seg == "" || seg == "." || seg == ".." {
				t.Fatalf("ParsePath(%q) = %q has segment %q", in, p.Name, seg)
			}
		}
		again, err := ParsePath(escapePath(p.Name) + map[bool]string{true: "/"}[p.Dir])
		if err != nil || again != p {
			t.Fatalf("re-escaped %q parsed to %+v, %v", p.Name, again, err)
		}
	})
}
