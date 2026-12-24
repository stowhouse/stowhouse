package auth

import (
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// TestReadPrefixes: the prefixes bound what a token's path patterns match,
// without dropping any path Authorize allows.
func TestReadPrefixes(t *testing.T) {
	for _, tc := range []struct{ paths, want []string }{
		{nil, []string{""}},
		{[]string{"team/**"}, []string{"team"}},
		{[]string{"team/app", "team/app/*"}, []string{"team/app"}},
		{[]string{"b/x?", "a[bc]", "b/x1", "a-\\*"}, []string{"a", "b/x"}},
		{[]string{"team/*", "**/public"}, []string{""}},
		{[]string{"*-public"}, []string{""}},
	} {
		a := &Authenticator{}
		a.SetAnonymousRead(nil)
		id := Identity{e: newEntry("t", []string{"oci"}, []string{config.ScopeRead}, tc.paths)}
		got := a.ReadPrefixes(id, "oci")
		if !slices.Equal(got, tc.want) {
			t.Errorf("ReadPrefixes(%q) = %q, want %q", tc.paths, got, tc.want)
		}
		for _, path := range []string{"team", "team/app", "team/app/web", "teamx", "b/x1", "b/x", "ab", "ad", "a-*", "x/public", "public", "my-public"} {
			allowed := a.Authorize(id, "oci", ActionRead, path) == nil
			if allowed && !slices.ContainsFunc(got, func(p string) bool { return strings.HasPrefix(path, p) }) {
				t.Errorf("patterns %q allow %q, under none of %q", tc.paths, path, got)
			}
		}
		if got := a.ReadPrefixes(id, "other"); len(got) != 0 {
			t.Errorf("ReadPrefixes of a repository not granted = %q", got)
		}
		if got := a.ReadPrefixes(Identity{}, "oci"); len(got) != 0 {
			t.Errorf("anonymous ReadPrefixes of a closed repository = %q", got)
		}
		a.SetAnonymousRead(map[string]bool{"oci": true})
		for _, who := range []Identity{id, {}} {
			if got := a.ReadPrefixes(who, "oci"); !slices.Equal(got, []string{""}) {
				t.Errorf("ReadPrefixes of an open repository = %q", got)
			}
		}
	}
}
