package evaluate

import (
	"slices"
	"testing"

	"github.com/stowhouse/stowhouse/internal/coord"
)

// Every format lists in its own order, without what cannot replace the
// version asked about.
func TestNeighbours(t *testing.T) {
	for _, tc := range []struct {
		asked        string
		versions     []string
		newer, older []string
	}{
		{"npm:a@1.2.0", []string{"1.10.0", "1.9.0", "2.0.0-rc.1", "1.0.0", "junk", "1.2.0"}, []string{"1.9.0", "1.10.0"}, []string{"1.0.0"}},
		{"npm:a@2.0.0-rc.1", []string{"2.0.0-beta.1", "2.0.0", "1.0.0"}, []string{"2.0.0"}, []string{"2.0.0-beta.1", "1.0.0"}},
		// One release, spelled twice.
		{"pypi:a@1.0.0", []string{"1.0", "1.0.post1", "2!0.1", "0.9", "1.1.dev1"}, []string{"1.0.post1", "2!0.1"}, []string{"0.9"}},
		{"nuget:a@1.0", []string{"1.0.0", "1.0.0.1", "0.9.0"}, []string{"1.0.0.1"}, []string{"0.9.0"}},
		{"maven:g:a@1.0", []string{"1.0", "1.1-alpha", "1.1", "1.0-SNAPSHOT", "0.9"}, []string{"1.1"}, []string{"0.9"}},
		// A pseudo-version stands where its commit does.
		{"go:m@v1.2.1-0.20240101000000-0123456789ab", []string{"v1.0.0", "v1.2.0", "v1.3.0"}, []string{"v1.3.0"}, []string{"v1.2.0", "v1.0.0"}},
		{"rubygems:a@1.0-java", []string{"1.1", "1.2-java", "0.9-java", "1.0", "1.0-java"}, []string{"1.2-java"}, []string{"0.9-java"}},
		{"cargo:a@1.0.0", nil, nil, nil},
	} {
		c, err := coord.Parse(tc.asked)
		if err != nil {
			t.Fatal(err)
		}
		newer, older := neighbours(c, tc.versions)
		if !slices.Equal(newer, tc.newer) || !slices.Equal(older, tc.older) {
			t.Errorf("%s: newer %q, older %q; want %q and %q", tc.asked, newer, older, tc.newer, tc.older)
		}
	}
}

// What a registry has withdrawn is not offered, and a document that is none
// is an error, not an empty list.
func TestListings(t *testing.T) {
	for _, tc := range []struct {
		format, doc string
		want        []string
	}{
		{"npm", `{"name":"a","versions":{"1.0.0":{"name":"a","dist":{}}}}`, []string{"1.0.0"}},
		{"pypi", `{"files":[{"filename":"a-1.0.tar.gz","yanked":"broken"},{"filename":"a-2.0.tar.gz","yanked":true},{"filename":"a-2.0-py3-none-any.whl","yanked":false},{"filename":"other-3.0.tar.gz"}]}`, []string{"2.0"}},
		{"go", "v1.0.0\nv1.1.0\n", []string{"v1.0.0", "v1.1.0"}},
		{"cargo", "{\"vers\":\"1.0.0\",\"yanked\":true}\n\n{\"vers\":\"1.1.0\",\"yanked\":false}\n", []string{"1.1.0"}},
		{"maven", `<metadata><versioning><versions><version>1.0</version><version>1.1</version></versions></versioning></metadata>`, []string{"1.0", "1.1"}},
		{"nuget", `{"items":[{"items":[{"catalogEntry":{"version":"1.0.0","listed":false}},{"catalogEntry":{"version":"1.1.0"}}]}]}`, []string{"1.1.0"}},
		{"rubygems", "---\n1.0 |checksum:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n", []string{"1.0"}},
	} {
		l := listings[tc.format]
		if got, err := l.parse("a", []byte(tc.doc)); err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s lists %q, %v; want %q", tc.format, got, err, tc.want)
		}
		if tc.format != "go" && tc.format != "rubygems" {
			if got, err := l.parse("a", []byte("<{")); err == nil {
				t.Errorf("%s reads junk as %q", tc.format, got)
			}
		}
	}
	if len(listings) != len(nearestFormats) {
		t.Errorf("%d listings, %d formats named", len(listings), len(nearestFormats))
	}
}
