package config

import (
	"slices"
	"strings"
	"testing"
)

const testSum = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func TestGenericProxySettings(t *testing.T) {
	src := func(block string) string {
		return hostedBase + "  - {name: raw, format: generic, type: proxy, upstream: {url: 'https://r.example/files'}, generic: " + block + "}\n"
	}
	cfg := mustParse(t, src(`{immutable: ['v*/**', '**/*.tgz'], checksums: {tools/a.tgz: `+testSum+`}}`))
	r, _ := cfg.Repository("raw")
	if r.Upstream.MaxArtifactBytes != DefaultGenericMaxArtifactBytes || r.Generic == nil ||
		!slices.Equal(r.Generic.Immutable, []string{"v*/**", "**/*.tgz"}) || r.Generic.Checksums["tools/a.tgz"] != testSum {
		t.Errorf("raw = %+v, generic %+v", r.Upstream, r.Generic)
	}

	// A clone shares nothing, and a runtime repository encodes and merges
	// back to itself.
	c := r.Clone()
	c.Generic.Immutable[0], c.Generic.Checksums["x"] = "changed", testSum
	if r.Generic.Immutable[0] != "v*/**" || len(r.Generic.Checksums) != 1 {
		t.Error("Clone shares the generic block")
	}
	base := mustParse(t, hostedBase)
	merged, err := base.MergeRuntimeRepository(r)
	if err != nil {
		t.Fatal(err)
	}
	out, err := MarshalRepositoriesYAML([]Repository{merged})
	if err != nil || !strings.Contains(string(out), "immutable:") || !strings.Contains(string(out), testSum) {
		t.Errorf("yaml %v:\n%s", err, out)
	}

	if long := strings.Repeat("a", maxGenericPathLen); checkGenericPath(long) != "" || checkGenericPath(long+"a") == "" {
		t.Error("the longest path is not maxGenericPathLen")
	}

	for name, tt := range map[string]struct {
		block string
		want  []string
	}{
		"bad patterns":  {`{immutable: ['/x', 'a', 'a', '[']}`, []string{".immutable[0]", ".immutable[2]", ".immutable[3]"}},
		"leading slash": {`{checksums: {/a: ` + testSum + `}}`, []string{".checksums"}},
		"dot dot":       {`{checksums: {a/../b: ` + testSum + `}}`, []string{".checksums"}},
		"empty path":    {`{checksums: {'': ` + testSum + `}}`, []string{".checksums"}},
		"at sign":       {`{checksums: {a@1: ` + testSum + `}}`, []string{".checksums"}},
		"space":         {`{checksums: {'a b': ` + testSum + `}}`, []string{".checksums"}},
		"upper case":    {`{checksums: {a: ` + strings.ToUpper(testSum) + `}}`, []string{".checksums"}},
		"short sum":     {`{checksums: {a: abcd}}`, []string{".checksums"}},
		"sha1":          {`{checksums: {a: da39a3ee5e6b4b0d3255bfef95601890afd80709}}`, []string{".checksums"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(src(tt.block)))
			var want []string
			for _, w := range tt.want {
				want = append(want, "repositories[7].generic"+w)
			}
			if got := fieldPaths(err); !slices.Equal(got, want) {
				t.Errorf("paths = %q, want %q\n%v", got, want, err)
			}
		})
	}
}
