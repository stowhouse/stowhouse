package config

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// FuzzRetentionBlock checks that a repository retention block, parsed
// from YAML (dist_tags in either form) and accepted by ValidateRetention,
// survives a marshal and re-parse with the same hash and still validates.
func FuzzRetentionBlock(f *testing.F) {
	for _, s := range []string{
		"{keep_last: 3, older_than: 30d, protect: {dist_tags: all, versions: ['1.0.0']}}",
		"{keep_last: 1, protect: {dist_tags: [latest, next], promoted: false, packages: ['@a/*']}}",
		"{release_type: prerelease, keep_last: 3, older_than: 30d}",
		"{versions: ['*-nightly*', 'dev-feature/**'], keep_last: 3}",
		"{versions: ['pr-*'], keep_last_tags: 3}",
		"{unused_for: 8d, packages: ['a/**'], dry_run: true}",
		"{protect: {dist_tags: []}}",
		"{keep_last_tags: 2, untagged_after: 2h, protect: {tags: ['v*'], digests: ['sha256:" + strings.Repeat("ab", 32) + "']}}",
	} {
		for _, kind := range []string{"npm hosted", "generic hosted", "oci hosted", "npm proxy"} {
			f.Add(kind, s)
		}
	}
	f.Fuzz(func(t *testing.T, kind, block string) {
		format, typ, _ := strings.Cut(kind, " ")
		var b RepositoryRetention
		if err := yaml.Unmarshal([]byte(block), &b); err != nil {
			return
		}
		r := Repository{Name: "r", Format: format, Type: typ, Retention: &b}
		if ValidateRetention(r) != nil {
			return
		}
		out, err := yaml.Marshal(&b)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		var again RepositoryRetention
		if err := yaml.Unmarshal(out, &again); err != nil {
			t.Fatalf("re-parse of %q: %v", out, err)
		}
		if again.Hash() != b.Hash() {
			t.Fatalf("the round trip changed the block:\n%s", out)
		}
		r.Retention = &again
		if err := ValidateRetention(r); err != nil {
			t.Fatalf("the round trip made the block invalid: %v\n%s", err, out)
		}
	})
}
