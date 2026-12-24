package config

import (
	"slices"
	"strings"
	"testing"
)

const cargoRepo = `
version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - name: crates
    format: cargo
    type: proxy
`

func TestCargoDefaults(t *testing.T) {
	cfg := mustParse(t, cargoRepo)
	u := cfg.Repositories[0].Upstream
	if u.URL != DefaultCargoIndexURL || !slices.Equal(u.ArtifactHosts, []string{DefaultCargoArtifactHost}) ||
		u.MaxArtifactBytes != DefaultCargoMaxArtifactBytes {
		t.Errorf("upstream = %+v", u)
	}
	if cfg.Repositories[0].OSVEcosystem() != "crates.io" || !slices.Contains(cfg.OSV.Ecosystems, "crates.io") {
		t.Errorf("OSV ecosystems %v", cfg.OSV.Ecosystems)
	}

	cfg = mustParse(t, cargoRepo+`    upstream: {url: "https://mirror.example.com/index", artifact_hosts: [], max_artifact_bytes: 1048576}`+"\n")
	u = cfg.Repositories[0].Upstream
	if u.URL != "https://mirror.example.com/index" || len(u.ArtifactHosts) != 0 || u.ArtifactHosts == nil || u.MaxArtifactBytes != 1<<20 {
		t.Errorf("explicit upstream = %+v", u)
	}
}

func TestReservedRuleNames(t *testing.T) {
	for _, name := range []string{RuleGoChecksumDatabase, RuleCargoChecksum, RuleOCIDigest} {
		src := minimal + "policy:\n  rules:\n    - {name: " + name + ", type: min-age, min_age: 1h}\n"
		_, err := Parse(strings.NewReader(src))
		if got := fieldPaths(err); !slices.Equal(got, []string{"policy.rules[0].name"}) {
			t.Errorf("rule named %s: %v", name, err)
		}
	}
}
