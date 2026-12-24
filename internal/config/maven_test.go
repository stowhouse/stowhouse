package config

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const mavenRepo = `
version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - name: central
    format: maven
    type: proxy
`

func TestMavenDefaults(t *testing.T) {
	cfg := mustParse(t, mavenRepo)
	r := cfg.Repositories[0]
	if r.Upstream.URL != DefaultMavenCentralURL || len(r.Upstream.ArtifactHosts) != 0 || r.Upstream.MaxArtifactBytes != DefaultMavenMaxArtifactBytes {
		t.Errorf("upstream = %+v", r.Upstream)
	}
	if r.Maven == nil || !r.Maven.RequireChecksums {
		t.Errorf("maven settings = %+v, want require_checksums true by default", r.Maven)
	}
	if r.Ecosystem() != "maven" || r.OSVEcosystem() != "Maven" || !slices.Contains(cfg.OSV.Ecosystems, "Maven") {
		t.Errorf("ecosystem %q, OSV %q, OSV ecosystems %v", r.Ecosystem(), r.OSVEcosystem(), cfg.OSV.Ecosystems)
	}

	cfg = mustParse(t, mavenRepo+`    upstream: {url: "https://nexus.example.com/repository/maven-public", max_artifact_bytes: 1048576}`+"\n"+
		"    maven: {require_checksums: false}\n")
	r = cfg.Repositories[0]
	if r.Upstream.URL != "https://nexus.example.com/repository/maven-public" || r.Upstream.MaxArtifactBytes != 1<<20 {
		t.Errorf("explicit upstream = %+v", r.Upstream)
	}
	if r.Maven == nil || r.Maven.RequireChecksums {
		t.Errorf("maven settings = %+v, want require_checksums false", r.Maven)
	}
	if c := r.Clone(); c.Maven == r.Maven || *c.Maven != *r.Maven {
		t.Error("Clone shares or changes the maven settings")
	}
	// An empty block keeps the default.
	if r := mustParse(t, mavenRepo+"    maven: {}\n").Repositories[0]; !r.Maven.RequireChecksums {
		t.Error("an empty maven block turned require_checksums off")
	}
}

func TestMavenSettingsValidation(t *testing.T) {
	for name, tc := range map[string]struct{ src, path string }{
		"unknown key":  {mavenRepo + "    maven: {verify: true}\n", "repositories[0].maven"},
		"other format": {strings.Replace(mavenRepo, "format: maven", "format: npm\n    upstream: {url: \"https://registry.npmjs.org\"}", 1) + "    maven: {require_checksums: true}\n", "repositories[0].maven"},
		"hosted maven": {strings.Replace(mavenRepo, "type: proxy", "type: hosted", 1) + "    maven: {require_checksums: true}\n", "repositories[0].maven"},
	} {
		_, err := Parse(strings.NewReader(tc.src))
		if err == nil || (!slices.Contains(fieldPaths(err), tc.path) && !strings.Contains(err.Error(), "maven")) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMavenHostedAndGroup(t *testing.T) {
	cfg := mustParse(t, mavenRepo+`  - {name: releases, format: maven, type: hosted}
  - name: public
    format: maven
    type: group
    group: {members: [releases, central], writable_member: releases, exclusive: ["com.acme:*", "com.acme.*"]}
`)
	hosted := cfg.Repositories[1]
	if !hosted.Upstream.IsZero() || hosted.Maven != nil || hosted.Hosted == nil || hosted.Hosted.Deployment != DeployDisableRedeploy {
		t.Errorf("hosted maven defaults: upstream %+v, maven %+v, hosted %+v", hosted.Upstream, hosted.Maven, hosted.Hosted)
	}
	_, err := Parse(strings.NewReader(mavenRepo + "    upstream: {url: \"https://repo.example.com\"}\n  - {name: r, format: maven, type: hosted, upstream: {url: \"https://repo.example.com\"}}\n"))
	if got := fieldPaths(err); !slices.Contains(got, "repositories[1].upstream") {
		t.Errorf("hosted maven with an upstream: %v", err)
	}
}

func TestMavenChecksumRuleReserved(t *testing.T) {
	if !IsReservedRuleName(RuleMavenChecksum) {
		t.Fatalf("%s is not reserved", RuleMavenChecksum)
	}
	src := minimal + "policy:\n  rules:\n    - {name: " + RuleMavenChecksum + ", type: min-age, min_age: 1h}\n"
	_, err := Parse(strings.NewReader(src))
	if got := fieldPaths(err); !slices.Equal(got, []string{"policy.rules[0].name"}) {
		t.Errorf("rule named %s: %v", RuleMavenChecksum, err)
	}
}

func TestMavenVersionPolicy(t *testing.T) {
	const more = `  - {name: releases, format: maven, type: hosted%s}
  - {name: public, format: maven, type: group, group: {members: [releases, central]}%s}
`
	// Omitted: what each type did before the key existed.
	cfg := mustParse(t, mavenRepo+fmt.Sprintf(more, "", ""))
	for i, want := range []string{MavenRelease, MavenMixed, MavenMixed} {
		if got := cfg.Repositories[i].MavenVersionPolicy(); got != want {
			t.Errorf("%s: default policy %q, want %q", cfg.Repositories[i].Name, got, want)
		}
	}
	if m := cfg.Repositories[0].Maven; m.VersionPolicy != "" {
		t.Errorf("the default is written into the settings: %+v", m)
	}
	cfg = mustParse(t, mavenRepo+"    maven: {version_policy: mixed}\n"+
		fmt.Sprintf(more, ", maven: {version_policy: release}", ", maven: {version_policy: snapshot}"))
	for i, want := range []string{MavenMixed, MavenRelease, MavenSnapshot} {
		if got := cfg.Repositories[i].MavenVersionPolicy(); got != want {
			t.Errorf("%s: policy %q, want %q", cfg.Repositories[i].Name, got, want)
		}
	}
	if !cfg.Repositories[0].Maven.RequireChecksums {
		t.Error("setting version_policy turned require_checksums off")
	}

	for src, path := range map[string]string{
		mavenRepo + "    maven: {version_policy: snapshots}\n":                                            "repositories[0].maven.version_policy",
		mavenRepo + fmt.Sprintf(more, ", maven: {version_policy: release, require_checksums: false}", ""): "repositories[1].maven.require_checksums",
		mavenRepo + fmt.Sprintf(more, "", ", maven: {require_checksums: true}"):                           "repositories[2].maven.require_checksums",
		mavenRepo + "  - {name: x, format: npm, type: hosted, maven: {version_policy: release}}\n":        "repositories[1].maven",
	} {
		_, err := Parse(strings.NewReader(src))
		if got := fieldPaths(err); !slices.Equal(got, []string{path}) {
			t.Errorf("%s\nerror %v, want one at %s", src, err, path)
		}
	}
}

// A runtime repository with a version policy is stored, read back and
// merged unchanged, whatever its type.
func TestMavenVersionPolicyRuntime(t *testing.T) {
	cfg := mustParse(t, mavenRepo+"runtime_repositories: {enabled: true}\n")
	for _, src := range []string{
		`{"name":"snaps","format":"maven","type":"proxy","maven":{"version_policy":"snapshot"}}`,
		`{"name":"rel","format":"maven","type":"hosted","maven":{"version_policy":"release"}}`,
		`{"name":"empty","format":"maven","type":"hosted","maven":{}}`,
		`{"name":"all","format":"maven","type":"group","group":{"members":["central"]},"maven":{"version_policy":"release"}}`,
	} {
		r, err := ParseRepositoryJSON([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		eff, err := cfg.MergeRuntimeRepository(r)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		b, err := MarshalRepositoryJSON(eff)
		if err != nil {
			t.Fatal(err)
		}
		if has := strings.Contains(string(b), "require_checksums"); has != (eff.Type == TypeProxy) {
			t.Errorf("stored as %s", b)
		}
		back, err := ParseRepositoryJSON(b)
		if err != nil {
			t.Fatal(err)
		}
		if again, err := cfg.MergeRuntimeRepository(back); err != nil || !reflect.DeepEqual(again, eff) {
			t.Errorf("re-merged = %+v, %v; want %+v", again.Maven, err, eff.Maven)
		}
	}
}
