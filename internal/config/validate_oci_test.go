package config

import (
	"slices"
	"strings"
	"testing"
)

const ociBase = `
version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
osv: {enabled: true}
policy:
  rules:
    - {name: mal, type: osv-malicious}
    - {name: age, type: min-age, min_age: 3d}
repositories:
`

func TestParseOCI(t *testing.T) {
	cfg := mustParse(t, ociBase+`  - {name: images, format: oci, type: hosted, policy: [age]}
  - {name: my-images.v2, format: oci, type: hosted, hosted: {deployment: read_only}}
  - {name: small, format: oci, type: hosted, hosted: {max_upload_bytes: 1024}, oci: {immutable_tags: ["v*", "*-rc?"]}}
`)
	// An oci repository's blobs default to 10 GiB, whether the hosted block
	// is omitted or leaves the limit out; an explicit limit is kept.
	r, ok := cfg.Repository("images")
	if !ok || r.Format != FormatOCI || r.Hosted == nil || r.OCI != nil ||
		*r.Hosted != (Hosted{Deployment: DeployDisableRedeploy, MaxUploadBytes: DefaultOCIMaxUploadBytes}) {
		t.Fatalf("images = %+v", r)
	}
	if r, _ := cfg.Repository("my-images.v2"); *r.Hosted != (Hosted{Deployment: DeployReadOnly, MaxUploadBytes: DefaultOCIMaxUploadBytes}) {
		t.Errorf("my-images.v2 hosted = %+v", *r.Hosted)
	}
	small, _ := cfg.Repository("small")
	if *small.Hosted != (Hosted{Deployment: DeployDisableRedeploy, MaxUploadBytes: 1024}) || small.OCI == nil ||
		!slices.Equal(small.OCI.ImmutableTags, []string{"v*", "*-rc?"}) {
		t.Errorf("small = %+v %+v", *small.Hosted, small.OCI)
	}
	// Other formats keep the 512 MiB default.
	other := mustParse(t, ociBase+"  - {name: files, format: generic, type: hosted, hosted: {deployment: read_only}}\n")
	if f, _ := other.Repository("files"); f.Hosted.MaxUploadBytes != DefaultMaxUploadBytes {
		t.Errorf("generic limit = %d", f.Hosted.MaxUploadBytes)
	}
	// A runtime oci repository gets the same defaults, and its oci block is
	// copied, not shared.
	eff, err := cfg.MergeRuntimeRepository(Repository{Name: "rt", Format: FormatOCI, Type: TypeHosted,
		OCI: &OCISettings{ImmutableTags: []string{"*"}}})
	if err != nil || eff.Hosted.MaxUploadBytes != DefaultOCIMaxUploadBytes || !slices.Equal(eff.OCI.ImmutableTags, []string{"*"}) {
		t.Fatalf("runtime oci = %+v, %v", eff, err)
	}
	if c := small.Clone(); &c.OCI.ImmutableTags[0] == &small.OCI.ImmutableTags[0] {
		t.Error("Clone shares the immutable tag list")
	}
	if r.OSVEcosystem() != "" {
		t.Errorf("oci has OSV ecosystem %q", r.OSVEcosystem())
	}
}

func TestParseOCIProxy(t *testing.T) {
	cfg := mustParse(t, ociBase+`  - name: hub
    format: oci
    type: proxy
    upstream:
      url: https://registry-1.docker.io
      token_realm_hosts: [auth.docker.io]
      artifact_hosts: [production.cloudflare.docker.com]
    policy: [age]
`)
	r, ok := cfg.Repository("hub")
	if !ok || r.Type != TypeProxy || r.Upstream.URL != "https://registry-1.docker.io" || len(r.Upstream.TokenRealmHosts) != 1 {
		t.Fatalf("hub = %+v", r)
	}
}

// TestParseOCIGroup checks that an oci group of a hosted and a proxy
// member, with a writable member and exclusive image-name patterns,
// validates, in the file and at runtime.
func TestParseOCIGroup(t *testing.T) {
	cfg := mustParse(t, ociBase+`  - {name: images, format: oci, type: hosted}
  - {name: hub, format: oci, type: proxy, upstream: {url: "https://registry-1.docker.io"}}
  - {name: all, format: oci, type: group, group: {members: [images, hub], writable_member: images, exclusive: ["acme/**", "internal"]}}
`)
	r, ok := cfg.Repository("all")
	if !ok || r.Type != TypeGroup || r.Group.WritableMember != "images" || !slices.Equal(r.Group.Exclusive, []string{"acme/**", "internal"}) {
		t.Fatalf("all = %+v", r)
	}
	eff, err := cfg.MergeRuntimeRepository(Repository{Name: "rt-all", Format: FormatOCI, Type: TypeGroup,
		Group: &Group{Members: []string{"hub", "images"}, WritableMember: "images"}})
	if err != nil || eff.Group == nil || !slices.Equal(eff.Group.Members, []string{"hub", "images"}) {
		t.Fatalf("runtime oci group = %+v, %v", eff, err)
	}
}

func TestValidateOCI(t *testing.T) {
	for name, tc := range map[string]struct{ repo, extra, want string }{
		"group member of another format": {
			`{name: images, format: oci, type: group, group: {members: [h]}}
  - {name: h, format: npm, type: hosted}`, "",
			`repositories[0].group.members[0]: "h" is a npm repository; members of a oci group must be oci repositories`},
		"group writable proxy": {
			`{name: images, format: oci, type: group, group: {members: [hub], writable_member: hub}}
  - {name: hub, format: oci, type: proxy, upstream: {url: "https://registry-1.docker.io"}}`, "",
			`repositories[0].group.writable_member: "hub" is a proxy repository; only a hosted member can be written to`},
		"group exclusive capitals": {
			`{name: images, format: oci, type: group, group: {members: [h], exclusive: ["Acme/**"]}}
  - {name: h, format: oci, type: hosted}`, "",
			`repositories[0].group.exclusive[0]: "Acme/**": OCI image names are lowercase`},
		"group policy": {
			`{name: images, format: oci, type: group, group: {members: [h]}, policy: [age]}
  - {name: h, format: oci, type: hosted}`, "",
			"repositories[0].policy: a group applies no policy of its own"},
		"proxy osv": {
			`{name: hub, format: oci, type: proxy, upstream: {url: "https://registry-1.docker.io"}, policy: [mal]}`, "",
			`repositories[0].policy[0]: rule "mal" checks OSV, which has no data for oci repositories`}, "name": {
			`{name: a._b, format: oci, type: hosted}`, "",
			`repositories[0].name: "a._b" is not a valid OCI name component`},
		"name ending in a separator": {
			`{name: images-, format: oci, type: hosted}`, "",
			`repositories[0].name: "images-" is not a valid OCI name component`},
		"osv": {
			`{name: images, format: oci, type: hosted, policy: [mal]}`, "",
			`repositories[0].policy[0]: rule "mal" checks OSV, which has no data for oci repositories`},
		"metrics under /v2/": {
			`{name: images, format: oci, type: hosted}`, "metrics: {path: /v2/metrics}\n",
			`metrics.path: "/v2/metrics" collides with a built-in route`},
		"metrics at /v2": {
			`{name: images, format: oci, type: hosted}`, "metrics: {path: /v2}\n",
			`metrics.path: "/v2" collides with a built-in route`},
		"format list": {
			`{name: images, format: docker, type: hosted}`, "",
			`must be npm, pypi, go, cargo, apt, rpm, maven, generic, oci, helm, nuget, conda, rubygems, terraform, composer, conan, apk, huggingface, gitlfs, pub or swift, got "docker"`},
		"group go omits oci": {
			`{name: g, format: go, type: group, group: {members: [h]}}
  - {name: h, format: go, type: hosted}`, "",
			"go repositories can only be proxy or hosted; group repositories are npm, pypi, maven, generic, oci, apt, rpm, helm, nuget, conda, rubygems, terraform, composer, conan, apk, huggingface, pub and swift"},
		"group cargo omits oci": {
			`{name: c, format: cargo, type: group, group: {members: [h]}}
  - {name: h, format: oci, type: hosted}`, "",
			"cargo repositories can only be proxy or hosted; group repositories are npm, pypi, maven, generic, oci, apt, rpm, helm, nuget, conda, rubygems, terraform, composer, conan, apk, huggingface, pub and swift"},
		"oci block on npm": {
			`{name: n, format: npm, type: hosted, oci: {immutable_tags: ["*"]}}`, "",
			"repositories[0].oci: set only when format is oci"},
		"bad tag pattern": {
			`{name: images, format: oci, type: hosted, oci: {immutable_tags: ["v["]}}`, "",
			`repositories[0].oci.immutable_tags[0]: "v[" is not a tag pattern`},
		"SBOMs of an upstream on a hosted repository": {
			`{name: images, format: oci, type: hosted, oci: {index_upstream_sboms: true}}`, "",
			`repositories[0].oci.index_upstream_sboms: set only when type is proxy`},
		"empty tag pattern": {
			`{name: images, format: oci, type: hosted, oci: {immutable_tags: [""]}}`, "",
			`repositories[0].oci.immutable_tags[0]: "" is not a tag pattern`},
		"immutable tags on a group": {
			`{name: images, format: oci, type: group, group: {members: [h]}, oci: {immutable_tags: ["*"]}}
  - {name: h, format: oci, type: hosted}`, "",
			"repositories[0].oci.immutable_tags: set only when type is hosted"},
		"format required": {
			`{name: images, type: hosted}`, "",
			`required; one of npm, pypi, go, cargo, apt, rpm, maven, generic, oci, helm, nuget, conda, rubygems`},
	} {
		_, err := Parse(strings.NewReader(ociBase + "  - " + tc.repo + "\n" + tc.extra))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	// A name checkName refuses is reported once, by checkName.
	_, err := Parse(strings.NewReader(ociBase + "  - {name: Images, format: oci, type: hosted}\n"))
	if err == nil || strings.Contains(err.Error(), "OCI name component") {
		t.Errorf("uppercase name: %v", err)
	}
}

func TestValidOCIComponent(t *testing.T) {
	for _, s := range []string{"a", "nginx", "library", "a.b", "a_b", "a__b", "a-b", "a---b", "v1.2.3", "0", "a.b_c__d-e"} {
		if !ValidOCIComponent(s) {
			t.Errorf("ValidOCIComponent(%q) = false", s)
		}
	}
	for _, s := range []string{"", ".", "-a", "a-", "a.", "a_", "a..b", "a___b", "a._b", "a-.b", "A", "a/b", "a b", "a:b", "é"} {
		if ValidOCIComponent(s) {
			t.Errorf("ValidOCIComponent(%q) = true", s)
		}
	}
}
