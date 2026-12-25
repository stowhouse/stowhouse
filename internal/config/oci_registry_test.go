package config

import (
	"strings"
	"testing"
)

const ociRegistryBase = `version: 1
file_definitions_enabled: true
server: {base_url: "https://stow.example.com"}
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: images, format: oci, type: hosted}
  - {name: files, format: generic, type: hosted}
`

// TestOCIRegistryDefaults: the token flow is off, the challenge Basic.
func TestOCIRegistryDefaults(t *testing.T) {
	cfg, err := Parse(strings.NewReader(ociRegistryBase))
	if err != nil {
		t.Fatal(err)
	}
	ta := cfg.OCI.TokenAuth
	if ta.Enabled() || ta.Bearer() || !ta.Basic() || ta.Challenge != OCIChallengeBasic || ta.TokenLifetime.Std() != DefaultOCITokenLifetime || len(cfg.OCI.Hosts) != 0 {
		t.Errorf("defaults: %+v", cfg.OCI)
	}
	if repo, ok := cfg.OCIHostRepository("images.example.com"); ok || repo != "" {
		t.Errorf("no hosts: %q, %v", repo, ok)
	}
	if h := cfg.OCIRepositoryHost("images"); h != "" {
		t.Errorf("no hosts: %q", h)
	}
}

// TestOCIRegistryValidation lists what the oci block refuses.
func TestOCIRegistryValidation(t *testing.T) {
	for name, c := range map[string]struct{ block, want string }{
		"relative key":         {"oci: {token_auth: {key_file: registry.key}}", "oci.token_auth.key_file"},
		"relative previous":    {"oci: {token_auth: {key_file: /k, previous_key_file: old.key}}", "oci.token_auth.previous_key_file"},
		"previous alone":       {"oci: {token_auth: {previous_key_file: /old}}", "needs oci.token_auth.key_file"},
		"bearer without a key": {"oci: {token_auth: {challenge: bearer}}", "needs oci.token_auth.key_file"},
		"both without a key":   {"oci: {token_auth: {challenge: both}}", "needs oci.token_auth.key_file"},
		"unknown challenge":    {"oci: {token_auth: {key_file: /k, challenge: digest}}", "must be basic, bearer or both"},
		"lifetime too short":   {"oci: {token_auth: {key_file: /k, token_lifetime: 10s}}", "oci.token_auth.token_lifetime"},
		"lifetime too long":    {"oci: {token_auth: {key_file: /k, token_lifetime: 2h}}", "oci.token_auth.token_lifetime"},
		"service with a quote": {`oci: {token_auth: {key_file: /k, service: 'a"b'}}`, "oci.token_auth.service"},
		"service with a space": {`oci: {token_auth: {key_file: /k, service: "a b"}}`, "oci.token_auth.service"},
		"host with a port":     {"oci: {hosts: [{host: \"images.example.com:5000\", repository: images}]}", "oci.hosts[0].host"},
		"host in capitals":     {"oci: {hosts: [{host: Images.example.com, repository: images}]}", "oci.hosts[0].host"},
		"host of one label":    {"oci: {hosts: [{host: images, repository: images}]}", "oci.hosts[0].host"},
		"host with a path":     {"oci: {hosts: [{host: images.example.com/v2, repository: images}]}", "oci.hosts[0].host"},
		"inner wildcard":       {"oci: {hosts: [{host: \"images.*.example.com\", repository: images}]}", "oci.hosts[0].host"},
		"bare wildcard":        {"oci: {hosts: [{host: \"*.com\"}]}", "oci.hosts[0].host"},
		"no host":              {"oci: {hosts: [{repository: images}]}", "oci.hosts[0].host: required"},
		"no repository":        {"oci: {hosts: [{host: images.example.com}]}", "oci.hosts[0].repository"},
		"bad repository":       {"oci: {hosts: [{host: images.example.com, repository: \"a/b\"}]}", "oci.hosts[0].repository"},
		"another format":       {"oci: {hosts: [{host: files.example.com, repository: files}]}", "has format generic, not oci"},
		"listed twice":         {"oci: {hosts: [{host: i.example.com, repository: images}, {host: i.example.com, repository: images}]}", "listed twice"},
		"two wildcards":        {"oci: {hosts: [{host: \"*.a.example.com\"}, {host: \"*.b.example.com\"}]}", "second wildcard"},
		"wildcard repository":  {"oci: {hosts: [{host: \"*.a.example.com\", repository: images}]}", "not with a wildcard host"},
		"the base URL's host":  {"oci: {hosts: [{host: stow.example.com, repository: images}]}", "host of server.base_url"},
		"wildcard over base":   {"oci: {hosts: [{host: \"*.example.com\"}]}", "covers the host of server.base_url"},
	} {
		_, err := Parse(strings.NewReader(ociRegistryBase + c.block + "\n"))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// TestOCIHosts: a request's host names a repository by a listed name or
// by the wildcard's first label, and a listed name wins.
func TestOCIHosts(t *testing.T) {
	cfg, err := Parse(strings.NewReader(ociRegistryBase + `oci:
  token_auth: {key_file: /etc/stowhouse/registry.key, previous_key_file: /etc/stowhouse/old.key, challenge: both, token_lifetime: 10m, service: registry}
  hosts:
    - {host: images.example.com, repository: images}
    - {host: "*.registry.example.com"}
    - {host: legacy.registry.example.com, repository: images}
    - {host: later.example.com, repository: not-yet-created}
`))
	if err != nil {
		t.Fatal(err)
	}
	if ta := cfg.OCI.TokenAuth; !ta.Enabled() || !ta.Bearer() || !ta.Basic() {
		t.Errorf("token_auth: %+v", ta)
	}
	for hostport, want := range map[string]string{
		"images.example.com": "images", "images.example.com:443": "images", "IMAGES.Example.COM.": "images",
		"team.registry.example.com": "team", "legacy.registry.example.com": "images", "later.example.com": "not-yet-created",
		"a.b.registry.example.com": "", "registry.example.com": "", ".registry.example.com": "", "stow.example.com": "",
		"ximages.example.com": "", "[::1]:8080": "", "": "",
	} {
		if got, ok := cfg.OCIHostRepository(OCIHostName(hostport)); got != want || ok != (want != "") {
			t.Errorf("%q names %q (%v), want %q", hostport, got, ok, want)
		}
	}
	for repo, want := range map[string]string{
		"images": "images.example.com", "team": "team.registry.example.com", "not-yet-created": "later.example.com",
		// Not a DNS label, and a label that is listed for another.
		"my_repo": "", "a.b": "", "legacy": "",
	} {
		if got := cfg.OCIRepositoryHost(repo); got != want {
			t.Errorf("repository %q is shown at %q, want %q", repo, got, want)
		}
	}
}
