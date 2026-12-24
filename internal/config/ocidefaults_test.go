package config

import (
	"slices"
	"testing"
)

func TestOCIDockerHubArtifactHostDefaults(t *testing.T) {
	repo := func(url, extra string) Upstream {
		cfg := mustParse(t, "version: 1\nfile_definitions_enabled: true\nauth: {anonymous_read: true}\nstorage:\n  blob: {type: fs, fs: {path: /data/blobs}}\nrepositories:\n  - name: images\n    format: oci\n    type: proxy\n    upstream: {url: \""+url+"\""+extra+"}\n")
		return cfg.Repositories[0].Upstream
	}
	for _, url := range []string{"https://registry-1.docker.io", "https://index.docker.io", "https://registry.hub.docker.com"} {
		if got := repo(url, "").ArtifactHosts; !slices.Equal(got, DefaultDockerHubArtifactHosts) {
			t.Errorf("%s: artifact_hosts = %v, want %v", url, got, DefaultDockerHubArtifactHosts)
		}
	}
	if !slices.Contains(DefaultDockerHubArtifactHosts, "production.cloudfront.docker.com") {
		t.Errorf("default %v lacks Docker Hub's current blob CDN", DefaultDockerHubArtifactHosts)
	}
	if got := repo("https://registry-1.docker.io", ", artifact_hosts: []").ArtifactHosts; got == nil || len(got) != 0 {
		t.Errorf("explicit empty artifact_hosts = %#v, want kept empty", got)
	}
	if got := repo("https://registry-1.docker.io", ", artifact_hosts: [cdn.example.com]").ArtifactHosts; !slices.Equal(got, []string{"cdn.example.com"}) {
		t.Errorf("explicit artifact_hosts = %v", got)
	}
	for _, url := range []string{"https://ghcr.io", "https://registry.example.com"} {
		if got := repo(url, "").ArtifactHosts; len(got) != 0 {
			t.Errorf("%s: artifact_hosts = %v, want none", url, got)
		}
	}
}

// TestDockerHubProxy: only an oci proxy of one of Docker Hub's registry
// hosts is one, since only there is "library/<name>" another spelling of
// "<name>" (ADR 0041, amendment of 2026-12-19).
func TestDockerHubProxy(t *testing.T) {
	for _, tc := range []struct {
		name string
		repo Repository
		want bool
	}{
		{"docker hub", Repository{Format: FormatOCI, Type: TypeProxy, Upstream: Upstream{URL: "https://registry-1.docker.io"}}, true},
		{"docker hub, other case", Repository{Format: FormatOCI, Type: TypeProxy, Upstream: Upstream{URL: "https://Registry-1.Docker.io/"}}, true},
		{"another registry", Repository{Format: FormatOCI, Type: TypeProxy, Upstream: Upstream{URL: "https://ghcr.io"}}, false},
		{"a host that only ends like it", Repository{Format: FormatOCI, Type: TypeProxy, Upstream: Upstream{URL: "https://registry-1.docker.io.example.com"}}, false},
		{"hosted oci", Repository{Format: FormatOCI, Type: TypeHosted}, false},
		{"npm proxy of that host", Repository{Format: FormatNPM, Type: TypeProxy, Upstream: Upstream{URL: "https://registry-1.docker.io"}}, false},
	} {
		if got := tc.repo.DockerHubProxy(); got != tc.want {
			t.Errorf("%s: DockerHubProxy() = %v, want %v", tc.name, got, tc.want)
		}
	}
}
