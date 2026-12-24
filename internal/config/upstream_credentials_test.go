package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const credentialsDirBase = minimal + `
runtime_repositories: {enabled: true}
upstream_credentials: {dir: /etc/stowhouse/upstream-credentials}
`

// TestCredentialsDir checks upstream_credentials and a credential named
// from it (ADR 0088), in the file and at runtime.
func TestCredentialsDir(t *testing.T) {
	if d := mustParse(t, minimal).UpstreamCredentials; d.Dir != "" || d.CheckInterval.Std() != 30*time.Second {
		t.Errorf("default = %+v", d)
	}
	for src, path := range map[string]string{
		"{dir: relative/dir}":           "upstream_credentials.dir",
		"{dir: /}":                      "upstream_credentials.dir",
		"{dir: /a, check_interval: 0s}": "upstream_credentials.check_interval",
	} {
		_, err := Parse(strings.NewReader(minimal + "\nupstream_credentials: " + src + "\n"))
		if got := fieldPaths(err); !slices.Equal(got, []string{path}) {
			t.Errorf("%s: %v", src, err)
		}
	}

	named := func(url string, c UpstreamCredentials) Repository {
		u := up(url)
		u.Credentials = &c
		return Repository{Name: "npm2", Format: FormatNPM, Type: TypeProxy, Upstream: u}
	}
	cfg := mustParse(t, credentialsDirBase)
	// No entry in credential_env is needed: the file of the credential
	// says where it may go.
	r, err := cfg.MergeRuntimeRepository(named("https://r.example.com", UpstreamCredentials{Name: "npm-corp"}))
	if err != nil || r.Upstream.CredentialName() != "npm-corp" {
		t.Fatalf("named credential: %+v, %v", r.Upstream.Credentials, err)
	}
	if c := r.Clone(); c.Upstream.Credentials == r.Upstream.Credentials {
		t.Error("Clone shares the credentials")
	}
	if b, err := MarshalRepositoryJSON(r); err != nil || !strings.Contains(string(b), `"credentials":{"name":"npm-corp"}`) {
		t.Errorf("JSON = %s, %v", b, err)
	}
	const p = "upstream.credentials"
	for _, tc := range []struct {
		url  string
		c    UpstreamCredentials
		path string
	}{
		{"https://r.example.com", UpstreamCredentials{Name: "../npm"}, p + ".name"},
		{"https://r.example.com", UpstreamCredentials{Name: "a/b"}, p + ".name"},
		{"https://r.example.com", UpstreamCredentials{Name: "..data"}, p + ".name"},
		{"https://r.example.com", UpstreamCredentials{Name: "NPM"}, p + ".name"},
		{"https://r.example.com", UpstreamCredentials{Name: strings.Repeat("a", 65)}, p + ".name"},
		{"http://r.example.com", UpstreamCredentials{Name: "npm"}, p},
	} {
		if _, err := cfg.MergeRuntimeRepository(named(tc.url, tc.c)); !slices.Equal(fieldPaths(err), []string{tc.path}) {
			t.Errorf("%s %+v: err = %v, want %s", tc.url, tc.c, err, tc.path)
		}
	}
	// With a variable as well: one or the other.
	if _, err := cfg.MergeRuntimeRepository(named("https://r.example.com", UpstreamCredentials{Name: "npm", TokenEnv: "X"})); err == nil {
		t.Error("a name and a variable together were accepted")
	}
	// Without the directory there is nothing to name.
	if _, err := mustParse(t, runtimeBase).MergeRuntimeRepository(named("https://r.example.com", UpstreamCredentials{Name: "npm"})); err == nil ||
		!strings.Contains(err.Error(), "upstream_credentials.dir") {
		t.Errorf("without the directory: %v", err)
	}
}
