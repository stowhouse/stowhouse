package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// credRepo is minimal with its upstream block replaced by up.
func credRepo(up string) string {
	return strings.Replace(minimal, `upstream: {url: "https://registry.npmjs.org"}`, "upstream: "+up, 1)
}

func TestUpstreamCredentials(t *testing.T) {
	cfg := mustParse(t, credRepo(`{url: "https://npm.corp.example", credentials: {username_env: NPM_USER, password_env: NPM_PASS}}`))
	c := cfg.Repositories[0].Upstream.Credentials
	if c == nil || *c != (UpstreamCredentials{UsernameEnv: "NPM_USER", PasswordEnv: "NPM_PASS"}) {
		t.Fatalf("credentials = %+v", c)
	}
	cfg = mustParse(t, credRepo(`{url: "https://npm.corp.example", credentials: {token_env: NPM_TOKEN}}`))
	if c := cfg.Repositories[0].Upstream.Credentials; c == nil || c.TokenEnv != "NPM_TOKEN" {
		t.Fatalf("credentials = %+v", c)
	}
	if mustParse(t, minimal).Repositories[0].Upstream.Credentials != nil {
		t.Error("credentials set without a credentials block")
	}
	cfg = mustParse(t, credRepo(`{url: "https://registry-1.docker.io", token_realm_hosts: [auth.docker.io]}`))
	if h := cfg.Repositories[0].Upstream.TokenRealmHosts; !slices.Equal(h, []string{"auth.docker.io"}) {
		t.Errorf("token_realm_hosts = %v", h)
	}
	r := cfg.Repositories[0].Clone()
	r.Upstream.TokenRealmHosts[0] = "x"
	if cfg.Repositories[0].Upstream.TokenRealmHosts[0] != "auth.docker.io" {
		t.Error("Clone shares token_realm_hosts")
	}
	// Loopback http is allowed, for tests.
	mustParse(t, credRepo(`{url: "http://127.0.0.1:8080", credentials: {token_env: T}}`))
}

func TestUpstreamCredentialsErrors(t *testing.T) {
	const p = "repositories[0].upstream.credentials"
	for _, tc := range []struct {
		up    string
		paths []string
		msg   string
	}{
		{`{url: "https://r.example", credentials: {}}`, []string{p}, "omit credentials for anonymous access"},
		{`{url: "https://r.example", credentials: {username_env: U, token_env: T}}`, []string{p}, "not both"},
		{`{url: "https://r.example", credentials: {password_env: P, token_env: T}}`, []string{p}, "not both"},
		{`{url: "https://r.example", credentials: {username_env: U}}`, []string{p + ".password_env"}, "required with username_env"},
		{`{url: "https://r.example", credentials: {password_env: P}}`, []string{p + ".username_env"}, "required with password_env"},
		{`{url: "https://r.example", credentials: {username_env: "1U", password_env: "P-Q"}}`, []string{p + ".username_env", p + ".password_env"}, "not an environment variable name"},
		{`{url: "https://r.example", credentials: {username_env: SAME, password_env: SAME}}`, []string{p + ".password_env"}, "their own variables"},
		{`{url: "https://r.example", credentials: {token_env: "has space"}}`, []string{p + ".token_env"}, "not an environment variable name"},
		{`{url: "http://r.example", credentials: {token_env: T}}`, []string{p}, "credentials are sent only over https"},
		{`{url: "https://r.example", token_realm_hosts: ["https://auth.example"]}`, []string{"repositories[0].upstream.token_realm_hosts[0]"}, "bare lowercase hostname"},
		{`{url: "https://r.example", token_realm_hosts: [auth.example, auth.example]}`, []string{"repositories[0].upstream.token_realm_hosts[1]"}, "listed twice"},
	} {
		_, err := Parse(strings.NewReader(credRepo(tc.up)))
		if got := fieldPaths(err); !slices.Equal(got, tc.paths) || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%s: paths %v, err %v; want %v containing %q", tc.up, got, err, tc.paths, tc.msg)
		}
	}
	// Unknown fields are refused like everywhere else in the file.
	if _, err := Parse(strings.NewReader(credRepo(`{url: "https://r.example", credentials: {password: hunter2}}`))); err == nil ||
		!strings.Contains(err.Error(), "field password not found") {
		t.Errorf("literal password: err = %v", err)
	}
}

func TestUpstreamCredentialsRuntimeRefused(t *testing.T) {
	cfg := mustParse(t, runtimeBase)
	u := up("https://r.example.com")
	u.Credentials = &UpstreamCredentials{TokenEnv: "STOWHOUSE_POSTGRES_DSN"} //nolint:gosec // A variable name, the attack this refusal stops.
	_, err := cfg.MergeRuntimeRepository(Repository{Name: "npm2", Format: FormatNPM, Type: TypeProxy, Upstream: u})
	if got := fieldPaths(err); !slices.Equal(got, []string{"upstream.credentials"}) || !strings.Contains(err.Error(), "only repositories in the configuration file") ||
		!strings.Contains(err.Error(), "runtime_repositories.credential_env") {
		t.Errorf("runtime credentials: paths %v, err %v", got, err)
	}
}

// runtimeCredBase lets runtime repositories use two variables.
const runtimeCredBase = minimal + `
runtime_repositories: {enabled: true, credential_env: [RT_TOKEN, RT_USER, RT_PASS]}
`

// TestUpstreamCredentialsRuntimeAllowList checks a runtime repository may
// name exactly the variables in runtime_repositories.credential_env (ADR
// 0022), that the default list is empty, and that the refusal of another
// variable does not depend on the environment.
func TestUpstreamCredentialsRuntimeAllowList(t *testing.T) {
	if got := mustParse(t, runtimeBase).RuntimeRepositories.CredentialEnv; len(got) != 0 {
		t.Fatalf("default credential_env = %v, want none", got)
	}
	cfg := mustParse(t, runtimeCredBase)
	const p = "upstream.credentials"
	merge := func(url string, c UpstreamCredentials) error {
		u := up(url)
		u.Credentials = &c
		_, err := cfg.MergeRuntimeRepository(Repository{Name: "npm2", Format: FormatNPM, Type: TypeProxy, Upstream: u})
		return err
	}
	for _, c := range []UpstreamCredentials{{TokenEnv: "RT_TOKEN"}, {UsernameEnv: "RT_USER", PasswordEnv: "RT_PASS"}} {
		if err := merge("https://r.example.com", c); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	for _, tc := range []struct {
		url   string
		c     UpstreamCredentials
		paths []string
		msg   string
	}{
		{"https://r.example.com", UpstreamCredentials{TokenEnv: "STOWHOUSE_POSTGRES_DSN"}, []string{p + ".token_env"}, "not in runtime_repositories.credential_env"}, //nolint:gosec // A variable name.
		{"https://r.example.com", UpstreamCredentials{TokenEnv: "rt_token"}, []string{p + ".token_env"}, "not in runtime_repositories.credential_env"},
		{"https://r.example.com", UpstreamCredentials{TokenEnv: "RT_TOKEN "}, []string{p + ".token_env"}, "not in runtime_repositories.credential_env"},
		{"https://r.example.com", UpstreamCredentials{UsernameEnv: "RT_USER", PasswordEnv: "HOME"}, []string{p + ".password_env"}, "not in runtime_repositories.credential_env"},
		{"https://r.example.com", UpstreamCredentials{UsernameEnv: "PATH", PasswordEnv: "HOME"}, []string{p + ".username_env", p + ".password_env"}, "not in runtime_repositories.credential_env"},
		// The file's own rules still apply to an allowed variable.
		{"http://r.example.com", UpstreamCredentials{TokenEnv: "RT_TOKEN"}, []string{p}, "credentials are sent only over https"},
		{"https://r.example.com", UpstreamCredentials{UsernameEnv: "RT_USER", TokenEnv: "RT_TOKEN"}, []string{p}, "not both"},
		{"https://r.example.com", UpstreamCredentials{UsernameEnv: "RT_USER"}, []string{p + ".password_env"}, "required with username_env"},
		{"https://r.example.com", UpstreamCredentials{}, []string{p}, "omit credentials for anonymous access"},
	} {
		err := merge(tc.url, tc.c)
		if got := fieldPaths(err); !slices.Equal(got, tc.paths) || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%+v: paths %v, err %v; want %v containing %q", tc.c, got, err, tc.paths, tc.msg)
		}
	}
	// The refusal is decided from the name alone: the variable is never
	// read, so the error is the same whether or not it is set.
	t.Setenv("STOWHOUSE_TEST_NOT_LISTED", "s3cr3t-value")
	set := merge("https://r.example.com", UpstreamCredentials{TokenEnv: "STOWHOUSE_TEST_NOT_LISTED"})
	unset := merge("https://r.example.com", UpstreamCredentials{TokenEnv: "STOWHOUSE_TEST_NOT_LISTEE"})
	if set == nil || unset == nil || strings.Contains(set.Error(), "s3cr3t-value") ||
		strings.ReplaceAll(set.Error(), "LISTED", "X") != strings.ReplaceAll(unset.Error(), "LISTEE", "X") {
		t.Errorf("refusals differ or leak: set %v, unset %v", set, unset)
	}
}

func TestRuntimeCredentialEnvErrors(t *testing.T) {
	for _, tc := range []struct {
		src   string
		paths []string
		msg   string
	}{
		{minimal + "runtime_repositories: {enabled: true, credential_env: [\"1BAD\", \"A-B\", \"\"]}\n",
			[]string{"runtime_repositories.credential_env[0]", "runtime_repositories.credential_env[1]", "runtime_repositories.credential_env[2]"}, "not an environment variable name"},
		{minimal + "runtime_repositories: {enabled: true, credential_env: [A, B, A]}\n",
			[]string{"runtime_repositories.credential_env[2]"}, "listed twice"},
		{strings.Replace(minimal, "storage:\n", "storage:\n  metadata: {type: postgres, postgres: {}}\n", 1) +
			"runtime_repositories: {enabled: true, credential_env: [RT_TOKEN, STOWHOUSE_POSTGRES_DSN]}\n",
			[]string{"runtime_repositories.credential_env[1]"}, "Postgres connection string"},
	} {
		_, err := Parse(strings.NewReader(tc.src))
		if got := fieldPaths(err); !slices.Equal(got, tc.paths) || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("paths %v, err %v; want %v containing %q\n%s", got, err, tc.paths, tc.msg, tc.src)
		}
	}
	// A variable a file repository's own upstream credentials use may be
	// shared with runtime repositories: the operator lists it on purpose.
	mustParse(t, credRepo(`{url: "https://npm.corp.example", credentials: {token_env: NPM_TOKEN}}`)+"runtime_repositories: {enabled: true, credential_env: [NPM_TOKEN]}\n")
}

func TestUpstreamCredentialsClone(t *testing.T) {
	r := Repository{Upstream: Upstream{Credentials: &UpstreamCredentials{TokenEnv: "A"}}}
	c := r.Clone()
	c.Upstream.Credentials.TokenEnv = "B"
	if r.Upstream.Credentials.TokenEnv != "A" {
		t.Error("Clone shares the credentials block")
	}
}

func TestUpstreamCredentialsEncoding(t *testing.T) {
	cfg := mustParse(t, credRepo(`{url: "https://npm.corp.example", credentials: {token_env: NPM_TOKEN}}`))
	b, err := MarshalRepositoryJSON(cfg.Repositories[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"credentials":{"token_env":"NPM_TOKEN"}`) {
		t.Errorf("JSON = %s", b)
	}
	back, err := ParseRepositoryJSON(b)
	if err != nil || back.Upstream.Credentials == nil || back.Upstream.Credentials.TokenEnv != "NPM_TOKEN" {
		t.Errorf("round trip: %+v, %v", back.Upstream.Credentials, err)
	}
	b, err = MarshalRepositoryJSON(mustParse(t, minimal).Repositories[0])
	if err != nil || strings.Contains(string(b), "credentials") {
		t.Errorf("anonymous upstream encodes credentials: %s, %v", b, err)
	}
}

// TestRuntimeCredentialEnvReserved checks every variable the file reads
// another secret from is refused in runtime_repositories.credential_env:
// listing one would let a runtime repository's admin send it to an
// upstream.
func TestRuntimeCredentialEnvReserved(t *testing.T) {
	const p = "runtime_repositories.credential_env"
	// Defaulted names, through the file.
	s3 := strings.Replace(minimal, "blob: {type: fs, fs: {path: /data/blobs}}", "blob: {type: s3, s3: {region: us-east-1, bucket: blobs}}", 1)
	def := mustParse(t, s3).Storage.Blob.S3
	if def.AccessKeyIDEnv == "" || def.SecretAccessKeyEnv == "" || def.SessionTokenEnv == "" {
		t.Fatalf("s3 variables have no defaults: %+v", def)
	}
	_, err := Parse(strings.NewReader(s3 + fmt.Sprintf("runtime_repositories: {enabled: true, credential_env: [OK, %s, %s, %s]}\n",
		def.AccessKeyIDEnv, def.SecretAccessKeyEnv, def.SessionTokenEnv)))
	if got := fieldPaths(err); !slices.Equal(got, []string{p + "[1]", p + "[2]", p + "[3]"}) || strings.Count(err.Error(), "list only variables that hold upstream credentials") != 3 {
		t.Errorf("defaulted s3 names: paths %v, err %v", got, err)
	}

	// Custom names, one source each.
	for _, tc := range []struct {
		name string
		set  func(c *Config)
		what string
	}{
		{"postgres", func(c *Config) { c.Storage.Metadata.Postgres = &PostgresMetadata{DSNEnv: "X_SECRET"} }, "Postgres connection string"},
		{"s3 access key", func(c *Config) { c.Storage.Blob.S3 = &S3Blob{AccessKeyIDEnv: "X_SECRET"} }, "S3 access key ID"},
		{"s3 secret key", func(c *Config) { c.Storage.Blob.S3 = &S3Blob{SecretAccessKeyEnv: "X_SECRET"} }, "S3 secret access key"},
		{"s3 session token", func(c *Config) { c.Storage.Blob.S3 = &S3Blob{SessionTokenEnv: "X_SECRET"} }, "S3 session token"},
		{"azure account key", func(c *Config) { c.Storage.Blob.Azure = &AzureBlob{AccountKeyEnv: "X_SECRET"} }, "Azure storage account key"},
		{"oidc", func(c *Config) { c.UI.OIDC = &OIDC{ClientSecretEnv: "X_SECRET"} }, "OIDC client secret"},
		{"ldap", func(c *Config) { c.UI.LDAP = &LDAP{BindPasswordEnv: "X_SECRET"} }, "LDAP service account's password"},
		{"proxy sign-in", func(c *Config) { c.UI.ProxySignIn = &ProxySignIn{SecretEnv: "X_SECRET"} }, "secret of the reverse proxy"},
		{"apt signing key", func(c *Config) { c.Repositories[0].Apt = &AptSettings{SigningKeyEnv: "X_SECRET"} }, "apt.signing_key_env"},
		{"rpm signing key", func(c *Config) { c.Repositories[0].RPM = &RPMSettings{SigningKeyEnv: "X_SECRET"} }, "rpm.signing_key_env"},
		{"apt signing keys", func(c *Config) { c.Repositories[0].Apt = &AptSettings{SigningKeyEnvs: []string{"Y", "X_SECRET"}} }, "apt.signing_key_envs"},
		{"rpm signing keys", func(c *Config) { c.Repositories[0].RPM = &RPMSettings{SigningKeyEnvs: []string{"Y", "X_SECRET"}} }, "rpm.signing_key_envs"},
		{"named signing key", func(c *Config) { c.SigningKeys = SigningKeys{{Name: "k", KeyEnvs: []string{"Y", "X_SECRET"}}} }, `signing key "k"`},
		{"replication token", func(c *Config) { c.Repositories[0].Replication = &Replication{TokenEnv: "X_SECRET"} }, "replication.token_env"},
	} {
		c := mustParse(t, minimal)
		c.Repositories = slices.Clone(c.Repositories)
		tc.set(c)
		c.RuntimeRepositories.CredentialEnv = []string{"OK", "X_SECRET"}
		v := &validator{}
		v.runtimeRepositories(&c.RuntimeRepositories, c)
		err := errors.Join(v.errs...)
		if got := fieldPaths(err); !slices.Equal(got, []string{p + "[1]"}) || !strings.Contains(err.Error(), tc.what) ||
			!strings.Contains(err.Error(), "list only variables that hold upstream credentials") {
			t.Errorf("%s: paths %v, err %v", tc.name, got, err)
		}
	}
}
