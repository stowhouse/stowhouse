package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
)

func TestRun(t *testing.T) {
	t.Setenv("STOWHOUSE_POSTGRES_DSN", "")
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("version: 1\nfile_definitions_enabled: true\nbogus: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	example := filepath.Join("..", "..", "examples", "stowhouse.yaml")
	exampleBytes, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(t.TempDir(), "local.yaml")
	localCfg := strings.Replace(string(exampleBytes), "/var/lib/stowhouse/blobs", filepath.Join(t.TempDir(), "blobs"), 1)
	if err := os.WriteFile(local, []byte(localCfg), 0o600); err != nil { //nolint:gosec // Test temp path.
		t.Fatal(err)
	}

	tokensFile := filepath.Join(t.TempDir(), "tokens.yaml")
	writeFile(t, tokensFile, "tokens:\n  - {name: from-file, sha256: "+auth.Hash("stw_file")+", repositories: [npm]}\n")
	tokensCfg := filepath.Join(t.TempDir(), "tokens.yaml")
	writeFile(t, tokensCfg, strings.Replace(string(exampleBytes), "auth:\n", "auth:\n  tokens_file: "+tokensFile+"\n", 1))
	badTokensFile := filepath.Join(t.TempDir(), "bad-tokens.yaml")
	writeFile(t, badTokensFile, "tokens:\n  - {name: bad, sha256: "+auth.Hash("stw_bad")+", repositories: [nope]}\n")
	badTokensCfg := filepath.Join(t.TempDir(), "bad.yaml")
	writeFile(t, badTokensCfg, strings.Replace(string(exampleBytes), "auth:\n", "auth:\n  tokens_file: "+badTokensFile+"\n", 1))

	t.Setenv("STOWHOUSE_OIDC_CLIENT_SECRET", "")
	uiCfg := filepath.Join(t.TempDir(), "ui.yaml")
	writeFile(t, uiCfg, uncommentUI(t, string(exampleBytes)))
	withRoles := func(cfg string) string {
		return strings.Replace(cfg, "\nauth:\n", "\nauth:\n  repository_roles: {enabled: true}\n", 1)
	}
	rolesCfg := filepath.Join(t.TempDir(), "roles.yaml")
	writeFile(t, rolesCfg, withRoles(uncommentUI(t, string(exampleBytes))))
	rolesNoUICfg := filepath.Join(t.TempDir(), "roles-no-ui.yaml")
	writeFile(t, rolesNoUICfg, withRoles(string(exampleBytes)))

	tests := []struct {
		name   string
		args   []string
		stdin  string
		code   int
		stdout string
		stderr string
	}{
		{name: "no args", args: nil, code: 2, stderr: "Usage:"},
		{name: "version", args: []string{"version"}, code: 0, stdout: "stowhouse "},
		{name: "help", args: []string{"help"}, code: 0, stdout: "check-config -config FILE"},
		{name: "unknown", args: []string{"bogus"}, code: 2, stderr: `unknown command "bogus"`},
		{name: "sandbox helper without scanner", args: []string{"__scan-sandbox"}, code: 126, stderr: "usage: stowhouse __scan-sandbox"},
		{name: "serve without config", args: []string{"serve"}, code: 2, stderr: "usage: stowhouse serve -config FILE"},
		{name: "serve bad flag", args: []string{"serve", "-nope"}, code: 2, stderr: "flag provided but not defined"},
		{name: "serve invalid config", args: []string{"serve", "-config", bad}, code: 1, stderr: "field bogus not found"},
		{
			name: "serve without DSN", args: []string{"serve", "-config", local, "-listen", "127.0.0.1:0"}, code: 1,
			stderr: "STOWHOUSE_POSTGRES_DSN",
		},
		{name: "check-config invalid", args: []string{"check-config", "-config", bad}, code: 1, stderr: "field bogus not found"},
		{name: "check-config missing file", args: []string{"check-config", "-config", "/nonexistent.yaml"}, code: 1, stderr: "no such file"},
		{
			name: "check-config example", args: []string{"check-config", "-config", example}, code: 0,
			stdout: "environment variable STOWHOUSE_POSTGRES_DSN is unset",
		},
		{
			name: "check-config ui", args: []string{"check-config", "-config", uiCfg}, code: 0,
			stdout: "# oidc client secret: environment variable STOWHOUSE_OIDC_CLIENT_SECRET is unset",
		},
		{name: "check-config repository roles", args: []string{"check-config", "-config", rolesCfg}, code: 0, stdout: "repository_roles:"},
		{name: "check-config repository roles without the UI", args: []string{"check-config", "-config", rolesNoUICfg}, code: 1, stderr: "auth.repository_roles.enabled"},
		{name: "check-config tokens file", args: []string{"check-config", "-config", tokensCfg}, code: 0, stdout: "# auth: anonymous read false, 3 tokens (including "},
		{name: "check-config bad tokens file", args: []string{"check-config", "-config", badTokensCfg}, code: 1, stderr: `no repository named "nope"`},
		// sha256 of "stw_test" (printf %s stw_test | sha256sum).
		{name: "token hash", args: []string{"token", "hash"}, stdin: "stw_test\n", code: 0, stdout: auth.Hash("stw_test") + "\n"},
		{name: "token hash CRLF", args: []string{"token", "hash"}, stdin: "stw_test\r\n", code: 0, stdout: auth.Hash("stw_test") + "\n"},
		{name: "token hash empty", args: []string{"token", "hash"}, stdin: "", code: 1, stderr: "printable ASCII"},
		{name: "token hash two lines", args: []string{"token", "hash"}, stdin: "a\nb\n", code: 1, stderr: "printable ASCII"},
		{name: "token hash too long", args: []string{"token", "hash"}, stdin: strings.Repeat("a", 2000), code: 1, stderr: "printable ASCII"},
		{name: "token no subcommand", args: []string{"token"}, code: 2, stderr: "usage: stowhouse token"},
		{name: "token unknown", args: []string{"token", "bogus"}, code: 2, stderr: `unknown token command "bogus"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := run(tt.args, strings.NewReader(tt.stdin), &out, &errOut); code != tt.code {
				t.Fatalf("exit code %d, want %d\nstdout %s\nstderr %s", code, tt.code, out.String(), errOut.String())
			}
			if !strings.Contains(out.String(), tt.stdout) {
				t.Errorf("stdout %q lacks %q", out.String(), tt.stdout)
			}
			if !strings.Contains(errOut.String(), tt.stderr) {
				t.Errorf("stderr %q lacks %q", errOut.String(), tt.stderr)
			}
		})
	}
}

// uncommentUI returns the example configuration with its commented ui,
// runtime_repositories, supply_chain, releases, webhooks, mcp, gc, retention, trash, oci, access, usage, upstream_credentials and signing_keys blocks turned on, so that the documented example is
// checked to be valid.
func uncommentUI(t *testing.T, example string) string {
	t.Helper()
	start := strings.Index(example, "\n# ui:\n")
	if start < 0 {
		t.Fatal("example has no commented ui block")
	}
	var b strings.Builder
	b.WriteString(example[:start+1])
	for line := range strings.SplitSeq(example[start+1:], "\n") {
		switch {
		case line == "# ui:", line == "# runtime_repositories:", line == "# supply_chain:", line == "# gc:", line == "# webhooks:", line == "# notifications:", line == "# mcp:", line == "# releases:", line == "# retention:", line == "# trash:", line == "# oci:", line == "# query:", line == "# access:", line == "# usage:", line == "# upstream_credentials:", line == "# signing_keys:", line == "# profiles:", strings.HasPrefix(line, "#   "):
			line = strings.Replace(strings.TrimPrefix(line, "# "), "enabled: false", "enabled: true", 1)
		case strings.HasPrefix(line, "#"), line == "":
		default:
			t.Fatalf("unexpected line after the ui block: %q", line)
		}
		b.WriteString(line + "\n")
	}
	// The key of the registry tokens (oci.token_auth) is read at check time.
	key := filepath.Join(t.TempDir(), "registry-key")
	writeFile(t, key, strings.Repeat("k", 32))
	return strings.Replace(b.String(), "key_file: /etc/stowhouse/registry/key", "key_file: "+key, 1)
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil { //nolint:gosec // Test temp path.
		t.Fatal(err)
	}
}

// TestTokenNew checks a generated token matches the documented pattern and
// that the printed digest is its hash.
func TestTokenNew(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"token", "new"}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("output %q, want two lines", out.String())
	}
	if !regexp.MustCompile(`^` + auth.TokenPattern + `$`).MatchString(lines[0]) {
		t.Errorf("token %q does not match %s", lines[0], auth.TokenPattern)
	}
	if lines[1] != auth.Hash(lines[0]) {
		t.Errorf("digest %q is not the token's hash", lines[1])
	}
	var hashed bytes.Buffer
	if code := run([]string{"token", "hash"}, strings.NewReader(lines[0]+"\n"), &hashed, &errOut); code != 0 || strings.TrimSpace(hashed.String()) != lines[1] {
		t.Errorf("token hash of the new token = %q (exit %d), want %s", hashed.String(), code, lines[1])
	}
}

// TestCheckConfigCloudCredentials: the variables an aws_ecr block reads are
// reported by name, and the endpoints of the clouds are not asked.
func TestCheckConfigCloudCredentials(t *testing.T) {
	const secret = "s3cr3t-value-never-printed"
	t.Setenv("STOWHOUSE_POSTGRES_DSN", "")
	t.Setenv("ECR_ID", "AKIA"+secret)
	t.Setenv("ECR_SECRET", secret)
	t.Setenv("AWS_SESSION_TOKEN", "")
	example, err := os.ReadFile(filepath.Join("..", "..", "examples", "stowhouse.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(t.TempDir(), "ecr.yaml")
	writeFile(t, cfgFile, strings.Replace(string(example), "\nrepositories:\n", `
repositories:
  - name: ecr
    format: oci
    type: proxy
    upstream:
      url: "https://123456789012.dkr.ecr.eu-west-1.amazonaws.com"
      credentials: {aws_ecr: {source: env, access_key_id_env: ECR_ID, secret_access_key_env: ECR_SECRET}}
`, 1))
	var out, errOut bytes.Buffer
	if code := run([]string{"check-config", "-config", cfgFile}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	got := out.String()
	if strings.Contains(got, secret) {
		t.Fatalf("check-config printed a secret:\n%s", got)
	}
	for _, want := range []string{
		"# repository ecr aws access key ID: environment variable ECR_ID is set",
		"# repository ecr aws secret access key: environment variable ECR_SECRET is set",
		"# repository ecr aws session token (optional): environment variable AWS_SESSION_TOKEN is unset",
		"prod-eu-west-1-starport-layer-bucket.s3.eu-west-1.amazonaws.com",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("check-config output lacks %q:\n%s", want, got)
		}
	}
}

// TestCheckConfigNeverPrintsSecrets sets every secret variable the example
// references (with its ui block on) and checks check-config reports them as set without printing
// their values.
func TestCheckConfigNeverPrintsSecrets(t *testing.T) {
	const secret = "s3cr3t-value-never-printed"
	t.Setenv("STOWHOUSE_POSTGRES_DSN", "postgres://stowhouse:"+secret+"@db.example:5432/stowhouse")
	cfgFile := filepath.Join(t.TempDir(), "s3.yaml")
	example, err := os.ReadFile(filepath.Join("..", "..", "examples", "stowhouse.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	s3 := strings.Replace(string(example), "    type: fs # fs, s3, azure or gcs\n    fs:\n      path: /var/lib/stowhouse/blobs\n",
		"    type: s3\n    s3: {region: us-east-1, bucket: blobs}\n", 1)
	s3 = strings.Replace(s3, `      url: "https://registry.npmjs.org"`+"\n",
		`      url: "https://registry.npmjs.org"`+"\n      credentials: {username_env: NPM_UP_USER, password_env: NPM_UP_PASS}\n", 1)
	s3 = strings.Replace(s3, `      url: "https://pypi.org"`+"\n", `      url: "https://pypi.org"`+"\n      credentials: {token_env: PYPI_UP_TOKEN}\n", 1)
	full := strings.Replace(uncommentUI(t, s3), "  credential_env: []\n", "  credential_env: [RT_UP_TOKEN, RT_UP_UNSET]\n", 1)
	if err := os.WriteFile(cfgFile, []byte(full), 0o600); err != nil { //nolint:gosec // Test temp path.
		t.Fatal(err)
	}
	t.Setenv("RT_UP_TOKEN", "rt-"+secret)
	t.Setenv("RT_UP_UNSET", "")
	t.Setenv("STOWHOUSE_OIDC_CLIENT_SECRET", secret)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIA"+secret)
	t.Setenv("AWS_SECRET_ACCESS_KEY", secret)
	t.Setenv("NPM_UP_USER", "user-"+secret)
	t.Setenv("NPM_UP_PASS", secret)
	t.Setenv("PYPI_UP_TOKEN", "")

	var out, errOut bytes.Buffer
	if code := run([]string{"check-config", "-config", cfgFile}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	got := out.String()
	if strings.Contains(got, secret) {
		t.Fatalf("check-config printed a secret:\n%s", got)
	}
	for _, want := range []string{
		"environment variable STOWHOUSE_POSTGRES_DSN is set",
		"environment variable AWS_SECRET_ACCESS_KEY is set",
		"environment variable STOWHOUSE_OIDC_CLIENT_SECRET is set",
		"# repository npm upstream username: environment variable NPM_UP_USER is set",
		"# repository npm upstream password: environment variable NPM_UP_PASS is set",
		"# repository pypi upstream token: environment variable PYPI_UP_TOKEN is unset",
		"# runtime repositories upstream credential (runtime_repositories.credential_env): environment variable RT_UP_TOKEN is set",
		"# runtime repositories upstream credential (runtime_repositories.credential_env): environment variable RT_UP_UNSET is unset",
		"client_secret_env: STOWHOUSE_OIDC_CLIENT_SECRET",
		"bucket: blobs",
		"decision_cache_ttl: 1h0m0s",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
}

// TestCheckConfigNetworkFiles: check-config reads the files an upstream
// block names and reports the proxy's variables without their values.
func TestCheckConfigNetworkFiles(t *testing.T) {
	dir := t.TempDir()
	junk := filepath.Join(dir, "junk.pem")
	if err := os.WriteFile(junk, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(up string) (int, string, string) {
		f := filepath.Join(dir, "c.yaml")
		src := `version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: ` + dir + `}}
  metadata: {type: postgres, postgres: {dsn_env: STOWHOUSE_POSTGRES_DSN}}
repositories:
  - {name: npm, format: npm, type: proxy, upstream: {url: "https://up.example", ` + up + `}}
osv: {enabled: false}
`
		if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		code := run([]string{"check-config", "-config", f}, strings.NewReader(""), &out, &errOut)
		return code, out.String(), errOut.String()
	}
	for _, f := range []string{junk, filepath.Join(dir, "none.pem")} {
		if code, _, stderr := check("ca_file: " + f); code != 1 || !strings.Contains(stderr, "repository npm: upstream.ca_file") {
			t.Errorf("ca_file %s: exit %d, %s", f, code, stderr)
		}
	}
	t.Setenv("PROXY_USER", "robot-name")
	t.Setenv("PROXY_PASS", "")
	code, stdout, stderr := check(`proxy_url: "http://proxy.example:3128", proxy_username_env: PROXY_USER, proxy_password_env: PROXY_PASS`)
	if code != 0 || strings.Contains(stdout, "robot-name") ||
		!strings.Contains(stdout, "# repository npm proxy username: environment variable PROXY_USER is set") ||
		!strings.Contains(stdout, "# repository npm proxy password: environment variable PROXY_PASS is unset") {
		t.Errorf("exit %d\n%s\n%s", code, stdout, stderr)
	}
}

// TestCheckConfigProxySignIn: check-config reports a missing secret, refuses a
// weak one, and says whom the setting trusts, without the secret's value.
func TestCheckConfigProxySignIn(t *testing.T) {
	dir := t.TempDir()
	check := func(server string) (int, string, string) {
		f := filepath.Join(dir, "c.yaml")
		writeFile(t, f, `version: 1
server: {base_url: "https://stow.example"`+server+`}
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: `+dir+`}}
  metadata: {type: postgres, postgres: {dsn_env: STOWHOUSE_POSTGRES_DSN}}
repositories: [{name: files, format: generic, type: hosted}]
file_definitions_enabled: true
osv: {enabled: false}
ui:
  enabled: true
  proxy_sign_in: {allowed_peers: [10.0.0.7/32], admin_groups: [admins], secret_env: PROXY_SECRET}
`)
		var out, errOut bytes.Buffer
		code := run([]string{"check-config", "-config", f}, strings.NewReader(""), &out, &errOut)
		return code, out.String(), errOut.String()
	}
	const good = "6f1c0a9be27d43588a0e5bd1f2c37496" //nolint:gosec // The test's own.
	const untrusted = "10.0.0.7/32 is not in server.trusted_proxies"
	t.Setenv("PROXY_SECRET", good)
	code, stdout, stderr := check("")
	if code != 0 || strings.Contains(stdout, good) || !strings.Contains(stdout, "that signs people in: environment variable PROXY_SECRET is set") ||
		!strings.Contains(stdout, "whoever connects from 10.0.0.7/32") || !strings.Contains(stdout, untrusted) {
		t.Errorf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if _, stdout, _ = check(", trusted_proxies: [10.0.0.0/8]"); strings.Contains(stdout, untrusted) {
		t.Errorf("a trusted proxy is reported:\n%s", stdout)
	}
	t.Setenv("PROXY_SECRET", "")
	if code, stdout, _ = check(""); code != 0 || !strings.Contains(stdout, "PROXY_SECRET is unset") || !strings.Contains(stdout, "does not start without its secret") {
		t.Errorf("unset: exit %d\n%s", code, stdout)
	}
	t.Setenv("PROXY_SECRET", "hunter2-weak")
	if code, stdout, stderr = check(""); code != 1 || !strings.Contains(stderr, "PROXY_SECRET has 12 characters") || strings.Contains(stdout+stderr, "hunter2-weak") {
		t.Errorf("weak: exit %d\n%s\n%s", code, stdout, stderr)
	}
}

// TestCheckConfigLDAP: check-config reads the files ui.ldap names and reports
// the password's variable without its value.
func TestCheckConfigLDAP(t *testing.T) {
	dir := t.TempDir()
	junk := filepath.Join(dir, "junk")
	if err := os.WriteFile(junk, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(more string) (int, string, string) {
		f := filepath.Join(dir, "c.yaml")
		src := `version: 1
server: {base_url: "https://stow.example"}
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: ` + dir + `}}
  metadata: {type: postgres, postgres: {dsn_env: STOWHOUSE_POSTGRES_DSN}}
repositories: [{name: files, format: generic, type: hosted}]
file_definitions_enabled: true
osv: {enabled: false}
ui:
  enabled: true
  ldap: {urls: ["ldaps://dc.example"], bind_dn: "cn=svc,dc=example", user_base_dn: "dc=example", admin_groups: ["cn=a,dc=example"]` + more + `}
`
		if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		code := run([]string{"check-config", "-config", f}, strings.NewReader(""), &out, &errOut)
		return code, out.String(), errOut.String()
	}
	t.Setenv("STOWHOUSE_LDAP_BIND_PASSWORD", "hunter2-ldap")
	code, stdout, stderr := check("")
	if code != 0 || strings.Contains(stdout, "hunter2-ldap") || !strings.Contains(stdout, "# ldap bind password: environment variable STOWHOUSE_LDAP_BIND_PASSWORD is set") {
		t.Errorf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	for more, want := range map[string]string{
		", ca_file: " + junk: "CA file",
		", bind_password_file: " + filepath.Join(dir, "none"): "bind password file",
	} {
		if code, _, stderr := check(more); code != 1 || !strings.Contains(stderr, "ui.ldap") || !strings.Contains(stderr, want) {
			t.Errorf("%s: exit %d, %s", more, code, stderr)
		}
	}
	if code, _, stderr := check(", bind_password_file: " + junk); code != 0 {
		t.Errorf("a password file: exit %d, %s", code, stderr)
	}
}

// With credentials from a role the S3 key variables are not read, so
// check-config does not list them as secrets the process needs.
func TestSecretEnvSkipsS3KeysForRoleCredentials(t *testing.T) {
	s3 := &config.S3Blob{ //nolint:gosec // Environment variable names, not credentials.
		AccessKeyIDEnv: "AWS_ACCESS_KEY_ID", SecretAccessKeyEnv: "AWS_SECRET_ACCESS_KEY", SessionTokenEnv: "AWS_SESSION_TOKEN",
	}
	cfg := &config.Config{}
	cfg.Storage.Blob.S3 = s3
	for source, want := range map[string]int{
		"": 3, config.S3CredentialsEnv: 3,
		config.S3CredentialsWebIdentity: 0, config.S3CredentialsPodIdentity: 0, config.S3CredentialsInstanceMetadata: 0,
	} {
		s3.Credentials = source
		if got := len(secretEnv(cfg)); got != want {
			t.Errorf("credentials %q: %d variables listed, want %d", source, got, want)
		}
	}
}

// The account key variable is a secret only when the account key is used.
func TestSecretEnvAzure(t *testing.T) {
	a := &config.AzureBlob{AccountKeyEnv: "AZURE_STORAGE_KEY"} //nolint:gosec // A variable name.
	cfg := &config.Config{}
	cfg.Storage.Blob.Azure = a
	for source, want := range map[string]int{config.AzureSharedKey: 1, config.AzureWorkloadIdentity: 0, config.AzureManagedIdentity: 0} {
		a.Credentials = source
		if got := secretEnv(cfg); len(got) != want || want == 1 && got[0].name != "AZURE_STORAGE_KEY" {
			t.Errorf("credentials %q: listed %v, want %d", source, got, want)
		}
	}
}
