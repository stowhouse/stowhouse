package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// federationAuth trusts p as a GitHub-shaped issuer: acme/app on main
// reads npm and pypi.
func federationAuth(p *testutil.OIDCProvider) string {
	return `auth:
  federation:
    - name: acme-release
      issuer: "` + p.URL + `"
      audience: stowhouse
      claims: {repository: acme/app, ref: refs/heads/main}
      repositories: [npm, pypi]
`
}

// TestServeFederation boots a node whose only credentials are workload
// identity, and checks a GitHub-shaped token in each shape clients send
// it (npm Bearer, uv and pip Basic, crane Basic with user "oidc"), the
// refusals, and that the audit log names the rule and subject but no
// token reaches a log.
func TestServeFederation(t *testing.T) {
	p := testutil.NewOIDCProvider(t, "unused", false)
	w := newWorld(t)
	store := newFakeStore()
	r := start(t, fakeOptions(w.configWith(t, "public", federationAuth(p)), store))
	r.waitReady(t)
	main := p.MintWorkloadToken("stowhouse", testutil.GitHubClaims("acme/app", "refs/heads/main"))
	feature := p.MintWorkloadToken("stowhouse", testutil.GitHubClaims("acme/app", "refs/heads/feature"))
	expired := p.MintWorkloadToken("stowhouse", map[string]any{
		"repository": "acme/app", "ref": "refs/heads/main", "sub": "x",
		"iat": time.Now().Add(-time.Hour).Unix(), "exp": time.Now().Add(-30 * time.Minute).Unix(),
	})
	const principal = "oidc:acme-release:repo:acme/app:ref:refs/heads/main"

	for _, tc := range []struct {
		name, path string
		hdr        []string
		want       int
	}{
		{"npm Bearer", "/repository/npm/is-number", bearer(main), 200},
		{"crane Basic", "/repository/pypi/simple/six/", []string{"Authorization", basicAuth("oidc", main)}, 200},
		{"uv Basic", "/repository/pypi/simple/six/", []string{"Authorization", basicAuth("__token__", main)}, 200},
		{"feature branch", "/repository/npm/is-number", bearer(feature), 403},
		{"expired", "/repository/npm/is-number", bearer(expired), 401},
		{"wrong audience", "/repository/npm/is-number", bearer(p.MintWorkloadToken("other", testutil.GitHubClaims("acme/app", "refs/heads/main"))), 401},
		{"no credentials", "/repository/npm/is-number", nil, 401},
	} {
		code, body := r.get(t, tc.path, tc.hdr...)
		if code != tc.want {
			t.Errorf("%s: GET %s = %d, want %d\n%.300s", tc.name, tc.path, code, tc.want, body)
		}
	}

	t.Run("npm", func(t *testing.T) {
		npm := testutil.LookClient(t, "npm")
		dir := t.TempDir()
		userconfig := filepath.Join(t.TempDir(), ".npmrc")
		host := strings.TrimPrefix(r.url+"/repository/npm/", "http:")
		if err := os.WriteFile(userconfig, []byte(host+":_authToken="+main+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"app","version":"1.0.0","private":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := clientRun(t, dir, npm, "install", "is-number@7.0.0", "--registry", r.url+"/repository/npm/",
			"--userconfig", userconfig, "--cache", filepath.Join(t.TempDir(), "cache"),
			"--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier", "--fetch-retries", "0")
		if err != nil {
			t.Fatalf("npm install with a workload token: %v\n%s", err, out)
		}
		if _, err := os.Stat(filepath.Join(dir, "node_modules", "is-number", "package.json")); err != nil {
			t.Errorf("is-number not installed\n%s", out)
		}
	})

	t.Run("uv", func(t *testing.T) {
		uv := testutil.LookClient(t, "uv")
		python := testutil.LookClient(t, "python3")
		target := t.TempDir()
		out, err := clientRun(t, t.TempDir(), uv, "pip", "install", "--no-cache", "--python", python, "--target", target,
			"--index-url", withCredentials(t, r.url+"/repository/pypi/simple/", "oidc", main), "six==1.16.0")
		if err != nil {
			t.Fatalf("uv with a workload token: %v\n%s", err, out)
		}
		if _, err := os.Stat(filepath.Join(target, "six-1.16.0.dist-info")); err != nil {
			t.Errorf("six not installed\n%s", out)
		}
	})

	if err := r.stop(t); err != nil {
		t.Fatal(err)
	}
	rows, _ := store.ListAudit(t.Context(), meta.AuditFilter{})
	found := false
	for _, e := range rows {
		if e.Principal == principal {
			found = true
		}
	}
	if !found {
		t.Errorf("no audit row with principal %s among %d rows", principal, len(rows))
	}
	logs := r.logs.String()
	if !strings.Contains(logs, "workload token verified") || !strings.Contains(logs, "rule=acme-release") &&
		!strings.Contains(logs, `"rule":"acme-release"`) {
		t.Errorf("verification not logged with its rule:\n%s", logs)
	}
	for _, out := range []string{logs, r.audit.String()} {
		for _, tok := range []string{main, feature, expired} {
			if strings.Contains(out, tok) || strings.Contains(out, strings.Split(tok, ".")[2]) {
				t.Errorf("a token reached the logs")
			}
		}
	}
}
