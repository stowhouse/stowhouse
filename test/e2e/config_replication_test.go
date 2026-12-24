//go:build e2e

package e2e

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const (
	configReplTokenEnv = "STOWHOUSE_E2E_CONFIG_REPLICA_TOKEN" //nolint:gosec // The name of a variable, not a credential.
	configReplKeyEnv   = "STOWHOUSE_E2E_CONFIG_SIGNING_KEY"
)

// configReplSite is one of two sites. %[1]s is its public URL, %[2]s and
// %[3]s the SHA-256 of an admin's and of the other site's token, %[4]s the
// rest; the doubled verbs are boot's.
const configReplSite = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", base_url: %[1]q, shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
osv: {enabled: false}
audit: {output: %%[2]q}
ui: {enabled: true, local_users: {enabled: true}}
auth:
  tokens:
    - {name: ops, sha256: %[2]s, repositories: ["*"], scopes: [read, write, admin]}
    - {name: site, sha256: %[3]s, repositories: ["*"], scopes: [replicate]}
runtime_repositories: {enabled: true, poll_interval: 1s, allow_private_upstreams: true}
%[4]s`

// TestConfigReplication configures one site through its API alone and lets a
// second one take it over (ADR 0125), with signed answers: npm installs from
// the second site through a group, a proxy and a rule nobody made there. The
// second site's own rule stays in front, what it does not allow is refused
// and listed, nobody changes a replicated object there, no token of the
// first site works there, and what the first site deletes goes.
func TestConfigReplication(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	packages := fakeupstream.NewNPM(t)
	packages.Add(t, "settled", "1.0.0", nil, time.Now().Add(-1000*time.Hour))
	packages.Add(t, "fresh", "1.0.0", nil, time.Now().Add(-time.Hour))
	upstream, err := url.Parse(packages.URL)
	if err != nil {
		t.Fatal(err)
	}

	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", ed25519.SeedSize)))
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	pubFile := filepath.Join(t.TempDir(), "source.pub")
	if err := os.WriteFile(pubFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), 0o600); err != nil {
		t.Fatal(err)
	}
	opsTok, opsDig := newToken(t)
	siteTok, siteDig := newToken(t)
	setenv(t, configReplTokenEnv, siteTok)
	setenv(t, configReplKeyEnv, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))

	src := bootAt(t, func(base string) string {
		return fmt.Sprintf(configReplSite, base, opsDig, siteDig, `replication: {source: true, serve_config: true, signing_key_envs: [`+configReplKeyEnv+`]}
repositories:
  - {name: npmhosted, format: npm, type: hosted}
`)
	}, 60*time.Second)
	call := func(n *node, method, path, body string) (int, string) {
		t.Helper()
		send := func(method, body, etag string) (int, string, string) {
			req, err := http.NewRequestWithContext(t.Context(), method, n.url+"/api/v1/"+path, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+opsTok)
			req.Header.Set("Content-Type", "application/json")
			if etag != "" {
				req.Header.Set("If-Match", etag)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			return resp.StatusCode, string(b), resp.Header.Get("ETag")
		}
		etag := ""
		if method == http.MethodPut || method == http.MethodDelete {
			_, _, etag = send(http.MethodGet, "", "")
		}
		code, out, _ := send(method, body, etag)
		return code, out
	}
	must := func(method, path, body string) string {
		t.Helper()
		code, out := call(src, method, path, body)
		if code/100 != 2 {
			t.Fatalf("%s %s at the source = %d %s", method, path, code, out)
		}
		return out
	}
	proxy := func(name, more string) string {
		return fmt.Sprintf(`{"name": %q, "format": "npm", "type": "proxy", "upstream": {"url": %q, "artifact_hosts": [], "metadata_ttl": "1s"}%s}`, name, packages.URL, more)
	}
	must(http.MethodPost, "rules", `{"name": "young", "type": "min-age", "min_age": "30m"}`)
	must(http.MethodPost, "repositories", proxy("lib", `, "policy": ["young"]`))
	must(http.MethodPost, "repositories", `{"name": "all", "format": "npm", "type": "group", "group": {"members": ["npmhosted", "lib"]}}`)
	must(http.MethodPost, "repositories", `{"name": "scratch", "format": "npm", "type": "hosted"}`)
	must(http.MethodPost, "repositories", proxy("open", `, "anonymous_read": true`))
	var robot struct {
		Secret string `json:"secret"`
		Token  string `json:"token"`
	}
	if err := json.Unmarshal([]byte(must(http.MethodPost, "tokens", `{"name": "robot", "repositories": ["*"], "scopes": ["read"]}`)), &robot); err != nil {
		t.Fatal(err)
	}
	const hello = "@sites/hello"
	if out, err := npmRun(t, npm, npmHostedPackage(t, hello, "1.0.0"), src.url+"/repository/npmhosted", opsTok, "publish"); err != nil {
		t.Fatalf("npm publish: %v\n%s", err, out)
	}

	tgt := bootAt(t, func(base string) string {
		return fmt.Sprintf(configReplSite, base, opsDig, siteDig, `policy:
  rules: [{name: floor, type: min-age, min_age: 7d}]
repositories:
  - name: npmhosted
    format: npm
    type: hosted
    replication: {source_url: "`+src.url+`", token_env: `+configReplTokenEnv+`, trusted_keys: ["`+pubFile+`"], interval: 1s}
replication:
  config:
    source_url: "`+src.url+`"
    token_env: `+configReplTokenEnv+`
    trusted_keys: ["`+pubFile+`"]
    interval: 1s
    rules: ["*"]
    repositories: ["*"]
    required_policy: [floor]
    upstream_hosts: ["`+upstream.Host+`"]
    allow: [unverified]
`)
	}, 60*time.Second)
	group := tgt.url + "/repository/all"
	eventually(t, "the group at the second site", tgt, func() bool {
		return npmVersions(t, group, opsTok, hello)["1.0.0"] != nil && npmVersions(t, group, opsTok, "settled")["1.0.0"] != nil
	})
	for _, name := range []string{hello, "settled"} {
		if got := npmHostedInstall(t, npm, group, opsTok, name, "1.0.0"); got != "1.0.0" {
			t.Errorf("npm installed %s@%s from the second site", name, got)
		}
	}
	// The first site's rule lets fresh through, the second one's does not.
	if npmVersions(t, src.url+"/repository/lib", opsTok, "fresh")["1.0.0"] == nil {
		t.Error("the first site does not serve fresh")
	}
	if npmVersions(t, tgt.url+"/repository/lib", opsTok, "fresh")["1.0.0"] != nil {
		t.Error("the second site serves fresh: its own rule is not applied")
	}

	var status struct {
		LastError string               `json:"last_error"`
		Refused   []meta.ConfigRefusal `json:"refused"`
	}
	eventually(t, "a completed round", tgt, func() bool {
		_, out := call(tgt, http.MethodGet, "replication/config/status", "")
		return json.Unmarshal([]byte(out), &status) == nil && len(status.Refused) == 2
	})
	if r := status.Refused; status.LastError != "" || r[0].Name != "open" || r[0].Reason != "not_allowed" || r[1].Name != "scratch" || r[1].Reason != "hosted" {
		t.Errorf("status = %+v", status)
	}
	if v := metric(t, tgt, "stowhouse_replication_config_refused", `reason="hosted"`); v != 1 {
		t.Errorf("refused metric = %v", v)
	}
	if code, out := call(tgt, http.MethodGet, "repositories/lib", ""); code != http.StatusOK || !strings.Contains(out, `"replicated":true`) || strings.Contains(out, "ops") {
		t.Errorf("lib at the second site = %d %s", code, out)
	}
	for path, body := range map[string]string{"repositories/lib": proxy("lib", ""), "rules/young": `{"name": "young", "type": "min-age", "min_age": "1m"}`} {
		for _, method := range []string{http.MethodPut, http.MethodDelete} {
			if code, out := call(tgt, method, path, body); code != http.StatusConflict || !strings.Contains(out, "read_only") {
				t.Errorf("%s %s at the second site = %d %s", method, path, code, out)
			}
		}
	}
	secret := robot.Secret + robot.Token
	if secret == "" {
		t.Fatal("no secret of the robot token")
	}
	if code, _, err := tokenGet(t, src.url+"/repository/lib/settled", secret); err != nil || code != http.StatusOK {
		t.Errorf("the robot token at its own site = %d %v", code, err)
	}
	if code, _, err := tokenGet(t, group+"/settled", secret); err != nil || code != http.StatusUnauthorized {
		t.Errorf("the first site's robot token at the second = %d %v", code, err)
	}

	must(http.MethodDelete, "repositories/all", "")
	must(http.MethodPut, "repositories/lib", proxy("lib", ""))
	must(http.MethodDelete, "rules/young", "")
	eventually(t, "the deletes at the second site", tgt, func() bool {
		repo, _ := call(tgt, http.MethodGet, "repositories/all", "")
		rule, _ := call(tgt, http.MethodGet, "rules/young", "")
		return repo == http.StatusNotFound && rule == http.StatusNotFound
	})
	if npmVersions(t, tgt.url+"/repository/lib", opsTok, "settled")["1.0.0"] == nil {
		t.Error("lib is not served after its policy changed")
	}
}
