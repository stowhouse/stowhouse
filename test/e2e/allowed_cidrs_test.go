//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// allowedCIDRsConfig accepts "publisher" from the test's own address and 10.1.0.0/16,
// "admin" from everywhere. %[1]s and %[2]s are the sha256 of their tokens, %[3]s is
// the URL clients use.
const allowedCIDRsConfig = `version: 1
file_definitions_enabled: true
server:
  listen: "127.0.0.1:0"
  shutdown_drain_delay: 0s
  trusted_proxies: ["127.0.0.1/32"]
  base_url: %[3]q
ui: {enabled: true, local_users: {enabled: true}}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm-int, format: npm, type: hosted}
  - {name: images, format: oci, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[1]s, repositories: ["*"], scopes: [read, write], allowed_cidrs: ["127.0.0.1/32", "10.1.0.0/16"]}
    - {name: admin, sha256: %[2]s, repositories: ["*"], scopes: [admin]}
`

// TestAllowedCIDRs: npm and crane work from the addresses their token is
// accepted from, as a reverse proxy reports them, and elsewhere are refused as
// with a wrong token; a robot token made by the API is held to its ranges too
// (ADR 0130).
func TestAllowedCIDRs(t *testing.T) {
	t.Parallel()
	npm, crane := testutil.LookClient(t, "npm"), testutil.LookClient(t, "crane")
	publisher, publisherDigest := newToken(t)
	admin, adminDigest := newToken(t)

	// from is a reverse proxy in front of target whose client has address ip.
	var target *url.URL
	from := func(ip string) *httptest.Server {
		srv := httptest.NewServer(&httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			pr.Out.Header.Set("X-Forwarded-For", ip)
		}})
		t.Cleanup(srv.Close)
		return srv
	}
	front, elsewhere := from("::ffff:10.1.2.3"), from("203.0.113.9")
	n := boot(t, fmt.Sprintf(allowedCIDRsConfig, publisherDigest, adminDigest, front.URL), 60*time.Second)
	var err error
	if target, err = url.Parse(n.url); err != nil {
		t.Fatal(err)
	}
	inside, outside := &node{url: front.URL}, &node{url: elsewhere.URL}

	body, err := json.Marshal(map[string]any{"name": "reader", "repositories": []string{"*"}, "scopes": []string{"read"}, "allowed_cidrs": []string{"10.1.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, outside.url+"/api/v1/tokens", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+admin)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var reader struct {
		Token string `json:"token"`
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusCreated || json.Unmarshal(b, &reader) != nil {
		t.Fatalf("create a token: %d %s, %v", resp.StatusCode, b, err)
	}

	const pkg = "e2e-bound"
	dir := npmHostedPackage(t, pkg, "1.0.0")
	if out, err := npmRun(t, npm, dir, outside.url+"/repository/npm-int", publisher, "publish"); err == nil || !strings.Contains(out, "E401") {
		t.Errorf("npm publish from elsewhere: %v\n%s", err, out)
	}
	if out, err := npmRun(t, npm, dir, inside.url+"/repository/npm-int", publisher, "publish"); err != nil {
		t.Fatalf("npm publish: %v\n%s", err, out)
	}
	if v := npmHostedInstall(t, npm, inside.url+"/repository/npm-int", reader.Token, pkg, "1.0.0"); v != "1.0.0" {
		t.Errorf("npm install gave %q", v)
	}
	for what, at := range map[string]*node{"another address": outside, "the proxy's own": n} {
		if out, err := npmRun(t, npm, t.TempDir(), at.url+"/repository/npm-int", reader.Token, "view", pkg, "version"); err == nil || !strings.Contains(out, "E401") {
			t.Errorf("npm view from %s: %v\n%s", what, err, out)
		}
	}

	for _, tt := range []struct {
		at   *node
		want string
	}{{inside, "MANIFEST_UNKNOWN"}, {outside, "UNAUTHORIZED"}} {
		c := newOCIClients(t, tt.at, reader.Token)
		if out, err := c.run(crane, "manifest", "--insecure", c.ref("app")+":1.0"); err == nil || !strings.Contains(out, tt.want) {
			t.Errorf("crane: %v, want %s\n%s", err, tt.want, out)
		}
	}

	if n.logs.WaitLine(t, 10*time.Second, func(l map[string]any) bool {
		msg, _ := l["msg"].(string)
		return strings.Contains(msg, "not in its allowed_cidrs") && l["principal"] == "reader" && l["client_ip"] == "203.0.113.9"
	}) == nil {
		t.Error("the log does not say which token was refused, and where")
	}
}
