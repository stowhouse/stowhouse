//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// cargoSearchConfig is a node with four cargo repositories: private needs a
// token, open does not, young refuses versions under 7 days, and proxy is a
// proxy of %[1]q. The token whose sha256 is %[2]s publishes, that of %[3]s
// reads acme-* only. The doubled verbs are boot's.
const cargoSearchConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, trusted_proxies: ["127.0.0.1/32"]}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: private, format: cargo, type: hosted}
  - {name: open, format: cargo, type: hosted, anonymous_read: true}
  - {name: young, format: cargo, type: hosted, policy: [min-age]}
  - {name: proxy, format: cargo, type: proxy, upstream: {url: %[1]q}}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 7d}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
    - {name: scoped, sha256: %[3]s, repositories: ["*"], scopes: [read], paths: ["acme-*"]}
`

// TestCargoSearch searches hosted repositories with the real cargo (ADR
// 0132): cargo finds what was published, with its highest version that is
// not yanked, sends its token to a registry that requires one and none to
// an open one, and is shown neither the crates its token may not read nor
// those policy refuses.
func TestCargoSearch(t *testing.T) {
	t.Parallel()
	up := fakeupstream.NewCargo(t)
	token, digest := newToken(t)
	scoped, scopedDigest := newToken(t)
	n := boot(t, fmt.Sprintf(cargoSearchConfig, up.URL, digest, scopedDigest), 2*time.Minute)
	tls := tlsFront(t, n.url)

	publish := func(repo, name, version string) {
		t.Helper()
		c := hostedCargoEnv(t, tls, repo, token)
		out, err := c.run(t, cargoCrate(t, name, version, "", "", ""), "publish", "--registry", "stowhouse", "--allow-dirty", "--no-verify")
		// A version under min-age is stored, but cargo's wait for it fails.
		stored := repo == "young" && strings.Contains(out, "Uploaded "+name)
		if err != nil && !stored {
			t.Fatalf("cargo publish %s %s: %v\n%s", name, version, err, out)
		}
	}
	search := func(repo, token string, args ...string) (string, error) {
		t.Helper()
		out, err := hostedCargoEnv(t, tls, repo, token).run(t, t.TempDir(), append([]string{"search", "--registry", "stowhouse"}, args...)...)
		t.Logf("cargo search %s in %s:\n%s", strings.Join(args, " "), repo, out)
		return out, err
	}
	want := func(out string, err error, lines []string, not ...string) {
		t.Helper()
		if err != nil {
			t.Errorf("cargo search: %v", err)
		}
		for _, l := range lines {
			if !strings.Contains(out, l) {
				t.Errorf("cargo search does not print %q:\n%s", l, out)
			}
		}
		for _, l := range not {
			if strings.Contains(out, l) {
				t.Errorf("cargo search prints %q:\n%s", l, out)
			}
		}
	}
	for _, v := range []string{"1.9.0", "1.10.0", "1.11.0"} {
		publish("private", "acme-widget", v)
	}
	publish("private", "secret-widget", "0.1.0")
	publish("open", "open-widget", "0.1.0")
	publish("young", "acme-fresh", "0.1.0")
	if out, err := hostedCargoEnv(t, tls, "private", token).run(t, t.TempDir(), "yank", "--registry", "stowhouse", "acme-widget@1.11.0"); err != nil {
		t.Fatalf("cargo yank: %v\n%s", err, out)
	}

	out, err := search("private", token, "widget")
	want(out, err, []string{`acme-widget = "1.10.0"`, `secret-widget = "0.1.0"`, "# An e2e crate"}, "crates more")
	out, err = search("private", token, "--limit", "1", "widget")
	want(out, err, []string{"and 1 crates more"})
	out, err = search("private", token, "gadget")
	want(out, err, nil, "widget =")

	out, err = search("private", scoped, "widget")
	want(out, err, []string{`acme-widget = "1.10.0"`}, "secret", "crates more")

	if out, err = search("private", "", "widget"); err == nil || strings.Contains(out, "acme") {
		t.Errorf("cargo search without a token: %v\n%s", err, out)
	}
	if out, err = search("private", "stw_not_a_token_at_all", "widget"); err == nil || strings.Contains(out, "acme") {
		t.Errorf("cargo search with an unknown token: %v\n%s", err, out)
	}
	out, err = search("open", "", "widget")
	want(out, err, []string{`open-widget = "0.1.0"`}, "acme")

	out, err = search("young", token, "fresh")
	want(out, err, nil, "acme-fresh")

	// A proxy names no web API, so cargo does not ask it.
	if out, err = search("proxy", token, "widget"); err == nil || !strings.Contains(out, "does not support API commands") {
		t.Errorf("cargo search in a proxy: %v\n%s", err, out)
	}
	n.stop(t)
}

// TestCargoSearchPromoted: a crate that reached a repository by promotion
// alone is found there, by cargo and by the search API, as the version
// that was promoted, and not in the repository it moved out of (ADR 0026).
func TestCargoSearchPromoted(t *testing.T) {
	t.Parallel()
	token, digest := newToken(t)
	n := bootAt(t, func(baseURL string) string {
		return fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, trusted_proxies: ["127.0.0.1/32"], base_url: %[3]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: %[1]s, schema: %%[3]s}
repositories:
  - {name: stage, format: cargo, type: hosted}
  - {name: live, format: cargo, type: hosted, hosted: {deployment: read_only}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[2]s, repositories: ["*"], scopes: [read, write, delete, admin]}
ui: {enabled: true, local_users: {enabled: true}}
`, nodeDSNEnv, digest, baseURL)
	}, 2*time.Minute)
	tls := tlsFront(t, n.url)
	for _, v := range []string{"1.0.0", "2.0.0"} {
		if out, err := hostedCargoEnv(t, tls, "stage", token).run(t, cargoCrate(t, "acme-widget", v, "", "", ""), "publish", "--registry", "stowhouse", "--allow-dirty", "--no-verify"); err != nil {
			t.Fatalf("cargo publish %s: %v\n%s", v, err, out)
		}
	}
	found := func(repo, version string) {
		t.Helper()
		out, err := hostedCargoEnv(t, tls, repo, token).run(t, t.TempDir(), "search", "--registry", "stowhouse", "widget")
		if err != nil {
			t.Fatalf("cargo search in %s: %v\n%s", repo, err, out)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, n.url+"/api/v1/search?q=widget&repo="+repo, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		api, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("search API = %d %s, %v", resp.StatusCode, api, err)
		}
		if version == "" {
			if strings.Contains(out, "acme-widget") || strings.Contains(string(api), "acme-widget") {
				t.Errorf("found in %s:\n%s\n%s", repo, out, api)
			}
			return
		}
		if !strings.Contains(out, `acme-widget = "`+version+`"`) || !strings.Contains(out, "# An e2e crate") {
			t.Errorf("cargo search in %s does not find %s:\n%s", repo, version, out)
		}
		if !strings.Contains(string(api), `"acme-widget"`) || !strings.Contains(string(api), `"`+version+`"`) || !strings.Contains(string(api), "An e2e crate") {
			t.Errorf("the search API does not find %s in %s: %s", version, repo, api)
		}
	}
	promote := func(version string) {
		t.Helper()
		if code, out := promotePost(t, n.url, token, `{"from":"stage","to":"live","package":"acme-widget","version":"`+version+`","move":true}`); code != http.StatusCreated {
			t.Fatalf("promote %s = %d %v", version, code, out)
		}
	}
	found("live", "")
	promote("1.0.0")
	found("live", "1.0.0")
	found("stage", "2.0.0")
	promote("2.0.0")
	found("live", "2.0.0")
	found("stage", "")
	n.stop(t)
}
