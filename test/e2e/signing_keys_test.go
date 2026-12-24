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
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const signingKeyEnv = "STOWHOUSE_E2E_NAMED_SIGNING_KEY"

// signingKeysConfig is a node without repositories whose named signing key
// (ADR 0111) is in the variables %[2]s. %[1]s is the token's SHA-256; the
// doubled verbs are the blob directory, the audit log and the schema.
const signingKeysConfig = `version: 1
server: {listen: "127.0.0.1:0", base_url: "http://127.0.0.1:1", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  anonymous_read: true
  tokens:
    - {name: ops, sha256: %[1]s, repositories: ["*"], scopes: [read, write, admin]}
ui: {enabled: true, local_users: {enabled: true}}
runtime_repositories: {enabled: true, poll_interval: 1s}
signing_keys:
  - {name: packages, key_envs: [%[2]s], repositories: [debs, rpms, all-debs]}
`

// TestSigningKeyRotation creates hosted apt and rpm repositories, and an
// apt group, through the API, which sign with a key the operator has named,
// and replaces that key in a rolling restart: replicas with the old key,
// with both, and with the new one, on one database. At each step a real
// client works that has the old key until the last one, or the key file
// served in between with all of them.
func TestSigningKeyRotation(t *testing.T) {
	t.Parallel()
	cur, next := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{RSABits: 4096}), testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{RSABits: 4096})
	setenv(t, signingKeyEnv+"_CUR", string(cur.SecretKey(t)))
	setenv(t, signingKeyEnv+"_NEXT", string(next.SecretKey(t)))
	token, digest := newToken(t)
	dir, schema, dsn := t.TempDir(), "e2e_"+randHex(6), os.Getenv(dsnEnv)
	var store *testutil.Store
	if dsn != "" {
		dropSchemaAtCleanup(t, dsn, schema)
	} else {
		store = testutil.NewStore()
	}
	replica := func(name string, envs ...string) *node {
		t.Helper()
		cfgPath := filepath.Join(dir, name+".yaml")
		cfg := fmt.Sprintf(fmt.Sprintf(signingKeysConfig, digest, strings.Join(envs, ", ")), filepath.Join(dir, "blobs"), filepath.Join(dir, name+".log"), schema)
		if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		var n *node
		if store == nil {
			n = bootBinary(t, cfgPath, dsn, freeAddr(t))
		} else {
			n = bootInProcess(t, cfgPath, store, "127.0.0.1:0")
		}
		waitReady(t, n, 60*time.Second)
		return n
	}
	answers := ""
	api := func(n *node, method, path string, body any) (int, string) {
		t.Helper()
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(t.Context(), method, n.url+path, bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		answers += string(out)
		return resp.StatusCode, string(out)
	}

	old := replica("old", signingKeyEnv+"_CUR")
	apt := map[string]any{"distributions": []string{"stable"}, "signing_key": "packages"}
	for _, repo := range []map[string]any{
		{"name": "debs", "format": "apt", "type": "hosted", "apt": apt},
		{"name": "rpms", "format": "rpm", "type": "hosted", "rpm": map[string]any{"signing_key": "packages"}},
		{"name": "all-debs", "format": "apt", "type": "group", "group": map[string]any{"members": []string{"debs"}}, "apt": apt},
	} {
		if code, body := api(old, http.MethodPost, "/api/v1/repositories", repo); code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", repo["name"], code, body)
		}
	}
	if code, body := api(old, http.MethodPost, "/api/v1/repositories", map[string]any{"name": "mine", "format": "apt", "type": "hosted", "apt": apt}); code != http.StatusBadRequest || !strings.Contains(body, "apt.signing_key") {
		t.Errorf("a key that is not for the repository: %d %s", code, body)
	}
	if code, body := aptPut(t, old.url+"/repository/debs/hello_1.0_amd64.deb", token, fakeupstream.MinimalDeb(t, "hello", "1.0", "amd64")); code != http.StatusCreated {
		t.Fatalf("PUT deb = %d: %s", code, body)
	}
	const rpmFile = "hello-1.0-1.noarch.rpm"
	rpm := fakeupstream.BuildRPM(t, fakeupstream.RPMSpec{Name: "hello", Version: "1.0", Release: "1", Arch: "noarch"})
	if code, body := aptPut(t, old.url+"/repository/rpms/"+rpmFile, token, rpm); code != http.StatusCreated {
		t.Fatalf("PUT rpm = %d: %s", code, body)
	}

	both := replica("both", signingKeyEnv+"_CUR", signingKeyEnv+"_NEXT")
	replaced := replica("replaced", signingKeyEnv+"_NEXT")
	nodes := map[string]*node{"old": old, "both": both, "replaced": replaced}
	for name, want := range map[string]int{"old": 1, "both": 2, "replaced": 1} {
		if got := strings.Count(string(httpGet(t, nodes[name].url+"/repository/rpms/repodata/repomd.xml.asc", http.StatusOK)), "BEGIN PGP SIGNATURE"); got != want {
			t.Errorf("%s: %d signatures on repomd.xml, want %d", name, got, want)
		}
		for _, path := range []string{"/api/v1/signing-keys", "/api/v1/repositories", "/api/v1/settings", "/api/v1/audit", "/api/v1/export/repositories", "/api/v1/repositories/debs/history"} {
			if code, body := api(nodes[name], http.MethodGet, path, nil); code != http.StatusOK {
				t.Errorf("%s: GET %s: %d %s", name, path, code, body)
			}
		}
	}

	// What a client has, and the replicas that must do for it.
	aptKey, rpmKey := httpGet(t, both.url+"/repository/debs/archive-key.asc", http.StatusOK), httpGet(t, both.url+"/repository/rpms/repodata/repomd.xml.key", http.StatusOK)
	for _, c := range []struct {
		what, node string
		apt, rpm   []byte // nil: not asked
		refused    bool
	}{
		{"the old key", "old", cur.ArmoredPublicKey(t), cur.ArmoredPublicKey(t), false},
		{"the old key", "both", cur.ArmoredPublicKey(t), cur.ArmoredPublicKey(t), false},
		{"the old key", "replaced", cur.ArmoredPublicKey(t), cur.ArmoredPublicKey(t), true},
		{"the new key", "both", next.ArmoredPublicKey(t), nil, false}, // dnf5 reads the first signature only.
		{"the served keys", "old", aptKey, rpmKey, false},
		{"the served keys", "both", aptKey, rpmKey, false},
		{"the served keys", "replaced", aptKey, rpmKey, false},
	} {
		what := c.what + " and replica " + c.node
		file := filepath.Join(t.TempDir(), "key.asc")
		if err := os.WriteFile(file, c.apt, 0o600); err != nil {
			t.Fatal(err)
		}
		for _, repo := range []string{"debs", "all-debs"} {
			run := aptRunner(t, fmt.Sprintf("deb [arch=amd64 signed-by=%s] %s/repository/%s stable main\n", file, nodes[c.node].url, repo))
			if run == nil {
				break
			}
			out, err := run("", "-o", "APT::Update::Error-Mode=any", "update")
			if failed := err != nil || strings.Contains(out, "W: ") || strings.Contains(out, "E: "); failed != c.refused {
				t.Errorf("apt-get update of %s with %s: %v (want it refused: %t)\n%s", repo, what, err, c.refused, out)
			}
		}
		if c.rpm == nil {
			continue
		}
		if err := os.WriteFile(file, c.rpm, 0o600); err != nil {
			t.Fatal(err)
		}
		// Each its own test, for an installroot of its own.
		t.Run(strings.ReplaceAll("dnf with "+what, " ", "-"), func(t *testing.T) {
			run := dnfRunner(t, fmt.Sprintf("baseurl=%s/repository/rpms/\ngpgcheck=0\nrepo_gpgcheck=1\ngpgkey=file://%s\n", nodes[c.node].url, file))
			if run == nil {
				return
			}
			if out, err := run("makecache"); (err != nil) != c.refused {
				t.Errorf("dnf makecache: %v (want it refused: %t)\n%s", err, c.refused, out)
			}
		})
	}

	// One dnf, whose gpgkey is the served key file, keeps its cache over
	// the whole rotation. It fetches the file again when a signature is by
	// no key it has; dnf5 fails there beside metadata it has cached, so
	// that is removed first, as docs/operations.md says.
	t.Run("dnf-through-the-rotation", func(t *testing.T) {
		var now atomic.Pointer[url.URL]
		front := httptest.NewServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(now.Load()) }})
		defer front.Close()
		base := front.URL + "/repository/rpms/"
		run := dnfRunner(t, fmt.Sprintf("baseurl=%s\ngpgcheck=0\nrepo_gpgcheck=1\ngpgkey=%srepodata/repomd.xml.key\n", base, base))
		if run == nil {
			return
		}
		for _, name := range []string{"old", "both", "old", "both", "replaced"} {
			u, err := url.Parse(nodes[name].url)
			if err != nil {
				t.Fatal(err)
			}
			now.Store(u)
			if name == "replaced" {
				if out, err := run("clean", "metadata"); err != nil {
					t.Fatalf("dnf clean metadata: %v\n%s", err, out)
				}
			}
			if out, err := run("makecache", "--refresh"); err != nil {
				t.Errorf("dnf makecache from replica %s: %v\n%s", name, err, out)
			}
		}
	})

	logs := ""
	for _, n := range nodes {
		n.stop(t)
		logs += n.logs.String()
	}
	for _, s := range []string{answers, logs} {
		if strings.Contains(s, "PRIVATE KEY") {
			t.Error("a private key is in an API answer or a log")
		}
	}
}
