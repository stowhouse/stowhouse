//go:build e2e

package e2e

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// aptSigningKeyEnv holds the hosted repository's signing key in the
// node's environment.
const aptSigningKeyEnv = "STOWHOUSE_E2E_APT_SIGNING_KEY"

// aptHostedConfig is a node with one hosted apt repository, open to
// anonymous reads, and a token that may write to it (%[1]s is its
// sha256). The doubled verbs are boot's.
const aptHostedConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: debs
    format: apt
    type: hosted
    apt: {distributions: [stable], architectures: [amd64], signing_key_env: ` + aptSigningKeyEnv + `}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  anonymous_read: true
  tokens:
    - {name: publisher, sha256: %[1]s, repositories: [debs], scopes: [read, write]}
`

// TestAptHosted is the hosted apt repository's end-to-end test (ADR
// 0048): a .deb built in the test is uploaded by PUT, the node serves an
// InRelease and Release.gpg that verify with the key it publishes,
// Packages indexes whose SHA256 the Release lists, and the package's
// bytes; a re-upload is refused. Then, when apt-get is on PATH, real apt
// updates from the node with signed-by pointing at that key and
// downloads the package.
func TestAptHosted(t *testing.T) {
	t.Parallel()
	key := testutil.NewPGPKey(t)
	setenv(t, aptSigningKeyEnv, string(key.SecretKey(t)))
	const publisher = "stw_e2e_apt_publisher"
	n := boot(t, fmt.Sprintf(aptHostedConfig, auth.Hash(publisher)), 60*time.Second)
	repo := n.url + "/repository/debs"

	deb := fakeupstream.MinimalDeb(t, "hello", "1:2.10-3", "amd64")
	if code, body := aptPut(t, repo+"/hello_2.10-3_amd64.deb", publisher, deb); code != http.StatusCreated {
		t.Fatalf("PUT = %d: %s", code, body)
	}
	if code, body := aptPut(t, repo+"/hello_2.10-3_amd64.deb", publisher, deb); code != http.StatusConflict {
		t.Fatalf("re-upload = %d, want 409: %s", code, body)
	}
	if code, _ := aptPut(t, repo+"/hello_2.10-3_amd64.deb", "", deb); code != http.StatusUnauthorized {
		t.Errorf("anonymous PUT = %d, want 401", code)
	}

	pub := httpGet(t, repo+"/archive-key.asc", http.StatusOK)
	kr, err := pgp.ParseKeyring(pub)
	if err != nil {
		t.Fatal(err)
	}
	text, _, err := kr.VerifyClearsigned(httpGet(t, repo+"/dists/stable/InRelease", http.StatusOK), time.Now())
	if err != nil {
		t.Fatalf("InRelease does not verify with the published key: %v", err)
	}
	release := httpGet(t, repo+"/dists/stable/Release", http.StatusOK)
	if !bytes.Equal(text, release) {
		t.Error("InRelease and Release differ")
	}
	if _, err := kr.VerifyDetached(release, httpGet(t, repo+"/dists/stable/Release.gpg", http.StatusOK), time.Now()); err != nil {
		t.Fatalf("Release.gpg does not verify: %v", err)
	}
	packages := httpGet(t, repo+"/dists/stable/main/binary-amd64/Packages", http.StatusOK)
	sum := sha256.Sum256(packages)
	if !strings.Contains(string(release), fmt.Sprintf(" %x %d main/binary-amd64/Packages\n", sum, len(packages))) {
		t.Errorf("Release does not list Packages' SHA256:\n%s", release)
	}
	if !strings.Contains(string(release), "\nAcquire-By-Hash: yes\n") {
		t.Errorf("Release does not announce Acquire-By-Hash:\n%s", release)
	}
	if got := httpGet(t, fmt.Sprintf("%s/dists/stable/main/binary-amd64/by-hash/SHA256/%x", repo, sum), http.StatusOK); !bytes.Equal(got, packages) {
		t.Error("the by-hash Packages is not the one at its path")
	}
	const pool = "pool/main/h/hello/hello_2.10-3_amd64.deb"
	if !strings.Contains(string(packages), "Filename: "+pool) {
		t.Errorf("Packages:\n%s", packages)
	}
	if got := httpGet(t, repo+"/"+pool, http.StatusOK); !bytes.Equal(got, deb) {
		t.Error("the served .deb is not the uploaded one")
	}

	keyring := filepath.Join(t.TempDir(), "stowhouse.asc")
	if err := os.WriteFile(keyring, pub, 0o600); err != nil {
		t.Fatal(err)
	}
	run := aptRunner(t, fmt.Sprintf("deb [arch=amd64 signed-by=%s] %s stable main\n", keyring, repo))
	if run == nil {
		return
	}
	if out, err := run("", "update"); err != nil || strings.Contains(out, "W: ") || strings.Contains(out, "E: ") {
		t.Fatalf("apt-get update: %v\n%s", err, out)
	}
	dl := t.TempDir()
	out, err := run(dl, "download", "hello")
	if err != nil {
		t.Fatalf("apt-get download hello: %v\n%s", err, out)
	}
	// apt-get download names the file after the Packages Version, with
	// its epoch's ':' escaped as %3a: hello_1%3a2.10-3_amd64.deb.
	got, err := os.ReadFile(filepath.Join(dl, "hello_1%3a2.10-3_amd64.deb"))
	if err != nil || !bytes.Equal(got, deb) {
		var names []string
		if entries, derr := os.ReadDir(dl); derr == nil {
			for _, e := range entries {
				names = append(names, e.Name())
			}
		}
		t.Fatalf("apt downloaded other bytes than the uploaded .deb (%v); the download directory holds %q; apt-get download said:\n%s", err, names, out)
	}
	t.Logf("apt-get update and download from the hosted repository verified with stowhouse's key")
}

// aptPut uploads body to url with token (none if "") and returns the
// status and body of the answer.
func aptPut(t *testing.T, url, token string, body []byte) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}
