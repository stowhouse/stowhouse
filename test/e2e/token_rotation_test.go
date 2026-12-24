//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// rotationConfig is a node with a hosted npm and a hosted oci repository, an
// admin token and a maximum token lifetime. Formatted with the base URL and
// the token's digest, then as boot's.
const rotationConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npmhosted, format: npm, type: hosted}
  - {name: images, format: oci, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  max_token_lifetime: 90d
  tokens:
    - {name: ops, sha256: %[2]s, repositories: ["*"], scopes: [admin]}
ui: {enabled: true, local_users: {enabled: true}}
runtime_repositories: {enabled: true, poll_interval: 1s}
`

// issued is the answer to a token's create or rotation.
type issued struct {
	Token          string    `json:"token"`
	ExpiresAt      time.Time `json:"expires_at"`
	PreviousSecret time.Time `json:"previous_secret_expires_at"`
}

func postToken(t *testing.T, n *node, admin, path string, body map[string]any, want int) issued {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, n.url+"/api/v1/tokens"+path, bytes.NewReader(b))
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
	out, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != want {
		t.Fatalf("POST tokens%s = %d, %v, want %d: %s", path, resp.StatusCode, err, want, out)
	}
	var i issued
	if err := json.Unmarshal(out, &i); err != nil {
		t.Fatal(err)
	}
	return i
}

// TestTokenRotation: npm and crane, holding a robot token on one replica,
// keep working while it is rotated on the other, are refused once the
// overlap ends, and work again with the new secret; a revoke then ends that
// on both. No secret reaches the audit log.
func TestTokenRotation(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	crane := testutil.LookClient(t, "crane")
	admin, digest := newToken(t)
	a, b := uiNodes(t, func(baseURL string) string { return fmt.Sprintf(rotationConfig, baseURL, digest) })

	first := postToken(t, a, admin, "", map[string]any{"name": "ci", "repositories": []string{"npmhosted", "images"}, "scopes": []string{"read", "write"}}, http.StatusCreated)
	if d := time.Until(first.ExpiresAt); d > 90*24*time.Hour || d < 89*24*time.Hour {
		t.Errorf("a token created without an expiry lives %s, want the maximum of 90 days", d)
	}
	const whoami = "/repository/npmhosted/-/whoami"
	waitStatus(t, []*node{a, b}, whoami, first.Token, http.StatusOK, "the token was created")

	h := npmHome{npm: npm, home: t.TempDir(), registry: a.url + "/repository/npmhosted"}
	useNPM := func(secret string) {
		t.Helper()
		rc := strings.TrimPrefix(h.registry, "http:") + "/:_authToken=" + secret + "\n"
		if err := os.WriteFile(h.npmrc(), []byte(rc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	useNPM(first.Token)
	c := newOCIClients(t, a, first.Token)
	writeLayer(t, filepath.Join(c.dir, "layer.tar"), "hello.txt", "hello")
	push := func(c *ociClients, tag string) (string, error) {
		return c.run(crane, "append", "--insecure", "--oci-empty-base", "-f", filepath.Join(c.dir, "layer.tar"), "-t", c.ref("acme/app:"+tag))
	}
	publish := func(version string) (string, error) {
		return h.run(t, npmHostedPackage(t, "@e2e/rotated", version), "publish")
	}
	both := func(when, version string) {
		t.Helper()
		if out, err := publish(version); err != nil {
			t.Errorf("npm publish %s: %v\n%s", when, err, out)
		}
		if out, err := push(c, version); err != nil {
			t.Errorf("crane append %s: %v\n%s", when, err, out)
		}
	}
	both("before the rotation", "1.0.0")

	// Rotated on the other replica; the clients know nothing of it.
	const overlap = 30 * time.Second
	second := postToken(t, b, admin, "/ci/rotate", map[string]any{"overlap": overlap.String()}, http.StatusOK)
	if second.Token == first.Token || time.Until(second.PreviousSecret) > overlap {
		t.Errorf("rotated: the replaced secret ends %s", second.PreviousSecret)
	}
	waitStatus(t, []*node{a, b}, whoami, second.Token, http.StatusOK, "the token was rotated")
	both("with the replaced secret in the overlap", "1.0.1")
	if time.Now().After(second.PreviousSecret) {
		t.Fatal("this machine was too slow to test the overlap")
	}

	time.Sleep(time.Until(second.PreviousSecret) + time.Second)
	if out, err := publish("1.0.2"); err == nil || !strings.Contains(out, "401") {
		t.Errorf("npm publish after the overlap: %v, want a 401\n%s", err, out)
	}
	if out, err := push(c, "1.0.2"); err == nil || !strings.Contains(out, "401") && !strings.Contains(strings.ToUpper(out), "UNAUTHORIZED") {
		t.Errorf("crane append after the overlap: %v, want it unauthorized\n%s", err, out)
	}
	waitStatus(t, []*node{a, b}, whoami, first.Token, http.StatusUnauthorized, "the overlap has ended")

	useNPM(second.Token)
	layer := filepath.Join(c.dir, "layer.tar")
	c = newOCIClients(t, a, second.Token)
	if err := os.Rename(layer, filepath.Join(c.dir, "layer.tar")); err != nil {
		t.Fatal(err)
	}
	both("with the new secret", "1.0.2")

	// A leaked secret ends at once, and a revoke ends what is left.
	third := postToken(t, a, admin, "/ci/rotate", map[string]any{"overlap": "0"}, http.StatusOK)
	if out, err := h.run(t, h.home, "whoami"); err == nil {
		t.Errorf("npm whoami with a secret that was ended at once: %s", out)
	}
	waitStatus(t, []*node{a, b}, whoami, second.Token, http.StatusUnauthorized, "the secret was ended at once")
	waitStatus(t, []*node{a, b}, whoami, third.Token, http.StatusOK, "the token was rotated again")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, a.url+"/api/v1/tokens/ci", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+admin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	waitStatus(t, []*node{a, b}, whoami, third.Token, http.StatusUnauthorized, "the token was revoked")

	rotations := 0
	for _, n := range []*node{a, b} {
		log, err := os.ReadFile(n.auditPath)
		if err != nil {
			t.Fatal(err)
		}
		rotations += strings.Count(string(log), `"action":"token_rotate"`)
		for _, secret := range []string{first.Token, second.Token, third.Token} {
			if strings.Contains(string(log), secret) {
				t.Error("a secret is in the audit log")
			}
		}
	}
	if rotations != 2 {
		t.Errorf("%d rotations in the audit logs, want 2", rotations)
	}
}
