//go:build e2e

package e2e

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// webhookConfig is a node with two hosted npm repositories and a webhook
// limited to the first. %[1]s is the publisher's sha256, %[2]q the
// receiver's URL and %[3]q the file with the signing secret; the doubled
// verbs are boot's.
const webhookConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: watched, format: npm, type: hosted}
  - {name: other, format: npm, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[1]s, repositories: [watched, other], scopes: [read, write, delete]}
webhooks:
  endpoints:
    - name: ci
      url: %[2]q
      events: [package.published, package.deleted, package.refused]
      repositories: [watched]
      secret_file: %[3]q
      allow_private_addresses: true
`

// TestWebhookNPM publishes and unpublishes with a real npm
// client: a receiver that verifies signatures gets one event for each in
// the watched repository and none for the other (ADR 0068).
func TestWebhookNPM(t *testing.T) {
	t.Parallel()
	if os.Getenv(dsnEnv) == "" {
		t.Skipf("%s unset: webhooks need the outbox of a real Postgres", dsnEnv)
	}
	npm := testutil.LookClient(t, "npm")
	key := []byte(randHex(32))
	secretFile := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secretFile, []byte("whsec_"+base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	type event struct {
		ID, Type, Actor string
		Repositories    []string
		Data            struct{ Name, Version, Operation string }
	}
	events := make(chan event, 100)
	rc := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, key)
		fmt.Fprintf(mac, "%s.%s.%s", r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp"), b)
		if got, want := r.Header.Get("webhook-signature"), "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)); got != want {
			t.Errorf("signature %q, want %q", got, want)
		}
		var e event
		if err := json.Unmarshal(b, &e); err != nil {
			t.Errorf("body %s: %v", b, err)
		}
		events <- e
	}))
	t.Cleanup(rc.Close)

	tok, digest := newToken(t)
	n := boot(t, fmt.Sprintf(webhookConfig, digest, rc.URL, secretFile), 60*time.Second)
	const name = "@e2e/hooked"
	pkg := npmHostedPackage(t, name, "1.0.0")
	want := func(typ string) event {
		t.Helper()
		select {
		case e := <-events:
			if e.Type != typ || e.Actor != "publisher" || e.Data.Name != name || len(e.Repositories) != 1 || e.Repositories[0] != "watched" {
				t.Fatalf("event %+v, want %s of %s in watched by publisher", e, typ, name)
			}
			return e
		case <-time.After(30 * time.Second):
			t.Fatalf("no %s event\n%s", typ, n.logs.String())
			return event{}
		}
	}

	if out, err := npmRun(t, npm, pkg, n.url+"/repository/other", tok, "publish"); err != nil {
		t.Fatalf("npm publish to other: %v\n%s", err, out)
	}
	if out, err := npmRun(t, npm, pkg, n.url+"/repository/watched", tok, "publish"); err != nil {
		t.Fatalf("npm publish: %v\n%s", err, out)
	}
	if e := want("package.published"); e.Data.Version != "1.0.0" {
		t.Errorf("published version %q", e.Data.Version)
	}
	if out, err := npmRun(t, npm, pkg, n.url+"/repository/watched", tok, "unpublish", name+"@1.0.0", "--force"); err != nil {
		t.Fatalf("npm unpublish: %v\n%s", err, out)
	}
	want("package.deleted")
	select {
	case e := <-events:
		t.Errorf("one event too many: %+v", e)
	case <-time.After(3 * time.Second):
	}
}
