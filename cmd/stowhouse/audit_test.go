package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auditlog"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

func runAudit(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(append([]string{"audit"}, args...), strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

// TestAuditVerifyCommand chains a log, verifies it as a host that signs and
// as one that only has the public key, and finds a changed row.
func TestAuditVerifyCommand(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	t.Setenv("AUDIT_CHAIN_TEST_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
	pubDER, _ := x509.MarshalPKIXPublicKey(pub)
	pubFile := filepath.Join(dir, "chain.pub")
	writeFile(t, pubFile, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})))
	base := fmt.Sprintf(`version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
repositories:
  - {name: staging, format: npm, type: hosted}
storage:
  blob: {type: fs, fs: {path: %s}}
audit:
  output: %s
`, filepath.Join(dir, "blobs"), filepath.Join(dir, "audit.log"))
	signing := filepath.Join(dir, "signing.yaml")
	writeFile(t, signing, base+"  chain: {enabled: true, signing_key_envs: [AUDIT_CHAIN_TEST_KEY]}\n")
	verifying := filepath.Join(dir, "verifying.yaml")
	writeFile(t, verifying, base+"  chain: {enabled: true, signing_key_envs: [AUDIT_CHAIN_KEY_NOT_HERE], trusted_keys: ["+pubFile+"]}\n")

	// Every command closes the store it opened, so each gets the same one
	// afresh.
	store := testutil.NewStore()
	oldMeta := openMeta
	openMeta = func(context.Context, config.Metadata) (meta.Store, error) { return unclosed{store}, nil }
	t.Cleanup(func() { openMeta = oldMeta })
	ctx := context.Background()
	for i := range 5 {
		if _, err := store.AppendAudit(ctx, meta.AuditEvent{Time: time.Now(), Repo: "npm", Action: meta.ActionServe, Principal: "ci",
			Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "a", Version: fmt.Sprint(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	sl, err := auditlog.NewSealer(auditlog.SealerOptions{Store: store, Signer: priv, Interval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := sl.SealOnce(ctx); err != nil || n != 5 {
		t.Fatalf("sealed %d, %v", n, err)
	}
	cps, _ := store.AuditCheckpoints(ctx, 0, 1)

	code, out, errOut := runAudit(t, "verify", "-config", signing)
	if code != 0 || !strings.Contains(out, "ok: 5 links from the first link to the head at 5 hold; 1 checkpoint signatures verified") {
		t.Fatalf("verify: exit %d\n%s\n%s", code, out, errOut)
	}
	code, out, errOut = runAudit(t, "verify", "-config", verifying, "-json", "-expect", fmt.Sprintf("5:%s", cps[0].Hash))
	var rep auditlog.Report
	if err := json.Unmarshal([]byte(out), &rep); code != 0 || err != nil || !rep.OK || rep.Verified != 5 {
		t.Fatalf("verify with the public key: exit %d, %v\n%s\n%s", code, err, out, errOut)
	}
	if code, out, _ := runAudit(t, "verify", "-config", signing, "-expect", "5:"+strings.Repeat("0", 64)); code != auditExitBroken || !strings.Contains(out, "BROKEN at link 5 (expected)") {
		t.Errorf("another expected hash: exit %d\n%s", code, out)
	}
	if code, _, errOut := runAudit(t, "verify", "-config", signing, "-expect", "5:abc"); code != 2 || !strings.Contains(errOut, "SEQ:HASH") {
		t.Errorf("a malformed -expect: exit %d\n%s", code, errOut)
	}

	store.EditAudit(func(es []meta.AuditEvent) []meta.AuditEvent {
		es[2].Principal = "somebody-else"
		return es
	})
	code, out, _ = runAudit(t, "verify", "-config", signing)
	if code != auditExitBroken || !strings.Contains(out, "BROKEN at link 3 (hash)") || !strings.Contains(out, "audit event: 3") || !strings.Contains(out, "2 links from the first link held before it") {
		t.Errorf("a changed row: exit %d\n%s", code, out)
	}
	if code, out, _ := runAudit(t, "verify", "-config", signing, "-json"); code != auditExitBroken || !strings.Contains(out, `"kind": "hash"`) {
		t.Errorf("a changed row as JSON: exit %d\n%s", code, out)
	}
	if code, _, errOut := runAudit(t); code != 2 || !strings.Contains(errOut, "usage: stowhouse audit verify") {
		t.Errorf("no subcommand: exit %d\n%s", code, errOut)
	}
}

// unclosed keeps a store open over the commands that close it.
type unclosed struct{ *testutil.Store }

func (unclosed) Close() error { return nil }
