package generic

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// gate replaces the handler of repo with one whose policy has
// testutil.PublishGateRule, which refuses publishes of names containing
// "blocked".
func (e *env) gate(repo string) {
	e.t.Helper()
	r, ok := e.cfg.Repository(repo)
	if !ok {
		e.t.Fatalf("no repository %s", repo)
	}
	eng, err := policy.New(policy.Options{Repo: repo, Rules: []config.Rule{testutil.PublishGateRule()}, Store: e.store})
	if err != nil {
		e.t.Fatal(err)
	}
	rec, err := audit.New(audit.Options{Output: e.audit, Store: e.store})
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = rec.Close(context.Background()) })
	h, err := New(r, format.Deps{Hosted: e.store, Blobs: e.blobs, Policy: eng, Audit: rec, Auth: e.authn})
	if err != nil {
		e.t.Fatal(err)
	}
	e.handlers[repo] = e.authn.WritableMiddleware(repo, h)
}

// TestPublishPolicy checks a PUT is judged at the publish stage before
// anything is recorded: a refused file is a 403 with the rule's reason,
// audited, and absent afterwards.
func TestPublishPolicy(t *testing.T) {
	e := newEnv(t, false)
	e.gate(repoFiles)
	const body = "payload"
	sum := sha256.Sum256([]byte(body))

	rec := e.put(repoFiles, "blocked/tool.tgz", tokWriter, body)
	want(t, "PUT refused", rec, http.StatusForbidden)
	if msg := rec.Body.String(); !strings.Contains(msg, "refused by policy rule gate: test gate refuses blocked/tool.tgz (sha256:"+hex.EncodeToString(sum[:])+")") {
		t.Errorf("refusal = %q", msg)
	}
	want(t, "GET refused file", e.get(repoFiles, "blocked/tool.tgz", tokReader), http.StatusNotFound)
	if log := e.audit.String(); !strings.Contains(log, `"action":"hosted_refuse"`) || !strings.Contains(log, `"result":"refused"`) {
		t.Errorf("audit log:\n%s", log)
	}
	want(t, "PUT allowed", e.put(repoFiles, "ok/tool.tgz", tokWriter, body), http.StatusCreated)
}
