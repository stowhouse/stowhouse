package npm

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// gate replaces the handler of repo with one whose policy has
// testutil.PublishGateRule, which refuses publishes of names containing
// "blocked".
func (e *hostedEnv) gate(repo string) {
	e.t.Helper()
	e.withRules(repo, testutil.PublishGateRule())
}

// withRules replaces the handler of repo with one whose policy has rules.
func (e *hostedEnv) withRules(repo string, rules ...config.Rule) {
	e.t.Helper()
	r, ok := e.cfg.Repository(repo)
	if !ok {
		e.t.Fatalf("no repository %s", repo)
	}
	eng, err := policy.New(policy.Options{Repo: repo, Rules: rules, Store: e.store})
	if err != nil {
		e.t.Fatal(err)
	}
	blobs, err := blob.NewFS(e.t.Context(), e.blobDir)
	if err != nil {
		e.t.Fatal(err)
	}
	testutil.Pin(blobs, e.store)
	rec, err := audit.New(audit.Options{Output: e.audit, Store: e.store})
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = rec.Close(context.Background()) })
	h, err := NewHosted(r, format.Deps{Hosted: e.store, Blobs: blobs, Policy: eng, Audit: rec, Auth: e.authn})
	if err != nil {
		e.t.Fatal(err)
	}
	e.handlers[repo] = e.authn.WritableMiddleware(repo, h)
}

// TestHostedPublishPolicy checks npm publish is judged at the publish
// stage before the version is stored: a refusal is a 403 in npm's JSON
// error convention with the rule and its reason, audited, and the package
// stays unpublished.
func TestHostedPublishPolicy(t *testing.T) {
	e := newHostedEnv(t, false)
	e.gate(repoHosted)

	rec := e.publish(repoHosted, tokWriter, "blocked-pkg", "1.0.0", "contents")
	wantCode(t, "publish refused", rec, http.StatusForbidden)
	// The rules see the tarball's SHA-512, the digest npm attestations
	// name (ADR 0034).
	sum := sha512.Sum512([]byte("contents"))
	if body := rec.Body.String(); !strings.Contains(body, `"error":"refused by policy rule gate: test gate refuses blocked-pkg (sha512:`+hex.EncodeToString(sum[:])+`)`) {
		t.Errorf("refusal = %s", body)
	}
	wantCode(t, "packument of a refused publish", e.get(repoHosted, "/blocked-pkg", tokReader), http.StatusNotFound)
	if got := strings.Join(e.auditActions(repoHosted), ","); !strings.Contains(got, "hosted_refuse") || strings.Contains(got, "hosted_publish") {
		t.Errorf("audit actions = %s", got)
	}
	if !strings.Contains(e.audit.String(), `"result":"refused"`) {
		t.Errorf("audit log:\n%s", e.audit.String())
	}
	wantCode(t, "publish allowed", e.publish(repoHosted, tokWriter, "fine-pkg", "1.0.0", "contents"), http.StatusCreated)
}
