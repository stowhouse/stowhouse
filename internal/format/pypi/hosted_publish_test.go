package pypi

import (
	"context"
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
	rec, err := audit.New(audit.Options{Output: e.audit, Store: e.store})
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = rec.Close(context.Background()) })
	h, err := Format{}.NewHostedHandler(r, format.Deps{Hosted: e.store, Blobs: e.blobs, Policy: eng, Audit: rec, Auth: e.authn})
	if err != nil {
		e.t.Fatal(err)
	}
	e.handlers[repo] = e.authn.WritableMiddleware(repo, h)
}

// TestHostedUploadPolicy checks an upload is judged at the publish stage
// before the file is recorded: a refusal is a 403 with the rule and its
// reason, audited, and the project stays empty.
func TestHostedUploadPolicy(t *testing.T) {
	e := newHostedEnv(t)
	e.gate(repoPkgs)

	whl := wheel("blocked-lib", "1.0")
	rec := e.upload(repoPkgs, tokWriter, whl.form())
	expect(t, "upload refused", rec, http.StatusForbidden)
	if body := rec.Body.String(); !strings.Contains(body, "refused by policy rule gate: test gate refuses blocked-lib (sha256:"+whl.sha256()+")") {
		t.Errorf("refusal = %q", body)
	}
	expect(t, "project page of a refused upload", e.get(repoPkgs, "/simple/blocked-lib/", tokReader), http.StatusNotFound)
	if got := strings.Join(e.auditActions(repoPkgs), ","); !strings.Contains(got, "hosted_refuse") || strings.Contains(got, "hosted_publish") {
		t.Errorf("audit actions = %s", got)
	}
	expect(t, "upload allowed", e.upload(repoPkgs, tokWriter, wheel("fine-lib", "1.0").form()), http.StatusOK)
}
