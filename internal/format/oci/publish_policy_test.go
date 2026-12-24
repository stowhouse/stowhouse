package oci

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// manifestPublishes returns the hosted_publish audit lines of manifests
// (not blobs) of image name.
func (e *env) manifestPublishes(t *testing.T, name string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range e.audit.Lines(t) {
		reason, _ := l["reason"].(string)
		if l["action"] == meta.ActionHostedPublish && strings.HasPrefix(reason, "published "+name) {
			out = append(out, l)
		}
	}
	return out
}

// TestManifestPublishPolicy checks a manifest push is judged by the
// publish-stage rules as oci:<image>@<digest> before anything is stored:
// a refusal is 403 DENIED with the rule, audited and counted, and leaves
// no manifest, tag or reference, so the image's blobs stay unreferenced.
func TestManifestPublishPolicy(t *testing.T) {
	e := newEnv(t, false)
	e.gate(repoImages, false)

	cfg := e.uploadBlob(repoImages, "blocked/app", tokAdmin, `{"os":"linux"}`)
	layer := e.uploadBlob(repoImages, "blocked/app", tokAdmin, "layer")
	body := imageManifest(cfg, layer)
	d := blob.Sum([]byte(body))
	rec := e.pushManifest(repoImages, "blocked/app", "1.0", tokAdmin, MediaTypeImageManifest, body)
	wantError(t, "refused push", rec, http.StatusForbidden, CodeDenied)
	if !strings.Contains(rec.Body.String(), "refused by policy rule gate: test gate refuses blocked/app ("+d.String()+")") {
		t.Errorf("refusal = %s", rec.Body.String())
	}
	wantError(t, "pull by tag", e.get(repoImages, "blocked/app/manifests/1.0", tokReader), http.StatusNotFound, CodeManifestUnknown)
	wantError(t, "pull by digest", e.get(repoImages, "blocked/app/manifests/"+d.String(), tokReader), http.StatusNotFound, CodeManifestUnknown)
	if ok, err := e.blobs.Exists(t.Context(), d); err != nil || ok {
		t.Errorf("manifest blob stored = %v, %v", ok, err)
	}
	// Nothing references the blobs: they can be unlinked.
	want(t, "unlink layer", e.do(http.MethodDelete, repoImages, "blocked/app/blobs/"+layer.String(), tokAdmin), http.StatusAccepted)
	if got := e.manifestPublishes(t, "blocked/app"); len(got) != 0 {
		t.Errorf("refused push audited as published: %v", got)
	}
	refused := false
	for _, l := range e.audit.Lines(t) {
		if l["action"] == meta.ActionHostedRefuse && l["result"] == "refused" {
			refused = true
		}
	}
	if !refused {
		t.Errorf("no refusal audited:\n%s", e.audit.String())
	}
	if m := e.metrics(); !strings.Contains(m, `stowhouse_hosted_uploads_total{repo="images",format="oci",result="refused"} 1`) {
		t.Errorf("metrics lack the refusal:\n%s", m)
	}

	// An allowed push is unchanged: stored, and audited without findings.
	d2, _ := e.pushImageHTTP(repoImages, "fine/app", "1.0", tokAdmin, "fine layer")
	want(t, "pull allowed push", e.get(repoImages, "fine/app/manifests/"+d2.String(), tokReader), http.StatusOK)
	pubs := e.manifestPublishes(t, "fine/app")
	if len(pubs) != 1 || pubs[0]["dry_run_findings"] != nil {
		t.Errorf("allowed push audit = %v", pubs)
	}
}

// TestManifestPublishPolicyDryRun checks a repository in policy dry run
// stores a manifest a rule would refuse and records the finding on its
// publish event.
func TestManifestPublishPolicyDryRun(t *testing.T) {
	e := newEnv(t, false)
	e.gate(repoImages, true)
	d, _ := e.pushImageHTTP(repoImages, "blocked/app", "1.0", tokAdmin, "layer")
	want(t, "pull", e.get(repoImages, "blocked/app/manifests/1.0", tokReader), http.StatusOK)
	pubs := e.manifestPublishes(t, "blocked/app")
	if len(pubs) != 1 {
		t.Fatalf("publishes = %v", pubs)
	}
	findings, _ := pubs[0]["dry_run_findings"].([]any)
	if !slices.Equal(findings, []any{"gate"}) || !strings.Contains(pubs[0]["policy_reason"].(string), d.String()) {
		t.Errorf("dry-run publish audit = %v", pubs[0])
	}
}
