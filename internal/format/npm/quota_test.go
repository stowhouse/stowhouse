package npm

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// TestHostedQuota publishes to a repository with a 40-byte quota: what fits
// is published, a version that would take it over is refused with 403 and
// npm's JSON error naming quota.max_bytes, and a full repository refuses
// before storing the tarball but still deletes (ADR 0044).
func TestHostedQuota(t *testing.T) {
	e := newHostedEnv(t, false)
	tgz := strings.Repeat("a", 25)
	wantCode(t, "publish 1.0.0", e.publish("quota", tokAll, "pkg", "1.0.0", tgz), http.StatusCreated)
	rec := e.publish("quota", tokAll, "pkg", "2.0.0", strings.Repeat("b", 25))
	wantError(t, "publish over the quota", rec, http.StatusForbidden,
		"repository quota is over its storage quota (quota.max_bytes): 25 bytes used of 40; this publish adds 25 bytes")
	if _, err := e.store.GetHostedVersion(t.Context(), "quota", "pkg", "2.0.0"); err == nil {
		t.Fatal("the refused version was stored")
	}
	wantCode(t, "publish to exactly the quota", e.publish("quota", tokAll, "pkg", "1.1.0", strings.Repeat("c", 15)), http.StatusCreated)
	// Full: the early check refuses as soon as the attachment begins.
	rec = e.publish("quota", tokAll, "pkg", "3.0.0", "d")
	wantError(t, "publish to a full repository", rec, http.StatusForbidden, "40 bytes used of 40")
	if !strings.Contains(e.metrics(), `stowhouse_hosted_uploads_total{repo="quota",format="npm",result="over_quota"} 2`) {
		t.Errorf("over_quota not counted:\n%s", e.metrics())
	}
	if !strings.Contains(e.audit.String(), `"result":"over_quota"`) {
		t.Error("the refusal is not audited")
	}
	// Deleting frees room.
	wantCode(t, "delete 1.0.0", e.do(http.MethodDelete, "quota", "/pkg/-/pkg-1.0.0.tgz", tokAll, nil), http.StatusOK)
	wantCode(t, "publish after the delete", e.publish("quota", tokAll, "pkg", "3.0.0", "d"), http.StatusCreated)
}

// TestHostedNamespaceQuota publishes to a repository whose @acme scope has
// a 40-byte limit (ADR 0044, amendment): the scope at its limit refuses a
// publish with 403 and a message naming quota.namespaces, while another
// scope and unscoped packages still publish.
func TestHostedNamespaceQuota(t *testing.T) {
	e := newHostedEnv(t, false)
	wantCode(t, "publish @acme/a", e.publish("nsquota", tokAll, "@acme/a", "1.0.0", strings.Repeat("a", 25)), http.StatusCreated)
	rec := e.publish("nsquota", tokAll, "@acme/b", "1.0.0", strings.Repeat("b", 25))
	wantError(t, "publish over the scope's limit", rec, http.StatusForbidden,
		"namespace @acme of repository nsquota is over its storage quota (quota.namespaces): 25 bytes used of 40; this publish adds 25 bytes")
	if _, err := e.store.GetHostedVersion(t.Context(), "nsquota", "@acme/b", "1.0.0"); err == nil {
		t.Fatal("the refused version was stored")
	}
	wantCode(t, "publish to another scope", e.publish("nsquota", tokAll, "@other/b", "1.0.0", strings.Repeat("b", 100)), http.StatusCreated)
	wantCode(t, "publish an unscoped package", e.publish("nsquota", tokAll, "pkg", "1.0.0", strings.Repeat("c", 100)), http.StatusCreated)
	wantCode(t, "publish to exactly the limit", e.publish("nsquota", tokAll, "@acme/b", "1.0.0", strings.Repeat("c", 15)), http.StatusCreated)
	// Full: the early check refuses as soon as the attachment begins,
	// before the tarball is stored.
	wantError(t, "publish to a full scope", e.publish("nsquota", tokAll, "@acme/c", "1.0.0", "early-refusal"), http.StatusForbidden,
		"namespace @acme of repository nsquota is over its storage quota (quota.namespaces): 40 bytes used of 40; this publish adds 0 bytes")
	blobs, err := blob.NewFS(t.Context(), e.blobDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := blobs.Stat(t.Context(), blob.Sum([]byte("early-refusal"))); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("the tarball of a publish into a full scope was stored: %v", err)
	}
	if !strings.Contains(e.metrics(), `stowhouse_hosted_uploads_total{repo="nsquota",format="npm",result="over_quota"} 2`) {
		t.Errorf("over_quota not counted:\n%s", e.metrics())
	}
	if !strings.Contains(e.audit.String(), `"result":"over_quota"`) {
		t.Error("the refusal is not audited")
	}
	// Deleting frees room in the scope.
	wantCode(t, "delete @acme/a", e.do(http.MethodDelete, "nsquota", "/@acme/a/-/a-1.0.0.tgz", tokAll, nil), http.StatusOK)
	wantCode(t, "publish after the delete", e.publish("nsquota", tokAll, "@acme/c", "1.0.0", "d"), http.StatusCreated)
}
