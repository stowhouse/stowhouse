package generic

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// TestHostedQuota puts files into a repository with a 10-byte quota (ADR
// 0044): a file whose Content-Length would not fit is refused with 403
// before it is read, and what fits is stored.
func TestHostedQuota(t *testing.T) {
	e := newEnv(t, false)
	want(t, "put a", e.put("quota", "a.bin", tokWriter, "123456"), http.StatusCreated)
	rec := e.put("quota", "b.bin", tokWriter, "123456")
	want(t, "put over the quota", rec, http.StatusForbidden)
	if !strings.Contains(rec.Body.String(), "repository quota is over its storage quota (quota.max_bytes): 6 bytes used of 10; this publish adds 6 bytes") {
		t.Errorf("body = %q", rec.Body.String())
	}
	want(t, "put to exactly the quota", e.put("quota", "c.bin", tokWriter, "1234"), http.StatusCreated)
}

// TestHostedQuotaRedeploy fills a repository that allows redeploys: a
// redeploy with a smaller file frees bytes and is never refused early
// (ADR 0044, section 3), while one that would grow over the quota is
// refused by its transaction.
func TestHostedQuotaRedeploy(t *testing.T) {
	e := newEnv(t, false)
	want(t, "fill", e.put("quota-redeploy", "a.bin", tokWriter, "1234567890"), http.StatusCreated)
	want(t, "redeploy smaller", e.put("quota-redeploy", "a.bin", tokWriter, "12345"), http.StatusOK)
	want(t, "redeploy to exactly the quota", e.put("quota-redeploy", "a.bin", tokWriter, "1234567890"), http.StatusOK)
	rec := e.put("quota-redeploy", "a.bin", tokWriter, "12345678901")
	want(t, "redeploy over the quota", rec, http.StatusForbidden)
	if !strings.Contains(rec.Body.String(), "quota.max_bytes") {
		t.Errorf("body = %q", rec.Body.String())
	}
}

// TestHostedNamespaceQuota puts files into a repository whose "releases"
// directory has a 10-byte limit (ADR 0044, amendment): a file whose
// Content-Length would not fit its namespace is refused with 403 before
// it is read, while other directories and the root still take files.
func TestHostedNamespaceQuota(t *testing.T) {
	e := newEnv(t, false)
	want(t, "put releases/a", e.put("nsquota", "releases/1.0/a.bin", tokWriter, "123456"), http.StatusCreated)
	body := "abcdef"
	rec := e.put("nsquota", "releases/2.0/a.bin", tokWriter, body)
	want(t, "put over the directory's limit", rec, http.StatusForbidden)
	if !strings.Contains(rec.Body.String(), "namespace releases of repository nsquota is over its storage quota (quota.namespaces): 6 bytes used of 10; this publish adds 6 bytes") {
		t.Errorf("body = %q", rec.Body.String())
	}
	// Refused early: the body was not stored.
	if _, err := e.blobs.Stat(t.Context(), blob.Sum([]byte(body))); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("the refused file's bytes were stored: %v", err)
	}
	if !strings.Contains(e.metrics(), `stowhouse_hosted_uploads_total{repo="nsquota",format="generic",result="over_quota"} 1`) {
		t.Errorf("over_quota not counted:\n%s", e.metrics())
	}
	want(t, "put to another directory", e.put("nsquota", "snapshots/a.bin", tokWriter, strings.Repeat("s", 50)), http.StatusCreated)
	want(t, "put at the root", e.put("nsquota", "root.bin", tokWriter, strings.Repeat("r", 50)), http.StatusCreated)
	want(t, "put to exactly the limit", e.put("nsquota", "releases/2.0/b.bin", tokWriter, "1234"), http.StatusCreated)
	want(t, "put to a full directory", e.put("nsquota", "releases/2.0/c.bin", tokWriter, "1"), http.StatusForbidden)
	// Deleting frees room in the directory.
	want(t, "delete", e.do(http.MethodDelete, "nsquota", "releases/1.0/a.bin", tokDeleter, nil), http.StatusNoContent)
	want(t, "put after the delete", e.put("nsquota", "releases/2.0/c.bin", tokWriter, "123456"), http.StatusCreated)
}

// TestHostedNamespaceQuotaRedeploy: a redeploy is judged by its
// transaction on what it adds net of the file it replaces, in its
// namespace as in the repository.
func TestHostedNamespaceQuotaRedeploy(t *testing.T) {
	e := newEnv(t, false)
	want(t, "fill", e.put("nsquota-redeploy", "releases/a.bin", tokWriter, "1234567890"), http.StatusCreated)
	want(t, "redeploy smaller", e.put("nsquota-redeploy", "releases/a.bin", tokWriter, "12345"), http.StatusOK)
	want(t, "redeploy to exactly the limit", e.put("nsquota-redeploy", "releases/a.bin", tokWriter, "1234567890"), http.StatusOK)
	rec := e.put("nsquota-redeploy", "releases/a.bin", tokWriter, "12345678901")
	want(t, "redeploy over the limit", rec, http.StatusForbidden)
	if !strings.Contains(rec.Body.String(), "namespace releases of repository nsquota-redeploy is over its storage quota (quota.namespaces): 10 bytes used of 10; this publish adds 1 bytes") {
		t.Errorf("body = %q", rec.Body.String())
	}
	want(t, "put beside it", e.put("nsquota-redeploy", "other/a.bin", tokWriter, "12345678901"), http.StatusCreated)
}
