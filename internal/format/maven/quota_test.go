package maven

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// TestHostedNamespaceQuota deploys to a repository whose groupId
// org.example has a 10-byte limit (ADR 0044, amendment): a release file
// whose Content-Length would not fit the group is refused with 403 before
// it is read, a SNAPSHOT file (which may replace one) by its transaction,
// and another group still deploys.
func TestHostedNamespaceQuota(t *testing.T) {
	e := newHostedEnv(t)
	e.put("nsquota", jarPath("1.0"), "123456", http.StatusCreated)
	body := "abcdef"
	rec := e.do(http.MethodPut, "nsquota", jarPath("2.0"), tokWriter, []byte(body))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(),
		"namespace org.example of repository nsquota is over its storage quota (quota.namespaces): 6 bytes used of 10; this publish adds 6 bytes") {
		t.Fatalf("a file over the group's limit = %d %q", rec.Code, rec.Body.String())
	}
	// Refused early: the body was not stored.
	if _, err := e.blobs.Stat(t.Context(), blob.Sum([]byte(body))); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("the refused file's bytes were stored: %v", err)
	}
	if !strings.Contains(e.audit.String(), `"result":"over_quota"`) {
		t.Error("the refusal is not audited")
	}
	// Another artifact of the group shares the limit; a subgroup is
	// another namespace, and so is another group.
	e.put("nsquota", "/org/example/other/1.0/other-1.0.jar", "abcdef", http.StatusForbidden)
	e.put("nsquota", "/org/example/sub/lib/1.0/lib-1.0.jar", strings.Repeat("s", 50), http.StatusCreated)
	e.put("nsquota", "/com/acme/app/1.0/app-1.0.jar", strings.Repeat("a", 50), http.StatusCreated)
	e.put("nsquota", jarPath("2.0"), "1234", http.StatusCreated)
	rec = e.do(http.MethodPut, "nsquota", "/org/example/lib/3.0-SNAPSHOT/lib-3.0-SNAPSHOT.jar", tokWriter, []byte("x"))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "10 bytes used of 10; this publish adds 1 bytes") {
		t.Fatalf("a snapshot into a full group = %d %q", rec.Code, rec.Body.String())
	}
	// Deleting frees room in the group.
	if rec := e.do(http.MethodDelete, "nsquota", jarPath("1.0"), tokDeleter, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE = %d: %s", rec.Code, rec.Body.String())
	}
	e.put("nsquota", jarPath("3.0"), "123456", http.StatusCreated)
}

// TestHostedNamespaceQuotaRedeploy: a redeployed file is judged by its
// transaction on what it adds net of the file it replaces.
func TestHostedNamespaceQuotaRedeploy(t *testing.T) {
	e := newHostedEnv(t)
	p := jarPath("1.0")
	e.put("nsquota-redeploy", p, "1234567890", http.StatusCreated)
	e.put("nsquota-redeploy", p, "12345", http.StatusOK)
	e.put("nsquota-redeploy", p, "abcdefghij", http.StatusOK)
	rec := e.do(http.MethodPut, "nsquota-redeploy", p, tokWriter, []byte("12345678901"))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(),
		"namespace org.example of repository nsquota-redeploy is over its storage quota (quota.namespaces): 10 bytes used of 10; this publish adds 1 bytes") {
		t.Fatalf("a redeploy over the group's limit = %d %q", rec.Code, rec.Body.String())
	}
	if got := e.get("nsquota-redeploy", p, http.StatusOK); got != "abcdefghij" {
		t.Errorf("a refused redeploy changed the file: %q", got)
	}
}
