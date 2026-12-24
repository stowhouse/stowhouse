package oci

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// TestHostedQuota pushes to a repository with a 30-byte quota (ADR 0044):
// a blob whose Content-Length would not fit is DENIED before it is read,
// one of unknown length is DENIED when it is linked, and a manifest that
// would take the repository over is DENIED in its transaction.
func TestHostedQuota(t *testing.T) {
	e := newEnv(t, false)
	layer := strings.Repeat("l", 12)
	e.uploadBlob("quota", "app", tokWriter, layer)
	cfg := `{"os":"linux"}`
	e.uploadBlob("quota", "app", tokWriter, cfg)

	big := strings.Repeat("b", 10)
	bd := blob.Sum([]byte(big))
	rec := e.push(http.MethodPost, "quota", "app/blobs/uploads/?digest="+bd.String(), tokWriter, big)
	wantError(t, "blob over the quota", rec, http.StatusForbidden, "DENIED")
	if !strings.Contains(rec.Body.String(), "26 bytes used of 30; this publish adds 10 bytes") {
		t.Errorf("body = %s", rec.Body.String())
	}
	rec = e.send(http.MethodPost, "quota", "app/blobs/uploads/?digest="+bd.String(), tokWriter, big, -1)
	wantError(t, "streamed blob over the quota", rec, http.StatusForbidden, "DENIED")

	// Fill the repository: a request without a body adds nothing, so it is
	// still not refused early (here a mount the registry answers with an upload
	// session).
	e.uploadBlob("quota", "app", tokWriter, "four")
	rec = e.push(http.MethodPost, "quota", "app/blobs/uploads/?mount="+blob.Sum([]byte(layer)).String()+"&from=app", tokWriter, "")
	want(t, "bodiless mount request", rec, http.StatusAccepted)

	body := imageManifest(blob.Sum([]byte(cfg)), blob.Sum([]byte(layer)))
	rec = e.pushManifest("quota", "app", "1.0", tokWriter, MediaTypeImageManifest, body)
	wantError(t, "manifest over the quota", rec, http.StatusForbidden, "DENIED")
	if !strings.Contains(e.metrics(), `stowhouse_hosted_uploads_total{repo="quota",format="oci",result="over_quota"} 3`) {
		t.Errorf("over_quota not counted:\n%s", e.metrics())
	}
}

// TestHostedNamespaceQuota pushes to a repository whose "team" namespace
// (the first path segment of the image name) has a 30-byte limit (ADR
// 0044, amendment): images under team/ share it and are DENIED over it,
// while images of other namespaces push.
func TestHostedNamespaceQuota(t *testing.T) {
	e := newEnv(t, false)
	e.uploadBlob("nsquota", "team/app", tokWriter, strings.Repeat("l", 26))
	big := strings.Repeat("b", 10)
	bd := blob.Sum([]byte(big))
	rec := e.push(http.MethodPost, "nsquota", "team/tools/cli/blobs/uploads/?digest="+bd.String(), tokWriter, big)
	wantError(t, "blob over the namespace's limit", rec, http.StatusForbidden, "DENIED")
	if !strings.Contains(rec.Body.String(), "namespace team of repository nsquota is over its storage quota (quota.namespaces): 26 bytes used of 30; this publish adds 10 bytes") {
		t.Errorf("body = %s", rec.Body.String())
	}
	// Refused before the blob was read: nothing of it is in the store.
	if _, err := e.blobs.Stat(t.Context(), bd); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("the refused blob was stored: %v", err)
	}
	// A blob streamed without a length is refused when it is linked.
	rec = e.send(http.MethodPost, "nsquota", "team/tools/cli/blobs/uploads/?digest="+bd.String(), tokWriter, big, -1)
	wantError(t, "streamed blob over the namespace's limit", rec, http.StatusForbidden, "DENIED")
	e.uploadBlob("nsquota", "other/app", tokWriter, strings.Repeat("o", 100))
	e.uploadBlob("nsquota", "solo", tokWriter, strings.Repeat("s", 100))
	e.uploadBlob("nsquota", "team/tools/cli", tokWriter, "four")
}
