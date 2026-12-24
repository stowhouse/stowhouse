package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/oci"
)

// TestHostedQuotas serves a generic and an OCI repository with quotas
// (ADR 0044): a generic PUT whose Content-Length would go over is refused
// before it is read, OCI blobs and manifests over the quota are DENIED,
// and the usage gauges show each repository's limit.
func TestHostedQuotas(t *testing.T) {
	w := newWorld(t)
	cfg := w.configWith(t, "public", writerAuth())
	files := filesRepo("files")
	files.Policy = nil
	files.Quota = &config.RepositoryQuota{MaxBytes: 10}
	images := imagesRepo("images")
	images.Quota = &config.RepositoryQuota{MaxBytes: 22}
	cfg.Repositories = append(cfg.Repositories, files, images)
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)

	if code, body := r.send(t, http.MethodPut, "/repository/files/a.bin", "123456", bearer(tokenWriter)...); code != http.StatusCreated {
		t.Fatalf("PUT a = %d %s", code, body)
	}
	code, body := r.send(t, http.MethodPut, "/repository/files/b.bin", "123456", bearer(tokenWriter)...)
	if code != http.StatusForbidden || !strings.Contains(body, "repository files is over its storage quota (quota.max_bytes): 6 bytes used of 10; this publish adds 6 bytes") {
		t.Fatalf("PUT over the quota = %d %s", code, body)
	}
	if code, body := r.send(t, http.MethodPut, "/repository/files/c.bin", "1234", bearer(tokenWriter)...); code != http.StatusCreated {
		t.Fatalf("PUT to exactly the quota = %d %s", code, body)
	}

	auth := basic(tokenWriter)
	const image = "/v2/images/app"
	layer := strings.Repeat("l", 12)
	ld := blob.Sum([]byte(layer))
	if code, _, body := ociSend(t, r, http.MethodPost, image+"/blobs/uploads/?digest="+ld.String(), layer, auth...); code != http.StatusCreated {
		t.Fatalf("layer = %d %s", code, body)
	}
	cfgBlob := `{"os":"x"}`
	cd := blob.Sum([]byte(cfgBlob))
	if code, _, body := ociSend(t, r, http.MethodPost, image+"/blobs/uploads/?digest="+cd.String(), cfgBlob, auth...); code != http.StatusCreated {
		t.Fatalf("config = %d %s", code, body)
	}
	// 22 of 22 bytes used: the next blob is refused before it is read.
	big := strings.Repeat("b", 9)
	code, _, body = ociSend(t, r, http.MethodPost, image+"/blobs/uploads/?digest="+blob.Sum([]byte(big)).String(), big, auth...)
	if code != http.StatusForbidden || !strings.Contains(body, `"code":"DENIED"`) || !strings.Contains(body, "22 bytes used of 22") {
		t.Fatalf("blob over the quota = %d %s", code, body)
	}
	// The manifest's own bytes are refused in its transaction.
	manifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},`+
		`"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":%q,"size":%d}]}`, oci.MediaTypeImageManifest, cd, len(cfgBlob), ld, len(layer))
	code, _, body = ociSend(t, r, http.MethodPut, image+"/manifests/1.0", manifest, append(auth, "Content-Type", oci.MediaTypeImageManifest)...)
	if code != http.StatusForbidden || !strings.Contains(body, `"code":"DENIED"`) || !strings.Contains(body, fmt.Sprintf("this publish adds %d bytes", len(manifest))) {
		t.Fatalf("manifest over the quota = %d %s", code, body)
	}

	_, metrics := r.get(t, "/metrics")
	for _, want := range []string{
		`stowhouse_repository_quota_bytes{repo="files",kind="quota"} 10`,
		`stowhouse_repository_quota_bytes{repo="images",kind="quota"} 22`,
		`stowhouse_hosted_uploads_total{repo="files",format="generic",result="over_quota"} 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("/metrics lacks %s", want)
		}
	}
}
