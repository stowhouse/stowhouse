package server

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/format/oci"
)

// ociSend sends method to path on r with body and header pairs, and
// returns the status, headers and body of the response.
func ociSend(t *testing.T, r *running, method, path, body string, hdr ...string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, r.url+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(b)
}

// TestOCIPushAcrossReplicas runs two replicas on one metadata store and
// one blob store, as a deployment does: an upload session opened on one
// continues on the other, a push through one pulls through the other, and
// of two replicas finishing one session at once exactly one completes it.
func TestOCIPushAcrossReplicas(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", writerAuth())
	cfg.Repositories = append(cfg.Repositories, imagesRepo("images"))
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	a, b := start(t, fakeOptions(cfg, store)), start(t, fakeOptions(cfg, store))
	a.waitReady(t)
	b.waitReady(t)
	auth := basic(tokenWriter)
	const image = "/v2/images/team/app"

	// A chunked upload opened on A, continued on B, finished on A. Every
	// chunk but the last has at least the advertised minimum.
	code, hdr, body := ociSend(t, a, http.MethodPost, image+"/blobs/uploads/", "", auth...)
	if code != http.StatusAccepted {
		t.Fatalf("POST on A = %d %s", code, body)
	}
	loc := hdr.Get("Location")
	minChunk, err := strconv.Atoi(hdr.Get("OCI-Chunk-Min-Length"))
	if err != nil {
		t.Fatalf("OCI-Chunk-Min-Length: %v", err)
	}
	first := strings.Repeat("a", minChunk)
	end := strconv.Itoa(minChunk - 1)
	if code, _, body = ociSend(t, a, http.MethodPatch, loc, first, append(auth, "Content-Range", "0-"+end)...); code != http.StatusAccepted {
		t.Fatalf("PATCH on A = %d %s", code, body)
	}
	code, hdr, body = ociSend(t, b, http.MethodGet, loc, "", auth...)
	if code != http.StatusNoContent || hdr.Get("Range") != "0-"+end {
		t.Fatalf("status on B = %d %v %s", code, hdr, body)
	}
	rng := fmt.Sprintf("%d-%d", minChunk, minChunk+5)
	if code, _, body = ociSend(t, b, http.MethodPatch, loc, "second", append(auth, "Content-Range", rng)...); code != http.StatusAccepted {
		t.Fatalf("PATCH on B = %d %s", code, body)
	}
	layerBytes := first + "second"
	layer := blob.Sum([]byte(layerBytes))
	if code, _, body = ociSend(t, a, http.MethodPut, loc+"?digest="+layer.String(), "", auth...); code != http.StatusCreated {
		t.Fatalf("PUT on A = %d %s", code, body)
	}

	// The manifest pushed through B pulls through A.
	cfg2 := `{"os":"linux"}`
	cfgDigest := blob.Sum([]byte(cfg2))
	if code, _, body = ociSend(t, b, http.MethodPost, image+"/blobs/uploads/?digest="+cfgDigest.String(), cfg2, auth...); code != http.StatusCreated {
		t.Fatalf("config on B = %d %s", code, body)
	}
	manifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},`+
		`"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":%q,"size":%d}]}`, oci.MediaTypeImageManifest, cfgDigest, len(cfg2), layer, len(layerBytes))
	if code, _, body = ociSend(t, b, http.MethodPut, image+"/manifests/1.0", manifest, append(auth, "Content-Type", oci.MediaTypeImageManifest)...); code != http.StatusCreated {
		t.Fatalf("manifest on B = %d %s", code, body)
	}
	if code, _, body = ociSend(t, a, http.MethodGet, image+"/manifests/1.0", ""); code != http.StatusOK || body != manifest {
		t.Fatalf("pull on A = %d %s", code, body)
	}
	if code, _, body = ociSend(t, a, http.MethodGet, image+"/blobs/"+layer.String(), ""); code != http.StatusOK || body != layerBytes {
		t.Fatalf("layer on A = %d %q", code, body)
	}

	// Two replicas finishing one session: one 201, and the other told the
	// session is being completed (409) or, once it is, unknown (404).
	for round := range 10 {
		content := fmt.Sprint("race ", round)
		d := blob.Sum([]byte(content))
		_, hdr, _ := ociSend(t, a, http.MethodPost, image+"/blobs/uploads/", "", auth...)
		loc := hdr.Get("Location")
		if code, _, body := ociSend(t, b, http.MethodPatch, loc, content, auth...); code != http.StatusAccepted {
			t.Fatalf("round %d: PATCH = %d %s", round, code, body)
		}
		codes := make([]int, 2)
		var wg sync.WaitGroup
		for i, r := range []*running{a, b} {
			wg.Go(func() { codes[i], _, _ = ociSend(t, r, http.MethodPut, loc+"?digest="+d.String(), "", auth...) })
		}
		wg.Wait()
		created, unknown := 0, 0
		for _, c := range codes {
			switch c {
			case http.StatusCreated:
				created++
			case http.StatusNotFound, http.StatusConflict:
				unknown++
			}
		}
		if created != 1 || unknown != 1 {
			t.Fatalf("round %d: racing PUTs = %v, want one 201 and one 404 or 409", round, codes)
		}
		for _, r := range []*running{a, b} {
			if code, _, body := ociSend(t, r, http.MethodGet, image+"/blobs/"+d.String(), ""); code != http.StatusOK || body != content {
				t.Fatalf("round %d: blob = %d %q", round, code, body)
			}
		}
	}
	if !strings.Contains(a.audit.String()+b.audit.String(), `"action":"hosted_publish"`) {
		t.Error("audit lacks the manifest push")
	}
}
