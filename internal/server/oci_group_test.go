package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/oci"
)

// TestOCIGroup boots a node with an oci group of two hosted members
// from the file: it is routed under /v2/, pulls resolve in member order,
// tags merge, a push through it lands in the writable member with
// Locations below the group, and refusals keep the spec's error body.
func TestOCIGroup(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", writerAuth())
	cfg.Repositories = append(cfg.Repositories, imagesRepo("images"), imagesRepo("more"),
		config.Repository{Name: "all", Format: config.FormatOCI, Type: config.TypeGroup,
			Group: &config.Group{Members: []string{"images", "more"}, WritableMember: "images"}})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	d := seedImage(t, r, store, "more", "library/app", "1.0")
	seedImage(t, r, store, "images", "library/app", "2.0")

	resp, body := r.do(t, http.MethodGet, "/v2/all/library/app/manifests/1.0")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Docker-Content-Digest") != d.String() || resp.Header.Get(oci.APIVersionHeader) != oci.APIVersion {
		t.Errorf("GET through the group = %d %v %s", resp.StatusCode, resp.Header, body)
	}
	if resp, body = r.do(t, http.MethodGet, "/v2/all/library/app/tags/list"); resp.StatusCode != http.StatusOK || body != `{"name":"all/library/app","tags":["1.0","2.0"]}`+"\n" {
		t.Errorf("merged tags = %d %s", resp.StatusCode, body)
	}
	if resp, body = r.do(t, http.MethodGet, "/v2/all/library/app/manifests/9"); resp.StatusCode != http.StatusNotFound || !strings.Contains(body, `"code":"MANIFEST_UNKNOWN"`) {
		t.Errorf("unknown tag = %d %s", resp.StatusCode, body)
	}

	content := "pushed through the group"
	pd := blob.Sum([]byte(content))
	for _, auth := range [][]string{nil, bearer(tokenWriter)} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, r.url+"/v2/all/acme/app/blobs/uploads/?digest="+pd.String(), strings.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		if auth != nil {
			req.Header.Set(auth[0], auth[1])
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		switch {
		case auth == nil && (res.StatusCode != http.StatusUnauthorized || res.Header.Get("Content-Type") != "application/json"):
			t.Errorf("anonymous push = %d %v", res.StatusCode, res.Header)
		case auth != nil && (res.StatusCode != http.StatusCreated || res.Header.Get("Location") != "/v2/all/acme/app/blobs/"+pd.String()):
			t.Errorf("push = %d, Location %q", res.StatusCode, res.Header.Get("Location"))
		}
	}
	if resp, body = r.do(t, http.MethodGet, "/v2/images/acme/app/blobs/"+pd.String()); resp.StatusCode != http.StatusOK || body != content {
		t.Errorf("the writable member = %d %q", resp.StatusCode, body)
	}
	_, body = r.do(t, http.MethodGet, "/metrics")
	if !strings.Contains(body, `stowhouse_group_member_requests_total{group="all",member="more",result="hit"}`) {
		t.Error("/metrics lacks the group's member requests")
	}
}
