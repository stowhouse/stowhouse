package server

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/sbom"
)

// TestSBOMUploadRoute checks that the SBOM upload API is served without
// the web UI and admin API, behind repository authentication: a token
// without write is refused by the repository's guard, and a repository
// that is not hosted is not found.
func TestSBOMUploadRoute(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", closedAuth())
	cfg.Repositories = append(cfg.Repositories, imagesRepo("sbom-images"))
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	d := seedImage(t, r, store, "sbom-images", "library/app", "1.0")

	put := func(path, token string) (int, string) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, r.url+path, strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", sbom.MediaTypeSPDX)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := put("/api/v1/hosted/sbom-images/sboms/library%2Fapp/"+d.String(), ""); code != http.StatusUnauthorized {
		t.Errorf("anonymous upload = %d %s", code, body)
	}
	if code, body := put("/api/v1/hosted/sbom-images/sboms/library%2Fapp/"+d.String(), tokenCI); code != http.StatusForbidden {
		t.Errorf("read-only token upload = %d %s", code, body)
	}
	if code, body := put("/api/v1/hosted/public/sboms/a/1", tokenCI); code != http.StatusNotFound || !strings.Contains(body, "no hosted repository") {
		t.Errorf("proxy repository upload = %d %s", code, body)
	}
	// The admin API is not mounted: its paths are not found.
	if resp, _ := r.do(t, http.MethodGet, "/api/v1/me", bearer(tokenCI)...); resp.StatusCode != http.StatusNotFound {
		t.Errorf("admin API without ui = %d", resp.StatusCode)
	}
}
