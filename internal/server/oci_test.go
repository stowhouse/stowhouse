package server

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/oci"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// imagesRepo is an oci hosted repository with the default settings.
func imagesRepo(name string) config.Repository {
	h := config.DefaultHosted()
	return config.Repository{Name: name, Format: config.FormatOCI, Type: config.TypeHosted, Hosted: &h}
}

// basic returns the header pair docker sends with a stored login.
func basic(tok string) []string {
	return []string{"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte("ci:"+tok))}
}

// response is a response with its body read and closed.
type response struct {
	StatusCode int
	Header     http.Header
}

// do sends method to path with header pairs and returns the response and
// its body.
func (r *running) do(t *testing.T, method, path string, hdr ...string) (response, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, r.url+path, nil)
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
	return response{StatusCode: resp.StatusCode, Header: resp.Header}, string(b)
}

// seedImage stores a one-layer image of name in repo, tagged tag, through
// the store a push writes to, and returns its manifest's digest.
func seedImage(t *testing.T, r *running, store *fakeStore, repo, name, tag string) blob.Digest {
	t.Helper()
	ctx := t.Context()
	put := func(content string) blob.Info {
		info, err := r.srv.blobs.Put(ctx, strings.NewReader(content), blob.Sum([]byte(content)))
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	cfgInfo, layerInfo := put(`{"os":"linux"}`), put("layer")
	cfg, layer := cfgInfo.Digest, layerInfo.Digest
	for _, info := range []blob.Info{cfgInfo, layerInfo} {
		if err := store.LinkOCIBlob(ctx, meta.OCIBlobLink{Repo: repo, Name: name, Digest: info.Digest, CreatedAt: time.Now(), CreatedBy: "seed", Pin: info.Pin}); err != nil {
			t.Fatal(err)
		}
	}
	body := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":14},`+
		`"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":%q,"size":5}]}`, oci.MediaTypeImageManifest, cfg, layer)
	m, err := oci.ParseManifest(oci.MediaTypeImageManifest, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	mi := put(body)
	d := mi.Digest
	if _, err := store.PutOCIManifest(ctx, meta.OCIManifestPut{
		Manifest: meta.OCIManifest{Repo: repo, Name: name, Digest: d, MediaType: m.MediaType, Size: int64(len(body))},
		Refs:     m.Refs(), Tag: tag, Actor: "seed", Time: time.Now(), Pin: mi.Pin,
	}); err != nil {
		t.Fatal(err)
	}
	return d
}

// TestOCIRouting boots a closed node with an oci repository and checks
// the /v2/ base endpoint, dispatch to the repository by its first path
// segment, the spec's error bodies (including the authentication
// middleware's refusals) and that the repository is not served under
// /repository/.
func TestOCIRouting(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", closedAuth())
	cfg.Repositories = append(cfg.Repositories, imagesRepo("images"))
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	d := seedImage(t, r, store, "images", "library/app", "1.0")

	// The base endpoint asks for credentials and accepts a valid token.
	resp, body := r.do(t, http.MethodGet, "/v2/")
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != `Basic realm="stowhouse"` ||
		resp.Header.Get(oci.APIVersionHeader) != oci.APIVersion || !strings.Contains(body, `"code":"UNAUTHORIZED"`) {
		t.Errorf("anonymous GET /v2/ = %d %v %s", resp.StatusCode, resp.Header, body)
	}
	resp, body = r.do(t, http.MethodGet, "/v2/", basic("stw_wrong")...)
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "invalid credentials") {
		t.Errorf("bad token GET /v2/ = %d %s", resp.StatusCode, body)
	}
	resp, body = r.do(t, http.MethodGet, "/v2/", basic(tokenCI)...)
	if resp.StatusCode != http.StatusOK || resp.Header.Get(oci.APIVersionHeader) != oci.APIVersion || body != "{}\n" {
		t.Errorf("GET /v2/ = %d %v %q", resp.StatusCode, resp.Header, body)
	}
	if resp, _ = r.do(t, http.MethodHead, "/v2/", basic(tokenCI)...); resp.StatusCode != http.StatusOK {
		t.Errorf("HEAD /v2/ = %d", resp.StatusCode)
	}
	if resp, body = r.do(t, http.MethodPost, "/v2/", basic(tokenCI)...); resp.StatusCode != http.StatusMethodNotAllowed || !strings.Contains(body, "UNSUPPORTED") {
		t.Errorf("POST /v2/ = %d %s", resp.StatusCode, body)
	}

	// Pulls by tag and digest go to the repository named first.
	resp, body = r.do(t, http.MethodGet, "/v2/images/library/app/manifests/1.0", basic(tokenCI)...)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Docker-Content-Digest") != d.String() ||
		resp.Header.Get("Content-Type") != oci.MediaTypeImageManifest || resp.Header.Get(oci.APIVersionHeader) != oci.APIVersion {
		t.Errorf("GET manifest = %d %v %s", resp.StatusCode, resp.Header, body)
	}
	resp, body = r.do(t, http.MethodGet, "/v2/images/library/app/blobs/"+blob.Sum([]byte("layer")).String(), basic(tokenCI)...)
	if resp.StatusCode != http.StatusOK || body != "layer" {
		t.Errorf("GET blob = %d %s", resp.StatusCode, body)
	}
	resp, body = r.do(t, http.MethodGet, "/v2/images/library/app/tags/list", basic(tokenCI)...)
	if resp.StatusCode != http.StatusOK || body != `{"name":"images/library/app","tags":["1.0"]}`+"\n" {
		t.Errorf("tags = %d %s", resp.StatusCode, body)
	}

	// The repository's own guard refuses in the spec's shape.
	resp, body = r.do(t, http.MethodGet, "/v2/images/library/app/manifests/1.0")
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") == "" ||
		resp.Header.Get("Content-Type") != "application/json" || !strings.Contains(body, `"code":"UNAUTHORIZED"`) {
		t.Errorf("anonymous pull = %d %v %s", resp.StatusCode, resp.Header, body)
	}
	resp, body = r.do(t, http.MethodGet, "/v2/images/library/app/manifests/1.0", basic(tokenNPM)...)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, `"code":"DENIED"`) {
		t.Errorf("pull with a token of another repository = %d %s", resp.StatusCode, body)
	}

	// Names that are not oci repositories are unknown.
	for _, path := range []string{"/v2/nothing/app/manifests/1.0", "/v2/npm/app/manifests/1.0", "/v2/images", "/v2/im%2Fages/app/manifests/1.0"} {
		resp, body = r.do(t, http.MethodGet, path, basic(tokenCI)...)
		if resp.StatusCode != http.StatusNotFound || !strings.Contains(body, `"code":"NAME_UNKNOWN"`) {
			t.Errorf("GET %s = %d %s", path, resp.StatusCode, body)
		}
	}
	// An oci repository is not served under /repository/.
	if resp, _ = r.do(t, http.MethodGet, "/repository/images/library/app/manifests/1.0", basic(tokenCI)...); resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET under /repository/ = %d", resp.StatusCode)
	}
	if !strings.Contains(r.audit.String(), `"action":"serve"`) || !strings.Contains(r.audit.String(), `"repo":"images"`) {
		t.Errorf("audit log lacks the pull: %s", r.audit.String())
	}
}

// TestOCIBaseAnonymousAndRateLimit checks GET /v2/ with anonymous read on
// and the 429 of a client that has failed too often.
func TestOCIBaseAnonymousAndRateLimit(t *testing.T) {
	w := newWorld(t)
	cfg := w.configWith(t, "public", writerAuth())
	cfg.Repositories = append(cfg.Repositories, imagesRepo("images"))
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)
	if resp, body := r.do(t, http.MethodGet, "/v2/"); resp.StatusCode != http.StatusOK || body != "{}\n" ||
		resp.Header.Get("WWW-Authenticate") != `Basic realm="stowhouse"` {
		t.Errorf("anonymous GET /v2/ = %d %v %s", resp.StatusCode, resp.Header, body)
	}
	// containers/image answers that challenge with empty Basic credentials
	// when it has none: still anonymous.
	if resp, body := r.do(t, http.MethodGet, "/v2/", "Authorization", "Basic Og=="); resp.StatusCode != http.StatusOK {
		t.Errorf("GET /v2/ with empty Basic credentials = %d %s", resp.StatusCode, body)
	}
	var resp response
	for range 30 {
		if resp, _ = r.do(t, http.MethodGet, "/v2/", basic("stw_wrong")...); resp.StatusCode == http.StatusTooManyRequests {
			break
		}
	}
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Errorf("repeated bad tokens = %d %v", resp.StatusCode, resp.Header)
	}
}
