package oci

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// The write methods of failingStore, failing as its reads do.

func (s *failingStore) CreateOCIUpload(ctx context.Context, u meta.OCIUpload, maxOpen int) error {
	if err := s.fail("CreateOCIUpload"); err != nil {
		return err
	}
	return s.Store.CreateOCIUpload(ctx, u, maxOpen)
}

func (s *failingStore) GetOCIUpload(ctx context.Context, id string, now time.Time) (meta.OCIUpload, error) {
	if err := s.fail("GetOCIUpload"); err != nil {
		return meta.OCIUpload{}, err
	}
	return s.Store.GetOCIUpload(ctx, id, now)
}

func (s *failingStore) AppendOCIUpload(ctx context.Context, a meta.OCIUploadAppend) (meta.OCIUpload, error) {
	if err := s.fail("AppendOCIUpload"); err != nil {
		return meta.OCIUpload{}, err
	}
	return s.Store.AppendOCIUpload(ctx, a)
}

func (s *failingStore) ClaimOCIUpload(ctx context.Context, c meta.OCIUploadClaim) (meta.OCIUpload, error) {
	if err := s.fail("ClaimOCIUpload"); err != nil {
		return meta.OCIUpload{}, err
	}
	return s.Store.ClaimOCIUpload(ctx, c)
}

func (s *failingStore) ReleaseOCIUpload(ctx context.Context, id, token string) error {
	if err := s.fail("ReleaseOCIUpload"); err != nil {
		return err
	}
	return s.Store.ReleaseOCIUpload(ctx, id, token)
}

func (s *failingStore) DeleteOCIUpload(ctx context.Context, id, token string, now time.Time) error {
	if err := s.fail("DeleteOCIUpload"); err != nil {
		return err
	}
	return s.Store.DeleteOCIUpload(ctx, id, token, now)
}

func (s *failingStore) LinkOCIBlob(ctx context.Context, l meta.OCIBlobLink) error {
	if err := s.fail("LinkOCIBlob"); err != nil {
		return err
	}
	return s.Store.LinkOCIBlob(ctx, l)
}

func (s *failingStore) PutOCIManifest(ctx context.Context, p meta.OCIManifestPut) (meta.OCIPutResult, error) {
	if err := s.fail("PutOCIManifest"); err != nil {
		return meta.OCIPutResult{}, err
	}
	return s.Store.PutOCIManifest(ctx, p)
}

func (s *failingStore) DeleteOCIManifest(ctx context.Context, d meta.OCIManifestDelete) ([]string, error) {
	if err := s.fail("DeleteOCIManifest"); err != nil {
		return nil, err
	}
	return s.Store.DeleteOCIManifest(ctx, d)
}

func (s *failingStore) DeleteOCITag(ctx context.Context, repo, name, tag string) (blob.Digest, error) {
	if err := s.fail("DeleteOCITag"); err != nil {
		return blob.Digest{}, err
	}
	return s.Store.DeleteOCITag(ctx, repo, name, tag)
}

func (s *failingStore) DeleteOCIBlobLink(ctx context.Context, repo, name string, d blob.Digest) error {
	if err := s.fail("DeleteOCIBlobLink"); err != nil {
		return err
	}
	return s.Store.DeleteOCIBlobLink(ctx, repo, name, d)
}

func (s *failingStore) ListOCIReferrers(ctx context.Context, f meta.OCIReferrerFilter) ([]meta.OCIManifest, error) {
	if err := s.fail("ListOCIReferrers"); err != nil {
		return nil, err
	}
	return s.Store.ListOCIReferrers(ctx, f)
}

// failing makes the store's methods named fail with err until the test
// ends.
func (e *env) failing(err error, methods ...string) {
	e.store.err, e.store.failing = err, map[string]bool{}
	for _, m := range methods {
		e.store.failing[m] = true
	}
	e.t.Cleanup(func() { e.store.err = nil })
}

// send sends method to /v2/<repo>/<path> with body (Content-Length set
// unless length is -1, then sent as a stream of unknown length), token
// and hdr pairs.
func (e *env) send(method, repo, path, token, body string, length int64, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, MountPath(repo)+path, strings.NewReader(body))
	req.ContentLength = max(length, -1)
	if token != "" {
		req.SetBasicAuth("ci", token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	e.handlers[repo].ServeHTTP(rec, req)
	return rec
}

// push sends body with its length.
func (e *env) push(method, repo, path, token, body string, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.send(method, repo, path, token, body, int64(len(body)), hdr...)
}

// path returns the path of a Location below repo's mount.
func (e *env) path(repo string, rec *httptest.ResponseRecorder) string {
	e.t.Helper()
	loc := rec.Header().Get("Location")
	p, ok := strings.CutPrefix(loc, MountPath(repo))
	if !ok {
		e.t.Fatalf("Location %q is not under %s (answer %d %s)", loc, MountPath(repo), rec.Code, rec.Body.String())
	}
	return p
}

// uploadBlob pushes content to name monolithically and returns its
// digest.
func (e *env) uploadBlob(repo, name, token, content string) blob.Digest {
	e.t.Helper()
	d := blob.Sum([]byte(content))
	rec := e.push(http.MethodPost, repo, name+"/blobs/uploads/?digest="+d.String(), token, content)
	want(e.t, "monolithic upload", rec, http.StatusCreated)
	return d
}

// pushManifest PUTs body as a manifest of name under ref.
func (e *env) pushManifest(repo, name, ref, token, mediaType, body string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.push(http.MethodPut, repo, name+"/manifests/"+ref, token, body, "Content-Type", mediaType)
}

// pushImageHTTP pushes a config, a layer and a manifest of name through
// the API, tagged tag (by digest if ""), and returns the manifest's digest and body.
func (e *env) pushImageHTTP(repo, name, tag, token, layer string) (blob.Digest, string) {
	e.t.Helper()
	cfg := e.uploadBlob(repo, name, token, `{"os":"linux"}`)
	l := e.uploadBlob(repo, name, token, layer)
	body := imageManifest(cfg, l)
	ref := tag
	if ref == "" {
		ref = blob.Sum([]byte(body)).String()
	}
	rec := e.pushManifest(repo, name, ref, token, MediaTypeImageManifest, body)
	want(e.t, "push manifest", rec, http.StatusCreated)
	return blob.Sum([]byte(body)), body
}

func itoa(n int) string { return strconv.Itoa(n) }
