package oci

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// ClaimOCIName fails when the test asked it to (failing).
func (s *failingStore) ClaimOCIName(ctx context.Context, c meta.HostedClaim) error {
	if err := s.fail("ClaimOCIName"); err != nil {
		return err
	}
	return s.Store.ClaimOCIName(ctx, c)
}

// onRead runs fn before the first byte of r is read.
type onRead struct {
	r  io.Reader
	fn func()
}

func (o *onRead) Read(p []byte) (int, error) {
	if o.fn != nil {
		o.fn()
		o.fn = nil
	}
	return o.r.Read(p)
}

// TestMonolithicUploadClaimsBeforeBody: a monolithic upload (POST
// …/blobs/uploads/?digest=) opens no session, so the image name is
// claimed before its body is read (ADR 0041, as amended): a pull of a new
// name through a group while the body streams is not answered by a
// proxy. The claim is the pusher's, is kept when the upload fails, as a
// cancelled session's is, and is not made for a request refused before
// the body.
func TestMonolithicUploadClaimsBeforeBody(t *testing.T) {
	e := newEnv(t, false)
	ctx := t.Context()
	upload := func(name, digest, body string, during func()) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, MountPath(repoImages)+name+"/blobs/uploads/?digest="+digest,
			&onRead{r: strings.NewReader(body), fn: during})
		req.ContentLength = int64(len(body))
		req.SetBasicAuth("ci", tokWriter)
		rec := httptest.NewRecorder()
		e.handlers[repoImages].ServeHTTP(rec, req)
		return rec
	}
	claimed := func(name string) bool {
		t.Helper()
		ok, err := e.store.HasOCIName(ctx, repoImages, name)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	content := "a layer"
	d := blob.Sum([]byte(content))
	if claimed("fresh") {
		t.Fatal("the name is claimed before anything was pushed")
	}
	read := false
	rec := upload("fresh", d.String(), content, func() {
		read = true
		if !claimed("fresh") {
			t.Error("the name is not claimed while the body of its first, monolithic, upload is read")
		}
		// What a group asks its hosted member before it asks a proxy.
		if rec := e.get(repoImages, "fresh/tags/list?n=0", tokReader); rec.Code != http.StatusOK {
			t.Errorf("tags/list of the name while its body is read = %d, want 200", rec.Code)
		}
	})
	want(t, "monolithic upload", rec, http.StatusCreated)
	if !read {
		t.Fatal("the body was not read")
	}
	c, err := e.store.GetHostedClaim(ctx, repoImages, "fresh")
	if err != nil || c.ClaimedBy == "" || c.ClaimedAt.IsZero() {
		t.Fatalf("claim = %+v, %v", c, err)
	}
	if l, err := e.store.GetOCIBlobLink(ctx, repoImages, "fresh", d); err != nil || l.CreatedBy != c.ClaimedBy {
		t.Errorf("claimed by %q, linked by %q (%v): want the pusher for both", c.ClaimedBy, l.CreatedBy, err)
	}

	// A failed upload leaves the name claimed and nothing under it.
	other := blob.Sum([]byte("other"))
	wantError(t, "wrong digest", upload("typo", other.String(), content, nil), http.StatusBadRequest, CodeDigestInvalid)
	if !claimed("typo") {
		t.Error("a failed monolithic upload did not keep its name claimed")
	}
	if _, err := e.store.GetOCIBlobLink(ctx, repoImages, "typo", other); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("a failed upload was linked: %v", err)
	}

	// A digest that does not parse is refused before the claim.
	wantError(t, "bad digest", upload("unparsed", "sha256:nope", content, nil), http.StatusBadRequest, CodeDigestInvalid)
	if claimed("unparsed") {
		t.Error("a request refused for its digest claimed its name")
	}

	// The claim failing is a 500, and the body is not read.
	e.failing(errors.New("db down"), "ClaimOCIName")
	rec = upload("unlucky", d.String(), content, func() { t.Error("the body was read though the claim failed") })
	wantError(t, "claim fails", rec, http.StatusInternalServerError, CodeUnknown)
}
