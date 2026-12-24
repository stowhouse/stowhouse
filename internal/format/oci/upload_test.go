package oci

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func TestParseContentRange(t *testing.T) {
	for in, want := range map[string][2]int64{
		"0-9":                   {0, 9},
		"10-10":                 {10, 10},
		"bytes 5-9":             {5, 9},
		"bytes 5-9/10":          {5, 9},
		"bytes 5-9/*":           {5, 9},
		"0-9223372036854775806": {0, 9223372036854775806},
	} {
		s, e, ok := parseContentRange(in)
		if !ok || s != want[0] || e != want[1] {
			t.Errorf("parseContentRange(%q) = %d, %d, %v; want %v", in, s, e, ok, want)
		}
	}
	for _, in := range []string{"", "-", "5", "5-", "-5", "9-5", "a-9", "0-9a", "+1-2", "bytes=0-9", "0-9/x", "0-9/", "bytes 0-9/-1",
		"0-99999999999999999999", " 0-9", "0 -9", "0-9223372036854775807", "5-9223372036854775807"} {
		if s, e, ok := parseContentRange(in); ok {
			t.Errorf("parseContentRange(%q) = %d, %d, true", in, s, e)
		}
	}
}

func TestUploadIDAndRange(t *testing.T) {
	id := newUploadID()
	if !validUploadID(id) || id == newUploadID() {
		t.Errorf("newUploadID = %q", id)
	}
	for _, bad := range []string{"", "abc", strings.Repeat("g", 32), strings.Repeat("A", 32), strings.Repeat("a", 33)} {
		if validUploadID(bad) {
			t.Errorf("validUploadID(%q)", bad)
		}
	}
	for size, want := range map[int64]string{0: "0-0", 1: "0-0", 10: "0-9"} {
		if got := rangeHeader(size); got != want {
			t.Errorf("rangeHeader(%d) = %q, want %q", size, got, want)
		}
	}
}

func TestMonolithicUpload(t *testing.T) {
	e := newEnv(t, false)
	content := "a layer"
	d := blob.Sum([]byte(content))
	rec := e.push(http.MethodPost, repoImages, "app/blobs/uploads/?digest="+d.String(), tokWriter, content)
	want(t, "POST ?digest=", rec, http.StatusCreated)
	if rec.Header().Get("Location") != "/v2/images/app/blobs/"+d.String() || rec.Header().Get("Docker-Content-Digest") != d.String() {
		t.Errorf("headers = %v", rec.Header())
	}
	if rec := e.get(repoImages, "app/blobs/"+d.String(), tokReader); rec.Code != http.StatusOK || rec.Body.String() != content {
		t.Errorf("GET uploaded blob = %d %q", rec.Code, rec.Body.String())
	}
	// A body of unknown length works the same.
	d2 := blob.Sum([]byte("streamed"))
	want(t, "POST ?digest= streamed", e.send(http.MethodPost, repoImages, "app/blobs/uploads/?digest="+d2.String(), tokWriter, "streamed", -1), http.StatusCreated)

	other := blob.Sum([]byte("other"))
	wantError(t, "wrong digest", e.push(http.MethodPost, repoImages, "app/blobs/uploads/?digest="+other.String(), tokWriter, content), http.StatusBadRequest, CodeDigestInvalid)
	if rec := e.get(repoImages, "app/blobs/"+other.String(), tokReader); rec.Code != http.StatusNotFound {
		t.Errorf("a mismatched upload was linked: %d", rec.Code)
	}
	wantError(t, "bad digest", e.push(http.MethodPost, repoImages, "app/blobs/uploads/?digest=sha256:nope", tokWriter, content), http.StatusBadRequest, CodeDigestInvalid)
	wantError(t, "sha512", e.push(http.MethodPost, repoImages, "app/blobs/uploads/?digest=sha512:"+strings.Repeat("a", 128), tokWriter, content),
		http.StatusBadRequest, CodeUnsupported)

	// The frozen repository takes blobs of at most 64 bytes, by declared
	// length or while the body streams.
	big := strings.Repeat("x", 65)
	bd := blob.Sum([]byte(big))
	wantError(t, "too large", e.push(http.MethodPost, repoFrozen, "app/blobs/uploads/?digest="+bd.String(), tokWriter, big), http.StatusRequestEntityTooLarge, CodeSizeInvalid)
	wantError(t, "too large streamed", e.send(http.MethodPost, repoFrozen, "app/blobs/uploads/?digest="+bd.String(), tokWriter, big, -1),
		http.StatusRequestEntityTooLarge, CodeSizeInvalid)
	exact := strings.Repeat("x", 64)
	want(t, "at the limit", e.send(http.MethodPost, repoFrozen, "app/blobs/uploads/?digest="+blob.Sum([]byte(exact)).String(), tokWriter, exact, -1), http.StatusCreated)

	// The blob store failing is a 500.
	e.blobs.broken = true
	e.failing(errors.New("db down"), "LinkOCIBlob")
	wantError(t, "link fails", e.push(http.MethodPost, repoImages, "app/blobs/uploads/?digest="+d.String(), tokWriter, content), http.StatusInternalServerError, CodeUnknown)

	m := e.metrics()
	for _, s := range []string{
		`stowhouse_hosted_uploads_total{repo="images",format="oci",result="created"} 2`,
		`stowhouse_hosted_uploads_total{repo="images",format="oci",result="invalid"} 3`,
		`stowhouse_hosted_uploads_total{repo="frozen",format="oci",result="too_large"} 2`,
		`stowhouse_hosted_uploads_total{repo="images",format="oci",result="error"} 1`,
	} {
		if !strings.Contains(m, s) {
			t.Errorf("metrics lack %s:\n%s", s, m)
		}
	}
}

func TestChunkedUpload(t *testing.T) {
	e := newEnv(t, false)
	rec := e.push(http.MethodPost, repoImages, "app/blobs/uploads/", tokWriter, "")
	want(t, "POST", rec, http.StatusAccepted)
	loc := e.path(repoImages, rec)
	id := rec.Header().Get("Docker-Upload-UUID")
	if !validUploadID(id) || loc != "app/blobs/uploads/"+id || rec.Header().Get("Range") != "0-0" {
		t.Fatalf("POST headers = %v", rec.Header())
	}

	rec = e.push(http.MethodPatch, repoImages, loc, tokWriter, "0123456789", "Content-Range", "0-9", "Content-Type", "application/octet-stream")
	want(t, "first chunk", rec, http.StatusAccepted)
	if rec.Header().Get("Range") != "0-9" || e.path(repoImages, rec) != loc {
		t.Errorf("first chunk headers = %v", rec.Header())
	}
	// The same chunk again, and one past the end, are out of order.
	for _, cr := range []string{"0-9", "20-29"} {
		rec = e.push(http.MethodPatch, repoImages, loc, tokWriter, "abcdefghij", "Content-Range", cr)
		wantError(t, "chunk "+cr, rec, http.StatusRequestedRangeNotSatisfiable, CodeBlobUploadInvalid)
		if rec.Header().Get("Range") != "0-9" || rec.Header().Get("Location") == "" {
			t.Errorf("416 headers = %v", rec.Header())
		}
	}
	rec = e.get(repoImages, loc, tokWriter)
	want(t, "status", rec, http.StatusNoContent)
	if rec.Header().Get("Range") != "0-9" || e.path(repoImages, rec) != loc {
		t.Errorf("status headers = %v", rec.Header())
	}
	want(t, "status HEAD", e.do(http.MethodHead, repoImages, loc, tokWriter), http.StatusNoContent)
	// The RFC 9110 form of Content-Range, and an empty PATCH, which
	// changes nothing.
	rec = e.push(http.MethodPatch, repoImages, loc, tokWriter, "abcdefghij", "Content-Range", "bytes 10-19/*")
	want(t, "second chunk", rec, http.StatusAccepted)
	want(t, "empty PATCH", e.push(http.MethodPatch, repoImages, loc, tokWriter, ""), http.StatusAccepted)

	full := "0123456789abcdefghijKLM"
	d := blob.Sum([]byte(full))
	rec = e.push(http.MethodPut, repoImages, loc+"?digest="+d.String(), tokWriter, "KLM", "Content-Range", "20-22")
	want(t, "final PUT", rec, http.StatusCreated)
	if rec.Header().Get("Location") != "/v2/images/app/blobs/"+d.String() || rec.Header().Get("Docker-Content-Digest") != d.String() {
		t.Errorf("final PUT headers = %v", rec.Header())
	}
	if rec := e.get(repoImages, "app/blobs/"+d.String(), tokReader); rec.Body.String() != full {
		t.Errorf("blob = %q, want %q", rec.Body.String(), full)
	}
	wantError(t, "status after completion", e.get(repoImages, loc, tokWriter), http.StatusNotFound, CodeBlobUploadUnknown)
	wantError(t, "PUT after completion", e.push(http.MethodPut, repoImages, loc+"?digest="+d.String(), tokWriter, ""), http.StatusNotFound, CodeBlobUploadUnknown)
}

// TestUploadDigestAlgorithm: a POST asking for another digest algorithm
// (the spec's digest-algorithm parameter) still opens a session, and its
// final PUT with a sha512 digest is 400 UNSUPPORTED: stowhouse stores
// sha256 content only (ADR 0021).
func TestUploadDigestAlgorithm(t *testing.T) {
	e := newEnv(t, false)
	rec := e.push(http.MethodPost, repoImages, "app/blobs/uploads/?digest-algorithm=sha512", tokWriter, "")
	want(t, "POST ?digest-algorithm=sha512", rec, http.StatusAccepted)
	loc := e.path(repoImages, rec)
	wantError(t, "sha512 PUT", e.push(http.MethodPut, repoImages, loc+"?digest=sha512:"+strings.Repeat("a", 128), tokWriter, "content"),
		http.StatusBadRequest, CodeUnsupported)
}

func TestStreamedUpload(t *testing.T) {
	e := newEnv(t, false)
	content := strings.Repeat("streamed layer ", 100)
	d := blob.Sum([]byte(content))
	loc := e.path(repoImages, e.push(http.MethodPost, repoImages, "app/blobs/uploads/", tokWriter, ""))
	rec := e.send(http.MethodPatch, repoImages, loc, tokWriter, content, -1)
	want(t, "streamed PATCH", rec, http.StatusAccepted)
	if rec.Header().Get("Range") != "0-"+itoa(len(content)-1) {
		t.Errorf("Range = %q", rec.Header().Get("Range"))
	}
	// One chunk with the declared digest is linked without being read:
	// a blob store that cannot serve it does not matter.
	e.blobs.broken = true
	want(t, "final PUT", e.push(http.MethodPut, repoImages, loc+"?digest="+d.String(), tokWriter, ""), http.StatusCreated)
	e.blobs.broken = false
	if rec := e.get(repoImages, "app/blobs/"+d.String(), tokReader); rec.Body.String() != content {
		t.Errorf("blob = %q", rec.Body.String())
	}

	// POST then a PUT carrying the whole blob.
	loc = e.path(repoImages, e.push(http.MethodPost, repoImages, "app/blobs/uploads/", tokWriter, ""))
	d2 := blob.Sum([]byte("in the PUT"))
	want(t, "PUT with the body", e.push(http.MethodPut, repoImages, loc+"?digest="+d2.String(), tokWriter, "in the PUT"), http.StatusCreated)

	// A stream PATCH, then a PUT of unknown length with no body: the chunk
	// is read again (its digest is checked there).
	loc = e.path(repoImages, e.push(http.MethodPost, repoImages, "app/blobs/uploads/", tokWriter, ""))
	want(t, "PATCH", e.send(http.MethodPatch, repoImages, loc, tokWriter, "abc", -1), http.StatusAccepted)
	want(t, "PUT of unknown length", e.send(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("abc")).String(), tokWriter, "", -1), http.StatusCreated)

	// Corrupt chunk content fails the final PUT.
	loc = e.path(repoImages, e.push(http.MethodPost, repoImages, "app/blobs/uploads/", tokWriter, ""))
	want(t, "PATCH 1", e.push(http.MethodPatch, repoImages, loc, tokWriter, "one"), http.StatusAccepted)
	want(t, "PATCH 2", e.push(http.MethodPatch, repoImages, loc, tokWriter, "two"), http.StatusAccepted)
	e.blobs.corrupt = true
	wantError(t, "corrupt chunk", e.push(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("onetwo")).String(), tokWriter, ""),
		http.StatusInternalServerError, CodeUnknown)
	e.blobs.corrupt = false
	// A chunk missing from the blob store too.
	loc = e.path(repoImages, e.push(http.MethodPost, repoImages, "app/blobs/uploads/", tokWriter, ""))
	want(t, "PATCH 1", e.push(http.MethodPatch, repoImages, loc, tokWriter, "x1"), http.StatusAccepted)
	want(t, "PATCH 2", e.push(http.MethodPatch, repoImages, loc, tokWriter, "x2"), http.StatusAccepted)
	if err := e.blobs.Delete(t.Context(), blob.Sum([]byte("x1"))); err != nil {
		t.Fatal(err)
	}
	wantError(t, "missing chunk", e.push(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("x1x2")).String(), tokWriter, ""),
		http.StatusInternalServerError, CodeUnknown)
	// One chunk whose blob vanished.
	loc = e.path(repoImages, e.push(http.MethodPost, repoImages, "app/blobs/uploads/", tokWriter, ""))
	want(t, "PATCH", e.push(http.MethodPatch, repoImages, loc, tokWriter, "gone"), http.StatusAccepted)
	gone := blob.Sum([]byte("gone"))
	if err := e.blobs.Delete(t.Context(), gone); err != nil {
		t.Fatal(err)
	}
	wantError(t, "vanished chunk", e.push(http.MethodPut, repoImages, loc+"?digest="+gone.String(), tokWriter, ""), http.StatusInternalServerError, CodeUnknown)
}

func TestUploadRefusals(t *testing.T) {
	e := newEnv(t, false)
	start := func(repo, name, token string) string {
		t.Helper()
		rec := e.push(http.MethodPost, repo, name+"/blobs/uploads/", token, "")
		want(t, "POST", rec, http.StatusAccepted)
		return e.path(repo, rec)
	}
	loc := start(repoImages, "app", tokWriter)
	id := strings.TrimPrefix(loc, "app/blobs/uploads/")
	for what, path := range map[string]string{
		"unknown id":     "app/blobs/uploads/" + strings.Repeat("0", 32),
		"malformed id":   "app/blobs/uploads/nope",
		"another image":  "other/blobs/uploads/" + id,
		"another repo's": "app/blobs/uploads/" + id,
	} {
		repo := repoImages
		if what == "another repo's" {
			repo = repoAged
		}
		wantError(t, what, e.get(repo, path, tokWriter), http.StatusNotFound, CodeBlobUploadUnknown)
		wantError(t, what+" PATCH", e.push(http.MethodPatch, repo, path, tokWriter, "x"), http.StatusNotFound, CodeBlobUploadUnknown)
	}
	// Another principal may not continue the session.
	wantError(t, "another principal", e.get(repoImages, loc, tokAdmin), http.StatusNotFound, CodeBlobUploadUnknown)
	wantError(t, "another principal PUT", e.push(http.MethodPut, repoImages, loc+"?digest="+blob.Sum(nil).String(), tokAdmin, ""),
		http.StatusNotFound, CodeBlobUploadUnknown)

	wantError(t, "bad Content-Range", e.push(http.MethodPatch, repoImages, loc, tokWriter, "abc", "Content-Range", "0-x"), http.StatusBadRequest, CodeBlobUploadInvalid)
	wantError(t, "length mismatch", e.push(http.MethodPatch, repoImages, loc, tokWriter, "abc", "Content-Range", "0-9"), http.StatusBadRequest, CodeSizeInvalid)
	wantError(t, "short body", e.send(http.MethodPatch, repoImages, loc, tokWriter, "abc", -1, "Content-Range", "0-9"), http.StatusBadRequest, CodeSizeInvalid)
	wantError(t, "PUT without digest", e.push(http.MethodPut, repoImages, loc, tokWriter, ""), http.StatusBadRequest, CodeDigestInvalid)
	wantError(t, "PUT bad digest", e.push(http.MethodPut, repoImages, loc+"?digest=md5:x", tokWriter, ""), http.StatusBadRequest, CodeUnsupported)
	wantError(t, "PUT bad Content-Range", e.push(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("z")).String(), tokWriter, "z", "Content-Range", "zz"),
		http.StatusBadRequest, CodeBlobUploadInvalid)
	wantError(t, "PUT out of order", e.push(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("z")).String(), tokWriter, "z", "Content-Range", "5-5"),
		http.StatusRequestedRangeNotSatisfiable, CodeBlobUploadInvalid)
	// The final PUT's body must have the length its Content-Range declares.
	wantError(t, "PUT length mismatch", e.push(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("z")).String(), tokWriter, "z", "Content-Range", "0-4"),
		http.StatusBadRequest, CodeSizeInvalid)
	wantError(t, "PUT short body", e.send(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("z")).String(), tokWriter, "z", -1, "Content-Range", "0-4"),
		http.StatusBadRequest, CodeSizeInvalid)
	wantError(t, "PUT long body", e.send(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("zzzzzz")).String(), tokWriter, "zzzzzz", -1, "Content-Range", "0-4"),
		http.StatusBadRequest, CodeSizeInvalid)
	// A final PUT whose content has another digest leaves the session as
	// it was, released, so the client can retry it.
	want(t, "PATCH", e.push(http.MethodPatch, repoImages, loc, tokWriter, "abc"), http.StatusAccepted)
	wantError(t, "PUT wrong digest", e.push(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("abd")).String(), tokWriter, ""),
		http.StatusBadRequest, CodeDigestInvalid)
	if rec := e.get(repoImages, loc, tokWriter); rec.Code != http.StatusNoContent || rec.Header().Get("Range") != "0-2" {
		t.Errorf("session after a failed PUT = %d %v", rec.Code, rec.Header())
	}
	want(t, "PUT retried", e.push(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("abc")).String(), tokWriter, ""), http.StatusCreated)
	wantError(t, "session after the PUT", e.get(repoImages, loc, tokWriter), http.StatusNotFound, CodeBlobUploadUnknown)

	// DELETE cancels a session.
	loc = start(repoImages, "app", tokWriter)
	rec := e.do(http.MethodDelete, repoImages, loc, tokWriter)
	want(t, "cancel", rec, http.StatusNoContent)
	wantError(t, "cancel again", e.do(http.MethodDelete, repoImages, loc, tokWriter), http.StatusNotFound, CodeBlobUploadUnknown)

	// Chunks past the limit are refused, declared or streamed.
	loc = start(repoFrozen, "app", tokWriter)
	want(t, "PATCH at the limit", e.push(http.MethodPatch, repoFrozen, loc, tokWriter, strings.Repeat("a", 60)), http.StatusAccepted)
	wantError(t, "declared range past the limit", e.push(http.MethodPatch, repoFrozen, loc, tokWriter, "12345", "Content-Range", "60-64"),
		http.StatusRequestEntityTooLarge, CodeSizeInvalid)
	wantError(t, "streamed past the limit", e.send(http.MethodPatch, repoFrozen, loc, tokWriter, "12345", -1), http.StatusRequestEntityTooLarge, CodeSizeInvalid)
	wantError(t, "PUT body past the limit", e.send(http.MethodPut, repoFrozen, loc+"?digest="+blob.Sum([]byte("x")).String(), tokWriter, "12345", -1),
		http.StatusRequestEntityTooLarge, CodeSizeInvalid)

	// Writes need write on the image, and a writable repository.
	wantError(t, "acme token elsewhere", e.push(http.MethodPost, repoImages, "other/blobs/uploads/", tokAcme, ""), http.StatusForbidden, CodeDenied)
	want(t, "acme token in scope", e.push(http.MethodPost, repoImages, "acme/app/blobs/uploads/", tokAcme, ""), http.StatusAccepted)
	rec = e.push(http.MethodPost, repoRO, "app/blobs/uploads/", tokWriter, "")
	wantError(t, "read-only", rec, http.StatusMethodNotAllowed, CodeUnsupported)
}

func TestUploadStoreFailures(t *testing.T) {
	e := newEnv(t, false)
	loc := e.path(repoImages, e.push(http.MethodPost, repoImages, "app/blobs/uploads/", tokWriter, ""))
	d := blob.Sum([]byte("x"))
	for method, tc := range map[string]struct {
		fail, path string
		do         func(path string) int
	}{
		"POST": {"CreateOCIUpload", "app/blobs/uploads/", func(p string) int { return e.push(http.MethodPost, repoImages, p, tokWriter, "").Code }},
		"GET":  {"GetOCIUpload", loc, func(p string) int { return e.get(repoImages, p, tokWriter).Code }},
		"PATCH": {"AppendOCIUpload", loc, func(p string) int {
			return e.push(http.MethodPatch, repoImages, p, tokWriter, "x").Code
		}},
		"PUT": {"ClaimOCIUpload", loc + "?digest=" + d.String(), func(p string) int {
			return e.push(http.MethodPut, repoImages, p, tokWriter, "x").Code
		}},
		"DELETE": {"DeleteOCIUpload", loc, func(p string) int { return e.do(http.MethodDelete, repoImages, p, tokWriter).Code }},
	} {
		e.failing(errors.New("db down"), tc.fail)
		if code := tc.do(tc.path); code != http.StatusInternalServerError {
			t.Errorf("%s with %s failing = %d, want 500", method, tc.fail, code)
		}
		e.store.err = nil
	}
	// A blob store that cannot store a chunk.
	e.blobs.Store = failingPut{e.blobs.Store}
	wantError(t, "chunk not stored", e.push(http.MethodPatch, repoImages, loc, tokWriter, "x"), http.StatusInternalServerError, CodeUnknown)
}

// failingPut is a blob store whose Put fails.
type failingPut struct{ blob.Store }

func (failingPut) Put(context.Context, io.Reader, blob.Digest) (blob.Info, error) {
	return blob.Info{}, errors.New("disk full")
}

func TestMount(t *testing.T) {
	e := newEnv(t, false)
	layer := e.uploadBlob(repoImages, "library/base", tokAdmin, "shared layer")
	aged := e.uploadBlob(repoAged, "base", tokAdmin, "aged layer")

	mount := func(repo, name, token, digest, from string) *httptestResponse {
		t.Helper()
		path := name + "/blobs/uploads/?mount=" + digest
		if from != "" {
			path += "&from=" + from
		}
		rec := e.push(http.MethodPost, repo, path, token, "")
		return &httptestResponse{rec.Code, rec.Header().Get("Location"), rec.Header().Get("Docker-Content-Digest")}
	}
	// Within the repository and across repositories the token may read.
	if r := mount(repoImages, "app", tokAdmin, layer.String(), "images/library/base"); r.code != http.StatusCreated ||
		r.location != "/v2/images/app/blobs/"+layer.String() || r.digest != layer.String() {
		t.Errorf("mount within the repository = %+v", r)
	}
	if rec := e.get(repoImages, "app/blobs/"+layer.String(), tokReader); rec.Body.String() != "shared layer" {
		t.Errorf("mounted blob = %d %q", rec.Code, rec.Body.String())
	}
	if r := mount(repoImages, "app", tokAdmin, aged.String(), "aged/base"); r.code != http.StatusCreated {
		t.Errorf("mount across repositories = %+v", r)
	}
	// Anything else opens a session instead.
	for what, tc := range map[string][4]string{
		"no from":            {tokAdmin, layer.String(), ""},
		"unknown blob":       {tokAdmin, blob.Sum([]byte("none")).String(), "images/library/base"},
		"bad digest":         {tokAdmin, "sha256:nope", "images/library/base"},
		"from without image": {tokAdmin, layer.String(), "images"},
		"bad from name":      {tokAdmin, layer.String(), "images/Library"},
		"unknown repository": {tokAdmin, layer.String(), "nothing/library/base"},
		"unreadable":         {tokImages, aged.String(), "aged/base"},
		"scoped out":         {tokAcme, layer.String(), "images/library/base"},
	} {
		repo, name := repoImages, "app2"
		if what == "scoped out" {
			name = "acme/app"
		}
		if r := mount(repo, name, tc[0], tc[1], tc[2]); r.code != http.StatusAccepted || !strings.Contains(r.location, "/blobs/uploads/") {
			t.Errorf("%s: %+v, want a session", what, r)
		}
	}
	// A link whose blob left the blob store is not mounted.
	if err := e.blobs.Delete(t.Context(), aged); err != nil {
		t.Fatal(err)
	}
	if r := mount(repoImages, "app3", tokAdmin, aged.String(), "aged/base"); r.code != http.StatusAccepted {
		t.Errorf("mount of a missing blob = %+v", r)
	}
	// The sessions claimed the name (ADR 0041, as amended), but nothing
	// was linked under it.
	for _, d := range []blob.Digest{layer, aged} {
		if _, err := e.store.GetOCIBlobLink(t.Context(), repoImages, "app2", d); !errors.Is(err, meta.ErrNotFound) {
			t.Errorf("a refused mount linked %s: %v", d, err)
		}
	}
	if ok, err := e.store.HasOCIName(t.Context(), repoImages, "app2"); err != nil || !ok {
		t.Errorf("a name with only upload sessions is not the repository's: %v %v", ok, err)
	}
}

// A blob whose size in the store is not the size its source link was
// stored with is damaged: mounting it would link it with the damaged size,
// which a range read of the new link could no longer tell from a sound one.
func TestMountOfResizedBlob(t *testing.T) {
	e := newEnv(t, false)
	ctx := t.Context()
	seed := func(content string, linked int64) blob.Digest {
		t.Helper()
		d := blob.Sum([]byte(content))
		info, err := e.blobs.Put(ctx, strings.NewReader(content), d)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.store.LinkOCIBlob(ctx, meta.OCIBlobLink{Repo: repoImages, Name: "library/base", Digest: d, CreatedAt: time.Now(), CreatedBy: "seed", Size: linked, Pin: info.Pin}); err != nil {
			t.Fatal(err)
		}
		return d
	}
	mount := func(d blob.Digest) int {
		t.Helper()
		return e.push(http.MethodPost, repoImages, "app/blobs/uploads/?mount="+d.String()+"&from=images/library/base", tokAdmin, "").Code
	}
	truncated := seed("truncated", 12) // 9 bytes, linked as 12
	if code := mount(truncated); code != http.StatusAccepted {
		t.Errorf("mount of a blob of another size = %d, want a session (202)", code)
	}
	if _, err := e.store.GetOCIBlobLink(ctx, repoImages, "app", truncated); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("a refused mount linked the blob: %v", err)
	}
	// A link with the store's size, and one not measured (size 0), mount.
	for what, d := range map[string]blob.Digest{"sized": seed("sound layer!", 12), "unmeasured": seed("unmeasured", 0)} {
		if code := mount(d); code != http.StatusCreated {
			t.Errorf("mount of a %s link = %d, want 201", what, code)
		}
	}
}

// A source link not measured yet (size 0) has no size to compare with the
// store's, and the mount's link is stored with the store's size, which a
// range read then trusts. So the blob is read whole first, which checks
// its digest: a damaged blob is not mounted, and the client is given a
// session to upload it. A measured link mounts without a read.
func TestMountOfUnmeasuredLink(t *testing.T) {
	e := newEnv(t, false)
	ctx := t.Context()
	mount := func(d blob.Digest) int {
		t.Helper()
		return e.push(http.MethodPost, repoImages, "app/blobs/uploads/?mount="+d.String()+"&from=images/library/base", tokAdmin, "").Code
	}
	sized := e.linkBlob(repoImages, "library/base", "sound layer!", 12)
	if code := mount(sized); code != http.StatusCreated || e.blobs.gets.Load() != 0 {
		t.Errorf("mount of a measured link = %d with %d reads of the blob, want 201 with none", code, e.blobs.gets.Load())
	}
	sound := e.linkBlob(repoImages, "library/base", "unmeasured", 0)
	if code := mount(sound); code != http.StatusCreated || e.blobs.gets.Load() != 1 {
		t.Errorf("mount of an unmeasured link = %d with %d reads of the blob, want 201 with 1", code, e.blobs.gets.Load())
	}
	if l, err := e.store.GetOCIBlobLink(ctx, repoImages, "app", sound); err != nil || l.Size != 10 {
		t.Errorf("mounted link = size %d, %v; want the verified 10", l.Size, err)
	}

	damaged := e.linkBlob(repoImages, "library/base", "damaged at the same size", 0)
	e.blobs.corrupt = true
	if code := mount(damaged); code != http.StatusAccepted {
		t.Errorf("mount of a damaged blob behind an unmeasured link = %d, want a session (202)", code)
	}
	if _, err := e.store.GetOCIBlobLink(ctx, repoImages, "app", damaged); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("a refused mount linked the blob: %v", err)
	}
	// A blob that cannot be read at all is not mounted either.
	e.blobs.corrupt, e.blobs.broken = false, true
	if code := mount(damaged); code != http.StatusAccepted {
		t.Errorf("mount of an unreadable blob behind an unmeasured link = %d, want a session (202)", code)
	}
}

// A session whose one chunk already is the blob is linked from the store's
// size without a read. If the store holds that digest at another size than
// the session uploaded (it kept a truncated blob the chunk was put over,
// or the blob was truncated since), the blob is damaged, and linking it
// with the store's size would hide that from a range read (ADR 0021): the
// final PUT fails instead. The S3 store itself replaces such an object
// when the chunk is put (TestUploadRepairsTruncatedS3Object).
func TestStreamedUploadOverResizedBlob(t *testing.T) {
	e := newEnv(t, false)
	const content = "sound layer!"
	d := blob.Sum([]byte(content))
	loc := e.path(repoImages, e.push(http.MethodPost, repoImages, "app/blobs/uploads/", tokWriter, ""))
	want(t, "streamed PATCH", e.send(http.MethodPatch, repoImages, loc, tokWriter, content, -1), http.StatusAccepted)
	e.blobs.statShort = 3
	rec := e.push(http.MethodPut, repoImages, loc+"?digest="+d.String(), tokWriter, "")
	wantError(t, "final PUT over a blob of another size", rec, http.StatusInternalServerError, CodeUnknown)
	if _, err := e.store.GetOCIBlobLink(t.Context(), repoImages, "app", d); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("a refused final PUT linked the blob: %v", err)
	}
	// The session is kept, and completes once the store's size is the
	// uploaded one.
	e.blobs.statShort = 0
	want(t, "final PUT again", e.push(http.MethodPut, repoImages, loc+"?digest="+d.String(), tokWriter, ""), http.StatusCreated)
	if l, err := e.store.GetOCIBlobLink(t.Context(), repoImages, "app", d); err != nil || l.Size != int64(len(content)) {
		t.Errorf("link = size %d, %v; want %d", l.Size, err, len(content))
	}
}

type httptestResponse struct {
	code             int
	location, digest string
}
