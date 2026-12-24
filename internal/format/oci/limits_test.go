package oci

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// sessionID is the id of the session at loc (".../blobs/uploads/<id>").
func sessionID(loc string) string { return loc[strings.LastIndexByte(loc, '/')+1:] }

func TestFinishUploadRetry(t *testing.T) {
	e := newEnv(t, false)
	start := func() string {
		t.Helper()
		return e.path(repoImages, e.push(http.MethodPost, repoImages, "app/blobs/uploads/", tokWriter, ""))
	}
	loc := start()
	want(t, "PATCH", e.push(http.MethodPatch, repoImages, loc, tokWriter, "abc"), http.StatusAccepted)
	put := loc + "?digest=" + blob.Sum([]byte("abcdef")).String()

	// A transient blob store failure while the blob is assembled leaves
	// the session as it was, released: the retry completes it.
	stored := e.blobs.Store
	e.blobs.Store = failingPut{stored}
	wantError(t, "PUT, blob store down", e.push(http.MethodPut, repoImages, put, tokWriter, "def", "Content-Range", "3-5"),
		http.StatusInternalServerError, CodeUnknown)
	e.blobs.Store = stored
	if rec := e.get(repoImages, loc, tokWriter); rec.Code != http.StatusNoContent || rec.Header().Get("Range") != "0-2" {
		t.Fatalf("session after a failed PUT = %d %v", rec.Code, rec.Header())
	}
	// So does a failure to link the blob.
	e.failing(errors.New("db down"), "LinkOCIBlob")
	wantError(t, "PUT, link fails", e.push(http.MethodPut, repoImages, put, tokWriter, "def"), http.StatusInternalServerError, CodeUnknown)
	e.store.err = nil
	rec := e.push(http.MethodPut, repoImages, put, tokWriter, "def", "Content-Range", "3-5")
	want(t, "PUT retried", rec, http.StatusCreated)
	if rec.Header().Get("Docker-Content-Digest") != blob.Sum([]byte("abcdef")).String() {
		t.Errorf("digest = %q", rec.Header().Get("Docker-Content-Digest"))
	}
	wantError(t, "session after the PUT", e.get(repoImages, loc, tokWriter), http.StatusNotFound, CodeBlobUploadUnknown)
	if got := e.get(repoImages, "app/blobs/"+blob.Sum([]byte("abcdef")).String(), tokReader); got.Body.String() != "abcdef" {
		t.Errorf("blob = %q", got.Body.String())
	}

	// A failure to delete the completed session still answers 201; the
	// session is left to expire.
	loc = start()
	e.failing(errors.New("db down"), "DeleteOCIUpload")
	want(t, "PUT, delete fails", e.push(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("x")).String(), tokWriter, "x"), http.StatusCreated)
	e.store.err = nil

	// A failure to release the claim is logged; the claim then holds the
	// session until it lapses.
	clk := e.freezeClock()
	loc = start()
	e.failing(errors.New("db down"), "LinkOCIBlob", "ReleaseOCIUpload")
	wantError(t, "PUT, link and release fail", e.push(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("y")).String(), tokWriter, "y"),
		http.StatusInternalServerError, CodeUnknown)
	e.store.err = nil
	wantError(t, "PUT under the stale claim", e.push(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("y")).String(), tokWriter, "y"),
		http.StatusConflict, CodeBlobUploadInvalid)
	clk.Advance(claimTTL - time.Second)
	wantError(t, "PUT just before the claim lapses", e.push(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("y")).String(), tokWriter, "y"),
		http.StatusConflict, CodeBlobUploadInvalid)
	clk.Advance(time.Second)
	want(t, "PUT after the claim lapsed", e.push(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("y")).String(), tokWriter, "y"), http.StatusCreated)
}

func TestClaimedUpload(t *testing.T) {
	e := newEnv(t, false)
	loc := e.path(repoImages, e.push(http.MethodPost, repoImages, "app/blobs/uploads/", tokWriter, ""))
	want(t, "PATCH", e.push(http.MethodPatch, repoImages, loc, tokWriter, "abc"), http.StatusAccepted)
	id := sessionID(loc)
	// Another request's final PUT holds the session.
	now := time.Now()
	if _, err := e.store.ClaimOCIUpload(t.Context(), meta.OCIUploadClaim{ID: id, Token: "other", Until: now.Add(time.Hour), Now: now}); err != nil {
		t.Fatal(err)
	}
	want(t, "status while claimed", e.get(repoImages, loc, tokWriter), http.StatusNoContent)
	wantError(t, "PATCH while claimed", e.push(http.MethodPatch, repoImages, loc, tokWriter, "d"), http.StatusConflict, CodeBlobUploadInvalid)
	wantError(t, "PUT while claimed", e.push(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("abc")).String(), tokWriter, ""),
		http.StatusConflict, CodeBlobUploadInvalid)
	wantError(t, "DELETE while claimed", e.do(http.MethodDelete, repoImages, loc, tokWriter), http.StatusConflict, CodeBlobUploadInvalid)
	if err := e.store.ReleaseOCIUpload(t.Context(), id, "other"); err != nil {
		t.Fatal(err)
	}
	want(t, "PUT once released", e.push(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("abc")).String(), tokWriter, ""), http.StatusCreated)

	// A claim taken between a PATCH's check and its append refuses it;
	// the chunk it stored is left for garbage collection.
	loc = e.path(repoImages, e.push(http.MethodPost, repoImages, "app/blobs/uploads/", tokWriter, ""))
	e.failing(meta.ErrOCIUploadClaimed, "AppendOCIUpload")
	wantError(t, "append races a claim", e.push(http.MethodPatch, repoImages, loc, tokWriter, "raced"), http.StatusConflict, CodeBlobUploadInvalid)
}

func TestUploadLimits(t *testing.T) {
	e := newEnv(t, false)
	start := func(token string) *httptest.ResponseRecorder {
		t.Helper()
		return e.push(http.MethodPost, repoImages, "app/blobs/uploads/", token, "")
	}

	// Every chunk but the last must have the advertised minimum.
	setVar(t, &minChunkBytes, 4)
	rec := start(tokWriter)
	if rec.Header().Get(chunkMinHeader) != "4" {
		t.Errorf("%s = %q", chunkMinHeader, rec.Header().Get(chunkMinHeader))
	}
	loc := e.path(repoImages, rec)
	want(t, "short chunk", e.push(http.MethodPatch, repoImages, loc, tokWriter, "ab"), http.StatusAccepted)
	rec = e.push(http.MethodPatch, repoImages, loc, tokWriter, "cd", "Content-Range", "2-3")
	wantError(t, "chunk after a short one", rec, http.StatusRequestedRangeNotSatisfiable, CodeBlobUploadInvalid)
	if !strings.Contains(rec.Body.String(), chunkMinHeader) {
		t.Errorf("refusal = %s", rec.Body.String())
	}
	want(t, "PUT finishing it", e.push(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("abcd")).String(), tokWriter, "cd"), http.StatusCreated)
	loc = e.path(repoImages, start(tokWriter))
	want(t, "full chunk", e.push(http.MethodPatch, repoImages, loc, tokWriter, "abcd"), http.StatusAccepted)
	want(t, "chunk after a full one", e.push(http.MethodPatch, repoImages, loc, tokWriter, "ef"), http.StatusAccepted)
	// A last chunk the blob store lost fails the check as the store's
	// fault.
	if err := e.blobs.Delete(t.Context(), blob.Sum([]byte("ef"))); err != nil {
		t.Fatal(err)
	}
	wantError(t, "lost chunk", e.push(http.MethodPatch, repoImages, loc, tokWriter, "gh"), http.StatusInternalServerError, CodeUnknown)
	want(t, "cancel", e.do(http.MethodDelete, repoImages, loc, tokWriter), http.StatusNoContent)
	setVar(t, &minChunkBytes, 1)

	// A session holds at most maxUploadChunks chunks.
	setVar(t, &maxUploadChunks, 2)
	loc = e.path(repoImages, start(tokWriter))
	want(t, "chunk 1", e.push(http.MethodPatch, repoImages, loc, tokWriter, "a"), http.StatusAccepted)
	want(t, "chunk 2", e.push(http.MethodPatch, repoImages, loc, tokWriter, "b"), http.StatusAccepted)
	wantError(t, "chunk 3", e.push(http.MethodPatch, repoImages, loc, tokWriter, "c"), http.StatusBadRequest, CodeBlobUploadInvalid)
	want(t, "PUT with the rest", e.push(http.MethodPut, repoImages, loc+"?digest="+blob.Sum([]byte("abc")).String(), tokWriter, "c"), http.StatusCreated)

	// A principal holds at most maxOpenUploads open sessions.
	setVar(t, &maxOpenUploads, 2)
	first := e.path(repoImages, start(tokWriter))
	want(t, "second session", start(tokWriter), http.StatusAccepted)
	wantError(t, "third session", start(tokWriter), http.StatusTooManyRequests, CodeTooManyRequests)
	want(t, "another principal's", start(tokAdmin), http.StatusAccepted)
	want(t, "cancel one", e.do(http.MethodDelete, repoImages, first, tokWriter), http.StatusNoContent)
	want(t, "session after a cancel", start(tokWriter), http.StatusAccepted)
	// Monolithic uploads and mounts open no session.
	e.uploadBlob(repoImages, "app", tokWriter, "monolithic at the cap")
	if m := e.metrics(); !strings.Contains(m, `result="invalid"`) {
		t.Errorf("refusals not counted:\n%s", m)
	}
}

// TestRefusedChunkLeftForGC checks that the chunk of an append that lost
// (another request appended first, or the session went) stays in the blob
// store: deleting it inline could delete bytes another writer has just
// stored and not yet referenced. Blob garbage collection reclaims it
// (ADR 0038).
func TestRefusedChunkLeftForGC(t *testing.T) {
	e := newEnv(t, false)
	loc := e.path(repoImages, e.push(http.MethodPost, repoImages, "app/blobs/uploads/", tokWriter, ""))
	exists := func(content string) bool {
		t.Helper()
		ok, err := e.blobs.Exists(t.Context(), blob.Sum([]byte(content)))
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	e.failing(&meta.OCIUploadOffsetError{ID: sessionID(loc), Size: 3}, "AppendOCIUpload")
	wantError(t, "lost append", e.push(http.MethodPatch, repoImages, loc, tokWriter, "lost"), http.StatusRequestedRangeNotSatisfiable, CodeBlobUploadInvalid)
	e.failing(meta.ErrNotFound, "AppendOCIUpload")
	wantError(t, "vanished session", e.push(http.MethodPatch, repoImages, loc, tokWriter, "gone"), http.StatusNotFound, CodeBlobUploadUnknown)
	for _, c := range []string{"lost", "gone"} {
		if !exists(c) {
			t.Errorf("the chunk %q was deleted inline", c)
		}
	}
}

func TestBlobPublishAudit(t *testing.T) {
	e := newEnv(t, false)
	mono := e.uploadBlob(repoImages, "library/base", tokAdmin, "monolithic")
	loc := e.path(repoImages, e.push(http.MethodPost, repoImages, "library/base/blobs/uploads/", tokAdmin, ""))
	want(t, "PATCH", e.push(http.MethodPatch, repoImages, loc, tokAdmin, "chun"), http.StatusAccepted)
	chunked := blob.Sum([]byte("chunked"))
	want(t, "PUT", e.push(http.MethodPut, repoImages, loc+"?digest="+chunked.String(), tokAdmin, "ked"), http.StatusCreated)
	want(t, "mount", e.push(http.MethodPost, repoImages, "app/blobs/uploads/?mount="+mono.String()+"&from=images/library/base", tokAdmin, ""),
		http.StatusCreated)

	type pub struct{ reason, digest, from string }
	var got []pub
	for _, l := range e.audit.Lines(t) {
		if l["action"] != meta.ActionHostedPublish {
			continue
		}
		p := pub{reason: l["reason"].(string), digest: l["digest"].(string)}
		if f, ok := l["mounted_from"].(string); ok {
			p.from = f
		}
		got = append(got, p)
	}
	wantPubs := []pub{
		{"published blob library/base@" + mono.String(), mono.String(), ""},
		{"published blob library/base@" + chunked.String(), chunked.String(), ""},
		{"mounted blob app@" + mono.String() + " from images/library/base", mono.String(), "images/library/base"},
	}
	if !slices.Equal(got, wantPubs) {
		t.Errorf("publishes = %+v\nwant %+v", got, wantPubs)
	}
	// Mounted bytes are not uploaded bytes.
	m := e.metrics()
	for _, line := range []string{
		`stowhouse_hosted_uploads_total{repo="images",format="oci",result="created"} 2`,
		`stowhouse_hosted_uploads_total{repo="images",format="oci",result="mounted"} 1`,
		`stowhouse_hosted_upload_bytes_total{repo="images"} 17`,
	} {
		if !strings.Contains(m, line) {
			t.Errorf("metrics lack %s:\n%s", line, m)
		}
	}
	// A mount whose link fails is the store's failure, not a session.
	e.failing(errors.New("db down"), "LinkOCIBlob")
	wantError(t, "mount, link fails", e.push(http.MethodPost, repoImages, "other/blobs/uploads/?mount="+mono.String()+"&from=images/library/base", tokAdmin, ""),
		http.StatusInternalServerError, CodeUnknown)
	// A mount whose source blob garbage collection is deleting cannot
	// mount: the client gets an upload session instead (ADR 0038).
	e.failing(fmt.Errorf("link: %w", meta.ErrBlobUnpinned), "LinkOCIBlob")
	want(t, "mount of a blob being deleted", e.push(http.MethodPost, repoImages, "other/blobs/uploads/?mount="+mono.String()+"&from=images/library/base", tokAdmin, ""),
		http.StatusAccepted)
}

func TestReferrersPaging(t *testing.T) {
	e := newEnv(t, false)
	empty := e.uploadBlob(repoImages, "app", tokAdmin, "{}")
	subject := blob.Sum([]byte("subject"))
	referrer := func(artifactType, annotations string) blob.Digest {
		t.Helper()
		body := `{"schemaVersion":2,"mediaType":"` + MediaTypeImageManifest + `","artifactType":"` + artifactType + `",` +
			`"config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":"` + empty.String() + `","size":2},"layers":[],` +
			`"subject":{"mediaType":"` + MediaTypeImageManifest + `","digest":"` + subject.String() + `","size":1}` + annotations + `}`
		d := blob.Sum([]byte(body))
		want(t, "push referrer", e.pushManifest(repoImages, "app", d.String(), tokAdmin, MediaTypeImageManifest, body), http.StatusCreated)
		return d
	}
	// Annotations over maxAnnotationBytes are not stored for the listing;
	// the manifest keeps them.
	huge := referrer("application/vnd.example.sig", `,"annotations":{"big":"`+strings.Repeat("x", maxAnnotationBytes)+`"}`)
	if m, err := e.store.GetOCIManifest(t.Context(), repoImages, "app", huge); err != nil || m.Annotations != "" {
		t.Errorf("stored huge referrer = %q, %v", m.Annotations, err)
	}
	if rec := e.get(repoImages, "app/manifests/"+huge.String(), tokReader); !strings.Contains(rec.Body.String(), `"big"`) {
		t.Error("the manifest lost its annotations")
	}
	all := []blob.Digest{huge}
	for i := range 4 {
		at := "application/vnd.example.sig"
		if i%2 == 1 {
			at = "application/vnd.example.sbom"
		}
		all = append(all, referrer(at, `,"annotations":{"n":"`+strings.Repeat("y", 20+i)+`"}`))
	}
	slices.SortFunc(all, func(a, b blob.Digest) int { return slices.Compare(a[:], b[:]) })

	nextRe := regexp.MustCompile(`^<(/v2/images/app/referrers/sha256:[0-9a-f]{64}\?[^>]+)>; rel="next"$`)
	page := func(path string) (referrerIndex, string) {
		t.Helper()
		rec := e.get(repoImages, strings.TrimPrefix(path, MountPath(repoImages)), tokReader)
		want(t, "referrers page", rec, http.StatusOK)
		var idx referrerIndex
		if err := json.Unmarshal(rec.Body.Bytes(), &idx); err != nil {
			t.Fatal(err)
		}
		link := rec.Header().Get("Link")
		if link == "" {
			return idx, ""
		}
		m := nextRe.FindStringSubmatch(link)
		if m == nil {
			t.Fatalf("Link = %q", link)
		}
		return idx, m[1]
	}
	walk := func(first string) (digests []blob.Digest, pages int) {
		t.Helper()
		for next := first; next != ""; pages++ {
			var idx referrerIndex
			idx, next = page(next)
			for _, m := range idx.Manifests {
				d, err := ParseDigest(m.Digest)
				if err != nil {
					t.Fatal(err)
				}
				digests = append(digests, d)
				if d == huge && m.Annotations != nil {
					t.Errorf("huge referrer listed with annotations %v", m.Annotations)
				}
			}
			if pages > 10 {
				t.Fatal("paging does not end")
			}
		}
		return digests, pages
	}
	base := MountPath(repoImages) + "app/referrers/" + subject.String()

	// Pages by count.
	setVar(t, &maxReferrers, 2)
	if got, pages := walk(base); !slices.Equal(got, all) || pages != 3 {
		t.Errorf("paged by count = %v in %d pages, want %v in 3", got, pages, all)
	}
	// The filter carries to the next page.
	idx, next := page(base + "?artifactType=application/vnd.example.sig")
	if len(idx.Manifests) != 2 || next == "" {
		t.Fatalf("filtered first page = %+v, next %q", idx, next)
	}
	if u, err := url.Parse(next); err != nil || u.Query().Get("artifactType") != "application/vnd.example.sig" {
		t.Errorf("next of a filtered page = %q", next)
	}
	if idx, next := page(next); len(idx.Manifests) != 1 || next != "" || idx.Manifests[0].ArtifactType != "application/vnd.example.sig" {
		t.Errorf("filtered last page = %+v, next %q", idx, next)
	}
	setVar(t, &maxReferrers, 1000)

	// Pages by size: one descriptor a page when two do not fit, and never
	// an empty page.
	setVar(t, &maxReferrersBytes, 300)
	if got, pages := walk(base); !slices.Equal(got, all) || pages != len(all) {
		t.Errorf("paged by size = %v in %d pages, want %d", got, pages, len(all))
	}
	setVar(t, &maxReferrersBytes, 1)
	if got, pages := walk(base); !slices.Equal(got, all) || pages != len(all) {
		t.Errorf("paged by a tiny size = %v in %d pages", got, pages)
	}
	setVar(t, &maxReferrersBytes, 4<<20)

	// Annotations stored before the cap (larger than it now) are left out.
	setVar(t, &maxAnnotationBytes, 10)
	idx, _ = page(base)
	for _, m := range idx.Manifests {
		if m.Annotations != nil {
			t.Errorf("annotations over the cap listed: %+v", m)
		}
	}
	wantError(t, "bad last", e.get(repoImages, "app/referrers/"+subject.String()+"?last=sha256:x", tokReader), http.StatusBadRequest, CodeDigestInvalid)
}
