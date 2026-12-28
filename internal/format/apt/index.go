package apt

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// immutableCaching is the Cache-Control of content addressed by its hash
// (a by-hash index, a pool file). It is not "public": responses to
// authenticated requests stay out of shared caches.
const immutableCaching = "max-age=31536000, immutable"

// serveRelease answers InRelease, Release or Release.gpg with upstream's
// bytes, once they verify. InRelease is verified on its own; Release and
// Release.gpg are verified together, whatever InRelease holds, because a
// client asking for them verifies those two.
func (h *Handler) serveRelease(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	what := rt.suite.root + rt.file
	var vr *verifiedRelease
	var err error
	if rt.file == inReleaseFile {
		var in signedDoc
		in, err = h.fetchSigned(ctx, rt.suite, inReleaseFile, maxReleaseBytes)
		if err == nil {
			vr, err = h.verify(rt.suite, inReleaseFile, in)
		}
	} else {
		vr, err = h.detachedRelease(ctx, rt.suite)
	}
	if err != nil {
		h.failed(ctx, w, what, err)
		return
	}
	d := vr.docs[0]
	if rt.file == releaseSigFile {
		d = vr.docs[1]
	}
	hdr := w.Header()
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("ETag", `"`+d.doc.Digest.Hex()+`"`)
	hdr.Set("Content-Type", releaseContentType(rt.file))
	hdr.Set("X-Content-Type-Options", "nosniff")
	var mod time.Time
	if t, err := http.ParseTime(d.doc.LastModified); err == nil {
		mod = t
	}
	http.ServeContent(w, r, rt.file, mod, bytes.NewReader(d.body))
}

func releaseContentType(name string) string {
	if name == releaseSigFile {
		return "application/pgp-signature"
	}
	return "text/plain; charset=utf-8"
}

// serveIndex answers a file below a suite's root that the verified Release
// lists, after its bytes match the listed SHA256. In a flat directory a
// path the Release does not list may be a file of a source package, which
// lies beside the indexes there: it is answered as one (servePool).
func (h *Handler) serveIndex(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	what := rt.suite.root + rt.file
	vr, err := h.release(ctx, rt.suite)
	if err != nil {
		h.failed(ctx, w, rt.suite.label(), err)
		return
	}
	ref, byHash, ok := vr.lookup(rt.file)
	if !ok && rt.suite.flat {
		h.servePool(w, r, route{kind: routeSource, file: what})
		return
	}
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found: "+what+" is not listed in the verified Release of "+rt.suite.name)
		return
	}
	tag := `"` + ref.digest.Hex() + `"`
	hdr := w.Header()
	hdr.Set("ETag", tag)
	if byHash {
		hdr.Set("Cache-Control", immutableCaching)
	} else {
		hdr.Set("Cache-Control", "no-cache")
	}
	if format.ETagMatches(r.Header.Get("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	art, err := h.fetchIndex(ctx, rt.suite, vr, ref)
	if err != nil {
		h.failed(ctx, w, what, err)
		return
	}
	defer art.Body.Close()
	hdr.Set("Content-Type", indexContentType(ref.path))
	hdr.Set("Content-Length", strconv.FormatInt(art.Size, 10))
	hdr.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	n, err := format.CopyHoldingLast(w, art.Body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "apt: index stream failed", "repo", h.repo, "file", what, "err", err)
		panic(http.ErrAbortHandler)
	}
}

// fetchIndex returns the index file ref of the suite s from the cache or
// upstream, verified against its listed digest and size. With
// Acquire-By-Hash it is fetched by hash, falling back to its path when
// the archive has no by-hash copy.
func (h *Handler) fetchIndex(ctx context.Context, s suite, vr *verifiedRelease, ref fileRef) (*upstream.Artifact, error) {
	plain := s.root + ref.path
	req := upstream.ArtifactRequest{
		Key: meta.ArtifactKey{
			Coordinates: coord.Coordinates{Ecosystem: ecosystem, Name: plain, Version: "sha256:" + ref.digest.Hex()},
			Filename:    path.Base(ref.path),
		},
		URL:      plain,
		Expect:   ref.digest,
		MaxBytes: maxBytes(ref.size),
		Metadata: true,
	}
	if vr.byHash {
		req.URL = s.root + "by-hash/SHA256/" + ref.digest.Hex()
		if dir := path.Dir(ref.path); dir != "." {
			req.URL = s.root + dir + "/by-hash/SHA256/" + ref.digest.Hex()
		}
		art, err := h.deps.Upstream.Artifact(ctx, req)
		if !errors.Is(err, upstream.ErrNotFound) {
			return art, err
		}
		req.URL = plain
	}
	return h.deps.Upstream.Artifact(ctx, req)
}

// maxBytes is the ArtifactRequest.MaxBytes of a file of listed size n:
// exactly n, and 1 for an empty file (0 would mean no bound).
func maxBytes(n int64) int64 { return max(n, 1) }

// indexContentType is the Content-Type of an index file by its
// compression.
func indexContentType(p string) string {
	switch {
	case strings.HasSuffix(p, ".gz"):
		return "application/gzip"
	case strings.HasSuffix(p, ".xz"):
		return "application/x-xz"
	case strings.HasSuffix(p, ".bz2"):
		return "application/x-bzip2"
	case strings.HasSuffix(p, ".zst"):
		return "application/zstd"
	case strings.HasSuffix(p, ".lz4"):
		return "application/x-lz4"
	}
	return "text/plain; charset=utf-8"
}
