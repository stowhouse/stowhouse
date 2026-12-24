package oci

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Blob uploads (ADR 0021, "Upload sessions"). A client pushes a blob in
// one of three ways, all under <image>/blobs/uploads/:
//
//   - monolithic: POST ?digest= with the whole blob as the body (201);
//   - POST to open a session (202 and a Location naming it), then PATCH
//     the bytes as one stream or as chunks with Content-Range, then PUT
//     ?digest= with the last bytes (or none) to finish it (201);
//   - POST ?mount=<digest>&from=<repo>/<image> to link a blob the
//     principal may read elsewhere without sending it (201), which falls
//     back to opening a session (202) when it cannot.
//
// A session's state lives in the metadata store and its bytes in the blob
// store, each PATCH as a blob of its own, so any replica can continue a
// session another started. The final PUT claims the session for a short
// lease (exactly one replica can), streams the chunks, then its own body,
// into one blob.Store.Put that checks the digest the client declared,
// links the blob, and only then deletes the session; a failure on the way
// releases the claim, so the client can retry the PUT. A session of one
// streamed PATCH whose chunk already has the digest is linked without
// being read again. The chunk blobs stay in the blob store unreferenced
// once the session ends, for blob garbage collection (M5).
//
// Limits keep one principal from growing the stores without bound: at
// most maxOpenUploads open sessions each, at most maxUploadChunks chunks
// a session, every chunk but the last at least minChunkBytes (advertised
// as OCI-Chunk-Min-Length), and the repository's hosted.max_upload_bytes
// in all. A chunk stored for a PATCH that then cannot be appended is
// deleted again unless something references it.

var (
	// uploadTTL is how long an idle session lives: each PATCH moves its
	// expiry. A session past it is unknown, and the server's sweep deletes
	// it.
	uploadTTL = 24 * time.Hour
	// claimTTL is how long the final PUT of a session holds it. A replica
	// that dies while assembling the blob blocks the client's retry until
	// then; one that takes longer lets a retry assemble the same blob
	// beside it, which is harmless (blobs are content-addressed and links
	// idempotent).
	claimTTL = 15 * time.Minute
	// minChunkBytes is the least size of a chunk that another follows.
	minChunkBytes int64 = 1 << 20
	// maxUploadChunks is the most chunks one session may hold.
	maxUploadChunks = 10_000
	// maxOpenUploads is the most open sessions one principal may hold.
	maxOpenUploads = 256
)

// chunkMinHeader advertises minChunkBytes to clients (distribution spec
// 1.1.1).
const chunkMinHeader = "OCI-Chunk-Min-Length"

// uploadIDBytes is the number of random bytes in a session id.
const uploadIDBytes = 16

// newUploadID returns a random session id: 32 lowercase hex digits.
func newUploadID() string {
	b := make([]byte, uploadIDBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// validUploadID reports whether s has the shape newUploadID gives.
func validUploadID(s string) bool {
	if len(s) != 2*uploadIDBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// parseContentRange parses the Content-Range of a chunk: "<start>-<end>"
// as the distribution spec writes it, also accepted with the RFC 9110
// prefix and suffix ("bytes <start>-<end>[/<length>|/*]") some clients
// send. Both ends are inclusive byte offsets, start <= end < MaxInt64, so
// the length end-start+1 does not overflow.
func parseContentRange(s string) (start, end int64, ok bool) {
	s, _ = strings.CutPrefix(s, "bytes ")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		if total := s[i+1:]; total != "*" && !digits(total) {
			return 0, 0, false
		}
		s = s[:i]
	}
	a, b, found := strings.Cut(s, "-")
	if !found || !digits(a) || !digits(b) {
		return 0, 0, false
	}
	start, err1 := strconv.ParseInt(a, 10, 64)
	end, err2 := strconv.ParseInt(b, 10, 64)
	if err1 != nil || err2 != nil || start > end || end == math.MaxInt64 {
		return 0, 0, false
	}
	return start, end, true
}

// digits reports whether s is a non-empty run of ASCII digits.
func digits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// rangeHeader is the Range header of a session holding size bytes:
// "0-<last offset>", or "0-0" for an empty session, as the reference
// registry answers.
func rangeHeader(size int64) string {
	return "0-" + strconv.FormatInt(max(size-1, 0), 10)
}

// uploadURL is the Location of session id of image name.
func (h *Handler) uploadURL(name, id string) string {
	return h.mount + name + "/blobs/uploads/" + id
}

// blobURL is the Location of blob d of image name.
func (h *Handler) blobURL(name string, d blob.Digest) string {
	return h.mount + name + "/blobs/" + d.String()
}

// uploads serves <image>/blobs/uploads/[<id>]. Every request needs
// ActionWrite on the image and a repository that is not read-only.
func (h *Handler) uploads(w http.ResponseWriter, r *http.Request, rt Route) {
	c := coords(rt.Name, blob.Digest{})
	if rt.Reference == "" && r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		WriteError(w, http.StatusMethodNotAllowed, CodeUnsupported, "method not allowed")
		return
	}
	if rt.Reference != "" {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodPatch, http.MethodPut, http.MethodDelete:
		default:
			w.Header().Set("Allow", "GET, HEAD, PATCH, PUT, DELETE")
			WriteError(w, http.StatusMethodNotAllowed, CodeUnsupported, "method not allowed")
			return
		}
	}
	if err := h.hosted.Authorize(r, auth.ActionWrite, rt.Name); err != nil {
		h.hosted.FailUpload(w, r, c, err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.FailUpload(w, r, c, err)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodDelete {
		// The body, if any, is blob content: its length (-1: unknown) is
		// what it adds; a mount or an empty finishing PUT adds nothing here.
		if err := h.hosted.CheckQuotaIn(r.Context(), meta.OCINamespace(rt.Name), r.ContentLength); err != nil {
			h.hosted.FailUpload(w, r, c, err)
			return
		}
	}
	if rt.Reference == "" {
		h.startUpload(w, r, rt)
		return
	}
	switch r.Method {
	case http.MethodPatch:
		h.patchUpload(w, r, rt)
	case http.MethodPut:
		h.finishUpload(w, r, rt)
	case http.MethodDelete:
		h.cancelUpload(w, r, rt)
	default:
		h.uploadStatus(w, r, rt)
	}
}

// startUpload answers POST <image>/blobs/uploads/: a mount, a monolithic
// upload, or a new session.
func (h *Handler) startUpload(w http.ResponseWriter, r *http.Request, rt Route) {
	ctx := r.Context()
	q := r.URL.Query()
	if m := q.Get("mount"); m != "" && h.mountBlob(w, r, rt, m, q.Get("from")) {
		return
	}
	if v := q.Get("digest"); v != "" {
		d, err := ParseDigest(v)
		if err != nil {
			h.refuse(w, r, coords(rt.Name, blob.Digest{}), err, true)
			return
		}
		// A monolithic upload opens no session, so nothing held the name
		// while its body was read: the name is claimed first, as a
		// session claims it (ADR 0041, as amended), and stays claimed
		// if the upload fails, as it does when a session is cancelled.
		err = h.store.ClaimOCIName(ctx, meta.HostedClaim{Repo: h.repo, Name: rt.Name, ClaimedAt: h.now(), ClaimedBy: auth.Principal(ctx)})
		if err != nil {
			h.refuse(w, r, coords(rt.Name, d), fmt.Errorf("oci: claim %s: %w", rt.Name, err), true)
			return
		}
		info, err := h.storeBlob(ctx, r, r.Body, d, 0)
		if err == nil {
			err = h.link(ctx, rt.Name, info, info.Pin)
		}
		if err != nil {
			h.refuse(w, r, coords(rt.Name, d), err, true)
			return
		}
		h.created(w, r, rt.Name, info, "")
		return
	}
	now := h.now()
	u := meta.OCIUpload{ID: newUploadID(), Repo: h.repo, Name: rt.Name, CreatedBy: auth.Principal(ctx),
		CreatedAt: now, ExpiresAt: now.Add(uploadTTL)}
	err := h.store.CreateOCIUpload(ctx, u, maxOpenUploads)
	if errors.Is(err, meta.ErrOCIUploadLimit) {
		err = errorf(http.StatusTooManyRequests, CodeTooManyRequests,
			fmt.Sprintf("you have %d open uploads, the most allowed: finish or cancel one first", maxOpenUploads))
	} else if err != nil {
		err = fmt.Errorf("oci: new upload of %s: %w", rt.Name, err)
	}
	if err != nil {
		h.refuse(w, r, coords(rt.Name, blob.Digest{}), err, true)
		return
	}
	h.sessionHeaders(w, rt.Name, u)
	w.WriteHeader(http.StatusAccepted)
}

// mountBlob links blob m of from ("<repo>/<image>", a hosted oci
// repository the principal may read) under rt's image and answers 201. It
// reports false, having written nothing, when it cannot (no from, a
// malformed digest or name, a repository that is not a hosted oci one, a
// blob not held there, not the size its link there was stored with or,
// when that link has no size, without the content of its digest, a
// principal that may not read it), for the caller to open a session
// instead, as the spec asks.
func (h *Handler) mountBlob(w http.ResponseWriter, r *http.Request, rt Route, m, from string) bool {
	ctx := r.Context()
	d, err := ParseDigest(m)
	if err != nil || from == "" {
		return false
	}
	repo, name, ok := strings.Cut(from, "/")
	if !ok || !ValidName(name) {
		return false
	}
	if repo != h.repo {
		if h.deps.Members == nil {
			return false
		}
		mem, ok := h.deps.Members.Member(repo)
		if !ok || mem.Format != config.FormatOCI || mem.Type != config.TypeHosted {
			return false
		}
	}
	if h.deps.Auth.AuthorizeRequest(r, repo, auth.ActionRead, name) != nil {
		return false
	}
	src, err := h.store.GetOCIBlobLink(ctx, repo, name, d)
	if err != nil {
		return false
	}
	info, err := h.deps.Blobs.Stat(ctx, d)
	if err != nil {
		return false
	}
	if src.Size > 0 && src.Size != info.Size {
		// The blob is not the size the source's link was stored with, so
		// it is damaged. Linking it with the store's size would hide that
		// from a range read of the new link, which is checked against the
		// link's size and not the digest (ADR 0021). The client uploads
		// it instead.
		h.log.WarnContext(ctx, "oci: blob not mounted, its size in the store is not the size it was linked with",
			"repo", h.repo, "from", from, "digest", d.String(), "store_size", info.Size, "linked_size", src.Size)
		return false
	}
	if src.Size == 0 {
		// The source's link was not measured yet, so there is no size
		// to compare, and the new link is stored with the store's size,
		// which a range read then trusts. The blob is read whole first:
		// that checks its digest. It costs one read of the blob, for a
		// mount from an unmeasured link only.
		n, err := verifyBlob(ctx, h.deps.Blobs, d)
		if err == nil && n != info.Size {
			err = fmt.Errorf("oci: %w: blob %s is %d bytes in the store, %d were read", errBlobSize, d, info.Size, n)
		}
		if err != nil {
			h.log.WarnContext(ctx, "oci: blob not mounted, its content could not be verified",
				"repo", h.repo, "from", from, "digest", d.String(), "err", err)
			return false
		}
	}
	// The link claims the source's reference to the blob: if nothing
	// references it any more (a concurrent delete), or garbage collection
	// is deleting it, it cannot be mounted, and the client uploads it
	// instead (ADR 0038).
	err = h.link(ctx, rt.Name, info, 0)
	switch {
	case errors.Is(err, meta.ErrBlobUnpinned):
		return false
	case err != nil:
		h.hosted.FailUpload(w, r, coords(rt.Name, d), err)
		return true
	}
	h.created(w, r, rt.Name, info, from)
	return true
}

// session returns the session rt names, which must belong to the
// request's image and principal; an unknown session (or one of another
// image or principal, which is not this request's to see) is an *Error
// BLOB_UPLOAD_UNKNOWN.
func (h *Handler) session(ctx context.Context, rt Route) (meta.OCIUpload, error) {
	unknown := unknownUpload(rt)
	if !validUploadID(rt.Reference) {
		return meta.OCIUpload{}, unknown
	}
	u, err := h.store.GetOCIUpload(ctx, rt.Reference, h.now())
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return meta.OCIUpload{}, unknown
	case err != nil:
		return meta.OCIUpload{}, fmt.Errorf("oci: upload %s: %w", rt.Reference, err)
	case u.Repo != h.repo || u.Name != rt.Name || u.CreatedBy != auth.Principal(ctx):
		return meta.OCIUpload{}, unknown
	}
	return u, nil
}

// sessionHeaders sets the headers every answer about session u carries.
func (h *Handler) sessionHeaders(w http.ResponseWriter, name string, u meta.OCIUpload) {
	hdr := w.Header()
	hdr.Set("Location", h.uploadURL(name, u.ID))
	hdr.Set("Range", rangeHeader(u.Size))
	hdr.Set("Docker-Upload-UUID", u.ID)
	hdr.Set(chunkMinHeader, strconv.FormatInt(minChunkBytes, 10))
	hdr.Set("Content-Length", "0")
}

// unknownUpload is the *Error of a session that does not exist (or is not
// the request's).
func unknownUpload(rt Route) error {
	return errorf(http.StatusNotFound, CodeBlobUploadUnknown, "blob upload unknown: "+quote(rt.Reference))
}

// claimedUpload is the *Error of a session another request's final PUT
// is completing.
func claimedUpload(rt Route) error {
	return errorf(http.StatusConflict, CodeBlobUploadInvalid,
		"blob upload "+quote(rt.Reference)+" is being completed by another request; retry later")
}

// uploadErr maps a store error about session rt to its *Error.
func uploadErr(rt Route, err error) error {
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return unknownUpload(rt)
	case errors.Is(err, meta.ErrOCIUploadClaimed):
		return claimedUpload(rt)
	case err != nil:
		return fmt.Errorf("oci: upload %s: %w", rt.Reference, err)
	}
	return nil
}

// uploadStatus answers GET (or HEAD) of a session: 204 with the bytes it
// holds as Range, so a client resumes from there.
func (h *Handler) uploadStatus(w http.ResponseWriter, r *http.Request, rt Route) {
	u, err := h.session(r.Context(), rt)
	if err != nil {
		h.refuse(w, r, coords(rt.Name, blob.Digest{}), err, false)
		return
	}
	h.sessionHeaders(w, rt.Name, u)
	w.WriteHeader(http.StatusNoContent)
}

// outOfOrder is the 416 *Error of a chunk that does not start where
// session u ends; the answer carries u's Range so the client can resume.
func (h *Handler) outOfOrder(w http.ResponseWriter, name string, u meta.OCIUpload) error {
	h.sessionHeaders(w, name, u)
	w.Header().Del("Content-Length")
	return errorf(http.StatusRequestedRangeNotSatisfiable, CodeBlobUploadInvalid,
		fmt.Sprintf("the upload holds %d bytes; send the chunk that starts there", u.Size))
}

// patchUpload appends the request body to a session as one chunk: a
// streamed upload (no Content-Range) or one chunk whose Content-Range must
// start where the session ends (416 otherwise).
func (h *Handler) patchUpload(w http.ResponseWriter, r *http.Request, rt Route) {
	ctx := r.Context()
	c := coords(rt.Name, blob.Digest{})
	u, err := h.session(ctx, rt)
	if err == nil {
		err = h.canAppend(ctx, rt, u)
	}
	if err != nil {
		h.refuse(w, r, c, err, true)
		return
	}
	length := int64(-1)
	if v := r.Header.Get("Content-Range"); v != "" {
		start, end, ok := parseContentRange(v)
		if !ok {
			h.refuse(w, r, c, errorf(http.StatusBadRequest, CodeBlobUploadInvalid, "invalid Content-Range "+quote(v)), true)
			return
		}
		if start != u.Size {
			h.refuse(w, r, c, h.outOfOrder(w, rt.Name, u), true)
			return
		}
		length = end - start + 1
		if r.ContentLength >= 0 && r.ContentLength != length {
			h.refuse(w, r, c, errorf(http.StatusBadRequest, CodeSizeInvalid,
				fmt.Sprintf("Content-Length %d does not match Content-Range %s", r.ContentLength, quote(v))), true)
			return
		}
	}
	info, err := h.storeChunk(ctx, r, u.Size, length)
	if err != nil {
		h.refuse(w, r, c, err, true)
		return
	}
	if info.Size > 0 {
		now := h.now()
		u, err = h.store.AppendOCIUpload(ctx, meta.OCIUploadAppend{ID: u.ID, Offset: u.Size, Chunk: info.Digest, Size: info.Size,
			ExpiresAt: now.Add(uploadTTL), Now: now, Pin: info.Pin})
		var oe *meta.OCIUploadOffsetError
		switch {
		case errors.As(err, &oe):
			// Another request appended first. The chunk stays for blob
			// garbage collection (ADR 0038): it is never deleted inline.
			h.refuse(w, r, c, h.outOfOrder(w, rt.Name, meta.OCIUpload{ID: oe.ID, Size: oe.Size}), true)
			return
		case errors.Is(err, meta.ErrNotFound), errors.Is(err, meta.ErrOCIUploadClaimed):
			h.refuse(w, r, c, uploadErr(rt, err), true)
			return
		case err != nil:
			h.hosted.FailUpload(w, r, c, fmt.Errorf("oci: upload %s: %w", rt.Reference, err))
			return
		}
	}
	h.sessionHeaders(w, rt.Name, u)
	w.WriteHeader(http.StatusAccepted)
}

// canAppend refuses another chunk to session u: one a final PUT is
// completing, one holding maxUploadChunks chunks, or one whose last chunk
// is under minChunkBytes (only the last chunk may be shorter, so such a
// session can only be finished).
func (h *Handler) canAppend(ctx context.Context, rt Route, u meta.OCIUpload) error {
	switch {
	case u.ClaimedUntil.After(h.now()):
		return claimedUpload(rt)
	case len(u.Chunks) >= maxUploadChunks:
		return errorf(http.StatusBadRequest, CodeBlobUploadInvalid,
			fmt.Sprintf("the upload holds %d chunks, the most allowed: finish it with a PUT", len(u.Chunks)))
	case len(u.Chunks) == 0 || minChunkBytes <= 1:
		return nil
	}
	last := u.Chunks[len(u.Chunks)-1]
	info, err := h.deps.Blobs.Stat(ctx, last)
	if err != nil {
		return fmt.Errorf("oci: upload %s: chunk %s: %w", u.ID, last, err)
	}
	if info.Size < minChunkBytes {
		return errorf(http.StatusRequestedRangeNotSatisfiable, CodeBlobUploadInvalid,
			fmt.Sprintf("the upload's last chunk has %d bytes, under the %d of %s: only the last chunk may be shorter, so finish the upload with a PUT",
				info.Size, minChunkBytes, chunkMinHeader))
	}
	return nil
}

// storeChunk stores the request body as a blob of its own: exactly length
// bytes when length is not negative, and at most what the upload limit
// leaves a session already holding held bytes.
func (h *Handler) storeChunk(ctx context.Context, r *http.Request, held, length int64) (blob.Info, error) {
	if length > h.hosted.MaxUploadBytes()-held {
		return blob.Info{}, h.tooLarge()
	}
	if length == 0 || r.ContentLength == 0 {
		return blob.Info{}, nil
	}
	return h.storeBlob(ctx, r, exactly(r.Body, length), blob.Digest{}, held)
}

// finishUpload answers PUT of a session with ?digest=: it claims the
// session, stores its chunks and the request body as one blob that must
// have the digest, links it under the image, and deletes the session. A
// failure before the link releases the claim, so the PUT can be retried.
func (h *Handler) finishUpload(w http.ResponseWriter, r *http.Request, rt Route) {
	ctx := r.Context()
	c := coords(rt.Name, blob.Digest{})
	v := r.URL.Query().Get("digest")
	if v == "" {
		h.refuse(w, r, c, errorf(http.StatusBadRequest, CodeDigestInvalid, "the final PUT of an upload needs ?digest="), true)
		return
	}
	d, err := ParseDigest(v)
	if err != nil {
		h.refuse(w, r, c, err, true)
		return
	}
	c = coords(rt.Name, d)
	u, err := h.session(ctx, rt)
	if err != nil {
		h.refuse(w, r, c, err, true)
		return
	}
	start, length := int64(-1), int64(-1)
	if cr := r.Header.Get("Content-Range"); cr != "" && r.ContentLength != 0 {
		s, e, ok := parseContentRange(cr)
		switch {
		case !ok:
			h.refuse(w, r, c, errorf(http.StatusBadRequest, CodeBlobUploadInvalid, "invalid Content-Range "+quote(cr)), true)
			return
		case r.ContentLength >= 0 && r.ContentLength != e-s+1:
			h.refuse(w, r, c, errorf(http.StatusBadRequest, CodeSizeInvalid,
				fmt.Sprintf("Content-Length %d does not match Content-Range %s", r.ContentLength, quote(cr))), true)
			return
		}
		start, length = s, e-s+1
	}
	// The claim decides which of two racing PUTs (on two replicas, say)
	// completes the session; the other is told it is being completed, or,
	// once it is, that it is unknown.
	token, now := newUploadID(), h.now()
	u, err = h.store.ClaimOCIUpload(ctx, meta.OCIUploadClaim{ID: u.ID, Token: token, Until: now.Add(claimTTL), Now: now})
	if err != nil {
		h.refuse(w, r, c, uploadErr(rt, err), true)
		return
	}
	linked := false
	defer func() {
		if linked {
			return
		}
		if err := h.store.ReleaseOCIUpload(context.WithoutCancel(ctx), u.ID, token); err != nil {
			h.log.ErrorContext(ctx, "oci: releasing an upload", "repo", h.repo, "upload", u.ID, "err", err)
		}
	}()
	if start >= 0 && start != u.Size {
		h.refuse(w, r, c, h.outOfOrder(w, rt.Name, u), true)
		return
	}
	body := exactly(r.Body, length)
	var info blob.Info
	switch {
	case len(u.Chunks) == 1 && u.Chunks[0] == d && r.ContentLength == 0:
		// One streamed PATCH that already is the blob.
		info, err = h.deps.Blobs.Stat(ctx, d)
		switch {
		case err != nil:
			err = fmt.Errorf("oci: upload %s: chunk %s: %w", u.ID, d, err)
		case info.Size != u.Size:
			// The store holds the digest at another size than the chunk
			// that was uploaded: the blob was damaged since, or the store
			// kept a damaged one when the chunk was put (the object
			// stores replace one of another size, and the filesystem
			// store always writes; another store need not). Linking it
			// with the store's size would hide that from a range read,
			// which is checked against the link's size and not the
			// digest (ADR 0021).
			err = fmt.Errorf("oci: upload %s: %w: blob %s is %d bytes in the store, %d were uploaded", u.ID, errBlobSize, d, info.Size, u.Size)
		}
	case len(u.Chunks) == 0:
		info, err = h.storeBlob(ctx, r, body, d, 0)
	default:
		chunks := io.Reader(&chunkReader{ctx: ctx, blobs: h.deps.Blobs, chunks: u.Chunks})
		if r.ContentLength != 0 {
			chunks = io.MultiReader(chunks, body)
		}
		info, err = h.storeBlob(ctx, r, chunks, d, 0)
	}
	if err == nil {
		err = h.link(ctx, rt.Name, info, info.Pin)
	}
	if err != nil {
		h.refuse(w, r, c, err, true)
		return
	}
	linked = true
	if err := h.store.DeleteOCIUpload(context.WithoutCancel(ctx), u.ID, token, h.now()); err != nil {
		// The blob is linked; the session is left to expire.
		h.log.WarnContext(ctx, "oci: deleting a completed upload", "repo", h.repo, "upload", u.ID, "err", err)
	}
	h.created(w, r, rt.Name, info, "")
}

// cancelUpload answers DELETE of a session: it is forgotten (204), unless
// a final PUT is completing it (409).
func (h *Handler) cancelUpload(w http.ResponseWriter, r *http.Request, rt Route) {
	ctx := r.Context()
	c := coords(rt.Name, blob.Digest{})
	u, err := h.session(ctx, rt)
	if err == nil {
		err = uploadErr(rt, h.store.DeleteOCIUpload(ctx, u.ID, "", h.now()))
	}
	if err != nil {
		h.refuse(w, r, c, err, false)
		return
	}
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusNoContent)
}

// link links blob b under image name, with the writer's pin of it (zero:
// an existing reference, such as the session's chunk or the mount's
// source), within the repository's quota: a link over it is the 403
// hosted.OverQuota refusal (DENIED).
func (h *Handler) link(ctx context.Context, name string, b blob.Info, pin blob.PinID) error {
	err := h.store.LinkOCIBlob(ctx, meta.OCIBlobLink{Repo: h.repo, Name: name, Digest: b.Digest, CreatedAt: h.now(),
		CreatedBy: auth.Principal(ctx), Size: b.Size, Pin: pin, MaxBytes: h.hosted.MaxBytes(),
		NamespaceMaxBytes: h.hosted.NamespaceMaxBytes()})
	var qe *meta.QuotaError
	switch {
	case errors.As(err, &qe):
		return hosted.OverQuota(qe)
	case err != nil:
		return fmt.Errorf("oci: link %s under %s: %w", b.Digest, name, err)
	}
	return nil
}

// created answers a blob newly linked under image name: it counts and
// audits the publish and answers 201 with the blob's Location. from, when
// set, is the "<repo>/<image>" the blob was mounted from: no bytes were
// uploaded, so it is counted as mounted, with none.
func (h *Handler) created(w http.ResponseWriter, r *http.Request, name string, info blob.Info, from string) {
	result, n := hosted.ResultCreated, info.Size
	reason := "published blob " + name + "@" + info.Digest.String()
	attrs := []slog.Attr{slog.String("digest", info.Digest.String()), slog.Int64("size", info.Size)}
	if from != "" {
		result, n = hosted.ResultMounted, 0
		reason = "mounted blob " + name + "@" + info.Digest.String() + " from " + from
		attrs = append(attrs, slog.String("mounted_from", from))
	}
	h.count(result, n)
	h.audited(r, meta.ActionHostedPublish, coords(name, info.Digest), reason, attrs...)
	hdr := w.Header()
	hdr.Set("Location", h.blobURL(name, info.Digest))
	hdr.Set("Docker-Content-Digest", info.Digest.String())
	hdr.Set("Content-Length", "0")
	w.WriteHeader(http.StatusCreated)
}

// storeBlob streams body into the blob store with expect (zero: any
// content), refusing more than the upload limit leaves a session holding
// held bytes. A body over it is a 413 *hosted.Error, and content without
// the expected digest an *Error DIGEST_INVALID; the store keeps neither.
// r is the request whose declared length is checked first.
func (h *Handler) storeBlob(ctx context.Context, r *http.Request, body io.Reader, expect blob.Digest, held int64) (blob.Info, error) {
	limit := h.hosted.MaxUploadBytes() - held
	if r.ContentLength > limit {
		return blob.Info{}, h.tooLarge()
	}
	lr := &limitedReader{r: body, n: limit}
	info, err := h.deps.Blobs.Put(ctx, lr, expect)
	var ce *chunkError
	switch {
	case errors.As(err, &ce):
		// A stored chunk is unreadable or corrupt: the store's fault, not
		// the client's.
		return blob.Info{}, fmt.Errorf("oci: storing a blob: %w", err)
	case lr.over:
		return blob.Info{}, h.tooLarge()
	case errors.Is(err, errSizeMismatch):
		return blob.Info{}, errorf(http.StatusBadRequest, CodeSizeInvalid, "the body does not have the length its Content-Range declares")
	case errors.Is(err, blob.ErrDigestMismatch):
		return blob.Info{}, errorf(http.StatusBadRequest, CodeDigestInvalid, "the uploaded content does not have digest "+expect.String())
	case err != nil:
		return blob.Info{}, fmt.Errorf("oci: storing a blob: %w", err)
	}
	return info, nil
}

// tooLarge is the 413 refusal of a blob over the upload limit.
func (h *Handler) tooLarge() error {
	return &hosted.Error{Status: http.StatusRequestEntityTooLarge, Result: hosted.ResultTooLarge,
		Msg: fmt.Sprintf("blob is larger than this repository's limit of %d bytes (hosted.max_upload_bytes)", h.hosted.MaxUploadBytes())}
}

// errTooLarge stops a limitedReader past its limit.
var errTooLarge = errors.New("oci: upload over the limit")

// limitedReader passes r through and fails once more than n bytes arrive,
// so the blob store keeps nothing of an oversized upload.
type limitedReader struct {
	r    io.Reader
	n    int64
	over bool
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.over {
		return 0, errTooLarge
	}
	if int64(len(p)) > l.n+1 {
		// Read at most one byte past the limit: enough to tell.
		p = p[:l.n+1]
	}
	n, err := l.r.Read(p)
	if int64(n) > l.n {
		l.over = true
		return 0, errTooLarge
	}
	l.n -= int64(n)
	return n, err
}

// errSizeMismatch stops an exactReader whose body is longer or shorter
// than declared.
var errSizeMismatch = errors.New("oci: body length does not match its Content-Range")

// exactly returns r, or, when n is not negative, a reader of r that fails
// with errSizeMismatch unless r holds exactly n bytes, so the blob store
// keeps nothing of a body that does not match its Content-Range.
func exactly(r io.Reader, n int64) io.Reader {
	if n < 0 {
		return r
	}
	return &exactReader{r: r, n: n}
}

type exactReader struct {
	r   io.Reader
	n   int64
	bad bool
}

func (e *exactReader) Read(p []byte) (int, error) {
	if e.bad {
		return 0, errSizeMismatch
	}
	if int64(len(p)) > e.n+1 {
		// Read at most one byte past the end: enough to tell.
		p = p[:e.n+1]
	}
	n, err := e.r.Read(p)
	if int64(n) > e.n {
		e.bad = true
		return 0, errSizeMismatch
	}
	e.n -= int64(n)
	if errors.Is(err, io.EOF) && e.n > 0 {
		e.bad = true
		return n, errSizeMismatch
	}
	return n, err
}

// chunkReader reads the chunks of a session in order, opening each blob
// only when the previous one ends. Each blob's reader checks its digest
// at its end, so a corrupt chunk fails the read.
type chunkReader struct {
	ctx    context.Context
	blobs  blob.Store
	chunks []blob.Digest
	cur    io.ReadCloser
	d      blob.Digest // the chunk cur reads
}

func (c *chunkReader) Read(p []byte) (int, error) {
	for {
		if c.cur == nil {
			if len(c.chunks) == 0 {
				return 0, io.EOF
			}
			rc, _, err := c.blobs.Get(c.ctx, c.chunks[0])
			if err != nil {
				return 0, &chunkError{c.chunks[0], err}
			}
			c.cur, c.d, c.chunks = rc, c.chunks[0], c.chunks[1:]
		}
		n, err := c.cur.Read(p)
		switch {
		case errors.Is(err, io.EOF):
			_ = c.cur.Close()
			c.cur = nil
			if n > 0 {
				return n, nil
			}
			continue
		case err != nil:
			return n, &chunkError{c.d, err}
		}
		return n, nil
	}
}

// chunkError is a failure to read a stored chunk, which storeBlob tells
// apart from the client's content not having its declared digest.
type chunkError struct {
	d   blob.Digest
	err error
}

func (e *chunkError) Error() string { return fmt.Sprintf("oci: upload chunk %s: %v", e.d, e.err) }

func (e *chunkError) Unwrap() error { return e.err }

// refuse answers a write that err stopped: an *Error with its status and
// code (counted as an upload when upload is set, and audited as a
// refusal), anything else as hosted.Repo.Fail does.
func (h *Handler) refuse(w http.ResponseWriter, r *http.Request, c coord.Coordinates, err error, upload bool) {
	var e *Error
	if !errors.As(err, &e) {
		if upload {
			h.hosted.FailUpload(w, r, c, err)
		} else {
			h.hosted.Fail(w, r, c, err)
		}
		return
	}
	result := hosted.ResultInvalid
	if e.Status == http.StatusConflict {
		result = hosted.ResultConflict
	}
	if upload {
		h.count(result, 0)
	}
	h.audited(r, meta.ActionHostedRefuse, c, e.Message,
		slog.String("method", r.Method), slog.String("result", result), slog.Int("status", e.Status))
	WriteError(w, e.Status, e.Code, e.Message)
}
