package gitlfs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// Handler serves one gitlfs repository. It is safe for concurrent use.
type Handler struct {
	repo   string
	deps   format.Deps
	hosted *hosted.Repo
	log    *slog.Logger
	now    func() time.Time
}

// New returns the handler for repo, a gitlfs hosted repository that passed
// config validation, to be mounted at format.MountPath(repo.Name).
// deps.LFSLocks stores the locks; without it the locking API answers 501,
// which a client takes for a server without locking.
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if repo.Format != config.FormatGitLFS {
		return nil, fmt.Errorf("gitlfs: repository %s has format %s, not %s", repo.Name, repo.Format, config.FormatGitLFS)
	}
	hr, err := hosted.New(repo, deps, writeError)
	if err != nil {
		return nil, err
	}
	h := &Handler{repo: repo.Name, deps: deps, hosted: hr, log: deps.Logger, now: time.Now}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

func coords(project, oid string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: config.FormatGitLFS, Name: project, Version: oid}
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.EscapedPath(), strings.TrimSuffix(format.MountPath(h.repo), "/"))
	rf, ok := parseRef(rest)
	if !ok {
		writeError(w, http.StatusNotFound, "not found: the Git LFS API is at <project>/objects/batch and <project>/locks below a project's endpoint")
		return
	}
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	post := r.Method == http.MethodPost
	switch {
	case rf.op == opBatch && post:
		h.batch(w, r, rf)
	case rf.op == opObject && get:
		h.download(w, r, rf)
	case rf.op == opObject && r.Method == http.MethodPut:
		h.upload(w, r, rf)
	case rf.op == opVerify && post:
		h.verify(w, r, rf)
	case rf.op == opLocks && r.Method == http.MethodGet:
		h.listLocks(w, r, rf)
	case rf.op == opLocks && post:
		h.lock(w, r, rf)
	case rf.op == opLocksVerify && post:
		h.verifyLocks(w, r, rf)
	case rf.op == opUnlock && post:
		h.unlock(w, r, rf)
	default:
		allow := "POST"
		switch rf.op {
		case opObject:
			allow = "GET, HEAD, PUT"
		case opLocks:
			allow = "GET, POST"
		}
		w.Header().Set("Allow", allow)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// pointer names an object, as a Git LFS pointer file does.
type pointer struct {
	OID  string `json:"oid"`
	Size int64  `json:"size"`
}

type batchRequest struct {
	Operation string    `json:"operation"`
	Transfers []string  `json:"transfers"`
	Objects   []pointer `json:"objects"`
	HashAlgo  string    `json:"hash_algo"`
}

type action struct {
	Href string `json:"href"`
}

type objectError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// batchObject is one object of a batch response. Without Authenticated the
// client sends an action's request with the credentials it sent the batch
// request with, which is how every request here is authorized.
type batchObject struct {
	pointer
	Actions map[string]action `json:"actions,omitempty"`
	Error   *objectError      `json:"error,omitempty"`
}

type batchResponse struct {
	Transfer string        `json:"transfer"`
	Objects  []batchObject `json:"objects"`
	HashAlgo string        `json:"hash_algo"`
}

// endpoint is the absolute URL of the project's endpoint for request r.
func (h *Handler) endpoint(r *http.Request, project string) string {
	segs := strings.Split(project, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo) + "/" + strings.Join(segs, "/")
}

// stored returns the object oid of project, or found false. A file at the
// object's path with other content is not the object.
func (h *Handler) stored(ctx context.Context, project, oid string) (f meta.HostedFile, found bool, err error) {
	f, err = h.deps.Hosted.GetHostedFile(ctx, h.repo, StoredPath(project, oid))
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return f, false, nil
	case err != nil:
		return f, false, fmt.Errorf("gitlfs: object %s of %s/%s: %w", oid, h.repo, project, err)
	case f.Digest.Hex() != oid:
		// Not stored by an upload, which checks: an import or a restore
		// placed other content here. It is not the object.
		h.log.ErrorContext(ctx, "gitlfs: a stored file is not the object its path names", "repo", h.repo, "path", f.Path, "digest", f.Digest.String())
		return f, false, nil
	}
	return f, true, nil
}

// batch answers which of the objects the client is to send or may fetch,
// and where. A download needs read on the project, an upload write.
func (h *Handler) batch(w http.ResponseWriter, r *http.Request, rf ref) {
	ctx := r.Context()
	c := coords(rf.project, "")
	// Read first: a body is read only for who may at least read here.
	if err := h.hosted.Authorize(r, auth.ActionRead, rf.project); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	var req batchRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	switch {
	case req.Operation != "download" && req.Operation != "upload":
		writeError(w, http.StatusUnprocessableEntity, `the operation is "download" or "upload"`)
		return
	case req.HashAlgo != "" && req.HashAlgo != "sha256":
		writeError(w, http.StatusConflict, "the hash algorithm "+strconv.Quote(req.HashAlgo)+" is not supported: sha256 is")
		return
	case len(req.Transfers) > 0 && !slices.Contains(req.Transfers, "basic"):
		writeError(w, http.StatusUnprocessableEntity, "only the basic transfer adapter is supported")
		return
	case len(req.Objects) > MaxBatchObjects:
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("a batch names at most %d objects", MaxBatchObjects))
		return
	}
	upload := req.Operation == "upload"
	if upload {
		if err := h.hosted.Authorize(r, auth.ActionWrite, rf.project); err != nil {
			h.hosted.FailUpload(w, r, c, err)
			return
		}
		if err := h.hosted.CheckWrite(); err != nil {
			h.hosted.FailUpload(w, r, c, err)
			return
		}
	}
	base := h.endpoint(r, rf.project) + "/objects/"
	resp := batchResponse{Transfer: "basic", HashAlgo: "sha256", Objects: make([]batchObject, 0, len(req.Objects))}
	var incoming int64
	for _, p := range req.Objects {
		o := batchObject{pointer: p}
		refuse := func(code int, msg string) { o.Error = &objectError{Code: code, Message: msg} }
		if !ValidOID(p.OID) || p.Size < 0 {
			refuse(http.StatusUnprocessableEntity, "an object has a SHA-256 of 64 lower-case hex digits and a size of 0 or more")
			resp.Objects = append(resp.Objects, o)
			continue
		}
		f, found, err := h.stored(ctx, rf.project, p.OID)
		switch {
		case err != nil:
			h.hosted.Fail(w, r, c, err)
			return
		case found && f.Size != p.Size:
			refuse(http.StatusUnprocessableEntity, fmt.Sprintf("the object is %d bytes, not %d", f.Size, p.Size))
		case found && upload:
			// Stored already: nothing to send.
		case found:
			o.Actions = map[string]action{"download": {Href: base + p.OID}}
		case !upload:
			refuse(http.StatusNotFound, "the object is not in this project")
		case h.hosted.MaxUploadBytes() > 0 && p.Size > h.hosted.MaxUploadBytes():
			refuse(http.StatusRequestEntityTooLarge, fmt.Sprintf("the object is larger than the %d bytes this repository accepts (hosted.max_upload_bytes)", h.hosted.MaxUploadBytes()))
		default:
			incoming += p.Size
			if incoming < 0 {
				writeError(w, http.StatusUnprocessableEntity, "the sizes of the objects overflow")
				return
			}
			o.Actions = map[string]action{"upload": {Href: base + p.OID}, "verify": {Href: base + p.OID + "/verify"}}
		}
		resp.Objects = append(resp.Objects, o)
	}
	if incoming > 0 {
		// Refused before the client sends anything; the upload of each
		// object is checked again.
		if err := h.hosted.CheckQuotaIn(ctx, meta.HostedNamespace(rf.project), incoming); err != nil {
			h.insufficient(w, r, c, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// insufficient fails an upload over a quota with 507, the status the API
// has for it, and as FailUpload does otherwise.
func (h *Handler) insufficient(w http.ResponseWriter, r *http.Request, c coord.Coordinates, err error) {
	var qe *meta.QuotaError
	var he *hosted.Error
	if errors.As(err, &qe) && errors.As(err, &he) {
		err = &hosted.Error{Status: http.StatusInsufficientStorage, Result: he.Result, Msg: he.Msg}
	}
	h.hosted.FailUpload(w, r, c, err)
}

// download serves an object of the project.
func (h *Handler) download(w http.ResponseWriter, r *http.Request, rf ref) {
	c := coords(rf.project, rf.oid)
	hdr := w.Header()
	hdr.Set("Accept-Ranges", "bytes")
	hdr.Set("Cache-Control", "no-cache")
	format.Sandbox(hdr)
	if err := h.hosted.Authorize(r, auth.ActionRead, rf.project); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	f, found, err := h.stored(r.Context(), rf.project, rf.oid)
	switch {
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	case !found:
		writeError(w, http.StatusNotFound, "the object is not in this project")
		return
	}
	if v := r.Header.Get("Range"); v != "" && r.Method == http.MethodGet {
		if h.downloadRange(w, r, f, c, v) {
			return
		}
	}
	h.hosted.ServeFile(w, r, StoredPath(rf.project, rf.oid), "application/octet-stream", c)
}

// downloadRange answers the byte range v of the object f, for a download the
// client resumes, and reports whether it answered: not for a range it
// does not honour, which gets the whole object.
func (h *Handler) downloadRange(w http.ResponseWriter, r *http.Request, f meta.HostedFile, c coord.Coordinates, v string) bool {
	ctx := r.Context()
	if !format.IfRange(r.Header.Get("If-Range"), `"`+f.Digest.Hex()+`"`, time.Time{}) {
		return false
	}
	br, ok, satisfiable := format.ParseByteRange(v, f.Size)
	if !ok {
		return false
	}
	if !satisfiable {
		w.Header().Set("Content-Range", format.UnsatisfiedContentRange(f.Size))
		writeError(w, http.StatusRequestedRangeNotSatisfiable, "range "+strconv.Quote(v)+" is outside the object")
		return true
	}
	body, err := format.StoreRange(ctx, h.deps.Blobs, f.Digest, br)
	if err != nil {
		if body, err = format.WholeRange(ctx, h.deps.Blobs, f.Digest, br); err != nil {
			h.hosted.Fail(w, r, c, fmt.Errorf("gitlfs: reading the content of %s: %w", f.Path, err))
			return true
		}
	}
	defer body.Close()
	hdr := w.Header()
	hdr.Set("ETag", `"`+f.Digest.Hex()+`"`)
	hdr.Set("Content-Type", "application/octet-stream")
	hdr.Set("Content-Range", br.ContentRange())
	hdr.Set("Content-Length", strconv.FormatInt(br.Len(), 10))
	w.WriteHeader(http.StatusPartialContent)
	n, err := format.CopyHoldingLast(w, body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "gitlfs: object stream failed", "repo", h.repo, "path", f.Path, "err", err)
		panic(http.ErrAbortHandler)
	}
	if br.Last() {
		h.deps.Downloaded(h.repo, c, f.Path)
	} else {
		h.deps.Touch(h.repo, c)
	}
	return true
}

// upload stores the request's body as an object of the project. The body
// must hash to the OID: one that does not is stored nowhere.
func (h *Handler) upload(w http.ResponseWriter, r *http.Request, rf ref) {
	ctx := r.Context()
	c := coords(rf.project, rf.oid)
	fail := func(err error) { h.hosted.FailUpload(w, r, c, err) }
	if err := h.hosted.Authorize(r, auth.ActionWrite, rf.project); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	digest, err := blob.ParseHex(rf.oid)
	if err != nil {
		fail(hosted.Invalid("the OID is not a SHA-256"))
		return
	}
	if err := h.hosted.CheckSize(r); err != nil {
		fail(err)
		return
	}
	// An object is its content: one that is here already stays as it is,
	// whatever the deployment policy.
	if _, found, err := h.stored(ctx, rf.project, rf.oid); err != nil {
		fail(err)
		return
	} else if found {
		w.WriteHeader(http.StatusOK)
		return
	}
	if err := h.hosted.CheckQuotaIn(ctx, meta.HostedNamespace(rf.project), r.ContentLength); err != nil {
		h.insufficient(w, r, c, err)
		return
	}
	stored, err := h.hosted.Upload(ctx, r.Body, hosted.Expect{SHA256: digest})
	if err != nil {
		fail(err)
		return
	}
	f := stored.File(StoredPath(rf.project, rf.oid), "application/octet-stream")
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{Coordinates: c, ArtifactDigest: f.Digest.String(), ArtifactName: rf.oid})
	if err != nil {
		fail(err)
		return
	}
	_, err = h.hosted.Publish(ctx, r, c, meta.HostedPublish{
		Name:    rf.project,
		Version: &meta.HostedVersion{Version: rf.oid},
		Files:   []meta.HostedFile{f},
	}, check)
	var exists *meta.ExistsError
	switch {
	case errors.As(err, &exists):
		// A concurrent upload of the same object won.
	case errors.As(err, new(*meta.QuotaError)):
		h.insufficient(w, r, c, err)
		return
	case err != nil:
		fail(err)
		return
	}
	h.hosted.Index(ctx, format.Description{Name: rf.project})
	w.WriteHeader(http.StatusOK)
}

// verify answers whether the object the body names is stored: what a
// client asks after an upload.
func (h *Handler) verify(w http.ResponseWriter, r *http.Request, rf ref) {
	c := coords(rf.project, rf.oid)
	if err := h.hosted.Authorize(r, auth.ActionWrite, rf.project); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	var p pointer
	if err := readJSON(w, r, &p); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if p.OID != rf.oid {
		writeError(w, http.StatusUnprocessableEntity, "the object in the request is not the one of its URL")
		return
	}
	f, found, err := h.stored(r.Context(), rf.project, rf.oid)
	switch {
	case err != nil:
		h.hosted.Fail(w, r, c, err)
	case !found:
		writeError(w, http.StatusNotFound, "the object is not in this project")
	case f.Size != p.Size:
		writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("the object is %d bytes, not %d", f.Size, p.Size))
	default:
		writeJSON(w, http.StatusOK, struct{}{})
	}
}
