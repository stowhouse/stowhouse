// Package generic serves generic repositories: plain files at paths, as
// Nexus "raw" and Artifactory "generic" repositories do (release archives,
// installers, build outputs). A hosted one stores files at paths a client
// chooses, a proxy (proxy.go, ADR 0066) serves the files of a web server,
// and a group (group.go) serves its members' files.
//
// A hosted repository, under /repository/<name>/:
//
//   - PUT <path> stores the request body at path: 201 when it is new, 200
//     when it replaced a file (hosted.deployment: allow_redeploy only),
//     409 when the file exists and the repository does not redeploy, 405 in
//     a read_only repository, 413 over hosted.max_upload_bytes, 400 when
//     an X-Checksum-Sha256 (or -Sha1, -Sha512) request header does not
//     match the body. The Content-Type of the request (default
//     application/octet-stream) is stored and served back.
//   - GET or HEAD <path> serves the file with its Content-Type, an ETag of
//     its SHA-256 (hex) and X-Checksum-Sha256, -Sha1 and, when known,
//     -Sha512 headers.
//   - DELETE <path> removes the file: 204, or 404.
//   - GET <dir>/ (and GET of the mount itself, the root) lists the
//     directory as JSON: its files (name, path, size, sha256, created,
//     content type) and subdirectories (name, path, dir: true).
//   - GET <dir>/?archive=zip|tar, GET <dir>/?recursive=1 and
//     DELETE <dir>/?recursive=1 act on a whole folder (folder.go).
//
// Writes need a token with the write scope, deletes the delete scope
// (auth.Authorize); with path patterns, a token may write, delete and read
// only the files its patterns match, and a listing shows only what the
// token may read (a subdirectory appears when it holds a file the token may
// read).
//
// Policy: a generic file has no version, which every policy rule judges
// (policy.CheckCoordinates refuses coordinates without one), and validation
// refuses an osv-malicious rule on a generic repository. Rules a generic
// repository names (min-age, say) are accepted, so a group's members can
// share a rule list, but judge no download: generic files are served
// without a policy evaluation, and the server logs a warning at startup.
// A PUT is judged at the publish stage (hosted.Repo.CheckPublish, without
// a version), which the built-in rules do not judge; a rule type that
// does (a provenance rule, M4) can refuse the file before it is recorded.
// A promotion into the repository (package promote, ADR 0119) is judged at
// the promote stage as well, where min-age counts from the upload.
//
// Files are served with Content-Security-Policy "sandbox" and
// X-Content-Type-Options "nosniff", so that a stored HTML or SVG file never
// runs script in the origin of the admin UI.
package generic

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// DefaultContentType is stored for a PUT without a Content-Type.
const DefaultContentType = "application/octet-stream"

// maxContentTypeLen bounds a stored Content-Type.
const maxContentTypeLen = 255

// Listing bounds: the files read per store query, and the most files one
// listing reads before it stops and reports itself truncated. Variables
// so that tests can shrink them.
var (
	listPage    = 1000
	maxListScan = 100_000
)

// Format is the generic format. Its zero value is ready to use.
type Format struct{}

var _ format.HostedFormat = Format{}

// Name implements format.Format.
func (Format) Name() string { return config.FormatGeneric }

// NewHandler implements format.Format.
func (Format) NewHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewProxy(repo, deps)
}

// NewHostedHandler implements format.HostedFormat.
func (Format) NewHostedHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return New(repo, deps)
}

// Handler serves one generic hosted repository. It is safe for concurrent
// use.
type Handler struct {
	repo   string
	mount  string
	deps   format.Deps
	hosted *hosted.Repo
	log    *slog.Logger
}

// New returns the handler for repo, a generic hosted repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if repo.Format != config.FormatGeneric {
		return nil, fmt.Errorf("generic: repository %s has format %s, not %s", repo.Name, repo.Format, config.FormatGeneric)
	}
	hr, err := hosted.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	h := &Handler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, hosted: hr, log: deps.Logger}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), h.mount)
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	p, err := ParsePath(rest)
	if err != nil {
		format.WriteTextError(w, http.StatusBadRequest, err.Error())
		return
	}
	fq, err := parseFolderQuery(r, p)
	if err != nil {
		format.WriteTextError(w, http.StatusBadRequest, err.Error())
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		switch {
		case fq.archive != "":
			h.archive(w, r, p, fq.archive)
		case fq.recursive:
			h.listRecursive(w, r, p, fq)
		case p.Dir:
			h.list(w, r, p)
		default:
			h.get(w, r, p)
		}
	case http.MethodPut, http.MethodDelete:
		switch {
		case p.Dir && r.Method == http.MethodPut:
			format.WriteTextError(w, http.StatusBadRequest, "a directory cannot be written; name a file")
			return
		case fq.recursive:
			h.deleteFolder(w, r, p)
			return
		case p.Dir:
			format.WriteTextError(w, http.StatusBadRequest, "a directory is not deleted without recursive=1; name a file, or ask for the whole folder")
			return
		}
		if r.Method == http.MethodPut {
			h.put(w, r, p)
		} else {
			h.delete(w, r, p)
		}
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// coords are the audit coordinates of the file at path.
func coords(path string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: config.FormatGeneric, Name: path}
}

// put stores the request body at p.
func (h *Handler) put(w http.ResponseWriter, r *http.Request, p Path) {
	ctx := r.Context()
	c := coords(p.Name)
	fail := func(err error) { h.hosted.FailUpload(w, r, c, err) }
	if err := h.hosted.Authorize(r, auth.ActionWrite, p.Name); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	want, err := expectFrom(r.Header)
	if err != nil {
		fail(err)
		return
	}
	ct, err := contentType(r.Header.Get("Content-Type"))
	if err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckSize(r); err != nil {
		fail(err)
		return
	}
	// The body is the file: its length (-1: unknown) is what the publish
	// adds. A redeploy may replace a file and free its bytes, so only its
	// transaction can tell.
	if !h.hosted.Redeploy() {
		if err := h.hosted.CheckQuotaIn(ctx, meta.HostedNamespace(p.Name), r.ContentLength); err != nil {
			fail(err)
			return
		}
	}
	if err := h.hosted.CheckAbsent(ctx, p.Name); err != nil {
		fail(err)
		return
	}
	stored, err := h.hosted.Upload(ctx, r.Body, want)
	if err != nil {
		fail(err)
		return
	}
	f := stored.File(p.Name, ct)
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{Coordinates: c, ArtifactDigest: f.Digest.String()})
	if err != nil {
		fail(err)
		return
	}
	replaced, err := h.hosted.Publish(ctx, r, c, meta.HostedPublish{Name: p.Name, Claim: true, Files: []meta.HostedFile{f}}, check)
	if err != nil {
		fail(err)
		return
	}
	h.hosted.Index(ctx, format.Description{Name: p.Name})
	hdr := w.Header()
	checksumHeaders(hdr, f)
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		hdr.Set("Location", h.mount+escapePath(p.Name))
	}
	writeJSON(w, status, fileEntry(f, ""))
}

// get serves the file at p.
func (h *Handler) get(w http.ResponseWriter, r *http.Request, p Path) {
	ctx := r.Context()
	c := coords(p.Name)
	if err := h.hosted.Authorize(r, auth.ActionRead, p.Name); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	f, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, p.Name)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		// Tells a group whether the path was published here once.
		h.hosted.PackageNotFound(w, r, c, p.Name)
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	hdr := w.Header()
	checksumHeaders(hdr, f)
	hdr.Set("Last-Modified", f.CreatedAt.UTC().Format(http.TimeFormat))
	if noneMatch(r.Header.Get("If-None-Match"), hdr.Get("ETag")) {
		// A client revalidating its copy still uses the file.
		h.deps.Touch(h.repo, coords(f.Path))
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		// HEAD sends no bytes; the blob must still be there.
		if _, err := h.deps.Blobs.Stat(ctx, f.Digest); err != nil {
			h.blobFailed(w, r, c, err)
			return
		}
		fileHeaders(hdr, f)
		w.WriteHeader(http.StatusOK)
		return
	}
	body, _, err := h.deps.Blobs.Get(ctx, f.Digest)
	if err != nil {
		h.blobFailed(w, r, c, err)
		return
	}
	defer body.Close()
	fileHeaders(hdr, f)
	w.WriteHeader(http.StatusOK)
	n, err := format.CopyHoldingLast(w, body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "generic: file stream failed", "repo", h.repo, "path", p.Name, "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, coords(f.Path), f.Path)
	err = h.deps.Audit.Serve(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), audit.Serve{
		Coordinates: c, Size: n, Digest: f.Digest.String(), Cache: "hosted",
	})
	if err != nil {
		h.log.ErrorContext(ctx, "generic: audit serve", "repo", h.repo, "path", p.Name, "err", err)
	}
}

// blobFailed answers a file whose metadata exists but whose blob could not
// be read.
func (h *Handler) blobFailed(w http.ResponseWriter, r *http.Request, c coord.Coordinates, err error) {
	h.hosted.Fail(w, r, c, fmt.Errorf("generic: reading the content of %s: %w", c.Name, err))
}

// delete removes the file at p.
func (h *Handler) delete(w http.ResponseWriter, r *http.Request, p Path) {
	ctx := r.Context()
	c := coords(p.Name)
	if err := h.hosted.Authorize(r, auth.ActionDelete, p.Name); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	f, err := h.deps.Hosted.DeleteHostedFile(ctx, h.repo, p.Name)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+p.Name)
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	h.hosted.Deleted(ctx, r, c, []meta.HostedFile{f})
	w.WriteHeader(http.StatusNoContent)
}

// entry is one line of a directory listing.
type entry struct {
	Name        string     `json:"name"`
	Path        string     `json:"path"`
	Dir         bool       `json:"dir,omitempty"`
	Size        *int64     `json:"size,omitempty"`
	SHA256      string     `json:"sha256,omitempty"`
	ContentType string     `json:"content_type,omitempty"`
	Created     *time.Time `json:"created,omitempty"`
}

func fileEntry(f meta.HostedFile, name string) entry {
	if name == "" {
		name = f.Path[strings.LastIndexByte(f.Path, '/')+1:]
	}
	size := f.Size
	e := entry{Name: name, Path: f.Path, Size: &size, SHA256: f.Digest.Hex(), ContentType: f.ContentType}
	if !f.CreatedAt.IsZero() {
		// A PUT's answer is built before the store sets it.
		created := f.CreatedAt.UTC()
		e.Created = &created
	}
	return e
}

// listing is a directory listing's JSON body.
type listing struct {
	Path    string  `json:"path"`
	Entries []entry `json:"entries"`
	// Truncated is set when the directory held more than one listing
	// reads; the entries are then the first ones in path order.
	Truncated bool `json:"truncated,omitempty"`
	// NextAfter is the after of a recursive listing's next page.
	NextAfter string `json:"next_after,omitempty"`
}

// skipSuffix sorts after every valid path suffix of at most MaxPathLen
// bytes: U+10FFFF is the greatest UTF-8 sequence, repeated past the
// longest path. Listing from dir+skipSuffix skips the rest of dir.
var skipSuffix = strings.Repeat("\U0010FFFF", MaxPathLen/4+1)

// list answers a directory listing of p: the files directly in it and its
// subdirectories, each shown only when the principal may read it (a
// subdirectory: a file in it). A directory other than the root with
// nothing to show is 404.
func (h *Handler) list(w http.ResponseWriter, r *http.Request, p Path) {
	ctx := r.Context()
	var c coord.Coordinates
	if p.Name != "" {
		c = coords(p.Name)
	}
	if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	prefix := p.String()
	out := listing{Path: prefix, Entries: []entry{}}
	after, scanned := "", 0
	for {
		files, err := h.deps.Hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: h.repo, Prefix: prefix, After: after, Limit: listPage})
		if err != nil {
			h.hosted.Fail(w, r, c, err)
			return
		}
		skipped := false
		for _, f := range files {
			scanned++
			after = f.Path
			rel := strings.TrimPrefix(f.Path, prefix)
			if !h.hosted.CanRead(r, f.Path) {
				continue
			}
			if dir, _, sub := strings.Cut(rel, "/"); sub {
				out.Entries = append(out.Entries, entry{Name: dir + "/", Path: prefix + dir + "/", Dir: true})
				// The rest of this subdirectory adds nothing.
				after, skipped = prefix+dir+"/"+skipSuffix, true
				break
			}
			out.Entries = append(out.Entries, fileEntry(f, rel))
		}
		if !skipped && len(files) < listPage {
			break
		}
		if scanned >= maxListScan {
			out.Truncated = true
			break
		}
	}
	if len(out.Entries) == 0 && p.Name != "" {
		format.WriteTextError(w, http.StatusNotFound, "not found: "+prefix)
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	writeJSON(w, http.StatusOK, out)
}

// expectFrom reads the digests a PUT declares in X-Checksum-Sha256,
// X-Checksum-Sha1 and X-Checksum-Sha512 (hex, either case).
func expectFrom(hdr http.Header) (hosted.Expect, error) {
	var want hosted.Expect
	if v := hdr.Get("X-Checksum-Sha256"); v != "" {
		d, err := blob.ParseHex(strings.ToLower(v))
		if err != nil {
			return want, hosted.Invalid("X-Checksum-Sha256 is not 64 hex digits")
		}
		want.SHA256 = d
	}
	for _, x := range []struct {
		header string
		size   int
		dst    *[]byte
	}{{"X-Checksum-Sha1", 20, &want.SHA1}, {"X-Checksum-Sha512", 64, &want.SHA512}} {
		v := hdr.Get(x.header)
		if v == "" {
			continue
		}
		b, err := hex.DecodeString(v)
		if err != nil || len(b) != x.size {
			return want, hosted.Invalid("%s is not %d hex digits", x.header, 2*x.size)
		}
		*x.dst = b
	}
	return want, nil
}

// contentType returns the Content-Type to store for a PUT's header value v:
// DefaultContentType when it is empty, else v as a well-formed media type.
func contentType(v string) (string, error) {
	if v == "" {
		return DefaultContentType, nil
	}
	mt, params, err := mime.ParseMediaType(v)
	if err != nil {
		return "", hosted.Invalid("Content-Type %q is not a media type", v)
	}
	ct := mime.FormatMediaType(mt, params)
	if ct == "" || len(ct) > maxContentTypeLen {
		return "", hosted.Invalid("Content-Type is not a media type of at most %d bytes", maxContentTypeLen)
	}
	return ct, nil
}

// checksumHeaders sets a file's ETag and checksum headers.
func checksumHeaders(hdr http.Header, f meta.HostedFile) {
	hdr.Set("ETag", `"`+f.Digest.Hex()+`"`)
	hdr.Set("X-Checksum-Sha256", f.Digest.Hex())
	hdr.Set("X-Checksum-Sha1", hex.EncodeToString(f.SHA1))
	if f.SHA512 != nil {
		hdr.Set("X-Checksum-Sha512", hex.EncodeToString(f.SHA512))
	}
}

// fileHeaders sets the headers of a file's content.
func fileHeaders(hdr http.Header, f meta.HostedFile) {
	ct := f.ContentType
	if ct == "" {
		ct = DefaultContentType
	}
	hdr.Set("Content-Type", ct)
	hdr.Set("Content-Length", strconv.FormatInt(f.Size, 10))
	format.Sandbox(hdr)
}

// noneMatch reports whether an If-None-Match header value matches etag.
func noneMatch(header, etag string) bool {
	for v := range strings.SplitSeq(header, ",") {
		v = strings.TrimPrefix(strings.TrimSpace(v), "W/")
		if v == "*" || v == etag {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// escapePath escapes a file path for a URL, segment by segment.
func escapePath(name string) string {
	segs := strings.Split(name, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}
