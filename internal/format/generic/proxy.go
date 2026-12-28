package generic

// A generic proxy repository (ADR 0066) serves the files of a web server:
// /repository/<name>/<path> is upstream.url/<path>. There is no protocol
// and no metadata, so nothing says whether a file can change. A cached
// file is therefore treated as a metadata document is: used for
// upstream.metadata_ttl, then revalidated with its ETag or Last-Modified,
// and served stale for upstream.max_stale while upstream is down. Paths
// generic.immutable matches and paths generic.checksums pins never change
// and are served from the cache for good.
//
//   - GET or HEAD <path> serves the file with upstream's Content-Type and
//     Last-Modified, the SHA-256 as ETag and X-Checksum-Sha256, and one
//     byte range. A HEAD fetches the file as a GET does.
//   - A directory is 404: upstream's own index is not a listing stowhouse
//     could vouch for, and the cache's would look complete. So is a
//     recursive listing, and ?archive=zip|tar is 400 for the same reason.
//   - A query string is 400: it would have to be sent upstream and be part
//     of the cache key, or answer with a file the client did not ask for.
//
// Policy: validation refuses rules on a generic proxy, whose files have no
// version to judge. upstream.include and upstream.exclude apply to paths.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

const (
	// cachedVersion is the version of every cached file in the artifact
	// index and the access records, which require one: a file has none.
	cachedVersion = "-"
	// immutableCaching is the Cache-Control of a file that never changes.
	// It is not "public": responses to authenticated requests stay out of
	// shared caches.
	immutableCaching = "max-age=31536000, immutable"
)

var _ format.CachedPackager = Format{}

// CachedPackage implements format.CachedPackager: a cached file's document
// key is its path, and its path is its package name.
func (Format) CachedPackage(repo config.Repository, key string) (names []string, fixed bool) {
	return []string{key}, immutable(repo.Generic, key)
}

// immutable reports whether g says the file at path never changes.
func immutable(g *config.GenericSettings, path string) bool {
	if g == nil {
		return false
	}
	return g.Checksums[path] != "" ||
		slices.ContainsFunc(g.Immutable, func(p string) bool { return config.MatchPathPattern(p, path) })
}

// ProxyHandler serves one generic proxy repository. It is safe for
// concurrent use.
type ProxyHandler struct {
	repo     string
	mount    string
	deps     format.Deps
	log      *slog.Logger
	patterns format.UpstreamFilter
	settings *config.GenericSettings
	// pins are generic.checksums.
	pins map[string]blob.Digest
}

// NewProxy returns the handler for repo, a generic proxy repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewProxy(repo config.Repository, deps format.Deps) (*ProxyHandler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatGeneric {
		return nil, formatError(repo)
	}
	h := &ProxyHandler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, log: deps.Logger,
		patterns: format.NewUpstreamFilter(repo), settings: repo.Generic, pins: map[string]blob.Digest{}}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	if repo.Generic != nil {
		for path, sum := range repo.Generic.Checksums {
			d, err := blob.ParseHex(sum)
			if err != nil {
				return nil, fmt.Errorf("generic: repository %s: checksum of %s: %w", repo.Name, path, err)
			}
			h.pins[path] = d
		}
	}
	return h, nil
}

// ServeHTTP implements http.Handler.
func (h *ProxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), h.mount)
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed: this is a read-only proxy repository")
		return
	}
	p, err := ParsePath(rest)
	switch {
	case err != nil:
		format.WriteTextError(w, http.StatusBadRequest, err.Error())
		return
	case p.Dir:
		switch fq, err := parseFolderQuery(r, p); {
		case err != nil:
			format.WriteTextError(w, http.StatusBadRequest, err.Error())
			return
		case fq.archive != "":
			format.WriteTextError(w, http.StatusBadRequest, "a generic proxy repository serves no archives: it knows the files it has cached, not the files its upstream has")
			return
		}
		format.WriteTextError(w, http.StatusNotFound, "not found: a generic proxy repository serves files and lists no directories")
		return
	case r.URL.RawQuery != "" || r.URL.ForceQuery:
		format.WriteTextError(w, http.StatusBadRequest, "a generic proxy repository takes no query string: a file is named by its path alone")
		return
	}
	if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, coords(p.Name)); refused {
		format.WriteTextError(w, http.StatusForbidden, msg)
		return
	}
	h.serve(w, r, p.Name)
}

// upstreamPath is the file at name relative to upstream.url. It is built
// from the decoded path, so every spelling of a path asks upstream for the
// same URL. '+' is written "%2B": some object stores read a bare one as a
// space.
func upstreamPath(name string) string {
	return "/" + strings.ReplaceAll(escapePath(name), "+", "%2B")
}

// serve answers the file at name.
func (h *ProxyHandler) serve(w http.ResponseWriter, r *http.Request, name string) {
	ctx := r.Context()
	cached := coords(name)
	cached.Version = cachedVersion
	fixed := immutable(h.settings, name)
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key: name,
		URL: upstreamPath(name),
		// Without it the transport would ask for gzip and store the
		// decompressed bytes, which are not the file for a server that
		// labels a .tar.gz with Content-Encoding.
		Header:    http.Header{"Accept-Encoding": {"identity"}},
		Immutable: fixed,
		File:      &meta.ArtifactKey{Coordinates: cached, Filename: name[strings.LastIndexByte(name, '/')+1:]},
		Expect:    h.pins[name],
	})
	if err != nil {
		h.failed(w, r, name, err)
		return
	}
	defer doc.Body.Close()
	if doc.Stale {
		h.log.InfoContext(ctx, "generic: serving a stale file", "repo", h.repo, "path", name, "err", doc.UpstreamErr)
	}
	hdr := w.Header()
	etag := `"` + doc.Digest.Hex() + `"`
	hdr.Set("ETag", etag)
	hdr.Set("X-Checksum-Sha256", doc.Digest.Hex())
	if t, err := http.ParseTime(doc.LastModified); err == nil {
		hdr.Set("Last-Modified", t.UTC().Format(http.TimeFormat))
	}
	hdr.Set("Accept-Ranges", "bytes")
	hdr.Set("Cache-Control", "no-cache")
	if fixed {
		hdr.Set("Cache-Control", immutableCaching)
	}
	if match := r.Header.Values("If-Match"); len(match) > 0 && !format.IfMatch(strings.Join(match, ","), etag) {
		format.WriteTextError(w, http.StatusPreconditionFailed, "precondition failed: "+name+" is not the content If-Match names")
		return
	}
	if format.ETagMatches(r.Header.Get("If-None-Match"), etag) {
		// A client revalidating its copy still uses the file.
		h.deps.Touch(h.repo, cached)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	var src io.Reader = doc.Body
	status, length, last := http.StatusOK, doc.Size, true
	// An If-Range date is not honoured: nothing says the file did not
	// change twice within its second.
	if v := r.Header.Get("Range"); v != "" && r.Method == http.MethodGet && format.IfRange(r.Header.Get("If-Range"), etag, time.Time{}) {
		br, ok, satisfiable := format.ParseByteRange(v, doc.Size)
		switch {
		case ok && !satisfiable:
			hdr.Set("Content-Range", format.UnsatisfiedContentRange(doc.Size))
			format.WriteTextError(w, http.StatusRequestedRangeNotSatisfiable, "range "+strconv.Quote(v)+" is outside "+name)
			return
		case ok:
			body, err := format.RangeOfOpen(ctx, h.deps.Blobs, doc.Digest, br, doc.Body, func(err error) {
				h.log.WarnContext(ctx, "generic: ranged read failed, reading the whole file", "repo", h.repo, "path", name, "err", err)
			})
			if err != nil {
				h.failed(w, r, name, err)
				return
			}
			defer body.Close()
			hdr.Set("Content-Range", br.ContentRange())
			src, status, length, last = body, http.StatusPartialContent, br.Len(), br.Last()
		}
	}
	fileHeaders(hdr, meta.HostedFile{ContentType: servedType(doc.ContentType), Size: length})
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	n, err := format.CopyHoldingLast(w, src)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "generic: file stream failed", "repo", h.repo, "path", name, "err", err)
		panic(http.ErrAbortHandler)
	}
	if last {
		h.deps.Downloaded(h.repo, cached, name)
	} else {
		h.deps.Touch(h.repo, cached)
	}
	err = h.deps.Audit.Serve(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), audit.Serve{
		Coordinates: coords(name), Size: n, Digest: doc.Digest.String(), Cache: string(doc.Result),
	})
	if err != nil {
		h.log.ErrorContext(ctx, "generic: audit serve", "repo", h.repo, "path", name, "err", err)
	}
}

// servedType is upstream's Content-Type, or the default when it is no
// media type.
func servedType(upstream string) string {
	mt, params, err := mime.ParseMediaType(upstream)
	if err != nil {
		return DefaultContentType
	}
	if ct := mime.FormatMediaType(mt, params); ct != "" && len(ct) <= maxContentTypeLen {
		return ct
	}
	return DefaultContentType
}

// failed answers a file that could not be fetched or read. Content that is
// not what generic.checksums pins is audited as a refusal by
// config.RuleGenericChecksum and counted.
func (h *ProxyHandler) failed(w http.ResponseWriter, r *http.Request, name string, err error) {
	ctx := r.Context()
	if ctx.Err() != nil {
		return
	}
	status, msg := format.UpstreamStatus(err)
	switch {
	case errors.Is(err, upstream.ErrIntegrity):
		h.log.ErrorContext(ctx, "generic: file does not match its pinned checksum", "repo", h.repo, "path", name, "err", err)
		if h.deps.Metrics != nil {
			h.deps.Metrics.IntegrityFailure(h.repo)
		}
		h.auditMismatch(ctx, r, coords(name), err)
		msg = "upstream's content does not match the checksum pinned in generic.checksums; refusing to serve it"
	case status == http.StatusNotFound:
	case status == http.StatusInternalServerError:
		h.log.ErrorContext(ctx, "generic: serving a file", "repo", h.repo, "path", name, "err", err)
		format.WriteTextError(w, status, msg)
		return
	default:
		h.log.WarnContext(ctx, "generic: upstream request failed", "repo", h.repo, "path", name, "err", err)
	}
	format.SetRetryAfter(w, err)
	format.WriteTextError(w, status, msg+": "+name)
}

func (h *ProxyHandler) auditMismatch(ctx context.Context, r *http.Request, c coord.Coordinates, mismatch error) {
	res := policy.Result{Coordinates: c, Verdict: policy.Deny, Rule: config.RuleGenericChecksum,
		Reason: fmt.Sprintf("%s does not match generic.checksums: %v", c.Name, mismatch)}
	if err := h.deps.Audit.Decision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), res); err != nil {
		h.log.ErrorContext(ctx, "generic: audit decision", "repo", h.repo, "path", c.Name, "err", err)
	}
}
