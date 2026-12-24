package apt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/decompress"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// errNotListed is wrapped by errors for a pool file no verified Packages
// or Sources index lists.
var errNotListed = errors.New("apt: not listed in any verified index")

// indexName is the index file that lists the route's kind of file.
func (rt route) indexName() string {
	if rt.kind == routeSource {
		return sourcesName
	}
	return packagesName
}

// refusePackage answers 403 for a file of a package that upstream.include
// or upstream.exclude keeps out, and reports whether it did.
func (h *Handler) refusePackage(w http.ResponseWriter, r *http.Request, o owner) bool {
	c := coord.Coordinates{Ecosystem: ecosystem, Name: o.pkg, Version: o.version}
	msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, c)
	if refused {
		format.WriteTextError(w, http.StatusForbidden, msg)
	}
	return refused
}

// servePool answers a binary package (routeDeb) or a file of a source
// package (routeSource): below pool/, or in a flat repository at its path
// below the archive root. Its entry must be in a verified Packages
// (Sources) index of a configured distribution or flat directory, which
// supplies the package, version, digest and size; nothing in the request
// but the path is believed. Policy judges the version, then the file
// comes from the cache or upstream, verified against the digest before it
// is indexed. Every request that reaches policy gets exactly one audit
// event: Decision for a refusal (by a rule, or by IntegrityRule for bytes
// that do not match), Serve for a completed download (a HEAD request gets
// none).
//
// A file of a source package that several versions list with one content
// (an upstream tarball) is served when policy allows any of them, judged
// in index order: its bytes are those of an allowed version. It is
// refused, with the first verdict, when policy refuses them all.
//
// Last-Modified is the file's path date (Handler.modified). If-Match and,
// without it, If-Unmodified-Since are judged first (412). A GET may carry
// one Range (bytes=N- or bytes=N-M), which apt sends to resume a partial
// download, with an If-Range naming the ETag or the Last-Modified date of
// the response the partial bytes came from. Policy, the lookup and the
// audit event (whose size is the bytes sent) are those of a whole
// download; the bytes of the range are read from the store as a range
// (format.RangeOfOpen). Any other Range, or an If-Range that does not
// match, gets the whole file.
func (h *Handler) servePool(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	// The conventional file name, <package>_<version>..., names the package
	// before any index is asked for; the index entry below names it for
	// certain.
	if name, _, ok := strings.Cut(path.Base(rt.file), "_"); ok && name != "" && h.refusePackage(w, r, owner{pkg: name}) {
		return
	}
	e, err := h.find(ctx, rt)
	if err != nil {
		if errors.Is(err, errNotListed) {
			format.WriteTextError(w, http.StatusNotFound, "not found: "+rt.file+" is not listed in a verified "+rt.indexName()+" index of "+h.suiteNames())
			return
		}
		h.failed(ctx, w, rt.file, err)
		return
	}
	if e.conflict {
		h.failed(ctx, w, rt.file, fmt.Errorf("%w: a %s index lists %s twice with different content", errMalformed, rt.indexName(), rt.file))
		return
	}
	for _, o := range e.owners() {
		if h.refusePackage(w, r, o) {
			return
		}
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	var c coord.Coordinates
	var res policy.Result
	var refusal *policy.Result
	for _, o := range e.owners() {
		c = coord.Coordinates{Ecosystem: ecosystem, Name: o.pkg, Version: o.version}
		res, err = h.deps.Policy.Evaluate(ctx, c, policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
			return policy.VersionInfo{Coordinates: c, ArtifactDigest: e.digest.String(), CountFromFirstSeen: true}, nil
		}))
		if err != nil {
			h.internalError(ctx, w, "policy evaluation failed", err)
			return
		}
		if !res.Refused() {
			refusal = nil
			break
		}
		if refusal == nil {
			first := res
			refusal = &first
		}
	}
	if refusal != nil {
		h.auditDecision(ctx, req, *refusal)
		format.WriteTextError(w, http.StatusForbidden, fmt.Sprintf("%s %s is refused by stowhouse policy rule %s",
			refusal.Coordinates.Name, refusal.Coordinates.Version, refusalText(*refusal)))
		return
	}
	art, err := h.deps.Upstream.Artifact(ctx, upstream.ArtifactRequest{
		Key:      meta.ArtifactKey{Coordinates: c, Filename: debCacheName(rt.file, e)},
		URL:      rt.file,
		Expect:   e.digest,
		MaxBytes: maxBytes(e.size),
	})
	if err != nil {
		h.debFailed(ctx, w, req, c, rt, err)
		return
	}
	defer art.Body.Close()
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	hdr.Set("Content-Type", poolContentType(rt))
	hdr.Set("Content-Length", strconv.FormatInt(art.Size, 10))
	hdr.Set("ETag", `"`+art.Digest.Hex()+`"`)
	mod := h.modified(ctx, rt.file, art)
	if !mod.IsZero() {
		hdr.Set("Last-Modified", mod.Format(http.TimeFormat))
	}
	hdr.Set("Accept-Ranges", "bytes")
	hdr.Set("Cache-Control", immutableCaching)
	hdr.Set("X-Content-Type-Options", "nosniff")
	// Preconditions come before the range (RFC 9110 section 13.2.2): a
	// client holding bytes of another representation is told so, not sent
	// a part of this one. If-Match may come on several header lines, which
	// are one list; If-Unmodified-Since is read only without it.
	if match := r.Header.Values("If-Match"); len(match) > 0 {
		if !format.IfMatch(strings.Join(match, ","), hdr.Get("ETag")) {
			format.WriteTextError(w, http.StatusPreconditionFailed, "precondition failed: "+rt.file+" is not the content If-Match names")
			return
		}
	} else if !format.IfUnmodifiedSince(r.Header.Get("If-Unmodified-Since"), mod) {
		format.WriteTextError(w, http.StatusPreconditionFailed, "precondition failed: "+rt.file+" was modified after the If-Unmodified-Since date, or has no date")
		return
	}
	var src io.Reader = art.Body
	status, last := http.StatusOK, true
	if v := r.Header.Get("Range"); v != "" && r.Method == http.MethodGet && format.IfRange(r.Header.Get("If-Range"), hdr.Get("ETag"), mod) {
		br, ok, satisfiable := format.ParseByteRange(v, art.Size)
		switch {
		case ok && !satisfiable:
			// apt takes a 416 for a partial file that is already the
			// whole .deb as "nothing left to fetch" and verifies what
			// it has.
			hdr.Set("Content-Range", format.UnsatisfiedContentRange(art.Size))
			format.WriteTextError(w, http.StatusRequestedRangeNotSatisfiable, "range "+strconv.Quote(v)+" is outside "+rt.file)
			return
		case ok:
			body, err := format.RangeOfOpen(ctx, h.deps.Blobs, art.Digest, br, art.Body, func(err error) {
				h.log.WarnContext(ctx, "apt: ranged read failed, reading the whole file", "repo", h.repo, "file", rt.file, "err", err)
			})
			if err != nil {
				h.internalError(ctx, w, "range of "+rt.file, err)
				return
			}
			defer body.Close()
			hdr.Set("Content-Range", br.ContentRange())
			hdr.Set("Content-Length", strconv.FormatInt(br.Len(), 10))
			src, status, last = body, http.StatusPartialContent, br.Last()
		}
	}
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	n, err := format.CopyHoldingLast(w, src)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "apt: pool file stream failed", "repo", h.repo, "coords", c.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	if last {
		h.deps.Downloaded(h.repo, c, rt.file)
	} else {
		h.deps.Touch(h.repo, c)
	}
	err = h.deps.Audit.Serve(ctx, req, audit.Serve{
		Coordinates: c,
		Policy:      &res,
		Size:        n,
		Digest:      art.Digest.String(),
		Cache:       string(art.Result),
	})
	if err != nil {
		h.log.ErrorContext(ctx, "apt: audit serve", "repo", h.repo, "coords", c.String(), "err", err)
	}
}

// poolContentType is the Content-Type of a pool file: a binary package, a
// .dsc (signed text) or a tarball.
func poolContentType(rt route) string {
	switch {
	case rt.kind == routeDeb:
		return "application/vnd.debian.binary-package"
	case strings.HasSuffix(rt.file, ".dsc"):
		return "text/plain; charset=utf-8"
	}
	return "application/octet-stream"
}

// modified returns the Last-Modified date of the pool file at the path
// file, cached as art: its path date (meta.PathDates), which no other
// content of the path has. A pool path whose content changed has one
// cache row per content (debCacheName), and RFC 9110 section 8.8.2.2 lets
// a server compare a date as a strong validator only when it knows the
// content did not change twice within that second; the path date is that
// knowledge, kept in the metadata store for every replica.
//
// The date first recorded is the upstream's own Last-Modified when the
// fetch brought a usable one, so a file cached again after a collection
// keeps its date and a resumed download goes on, else the time the file
// was cached. When the store cannot be asked the answer is zero: the
// response then carries no Last-Modified, a date If-Range gets the whole
// file and an If-Unmodified-Since gets 412.
func (h *Handler) modified(ctx context.Context, file string, art *upstream.Artifact) time.Time {
	key := debCacheName(file, debEntry{digest: art.Digest})
	if t, ok := h.pathDates.get(key); ok {
		return t
	}
	candidate := art.UpstreamModified
	if candidate.IsZero() {
		candidate = art.CreatedAt
	}
	if candidate.IsZero() {
		return time.Time{}
	}
	t, err := h.deps.Upstream.PathDate(ctx, file, art.Digest, candidate)
	if err != nil {
		if ctx.Err() == nil {
			h.log.WarnContext(ctx, "apt: cannot date a pool file; sending no Last-Modified", "repo", h.repo, "file", file, "err", err)
		}
		return time.Time{}
	}
	h.pathDates.put(key, t)
	return t
}

// dateCache remembers path dates by debCacheName. A recorded date never
// changes, so an entry is never stale; the cache is cleared when full.
type dateCache struct {
	mu sync.Mutex
	m  map[string]time.Time
}

// maxCachedDates bounds dateCache.
const maxCachedDates = 4096

func (c *dateCache) get(key string) (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.m[key]
	return t, ok
}

func (c *dateCache) put(key string, t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil || len(c.m) >= maxCachedDates {
		c.m = map[string]time.Time{}
	}
	c.m[key] = t
}

// debCacheName is a pool file's artifact cache (and single-flight) key file
// name: its pool path and expected digest. Two pool files of one package
// version with one base name (in two components, or republished with new
// content) then neither replace each other's cache entry nor fail each
// other's concurrent fetch as an integrity mismatch.
func debCacheName(file string, e debEntry) string {
	return debCachePrefix(file) + e.digest.Hex()
}

// debCachePrefix starts the debCacheName of every content of the pool
// path file.
func debCachePrefix(file string) string { return file + "#sha256=" }

// refusalText is a refusal as shown to a client: "<rule>: <reason>".
func refusalText(res policy.Result) string {
	if res.Rule == "" {
		return string(res.Verdict) + ": " + res.Reason
	}
	return res.Rule + ": " + res.Reason
}

// debFailed answers a failed pool file fetch. Bytes that did not match
// the index stanza are audited as a refusal by IntegrityRule.
func (h *Handler) debFailed(ctx context.Context, w http.ResponseWriter, req audit.Request, c coord.Coordinates, rt route, err error) {
	if ctx.Err() != nil {
		return
	}
	if !errors.Is(err, upstream.ErrIntegrity) {
		h.failed(ctx, w, rt.file, err)
		return
	}
	h.integrityFailure(ctx, rt.file, err)
	h.auditDecision(ctx, req, policy.Result{
		Coordinates: c,
		Verdict:     policy.Deny,
		Rule:        IntegrityRule,
		Reason:      fmt.Sprintf("%s does not match the SHA256 of its verified %s stanza: %v", rt.file, rt.indexName(), err),
	})
	format.WriteTextError(w, http.StatusBadGateway, rt.file+" does not match the SHA256 in its verified "+rt.indexName()+" index; refusing to serve it")
}

// indexFile names one Packages or Sources file of a suite, without its
// compression suffix: "main/binary-amd64/Packages", or "Sources" beside
// a flat directory's Release.
type indexFile struct {
	// dir is the file's directory below the suite's root, "" for the
	// root itself.
	dir string
	// name is packagesName or sourcesName.
	name string
}

// stem is the file's path below the suite's root.
func (f indexFile) stem() string {
	if f.dir == "" {
		return f.name
	}
	return f.dir + "/" + f.name
}

// indexFiles returns the index files of the suite s, with the release
// rel, that may list rt's file: a flat directory's one Packages or
// Sources file, a distribution's Packages files for the .deb's
// architecture (packagesDirs) or the Sources file of each component
// (sourcesDirs).
func (h *Handler) indexFiles(s suite, rel *release, rt route) []indexFile {
	name := rt.indexName()
	if s.flat {
		return []indexFile{{name: name}}
	}
	dirs := sourcesDirs(rel)
	if rt.kind == routeDeb {
		dirs = packagesDirs(rel, rt.arch, h.archs)
	}
	out := make([]indexFile, len(dirs))
	for i, d := range dirs {
		out[i] = indexFile{dir: d, name: name}
	}
	return out
}

// find looks rt's path up in the Packages (or, for a source package's
// file, Sources) indexes of the configured distributions or flat
// directories, in order. A suite whose release fails does not hide a file
// another one lists; when none lists it, the first such failure is
// returned, else errNotListed.
func (h *Handler) find(ctx context.Context, rt route) (debEntry, error) {
	var firstErr error
	for _, s := range h.suites {
		vr, err := h.release(ctx, s)
		if err != nil {
			if ctx.Err() != nil {
				return debEntry{}, ctx.Err()
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, f := range h.indexFiles(s, vr.release, rt) {
			idx, err := h.index(ctx, s, vr, f)
			if err != nil {
				if ctx.Err() != nil {
					return debEntry{}, ctx.Err()
				}
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if e, ok := idx[rt.file]; ok {
				return e, nil
			}
		}
	}
	if firstErr != nil {
		return debEntry{}, firstErr
	}
	return debEntry{}, errNotListed
}

// sourcesDirs returns the directories of rel (relative to the suite's
// root) holding a Sources file, "<component>/source", in byte order.
func sourcesDirs(rel *release) []string {
	var dirs []string
	for p := range rel.files {
		dir, file := path.Split(p)
		dir = strings.TrimSuffix(dir, "/")
		if strings.HasPrefix(file, sourcesName) && (dir == "source" || strings.HasSuffix(dir, "/source")) && !slices.Contains(dirs, dir) {
			dirs = append(dirs, dir)
		}
	}
	slices.Sort(dirs)
	return dirs
}

// packagesDirs returns the directories of rel (relative to dists/<dist>/)
// holding the Packages files that may list a .deb of architecture arch:
// "<component>[/debian-installer]/binary-<arch>", or for an _all (or
// unknown) architecture binary-all and then every one of archs. Each
// appears once, in Release order within an architecture.
func packagesDirs(rel *release, arch string, archs []string) []string {
	want := []string{arch}
	if arch == "all" || arch == "" {
		want = append([]string{"all"}, archs...)
	}
	var out []string
	seen := map[string]bool{}
	for _, a := range want {
		suffix := "/binary-" + a
		var dirs []string
		for p := range rel.files {
			dir, file := path.Split(p)
			dir = strings.TrimSuffix(dir, "/")
			if !strings.HasPrefix(file, "Packages") || !strings.HasSuffix(dir, suffix) || seen[dir] {
				continue
			}
			seen[dir] = true
			dirs = append(dirs, dir)
		}
		slices.Sort(dirs)
		out = append(out, dirs...)
	}
	return out
}

// index returns the parsed index file f of the suite s: the first
// readable variant (.gz, .xz, .zst, .bz2, plain) the Release lists that
// upstream has, verified against its listed digest, decompressed within
// the uncompressed size the Release lists (or maxPackagesBytes). A file
// the Release does not list in a readable variant is an empty index.
func (h *Handler) index(ctx context.Context, s suite, vr *verifiedRelease, f indexFile) (packagesIndex, error) {
	stem := f.stem()
	limit := int64(maxPackagesBytes)
	if plain, ok := vr.files[stem]; ok {
		limit = plain.size
	}
	parse := parsePackages
	if f.name == sourcesName {
		parse = parseSources
	}
	var lastErr error
	for _, ext := range readableVariants {
		ref, ok := vr.files[stem+ext]
		if !ok {
			continue
		}
		idx, err := h.indexes.get(ctx, ref.digest, func() (packagesIndex, error) {
			if ext == ".xz" {
				err := decompress.CheckXZ(func() (io.ReadCloser, error) {
					art, err := h.fetchIndex(ctx, s, vr, ref)
					if err != nil {
						return nil, err
					}
					return art.Body, nil
				})
				if err != nil {
					return nil, decompressErr(err)
				}
			}
			art, err := h.fetchIndex(ctx, s, vr, ref)
			if err != nil {
				return nil, err
			}
			defer art.Body.Close()
			dr, err := decompressor(ref.path, art.Body)
			if err != nil {
				return nil, err
			}
			if c, ok := dr.(io.Closer); ok {
				defer c.Close()
			}
			return parse(&limitedReader{r: dr, left: limit})
		})
		if errors.Is(err, upstream.ErrNotFound) {
			lastErr = err
			continue
		}
		return idx, err
	}
	if lastErr != nil {
		return nil, fmt.Errorf("%s%s: no readable %s variant upstream: %w", s.root, f.dir, f.name, lastErr)
	}
	if f.name == packagesName || !s.flat {
		// A flat directory without source packages lists no Sources.
		h.log.WarnContext(ctx, "apt: no index variant stowhouse can read (.gz, .xz, .zst, .bz2 or plain) is listed; its files cannot be served",
			"repo", h.repo, "suite", s.label(), "index", stem)
	}
	return packagesIndex{}, nil
}
