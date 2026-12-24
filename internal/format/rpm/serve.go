package rpm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// immutableCaching is the Cache-Control of content named by its hash. It
// is not "public": responses to authenticated requests stay out of shared
// caches.
const immutableCaching = "max-age=31536000, immutable"

// serveRepomd answers repodata/repomd.xml once it verifies: upstream's
// bytes, or with filter_metadata the rewritten document listing the
// filtered primary.
func (h *site) serveRepomd(w http.ResponseWriter, r *http.Request) {
	body, would, mod, ok := h.servedRepomd(w, r)
	if !ok {
		return
	}
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(hdr, would)
	}
	sum := sha256.Sum256(append(body, strconv.Itoa(would)...))
	hdr.Set("ETag", fmt.Sprintf(`"%x"`, sum[:16]))
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Content-Type", "application/xml")
	format.Sandbox(hdr)
	http.ServeContent(w, r, "repomd.xml", mod, bytes.NewReader(body))
}

// servedRepomd returns the repomd.xml this site serves (upstream's
// verified bytes, or the rewritten document), the number of versions a
// dry-run repository would have refused, and upstream's modification
// time when the bytes are upstream's. When it fails it has answered the
// request and ok is false.
func (h *site) servedRepomd(w http.ResponseWriter, r *http.Request) (body []byte, would int, mod time.Time, ok bool) {
	ctx := r.Context()
	vm, err := h.repomd(ctx)
	if err != nil {
		h.failed(ctx, w, repomdFile, err)
		return nil, 0, mod, false
	}
	if h.filter {
		f, err := h.filtered(ctx, r, vm)
		if err != nil {
			h.failed(ctx, w, "primary metadata", err)
			return nil, 0, mod, false
		}
		return vm.rewrite(vm.body, f), f.would, mod, true
	}
	if t, err := http.ParseTime(vm.doc.LastModified); err == nil {
		mod = t
	}
	return vm.body, 0, mod, true
}

// serveSignature answers repodata/repomd.xml.asc: upstream's signature,
// once it verifies, when repomd.xml is passed through. A filtered
// repomd.xml is not upstream's, so its signature is not served, nor is
// one stowhouse has no keyring to check.
func (h *site) serveSignature(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	switch {
	case h.filter:
		format.WriteTextError(w, http.StatusNotFound, "not found: this repository serves repomd.xml with the versions policy refuses left out, "+
			"which upstream did not sign; set repo_gpgcheck=0 (package signatures, gpgcheck, still apply)")
		return
	case h.keyring == nil:
		format.WriteTextError(w, http.StatusNotFound, "not found: with verify_repomd: false this repository has no keyring to verify repomd.xml.asc against, so it does not serve it")
		return
	}
	vm, err := h.repomd(ctx)
	if err != nil {
		h.failed(ctx, w, repomdFile, err)
		return
	}
	hdr := w.Header()
	hdr.Set("ETag", `"`+blob.Sum(vm.sig).Hex()+`"`)
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Content-Type", "application/pgp-signature")
	hdr.Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, "repomd.xml.asc", time.Time{}, bytes.NewReader(vm.sig))
}

// serveFile answers any other path: the filtered primary, a metadata file
// the served repomd.xml lists, or an .rpm the verified primary lists.
func (h *site) serveFile(w http.ResponseWriter, r *http.Request, p string) {
	ctx := r.Context()
	// A package's file name says which package it is before any metadata
	// is asked for; the verified entry says so for certain
	// (servePackageFile).
	if name := fileNamePackage(p); name != "" && h.refusePackage(w, r, coord.Coordinates{Ecosystem: ecosystem, Name: name}) {
		return
	}
	vm, err := h.repomd(ctx)
	if err != nil {
		h.failed(ctx, w, repomdFile, err)
		return
	}
	if h.filter && strings.HasPrefix(p, "repodata/") && strings.HasSuffix(p, "-primary.xml.gz") {
		f, err := h.filtered(ctx, r, vm)
		if err != nil {
			h.failed(ctx, w, "primary metadata", err)
			return
		}
		if f.href() != p {
			f, _ = h.filters.find(func(f *filtered) bool { return f.href() == p })
		}
		if f != nil {
			h.serveFiltered(w, r, f)
			return
		}
	}
	if d, ok := vm.lookup(p); ok && (!h.filter || d.typ != "primary" && !droppedWhenFiltered(d.typ)) {
		h.serveData(w, r, d)
		return
	}
	if strings.HasSuffix(p, ".rpm") {
		h.serveRPM(w, r, vm, p)
		return
	}
	if strings.HasSuffix(p, ".drpm") {
		h.serveDelta(w, r, vm, p)
		return
	}
	format.WriteTextError(w, http.StatusNotFound, "not found: "+p+" is not listed in the verified repomd.xml")
}

// serveFiltered answers f's filtered primary from its spool, spooling it
// again (and checking it against f's digest) when it was evicted.
func (h *site) serveFiltered(w http.ResponseWriter, r *http.Request, f *filtered) {
	ctx := r.Context()
	tag := `"` + f.digest.Hex() + `"`
	hdr := w.Header()
	hdr.Set("ETag", tag)
	hdr.Set("Cache-Control", immutableCaching)
	if etagMatches(r.Header.Get("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Type", "application/gzip")
	hdr.Set("X-Content-Type-Options", "nosniff")
	for range 2 {
		sp, err := h.spool(ctx, f)
		if err != nil {
			h.failed(ctx, w, f.href(), err)
			return
		}
		file, err := os.Open(sp.path)
		if errors.Is(err, os.ErrNotExist) {
			continue // evicted since: spool it again
		}
		if err != nil {
			h.internalError(ctx, w, "open spooled primary", err)
			return
		}
		defer file.Close()
		cw := &countingWriter{ResponseWriter: w}
		http.ServeContent(cw, r, "primary.xml.gz", time.Time{}, file)
		if h.deps.Metrics != nil {
			h.deps.Metrics.BlobServed(h.repo, cw.n)
		}
		return
	}
	h.internalError(ctx, w, "spooled primary", errors.New("evicted twice while opening"))
}

// countingWriter counts the body bytes written through it.
type countingWriter struct {
	http.ResponseWriter
	n int64
}

func (w *countingWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.n += int64(n)
	return n, err
}

// serveData answers a metadata file repomd.xml lists, once its bytes match
// the listed SHA-256.
func (h *site) serveData(w http.ResponseWriter, r *http.Request, d dataRef) {
	ctx := r.Context()
	if !d.verifiable(h.sha1) {
		msg := "not found: repomd.xml lists " + d.href + " without a SHA-256 checksum, so stowhouse cannot verify it"
		if d.sha1 != "" {
			msg = "not found: repomd.xml lists " + d.href + " with a SHA-1 checksum only, which this repository does not accept (rpm.allow_sha1)"
		}
		format.WriteTextError(w, http.StatusNotFound, msg)
		return
	}
	tag := dataTag(d)
	hdr := w.Header()
	// Before the 304 as well: a browser applies its headers to the
	// response it cached.
	format.Sandbox(hdr)
	hdr.Set("ETag", tag)
	if !d.digest.IsZero() && strings.HasPrefix(path.Base(d.href), d.digest.Hex()) {
		hdr.Set("Cache-Control", immutableCaching)
	} else {
		hdr.Set("Cache-Control", "no-cache")
	}
	if etagMatches(r.Header.Get("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	art, err := h.fetchData(ctx, d)
	if err != nil {
		h.failed(ctx, w, d.href, err)
		return
	}
	defer art.Body.Close()
	hdr.Set("Content-Type", contentType(d.href))
	hdr.Set("Content-Length", strconv.FormatInt(art.Size, 10))
	h.stream(w, r, art, d.href)
}

// dataTag is the strong ETag of metadata file d: its listed checksum.
// A SHA-256 is tagged as it always was, bare.
func dataTag(d dataRef) string {
	if d.digest.IsZero() {
		return `"sha1-` + d.sha1 + `"`
	}
	return `"` + d.digest.Hex() + `"`
}

// stream writes art's body as the response, or the part of it a Range
// header asks for, counting the bytes served. The response's ETag must be
// set, the content's strong validator. It reports false when no body was
// sent: a HEAD request, a failed If-Match (412) or a range outside the
// content (416).
//
// One range of the forms "bytes=N-" and "bytes=N-M" is honoured (what a
// client resuming a download sends), and only under an If-Range that is
// this ETag; anything else gets the whole content, as RFC 9110 allows. A
// range is read from the start of the content to its end, so the digest
// check of the whole file still guards its last bytes
// (format.RangeReader).
func (h *site) stream(w http.ResponseWriter, r *http.Request, art *upstream.Artifact, what string) (n int64, served, last bool) {
	ctx := r.Context()
	hdr := w.Header()
	etag := hdr.Get("ETag")
	hdr.Set("Accept-Ranges", "bytes")
	// Preconditions come before the range (RFC 9110 section 13.2.2).
	if !format.IfMatch(strings.Join(r.Header.Values("If-Match"), ","), etag) {
		hdr.Del("Content-Length")
		format.WriteTextError(w, http.StatusPreconditionFailed, "precondition failed: "+what+" is not the content If-Match names")
		return 0, false, false
	}
	var src io.Reader = art.Body
	status, last := http.StatusOK, true
	if v := r.Header.Get("Range"); v != "" && r.Method == http.MethodGet && format.IfRange(r.Header.Get("If-Range"), etag, time.Time{}) {
		br, ok, satisfiable := format.ParseByteRange(v, art.Size)
		switch {
		case ok && !satisfiable:
			hdr.Del("Content-Length")
			hdr.Set("Content-Range", format.UnsatisfiedContentRange(art.Size))
			format.WriteTextError(w, http.StatusRequestedRangeNotSatisfiable, "range "+strconv.Quote(v)+" is outside "+what)
			return 0, false, false
		case ok:
			hdr.Set("Content-Range", br.ContentRange())
			hdr.Set("Content-Length", strconv.FormatInt(br.Len(), 10))
			src, status, last = format.NewRangeReader(ctx, art.Body, br), http.StatusPartialContent, br.Last()
		}
	}
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return 0, false, false
	}
	n, err := format.CopyHoldingLast(w, src)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(r.Context(), "rpm: stream failed", "repo", h.repo, "what", what, "err", err)
		panic(http.ErrAbortHandler)
	}
	return n, true, last
}

// fetchData returns metadata file d from the cache or upstream, verified
// against its listed checksum and size.
func (h *site) fetchData(ctx context.Context, d dataRef) (*upstream.Artifact, error) {
	req := upstream.ArtifactRequest{
		Key: meta.ArtifactKey{
			Coordinates: coord.Coordinates{Ecosystem: ecosystem, Name: h.at(d.href), Version: d.sumID()},
			Filename:    path.Base(d.href),
		},
		URL:       h.at(d.href),
		Expect:    d.digest,
		Integrity: integrity(d.digest, d.sha1),
		Metadata:  true,
	}
	if d.size >= 0 {
		req.MaxBytes = max(d.size, 1)
	}
	return h.deps.Upstream.Artifact(ctx, req)
}

// serveRPM answers an .rpm the verified primary lists. Its entry supplies
// the coordinates, digest and size; nothing in the request but the path
// is believed. Policy judges the version, then the file comes from the
// cache or upstream, verified against the digest before it is indexed.
// Every request that reaches policy gets exactly one audit event:
// Decision for a refusal (by a rule, or by IntegrityRule for bytes that do
// not match), Serve for a completed download (a HEAD request gets none).
func (h *site) serveRPM(w http.ResponseWriter, r *http.Request, vm *verifiedRepomd, p string) {
	ctx := r.Context()
	idx, _, err := h.index(ctx, vm)
	if err != nil {
		h.failed(ctx, w, "primary metadata", err)
		return
	}
	i, ok := idx.byHref[p]
	switch {
	case !ok:
		format.WriteTextError(w, http.StatusNotFound, "not found: "+p+" is not listed in the verified primary metadata")
		return
	case i < 0:
		h.failed(ctx, w, p, fmt.Errorf("%w: primary lists %s twice with different content", errMalformed, p))
		return
	}
	e := idx.entries[i]
	h.servePackageFile(w, r, e, packageFile{href: e.href, digest: e.digest, sha1: e.sha1, size: e.size, contentType: "application/x-rpm"})
}

// packageFile is a file served as (part of) a package version: its .rpm,
// or a delta rpm that rebuilds it.
type packageFile struct {
	// href is the file's location below the site.
	href        string
	digest      blob.Digest
	sha1        string
	size        int64
	contentType string
	// delta marks a delta rpm, listed in prestodelta rather than primary.
	delta bool
}

// listedIn names the metadata that lists f.
func (f packageFile) listedIn() string {
	if f.delta {
		return "prestodelta"
	}
	return "primary"
}

// refusePackage answers 403 for a file of a package that upstream.include
// or upstream.exclude keeps out, and reports whether it did.
func (h *site) refusePackage(w http.ResponseWriter, r *http.Request, c coord.Coordinates) bool {
	msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, c)
	if refused {
		format.WriteTextError(w, http.StatusForbidden, msg)
	}
	return refused
}

// fileNamePackage is the package that the conventional name of a package
// file gives: <name>-<version>-<release>.<arch>.rpm, or for a delta rpm
// <name>-<old version>-<old release>_<new version>-<new release>.<arch>.drpm.
// "" when the path is of neither form.
func fileNamePackage(p string) string {
	base := path.Base(p)
	if stem, ok := strings.CutSuffix(base, ".drpm"); ok {
		// A version and a release hold no '-', so three end the name.
		for range 3 {
			i := strings.LastIndexByte(stem, '-')
			if i < 0 {
				return ""
			}
			stem = stem[:i]
		}
		return stem
	}
	name, _, _, _, _ := parseRPMFileName(base)
	return name
}

// servePackageFile answers f, a verified file of the version the primary
// entry e lists: policy judges the version, then the file comes from the
// cache or upstream, verified against its listed checksum before it is
// indexed.
func (h *site) servePackageFile(w http.ResponseWriter, r *http.Request, e entry, f packageFile) {
	ctx := r.Context()
	p := f.href
	c := e.coords()
	if h.refusePackage(w, r, c) {
		return
	}
	res, err := h.deps.Policy.Evaluate(ctx, c, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		info := versionInfo(e)
		info.ArtifactName = path.Base(e.href)
		return info, nil
	}))
	if err != nil {
		h.internalError(ctx, w, "policy evaluation failed", err)
		return
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	if res.Refused() {
		h.auditDecision(ctx, req, res)
		format.WriteTextError(w, http.StatusForbidden, fmt.Sprintf("%s %s is refused by stowhouse policy rule %s", e.name, c.Version, refusalText(res)))
		return
	}
	art, err := h.deps.Upstream.Artifact(ctx, upstream.ArtifactRequest{
		Key:       meta.ArtifactKey{Coordinates: c, Filename: h.at(f.href) + "#" + strings.Replace(sumID(f.digest, f.sha1), ":", "=", 1)},
		URL:       h.at(f.href),
		Expect:    f.digest,
		Integrity: integrity(f.digest, f.sha1),
		MaxBytes:  max(f.size, 1),
		Licences:  upstream.Declares(versionInfo(e).Licences),
	})
	if err != nil {
		h.rpmFailed(ctx, w, req, c, f, err)
		return
	}
	defer art.Body.Close()
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	hdr.Set("Content-Type", f.contentType)
	hdr.Set("Content-Length", strconv.FormatInt(art.Size, 10))
	hdr.Set("ETag", `"`+art.Digest.Hex()+`"`)
	hdr.Set("Cache-Control", immutableCaching)
	hdr.Set("X-Content-Type-Options", "nosniff")
	n, served, last := h.stream(w, r, art, p)
	if !served {
		return
	}
	if last {
		h.deps.Downloaded(h.repo, c, p)
	} else {
		h.deps.Touch(h.repo, c)
	}
	err = h.deps.Audit.Serve(ctx, req, audit.Serve{Coordinates: c, Policy: &res, Size: n, Digest: art.Digest.String(), Cache: string(art.Result)})
	if err != nil {
		h.log.ErrorContext(ctx, "rpm: audit serve", "repo", h.repo, "coords", c.String(), "err", err)
	}
}

// refusalText is a refusal as shown to a client: "<rule>: <reason>".
func refusalText(res policy.Result) string {
	if res.Rule == "" {
		return string(res.Verdict) + ": " + res.Reason
	}
	return res.Rule + ": " + res.Reason
}

// rpmFailed answers a failed .rpm fetch. Bytes that did not match the
// primary entry's SHA-256, or ran past its size, are audited as a
// refusal by IntegrityRule.
func (h *site) rpmFailed(ctx context.Context, w http.ResponseWriter, req audit.Request, c coord.Coordinates, f packageFile, err error) {
	p, sum := f.href, "SHA-256"
	if f.digest.IsZero() {
		sum = "SHA-1"
	}
	if ctx.Err() != nil {
		return
	}
	if !errors.Is(err, upstream.ErrIntegrity) && !errors.Is(err, upstream.ErrTooLarge) {
		h.failed(ctx, w, p, err)
		return
	}
	h.integrityFailure(ctx, p, err)
	h.auditDecision(ctx, req, policy.Result{
		Coordinates: c,
		Verdict:     policy.Deny,
		Rule:        IntegrityRule,
		Reason:      fmt.Sprintf("%s does not match the %s of its verified %s entry: %v", p, sum, f.listedIn(), err),
	})
	format.WriteTextError(w, http.StatusBadGateway, p+" does not match the "+sum+" in the verified "+f.listedIn()+" metadata; refusing to serve it")
}

// contentType is a metadata file's Content-Type by its compression.
func contentType(p string) string {
	switch {
	case strings.HasSuffix(p, ".gz"):
		return "application/gzip"
	case strings.HasSuffix(p, ".xz"):
		return "application/x-xz"
	case strings.HasSuffix(p, ".bz2"):
		return "application/x-bzip2"
	case strings.HasSuffix(p, ".zst"):
		return "application/zstd"
	case strings.HasSuffix(p, ".xml"):
		return "application/xml"
	}
	return "application/octet-stream"
}
