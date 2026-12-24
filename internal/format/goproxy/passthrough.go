package goproxy

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/format"
)

// serveSumDB answers /sumdb/<name>/..., the checksum database proxy the go
// command uses when GOPROXY is stowhouse: it first asks for
// /sumdb/<name>/supported and, on 200, reads the database's lookups and
// tiles through the proxy instead of from the database directly. Only the
// configured database is proxied; any other name is 404, which makes the
// go command contact that database itself. Lookups of modules matching
// private_patterns are 404 too, so their names never leave the cluster.
//
// The go command verifies everything it reads here against its own
// GOSUMDB key, so the passthrough needs no verification of its own; it
// serves the documents stowhouse's verifier caches anyway.
func (h *Handler) serveSumDB(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	if rt.sumdbName != h.sumdb.name {
		format.WriteTextError(w, http.StatusNotFound, "not found: this repository proxies the checksum database "+h.sumdb.name+" only")
		return
	}
	mod, ok := validPassthrough(rt.sumdbPath)
	switch {
	case !ok:
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	case mod != "" && h.isPrivate(mod):
		h.privateNotFound(w, mod)
		return
	case mod != "" && h.refuseModule(w, r, mod):
		return
	case rt.sumdbPath == "/supported":
		hdr := w.Header()
		hdr.Set("Content-Type", "text/plain; charset=utf-8")
		hdr.Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
		return
	}
	doc, err := h.sumdb.document(ctx, rt.sumdbPath)
	if err != nil {
		h.upstreamFailed(ctx, w, "checksum database "+h.sumdb.name+rt.sumdbPath, err)
		return
	}
	defer doc.Body.Close()
	hdr := w.Header()
	hdr.Set("Content-Type", "text/plain; charset=utf-8")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Length", strconv.FormatInt(doc.Size, 10))
	hdr.Set("ETag", `"`+doc.Digest.String()+`"`)
	if rt.sumdbPath == "/latest" || strings.Contains(rt.sumdbPath, ".p/") {
		hdr.Set("Cache-Control", "no-cache")
	} else {
		hdr.Set("Cache-Control", immutableCaching)
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := format.CopyHoldingLast(w, doc.Body); err != nil {
		h.log.ErrorContext(ctx, "goproxy: checksum database document stream failed", "repo", h.repo, "path", rt.sumdbPath, "err", err)
		panic(http.ErrAbortHandler)
	}
}
