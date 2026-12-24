package goproxy

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// immutableCaching is the Cache-Control of a module zip or go.mod, whose
// content is fixed for good by the checksum database. It is not "public":
// responses to authenticated requests stay out of shared caches.
const immutableCaching = "max-age=31536000, immutable"

// serveArtifact answers a .mod or .zip request. Policy judges the version
// first, with its .info Time as the publish time; then the file comes
// from the cache or from upstream, where it is verified against the
// checksum database before it is indexed. Every request that reaches
// policy gets exactly one audit event: Decision for a refusal (by a rule,
// or by IntegrityRule for bytes that do not match the checksum database),
// Serve for a completed download (a HEAD request gets none).
func (h *Handler) serveArtifact(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	ext, maxBytes, contentType := ".zip", int64(maxZipBytes), "application/zip"
	if rt.kind == routeMod {
		ext, maxBytes, contentType = ".mod", maxModBytes, "text/plain; charset=utf-8"
	}
	what := rt.module + "@" + rt.version + ext
	c := coords(rt.module, rt.version)

	// The provider's own error is kept: a version upstream does not have
	// is 404, not the min-age rule's on_error refusal.
	var factsErr error
	provider := h.infoProvider(rt.escModule)
	res, err := h.deps.Policy.Evaluate(ctx, c, policy.ProviderFunc(func(ctx context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		vi, err := provider.VersionInfo(ctx, c)
		factsErr = err
		return vi, err
	}))
	switch {
	case errors.Is(factsErr, upstream.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+rt.module+"@"+rt.version)
		return
	case errors.Is(err, policy.ErrInvalid):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+what)
		return
	case err != nil:
		h.internalError(ctx, w, "policy evaluation failed", err)
		return
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	if res.Refused() {
		if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
			h.log.ErrorContext(ctx, "goproxy: audit decision", "repo", h.repo, "coords", c.String(), "err", err)
		}
		format.WriteTextError(w, http.StatusForbidden, refusedMessage(rt.module, rt.version, res))
		return
	}

	art, err := h.deps.Upstream.Artifact(ctx, upstream.ArtifactRequest{
		Key:      meta.ArtifactKey{Coordinates: c, Filename: rt.version + ext},
		URL:      upstreamPath(rt.escModule, "@v/"+rt.escVersion+ext),
		MaxBytes: maxBytes,
		Verify:   h.verifier(rt.module, rt.version, rt.kind == routeMod),
	})
	if err != nil {
		h.artifactFailed(ctx, w, req, c, what, err)
		return
	}
	defer art.Body.Close()
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	hdr.Set("Content-Type", contentType)
	hdr.Set("Content-Length", strconv.FormatInt(art.Size, 10))
	hdr.Set("ETag", `"`+art.Digest.String()+`"`)
	hdr.Set("Cache-Control", immutableCaching)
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
		h.log.ErrorContext(ctx, "goproxy: artifact stream failed", "repo", h.repo, "coords", c.String(), "file", what, "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, c, rt.version+ext)
	err = h.deps.Audit.Serve(ctx, req, audit.Serve{
		Coordinates: c,
		Policy:      &res,
		Size:        n,
		Digest:      art.Digest.String(),
		Cache:       string(art.Result),
	})
	if err != nil {
		h.log.ErrorContext(ctx, "goproxy: audit serve", "repo", h.repo, "coords", c.String(), "err", err)
	}
}

// artifactFailed answers a failed artifact fetch. Bytes that did not match
// the checksum database (or a database answer that did not verify) are
// audited as a refusal by IntegrityRule, counted and logged as an error:
// either upstream or the database is serving something it should not.
func (h *Handler) artifactFailed(ctx context.Context, w http.ResponseWriter, req audit.Request, c coord.Coordinates, what string, err error) {
	switch {
	case ctx.Err() != nil:
		return
	case errors.Is(err, errNotInSumDB):
		h.log.WarnContext(ctx, "goproxy: module version not in the checksum database; not serving it",
			"repo", h.repo, "coords", c.String(), "err", err)
		format.WriteTextError(w, http.StatusBadGateway,
			what+" is not in the checksum database "+h.sumdb.name+"; stowhouse serves only verified module content")
	case errors.Is(err, upstream.ErrIntegrity):
		h.log.ErrorContext(ctx, "goproxy: module content failed checksum database verification",
			"repo", h.repo, "coords", c.String(), "file", what, "err", err)
		if h.deps.Metrics != nil {
			h.deps.Metrics.IntegrityFailure(h.repo)
		}
		res := policy.Result{
			Coordinates: c,
			Verdict:     policy.Deny,
			Rule:        IntegrityRule,
			Reason:      fmt.Sprintf("%s does not match the checksum database %s: %v", what, h.sumdb.name, err),
		}
		if aerr := h.deps.Audit.Decision(ctx, req, res); aerr != nil {
			h.log.ErrorContext(ctx, "goproxy: audit decision", "repo", h.repo, "coords", c.String(), "err", aerr)
		}
		format.WriteTextError(w, http.StatusBadGateway,
			what+" failed verification against the checksum database "+h.sumdb.name+"; refusing to serve it")
	default:
		h.upstreamFailed(ctx, w, what, err)
	}
}

// verifier returns the upstream.ArtifactRequest Verify function for mod at
// ver: it looks up the checksum database's hash for the zip (or, with
// goMod, the go.mod file) and compares the fetched bytes' hash with it.
// The lookup happens only on a fetch, so cached artifacts are served
// without the database.
func (h *Handler) verifier(mod, ver string, goMod bool) func(context.Context, io.ReaderAt, int64) error {
	return func(ctx context.Context, r io.ReaderAt, size int64) error {
		vers := ver
		if goMod {
			vers += "/go.mod"
		}
		want, err := h.sumdb.hash(mod, vers)
		if err != nil {
			return err
		}
		var got string
		if goMod {
			got, err = hashMod(r, size)
		} else {
			got, err = hashZip(ctx, r, size)
		}
		if err != nil {
			return fmt.Errorf("%w: %w: %s %s: %w", upstream.ErrIntegrity, errHashMismatch, mod, vers, err)
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			return fmt.Errorf("%w: %w: %s %s: content hashes to %s, the checksum database records %s",
				upstream.ErrIntegrity, errHashMismatch, mod, vers, got, want)
		}
		return nil
	}
}
