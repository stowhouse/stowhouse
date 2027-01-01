package npm

import (
	"crypto/sha1" //nolint:gosec // Verifies the legacy digest npm publishes; SHA-256 content addressing still applies.
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// serveTarball answers a tarball request. The version comes from the file
// name; its publish time, upstream URL and published digests come from the
// cached packument, read by a single-version streaming lookup whose result
// format.Deps.Documents keeps. Every request
// that reaches policy gets exactly one audit event: Decision for a refusal,
// Serve for a completed download (a HEAD request, which sends no bytes,
// gets none).
func (h *Handler) serveTarball(w http.ResponseWriter, r *http.Request, name, file string) {
	ctx := r.Context()
	ver, ok := versionFromFile(name, file)
	c := coord.Coordinates{Ecosystem: config.FormatNPM, Name: name, Version: ver}
	if !ok || c.Validate() != nil {
		format.WriteJSONError(w, http.StatusNotFound, "not found: "+name+"/-/"+file)
		return
	}
	doc, err := h.packument(ctx, name)
	if err != nil {
		h.upstreamFailed(ctx, w, name, err)
		return
	}
	facts, err := documentFacts(h.deps.Documents, doc, ver)
	_ = doc.Body.Close()
	if err != nil {
		h.documentFailed(ctx, w, name, err)
		return
	}
	if !h.nameMatches(ctx, w, name, facts.name) {
		return
	}
	if !facts.found {
		msg := fmt.Sprintf("%s@%s not found", name, ver)
		if facts.unpublished != nil {
			msg = fmt.Sprintf("%s was unpublished from the upstream registry at %s", name, facts.unpublished.Time)
		}
		format.WriteJSONError(w, http.StatusNotFound, msg)
		return
	}
	if facts.mismatched {
		h.log.WarnContext(ctx, "npm: refusing tarball whose manifest version does not match its key",
			"repo", h.repo, "coords", c.String())
		format.WriteJSONError(w, http.StatusBadGateway,
			fmt.Sprintf("upstream packument for %s@%s has a manifest for a different version; refusing to serve it", name, ver))
		return
	}

	integrity := parseIntegrity(facts.dist.Integrity, facts.dist.Shasum)
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	facts.stale = doc.Stale
	digest := integrityDigest(integrity)
	res, err := h.deps.Policy.Evaluate(h.withSignatures(ctx, c, digest, facts), c, versionInfo(facts.published, facts.licences, digest, distHint(facts.dist)))
	switch {
	case errors.Is(err, policy.ErrInvalid):
		format.WriteJSONError(w, http.StatusNotFound, "not found: "+name+"/-/"+file)
		return
	case err != nil:
		if ctx.Err() == nil {
			h.log.ErrorContext(ctx, "npm: policy evaluation failed", "repo", h.repo, "coords", c.String(), "err", err)
			format.WriteJSONError(w, http.StatusInternalServerError, "internal error")
		}
		return
	case res.Refused():
		if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
			h.log.ErrorContext(ctx, "npm: audit decision", "repo", h.repo, "coords", c.String(), "err", err)
		}
		format.WriteJSONError(w, http.StatusForbidden,
			fmt.Sprintf("%s@%s is refused by stowhouse policy rule %s", name, ver, format.RefusalText(res)))
		return
	}

	if integrity == nil {
		// Without a published digest nothing ties the bytes upstream sends
		// to the version policy evaluated; refuse rather than serve them
		// unverified.
		h.log.WarnContext(ctx, "npm: refusing tarball without usable integrity",
			"repo", h.repo, "coords", c.String(), "integrity", facts.dist.Integrity, "shasum", facts.dist.Shasum)
		format.WriteJSONError(w, http.StatusBadGateway,
			fmt.Sprintf("upstream packument for %s@%s has no usable dist.integrity or dist.shasum; refusing to serve unverified bytes", name, ver))
		return
	}
	art, err := h.deps.Upstream.Artifact(ctx, upstream.ArtifactRequest{
		Key:       meta.ArtifactKey{Coordinates: c, Filename: file},
		URL:       h.tarballUpstreamURL(facts.dist.Tarball, name, file),
		Integrity: integrity,
		Licences:  upstream.Declares(facts.licences),
	})
	if err != nil {
		h.upstreamFailed(ctx, w, name+"/-/"+file, err)
		return
	}
	defer art.Body.Close()
	etag := `"` + art.Digest.String() + `"`
	if format.ETagMatches(r.Header.Get("If-None-Match"), etag) {
		// The client already holds these bytes: the ETag is their
		// digest, which the stored artifact was verified against.
		// Policy has passed above, so a newly refused version still
		// gets its 403.
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusNotModified)
		h.deps.Touch(h.repo, c)
		return
	}
	if r.Method == http.MethodHead {
		// HEAD sends no bytes, so the streaming check below never runs.
		// Read the stored artifact through its verifying body instead, so
		// a HEAD never reports success for bytes that do not match the
		// packument's digest. Tarballs are small and HEAD is rare.
		if _, err := io.Copy(io.Discard, art.Body); err != nil {
			h.upstreamFailed(ctx, w, name+"/-/"+file, err)
			return
		}
	}
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	hdr.Set("Content-Type", "application/octet-stream")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Length", strconv.FormatInt(art.Size, 10))
	hdr.Set("ETag", etag)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	n, err := format.CopyHoldingLast(w, art.Body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "npm: tarball stream failed", "repo", h.repo, "coords", c.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, c, file)
	err = h.deps.Audit.Serve(ctx, req, audit.Serve{
		Coordinates: c,
		Policy:      &res,
		Size:        n,
		Digest:      art.Digest.String(),
		Cache:       string(art.Result),
	})
	if err != nil {
		h.log.ErrorContext(ctx, "npm: audit serve", "repo", h.repo, "coords", c.String(), "err", err)
	}
}

// tarballUpstreamURL returns where to fetch a tarball: the packument's
// dist.tarball when upstream.Client.ArtifactURLAllowed accepts it (the upstream
// registry's own origin, or an https host in upstream.artifact_hosts),
// otherwise the conventional path under the upstream base URL. Refusing
// other hosts keeps a hostile or compromised upstream document from steering
// stowhouse into requests to hosts it can reach and the client cannot (an
// internal address, a cloud metadata endpoint).
func (h *Handler) tarballUpstreamURL(distTarball, name, file string) string {
	conventional := "/" + namePath(name) + "/-/" + url.PathEscape(file)
	if distTarball == "" {
		return conventional
	}
	abs, err := h.deps.Upstream.ResolveURL(distTarball)
	if err != nil || !h.deps.Upstream.ArtifactURLAllowed(abs) {
		return conventional
	}
	return abs
}

// integrityDigest is the artifact digest the provenance rules judge a
// proxied tarball by: its published SHA-512 as "sha512:<hex>", which the
// download is then verified against, or "" when upstream publishes none.
func integrityDigest(in *upstream.Integrity) string {
	if in == nil || in.Algorithm != "sha512" {
		return ""
	}
	return "sha512:" + hex.EncodeToString(in.Sum)
}

// parseIntegrity picks the digest to verify a tarball against: the sha512
// entry of the Subresource Integrity string dist.integrity, else its sha1
// entry, else the hex dist.shasum (sha1). It returns nil when none is
// usable, and serveTarball then refuses the tarball (502).
func parseIntegrity(sri, shasum string) *upstream.Integrity {
	var sha1Sum []byte
	for f := range strings.FieldsSeq(sri) {
		algo, b64, ok := strings.Cut(f, "-")
		if !ok {
			continue
		}
		b64, _, _ = strings.Cut(b64, "?")
		sum, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		switch {
		case algo == "sha512" && len(sum) == sha512.Size:
			return &upstream.Integrity{Algorithm: "sha512", New: sha512.New, Sum: sum}
		case algo == "sha1" && len(sum) == sha1.Size:
			sha1Sum = sum
		}
	}
	if sha1Sum == nil {
		if sum, err := hex.DecodeString(shasum); err == nil && len(sum) == sha1.Size {
			sha1Sum = sum
		}
	}
	if sha1Sum != nil {
		return &upstream.Integrity{Algorithm: "sha1", New: sha1.New, Sum: sha1Sum}
	}
	return nil
}
