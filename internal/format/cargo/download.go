package cargo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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

// immutableCaching is the Cache-Control of a crate file, whose content is
// fixed for good by its index checksum. It is not "public": responses to
// authenticated requests stay out of shared caches.
const immutableCaching = "max-age=31536000, immutable"

// errURLNotAllowed is wrapped by errors for an upstream dl template that
// expands to a URL the repository may not fetch from.
var errURLNotAllowed = errors.New("cargo: download URL not allowed")

// serveDownload answers a crate download. The version must be in the
// crate's cached index file, which supplies its checksum and publish time;
// nothing in the request but the name and version is believed. Policy
// judges the version, then the file comes from the cache or from the
// upstream's dl location, verified against the checksum before it is
// indexed. Every request that reaches policy gets exactly one audit event:
// Decision for a refusal (by a rule, or by IntegrityRule for bytes that do
// not match the checksum), Serve for a completed download (a HEAD request
// gets none).
func (h *Handler) serveDownload(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	what := rt.name + "@" + rt.version
	_, x, err := h.loadIndex(ctx, strings.ToLower(rt.name))
	if err != nil {
		h.failed(ctx, w, what, err)
		return
	}
	e := x.find(rt.version)
	if e == nil {
		format.WriteTextError(w, http.StatusNotFound, "not found: "+what)
		return
	}
	c := coords(e.name, e.vers)
	// A licence rule asks for the crate's licence, which only its
	// Cargo.toml states: the crate is then fetched (and verified) before
	// the verdict, and a failure to fetch it is answered as one, not as a
	// policy refusal. No other rule fetches it.
	var fetchErr error
	firstFetch := upstream.CacheResult("")
	provider := policy.WithLicences(fixedTime(e.published), func(ctx context.Context, _ coord.Coordinates) ([]string, error) {
		art, err := h.fetchCrate(ctx, c, e)
		if err != nil {
			fetchErr = err
			return nil, err
		}
		defer art.Body.Close()
		firstFetch = art.Result
		return crateLicences(art.Body, e.name+"-"+e.vers)
	})
	res, err := h.deps.Policy.Evaluate(ctx, c, provider)
	if err != nil {
		h.internalError(ctx, w, "policy evaluation failed", err)
		return
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	if fetchErr != nil {
		h.crateFailed(ctx, w, req, c, what, fetchErr)
		return
	}
	if res.Refused() {
		if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
			h.log.ErrorContext(ctx, "cargo: audit decision", "repo", h.repo, "coords", c.String(), "err", err)
		}
		format.WriteTextError(w, http.StatusForbidden, refusedMessage(e.name, e.vers, res))
		return
	}

	art, err := h.fetchCrate(ctx, c, e)
	if err != nil {
		h.crateFailed(ctx, w, req, c, what, err)
		return
	}
	defer art.Body.Close()
	if firstFetch != "" {
		// The licence check fetched it; this second open hits the cache.
		art.Result = firstFetch
	}
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	hdr.Set("Content-Type", "application/gzip")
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
		h.log.ErrorContext(ctx, "cargo: crate stream failed", "repo", h.repo, "coords", c.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, c, "")
	err = h.deps.Audit.Serve(ctx, req, audit.Serve{
		Coordinates: c,
		Policy:      &res,
		Size:        n,
		Digest:      art.Digest.String(),
		Cache:       string(art.Result),
	})
	if err != nil {
		h.log.ErrorContext(ctx, "cargo: audit serve", "repo", h.repo, "coords", c.String(), "err", err)
	}
}

// fixedTime is the policy.Provider for one version whose publish time is
// already in hand (zero when unknown).
func fixedTime(t time.Time) policy.Provider {
	return policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, Published: t}, nil
	})
}

// configError is a failure to learn a crate's download URL from the
// upstream's config.json, as fetchCrate returns it.
type configError struct{ err error }

func (e *configError) Error() string { return e.err.Error() }
func (e *configError) Unwrap() error { return e.err }

// fetchCrate returns e's crate file from the cache or the upstream's dl
// location, verified against its index checksum. A failure to work out
// the dl location is a *configError.
func (h *Handler) fetchCrate(ctx context.Context, c coord.Coordinates, e *entry) (*upstream.Artifact, error) {
	src, err := h.downloadURL(ctx, e)
	if err != nil {
		return nil, &configError{err}
	}
	return h.deps.Upstream.Artifact(ctx, upstream.ArtifactRequest{
		Key:    meta.ArtifactKey{Coordinates: c, Filename: e.name + "-" + e.vers + ".crate"},
		URL:    src,
		Expect: e.cksum,
		Licences: func(ctx context.Context, blobs blob.Store, a meta.Artifact) ([]string, error) {
			return storedLicences(ctx, blobs, a.Digest, e.name+"-"+e.vers)
		},
	})
}

// crateFailed answers a failed fetchCrate.
func (h *Handler) crateFailed(ctx context.Context, w http.ResponseWriter, req audit.Request, c coord.Coordinates, what string, err error) {
	var ce *configError
	switch {
	case errors.As(err, &ce) && errors.Is(err, errURLNotAllowed):
		h.log.WarnContext(ctx, "cargo: refused upstream download URL", "repo", h.repo, "coords", c.String(), "err", err)
		format.WriteTextError(w, http.StatusBadGateway,
			"the upstream config.json sends "+what+" to a host not in upstream.artifact_hosts")
	case errors.As(err, &ce):
		h.failed(ctx, w, "config.json", ce.err)
	default:
		h.artifactFailed(ctx, w, req, c, what, err)
	}
}

// artifactFailed answers a failed crate fetch. Bytes that did not match
// the index checksum are audited as a refusal by IntegrityRule, counted
// and logged as an error: upstream is serving something it should not.
func (h *Handler) artifactFailed(ctx context.Context, w http.ResponseWriter, req audit.Request, c coord.Coordinates, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	if !errors.Is(err, upstream.ErrIntegrity) {
		h.failed(ctx, w, what, err)
		return
	}
	h.log.ErrorContext(ctx, "cargo: crate does not match its index checksum", "repo", h.repo, "coords", c.String(), "err", err)
	if h.deps.Metrics != nil {
		h.deps.Metrics.IntegrityFailure(h.repo)
	}
	res := policy.Result{
		Coordinates: c,
		Verdict:     policy.Deny,
		Rule:        IntegrityRule,
		Reason:      fmt.Sprintf("%s does not match the cksum of its index entry: %v", what, err),
	}
	if aerr := h.deps.Audit.Decision(ctx, req, res); aerr != nil {
		h.log.ErrorContext(ctx, "cargo: audit decision", "repo", h.repo, "coords", c.String(), "err", aerr)
	}
	format.WriteTextError(w, http.StatusBadGateway, what+" does not match the checksum in its index entry; refusing to serve it")
}

// downloadURL returns the absolute upstream URL of e's crate file: the
// upstream config.json's dl template expanded for e. It must pass
// upstream.Client.ArtifactURLAllowed, or the error wraps errURLNotAllowed.
func (h *Handler) downloadURL(ctx context.Context, e *entry) (string, error) {
	tmpl, err := h.upstreamDL(ctx)
	if err != nil {
		return "", err
	}
	abs, err := h.deps.Upstream.ResolveURL(expandDL(tmpl, e))
	if err != nil {
		return "", fmt.Errorf("%w: %w", errURLNotAllowed, err)
	}
	if !h.deps.Upstream.ArtifactURLAllowed(abs) {
		return "", fmt.Errorf("%w: %s is not on the upstream host or in upstream.artifact_hosts", errURLNotAllowed, abs)
	}
	return abs, nil
}

// upstreamDL returns the dl template of the upstream's config.json,
// cached as a metadata document. A config.json that is not a JSON object
// with a non-empty string dl wraps errMalformed.
func (h *Handler) upstreamDL(ctx context.Context) (string, error) {
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key:      "config.json",
		URL:      "config.json",
		MaxBytes: maxConfigBytes,
	})
	if err != nil {
		return "", err
	}
	b, err := readDocument(doc)
	if err != nil {
		return "", fmt.Errorf("cargo: read cached config.json: %w", err)
	}
	var cfg struct {
		DL string `json:"dl"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return "", fmt.Errorf("%w: config.json: %w", errMalformed, err)
	}
	if cfg.DL == "" {
		return "", fmt.Errorf("%w: config.json has no dl", errMalformed)
	}
	return cfg.DL, nil
}

// expandDL expands a config.json dl template for e as cargo does: each
// marker is replaced, and a template with no marker gets
// "/{crate}/{version}/download" appended first. The name and version are
// valid (letters, digits, '-', '_', '.', '+'), so they need no escaping in
// a URL path.
func expandDL(tmpl string, e *entry) string {
	marked := false
	for _, m := range []string{"{crate}", "{version}", "{prefix}", "{lowerprefix}", "{sha256-checksum}"} {
		marked = marked || strings.Contains(tmpl, m)
	}
	if !marked {
		tmpl += "/{crate}/{version}/download"
	}
	p := prefix(e.name)
	return strings.NewReplacer(
		"{crate}", e.name,
		"{version}", e.vers,
		"{prefix}", p,
		"{lowerprefix}", strings.ToLower(p),
		"{sha256-checksum}", e.cksum.Hex(),
	).Replace(tmpl)
}
