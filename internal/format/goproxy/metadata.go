package goproxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// coords returns the policy coordinates of module mod at version ver.
func coords(mod, ver string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: config.FormatGo, Name: mod, Version: ver}
}

// fetchInfo returns the upstream .info document of mod at ver (escMod and
// escVer are their case-encoded forms). For a canonical version the
// document is cached as immutable and must name exactly that version; a
// query (a branch or commit) is cached for metadata_ttl and must resolve
// to a canonical version of mod. Anything else wraps errMalformed: an
// upstream answering for a version other than the one policy is about to
// judge.
func (h *Handler) fetchInfo(ctx context.Context, mod, escMod, ver, escVer string, canonical bool) (info, error) {
	key := "info/" + escMod + "@" + escVer
	if !canonical {
		key = "query/" + escMod + "@" + escVer
	}
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key:       key,
		URL:       upstreamPath(escMod, "@v/"+escVer+".info"),
		Immutable: canonical,
		MaxBytes:  maxInfoBytes,
	})
	if err != nil {
		return info{}, err
	}
	b, err := readDocument(doc)
	if err != nil {
		return info{}, fmt.Errorf("goproxy: read cached info for %s@%s: %w", mod, ver, err)
	}
	inf, err := parseInfo(b)
	switch {
	case err != nil:
		return info{}, fmt.Errorf("%s@%s: %w", mod, ver, err)
	case canonical && inf.Version != ver:
		return info{}, fmt.Errorf("%w: info for %s@%s names version %q", errMalformed, mod, ver, inf.Version)
	case !canonical && !canonicalFor(mod, inf.Version):
		return info{}, fmt.Errorf("%w: info for %s@%s names version %q, not a canonical version of the module", errMalformed, mod, ver, inf.Version)
	}
	return inf, nil
}

// infoProvider is the policy.Provider for versions of one module: each
// version's publish time is the Time of its upstream .info document,
// fetched (and cached) only when a rule needs it. A fetch failure is the
// provider's error, so the min-age rule applies its on_error. That Time is
// the commit time, which the module author sets, so min-age counts from
// the first time the repository saw the version when that is later
// (policy.VersionInfo.CountFromFirstSeen, ADR 0011 as amended).
func (h *Handler) infoProvider(escMod string) policy.Provider {
	return policy.ProviderFunc(func(ctx context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		escVer, err := module.EscapeVersion(c.Version)
		if err != nil {
			return policy.VersionInfo{}, fmt.Errorf("goproxy: %s: %w", c, err)
		}
		inf, err := h.fetchInfo(ctx, c.Name, escMod, c.Version, escVer, true)
		if err != nil {
			return policy.VersionInfo{}, err
		}
		return policy.VersionInfo{Coordinates: c, Published: inf.Time, CountFromFirstSeen: true}, nil
	})
}

// fixedInfo is the policy.Provider for one version whose .info is already
// in hand.
func fixedInfo(inf info) policy.Provider {
	return policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, Published: inf.Time, CountFromFirstSeen: true}, nil
	})
}

// failed answers err by its kind: a malformed upstream document (502), an
// upstream failure (format.UpstreamStatus) or anything else (500).
func (h *Handler) failed(ctx context.Context, w http.ResponseWriter, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, errMalformed) {
		h.malformed(ctx, w, what, err)
		return
	}
	if status, _ := format.UpstreamStatus(err); status == http.StatusInternalServerError {
		h.internalError(ctx, w, what, err)
		return
	}
	h.upstreamFailed(ctx, w, what, err)
}

// serveInfo answers /@v/<version>.info: the upstream document, judged by
// policy (for a query, the version it resolves to), re-written with
// Version and Time only.
func (h *Handler) serveInfo(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	what := rt.module + "@" + rt.version
	inf, err := h.fetchInfo(ctx, rt.module, rt.escModule, rt.version, rt.escVersion, rt.canonical)
	if err != nil {
		h.failed(ctx, w, what, err)
		return
	}
	res, err := h.deps.Policy.Evaluate(ctx, coords(rt.module, inf.Version), fixedInfo(inf))
	switch {
	case errors.Is(err, policy.ErrInvalid):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+what)
		return
	case err != nil:
		h.internalError(ctx, w, "policy evaluation failed", err)
		return
	}
	h.auditPage(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), res)
	if res.Refused() {
		format.WriteTextError(w, http.StatusForbidden, refusedMessage(rt.module, inf.Version, res))
		return
	}
	h.writeMetadata(w, r, "application/json", marshalInfo(inf), h.wouldRefuse(res))
}

// wouldRefuse is 1 for a result with a dry-run finding in a repository in
// policy dry-run, else 0: the count format.SetDryRunCount reports for a
// single-version document.
func (h *Handler) wouldRefuse(res policy.Result) int {
	if h.deps.Policy.DryRun() && res.WouldRefuse() {
		return 1
	}
	return 0
}

// serveList answers /@v/list: the upstream list without the versions
// policy refuses. An empty list is a valid answer (200), so the go command
// falls back to /@latest exactly as it would for a module without tags.
func (h *Handler) serveList(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	allowed, results, would, err := h.allowedVersions(ctx, r, rt)
	if err != nil {
		h.failed(ctx, w, rt.module, err)
		return
	}
	if format.GroupRead(r, h.repo) {
		// A group does not take these from a later member (ADR 0154).
		var refused []string
		for v, res := range results {
			if res.Refused() {
				refused = append(refused, v)
			}
		}
		slices.Sort(refused)
		format.SetList(w.Header(), format.HeaderRefusedVersions, refused)
	}
	var body strings.Builder
	for _, v := range allowed {
		body.WriteString(v)
		body.WriteByte('\n')
	}
	h.writeMetadata(w, r, "text/plain; charset=utf-8", []byte(body.String()), would)
}

// allowedVersions fetches the upstream list of rt's module, evaluates every
// version in one batch and returns the allowed ones in list order with
// their results by version, and the number of them with a dry-run
// finding (in a repository in dry-run). Refusals and dry-run findings are
// audited.
func (h *Handler) allowedVersions(ctx context.Context, r *http.Request, rt route) (allowed []string, results map[string]policy.Result, would int, err error) {
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key:      "list/" + rt.escModule,
		URL:      upstreamPath(rt.escModule, "@v/list"),
		MaxBytes: maxListBytes,
	})
	if err != nil {
		return nil, nil, 0, err
	}
	if doc.Stale {
		h.log.InfoContext(ctx, "goproxy: serving stale version list", "repo", h.repo, "module", rt.module, "err", doc.UpstreamErr)
	}
	b, err := readDocument(doc)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("goproxy: read cached list of %s: %w", rt.module, err)
	}
	versions, skipped, err := parseList(b, rt.module)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("%s: %w", rt.module, err)
	}
	if skipped > 0 {
		h.log.InfoContext(ctx, "goproxy: upstream list names versions that are not canonical; left out",
			"repo", h.repo, "module", rt.module, "skipped", skipped)
	}
	cs := make([]coord.Coordinates, 0, len(versions))
	for _, v := range versions {
		c := coords(rt.module, v)
		if policy.CheckCoordinates(c) != nil {
			continue
		}
		cs = append(cs, c)
	}
	res, err := h.deps.Policy.EvaluateMany(ctx, cs, h.infoProvider(rt.escModule))
	if err != nil {
		return nil, nil, 0, fmt.Errorf("goproxy: policy evaluation of %s: %w", rt.module, err)
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	results = make(map[string]policy.Result, len(res))
	for _, x := range res {
		h.auditPage(ctx, req, x)
		results[x.Coordinates.Version] = x
		would += h.wouldRefuse(x)
		if !x.Refused() {
			allowed = append(allowed, x.Coordinates.Version)
		}
	}
	return allowed, results, would, nil
}

// serveLatest answers /@latest: the upstream latest version when policy
// allows it, otherwise the highest allowed version of the list (the
// highest release, else the highest pre-release, in semver order). When
// none is allowed it is 404 with the reason, which the go command reports
// as no matching version.
func (h *Handler) serveLatest(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	what := rt.module + "@latest"
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key:      "latest/" + rt.escModule,
		URL:      upstreamPath(rt.escModule, "@latest"),
		MaxBytes: maxInfoBytes,
	})
	if err != nil {
		h.failed(ctx, w, what, err)
		return
	}
	b, err := readDocument(doc)
	if err != nil {
		h.internalError(ctx, w, "read cached latest", err)
		return
	}
	inf, err := parseInfo(b)
	if err == nil && !canonicalFor(rt.module, inf.Version) {
		err = fmt.Errorf("%w: latest names version %q, not a canonical version of %s", errMalformed, inf.Version, rt.module)
	}
	if err != nil {
		h.malformed(ctx, w, what, err)
		return
	}
	res, err := h.deps.Policy.Evaluate(ctx, coords(rt.module, inf.Version), fixedInfo(inf))
	if err != nil {
		h.internalError(ctx, w, "policy evaluation failed", err)
		return
	}
	res.Listed = true // The client named no version.
	h.auditPage(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), res)
	if !res.Refused() {
		h.writeMetadata(w, r, "application/json", marshalInfo(inf), h.wouldRefuse(res))
		return
	}
	allowed, results, _, err := h.allowedVersions(ctx, r, rt)
	if err != nil {
		h.failed(ctx, w, what, err)
		return
	}
	alt := highest(allowed)
	if alt == "" {
		format.WriteTextError(w, http.StatusNotFound, fmt.Sprintf(
			"%s: the upstream latest version %s is refused by stowhouse policy rule %s, and no other listed version is allowed",
			what, inf.Version, format.RefusalText(res)))
		return
	}
	escAlt, err := module.EscapeVersion(alt)
	if err != nil {
		h.internalError(ctx, w, "escape version", err)
		return
	}
	altInfo, err := h.fetchInfo(ctx, rt.module, rt.escModule, alt, escAlt, true)
	if err != nil {
		h.failed(ctx, w, rt.module+"@"+alt, err)
		return
	}
	h.writeMetadata(w, r, "application/json", marshalInfo(altInfo), h.wouldRefuse(results[alt]))
}

// highest returns the highest release among versions, else the highest
// pre-release, in semver order, or "" when versions is empty.
func highest(versions []string) string {
	var rel, pre string
	for _, v := range versions {
		best := &rel
		if semver.Prerelease(v) != "" {
			best = &pre
		}
		if *best == "" || semver.Compare(v, *best) > 0 {
			*best = v
		}
	}
	if rel != "" {
		return rel
	}
	return pre
}

// writeMetadata writes a metadata response (list or info) with the
// metadata caching headers, a strong ETag over the body and the dry-run
// count, answering If-None-Match with 304.
func (h *Handler) writeMetadata(w http.ResponseWriter, r *http.Request, contentType string, body []byte, would int) {
	hdr := w.Header()
	format.SetMetadataCaching(hdr, h.deps.BaseURL, h.deps.TrustedProxies)
	format.SetDryRunCount(hdr, would)
	tag := etag("go-metadata-v1", contentType, string(body), strconv.Itoa(would))
	hdr.Set("ETag", tag)
	hdr.Set("Content-Type", contentType)
	hdr.Set("X-Content-Type-Options", "nosniff")
	if format.ETagMatches(r.Header.Get("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
