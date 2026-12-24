// Package oci serves oci repositories: container images, Helm charts and
// other OCI artifacts, through the OCI distribution spec that docker,
// crane, oras, helm and cosign speak (ADR 0021).
//
// An oci repository is served under /v2/<repo>/ rather than
// format.MountPath, because the spec fixes /v2/ at the root of the
// registry's host: clients address an image as <host>/<repo>/<image>, the
// first path component naming the stowhouse repository and the rest the
// image ("stowhouse.example.com/images/library/nginx:1.27"). The server
// dispatches /v2/ to the repository's handler; under its mount:
//
//   - GET or HEAD <image>/manifests/<tag or digest> serves the manifest
//     with its media type as Content-Type and Docker-Content-Digest. A tag
//     is resolved to its digest first, and policy decides on the digest.
//   - GET or HEAD <image>/blobs/<digest> serves a blob linked under the
//     image; a GET may ask for one byte range (see range.go).
//   - GET <image>/tags/list lists the image's tags in byte order, paged
//     with n and last as the spec says.
//
// Errors carry the spec's JSON body ({"errors": [{"code", "message"}]}).
// Only hosted repositories exist so far. Writes need auth.ActionWrite and
// deletes auth.ActionDelete on the image name:
//
//   - POST, PATCH, PUT, GET and DELETE under <image>/blobs/uploads/ push
//     blobs (upload.go);
//   - PUT and DELETE of <image>/manifests/<ref> push and delete manifests
//     and tags, and DELETE of <image>/blobs/<digest> unlinks a blob
//     (push.go);
//   - GET <image>/referrers/<digest> lists the manifests whose subject is
//     the digest (referrers.go).
//
// Content is visible per repository and image: a digest held under one
// image is unknown under every other (meta.OCI), so knowing a digest gives
// no access to content the token cannot otherwise reach. Reads need
// auth.ActionRead with the image name as the path, so token path patterns
// ("acme/*") scope images.
//
// Policy judges manifests: the coordinates are oci:<image>@<digest>, with
// the time the manifest was stored as its publish time. Blobs are served
// without a policy evaluation; a client finds them only through a
// manifest, which policy has judged. osv-malicious has no OCI data and is
// refused for oci repositories at validation.
package oci

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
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
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// APIVersionHeader is the header docker checks on /v2/ responses, with
// APIVersion as its value.
const (
	APIVersionHeader = "Docker-Distribution-API-Version"
	APIVersion       = "registry/2.0"
)

// maxTags bounds one tag listing: a client that wants more follows the
// Link header to the next page.
var maxTags = 10_000

// MountPath returns the path prefix oci repository repo is served under:
// "/v2/<repo>/".
func MountPath(repo string) string { return config.OCIPrefix + repo + "/" }

// Format is the oci format. Its zero value is ready to use.
type Format struct{}

var _ format.HostedFormat = Format{}

// Name implements format.Format.
func (Format) Name() string { return config.FormatOCI }

// NewHandler implements format.Format: an oci proxy (see proxy.go).
func (Format) NewHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewProxy(repo, deps)
}

// NewHostedHandler implements format.HostedFormat.
func (Format) NewHostedHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return New(repo, deps)
}

// Handler serves one oci hosted repository. It is safe for concurrent use.
type Handler struct {
	repo   string
	mount  string
	deps   format.Deps
	store  meta.OCI
	hosted *hosted.Repo
	log    *slog.Logger
	// immutableTags are oci.immutable_tags.
	immutableTags []string
	redirect      redirector
	now           func() time.Time
}

// New returns the handler for repo, an oci hosted repository that passed
// config validation, to be mounted at MountPath(repo.Name). deps must pass
// ValidateHosted and have OCI.
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if repo.Format != config.FormatOCI {
		return nil, fmt.Errorf("oci: repository %s has format %s, not %s", repo.Name, repo.Format, config.FormatOCI)
	}
	if deps.OCI == nil {
		return nil, errors.New("format: Deps.OCI is required")
	}
	hr, err := hosted.New(repo, deps, writeStatusError)
	if err != nil {
		return nil, err
	}
	h := &Handler{repo: repo.Name, mount: MountPath(repo.Name), deps: deps, store: deps.OCI, hosted: hr, log: deps.Logger, now: time.Now}
	if repo.OCI != nil {
		h.immutableTags = slices.Clone(repo.OCI.ImmutableTags)
	}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	h.redirect = newRedirector(repo, deps, h.log)
	return h, nil
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(APIVersionHeader, APIVersion)
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), h.mount)
	if !ok {
		WriteError(w, http.StatusNotFound, CodeNameUnknown, "no such route")
		return
	}
	rt, err := ParseRoute(rest)
	if err != nil {
		writeErr(w, err)
		return
	}
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case rt.Kind == KindUploads:
		h.uploads(w, r, rt)
	case rt.Kind == KindManifest && r.Method == http.MethodPut:
		h.putManifest(w, r, rt)
	case rt.Kind == KindManifest && r.Method == http.MethodDelete:
		h.deleteManifest(w, r, rt)
	case rt.Kind == KindBlob && r.Method == http.MethodDelete:
		h.deleteBlob(w, r, rt)
	case !read:
		allow := "GET, HEAD"
		switch rt.Kind {
		case KindManifest:
			allow = "GET, HEAD, PUT, DELETE"
		case KindBlob:
			allow = "GET, HEAD, DELETE"
		}
		w.Header().Set("Allow", allow)
		WriteError(w, http.StatusMethodNotAllowed, CodeUnsupported, "method not allowed")
	case rt.Kind == KindManifest:
		h.manifest(w, r, rt)
	case rt.Kind == KindBlob:
		h.blob(w, r, rt)
	case rt.Kind == KindReferrers:
		h.referrers(w, r, rt)
	default:
		h.tags(w, r, rt)
	}
}

// coords are the coordinates of image name, at digest d when it is not
// zero.
func coords(name string, d blob.Digest) coord.Coordinates {
	c := coord.Coordinates{Ecosystem: config.FormatOCI, Name: name}
	if !d.IsZero() {
		c.Version = d.String()
	}
	return c
}

// publishTime is the policy.Provider of a manifest stored at t: its
// digest (the coordinates' version) is the artifact digest the signature
// and provenance rules bind bundles to.
func publishTime(t time.Time) policy.Provider {
	return policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, Published: t, ArtifactDigest: c.Version}, nil
	})
}

// storedBy is the policy.Provider of manifest m of a hosted repository,
// asked for by the principal of ctx: publishTime's facts and, when that
// principal is the one that stored m, the time it did
// (policy.VersionInfo.OwnPush), which a signature or provenance rule's
// signing_grace counts from. An anonymous request never is that
// principal, whoever stored m.
func storedBy(ctx context.Context, m meta.OCIManifest) policy.Provider {
	var own time.Time
	if p := auth.Principal(ctx); p != auth.Anonymous && p != "" && p == m.CreatedBy {
		own = m.CreatedAt
	}
	return policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, Published: m.CreatedAt, ArtifactDigest: c.Version, OwnPush: own}, nil
	})
}

// manifest serves the manifest rt names, by tag or digest.
func (h *Handler) manifest(w http.ResponseWriter, r *http.Request, rt Route) {
	ctx := r.Context()
	if err := h.hosted.Authorize(r, auth.ActionRead, rt.Name); err != nil {
		h.hosted.Fail(w, r, coords(rt.Name, blob.Digest{}), err)
		return
	}
	ref, err := ParseReference(rt.Reference)
	if err != nil {
		writeErr(w, err)
		return
	}
	unknown := func() {
		WriteError(w, http.StatusNotFound, CodeManifestUnknown, "manifest unknown: "+rt.Name+manifestSuffix(rt.Reference))
	}
	d := ref.Digest
	if ref.Tag != "" {
		d, err = h.store.GetOCITag(ctx, h.repo, rt.Name, ref.Tag)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			unknown()
			return
		case err != nil:
			h.hosted.Fail(w, r, coords(rt.Name, blob.Digest{}), err)
			return
		}
	}
	c := coords(rt.Name, d)
	m, err := h.store.GetOCIManifest(ctx, h.repo, rt.Name, d)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		unknown()
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	// A signature or attestation is judged by its subject's verdict.
	judged := m
	switch s, ok, err := h.hostedSubject(ctx, rt.Name, ref.Tag, m); {
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	case ok:
		judged = s
	}
	res, ok := h.judge(w, r, rt.Name, judged)
	if !ok {
		return
	}
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	contentHeaders(hdr, d, m.MediaType, m.Size)
	if noneMatch(r.Header.Get("If-None-Match"), hdr.Get("ETag")) {
		h.deps.Touch(h.repo, c)
		hdr.Del("Content-Length")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.serve(w, r, c, d, &res, nil)
}

// judge evaluates the repository's policy for manifest m of image name,
// answering a refusal (403, audited) or a failure itself: ok is false
// then.
func (h *Handler) judge(w http.ResponseWriter, r *http.Request, name string, m meta.OCIManifest) (policy.Result, bool) {
	ctx := r.Context()
	c := coords(name, m.Digest)
	res, err := h.deps.Policy.Evaluate(ctx, c, storedBy(ctx, m))
	switch {
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return policy.Result{}, false
	case res.Refused():
		if err := h.deps.Audit.Decision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), res); err != nil {
			h.log.ErrorContext(ctx, "oci: audit decision", "repo", h.repo, "coords", c.String(), "err", err)
		}
		WriteError(w, http.StatusForbidden, CodeDenied,
			fmt.Sprintf("%s@%s is refused by stowhouse policy rule %s", name, m.Digest, refusalText(res)))
		return policy.Result{}, false
	}
	return res, true
}

// blob serves the blob rt names.
func (h *Handler) blob(w http.ResponseWriter, r *http.Request, rt Route) {
	ctx := r.Context()
	c := coords(rt.Name, blob.Digest{})
	if err := h.hosted.Authorize(r, auth.ActionRead, rt.Name); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	d, err := ParseDigest(rt.Reference)
	if err != nil {
		writeErr(w, err)
		return
	}
	link, err := h.store.GetOCIBlobLink(ctx, h.repo, rt.Name, d)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		WriteError(w, http.StatusNotFound, CodeBlobUnknown, "blob unknown: "+rt.Name+"@"+d.String())
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	info, err := h.deps.Blobs.Stat(ctx, d)
	if err != nil {
		h.hosted.Fail(w, r, c, fmt.Errorf("oci: blob %s of %s: %w", d, rt.Name, err))
		return
	}
	hdr := w.Header()
	contentHeaders(hdr, d, "application/octet-stream", info.Size)
	hdr.Set("Accept-Ranges", "bytes")
	if noneMatch(r.Header.Get("If-None-Match"), hdr.Get("ETag")) {
		hdr.Del("Content-Length")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	var rng *format.ByteRange
	if v := r.Header.Get("Range"); v != "" && r.Method == http.MethodGet && ifRange(r.Header.Get("If-Range"), hdr.Get("ETag")) {
		br, ok, satisfiable := format.ParseByteRange(v, info.Size)
		switch {
		case ok && !satisfiable:
			hdr.Set("Content-Range", format.UnsatisfiedContentRange(info.Size))
			WriteError(w, http.StatusRequestedRangeNotSatisfiable, CodeSizeInvalid, "range "+quote(v)+" is outside the blob")
			return
		case ok && link.Size > 0 && link.Size != info.Size:
			// A range is not checked against the digest (ADR 0021), so
			// the size the link was stored with is what tells a truncated
			// or grown blob from a sound one.
			hdr.Del("Accept-Ranges")
			h.hosted.Fail(w, r, c, fmt.Errorf("oci: %w: blob %s of %s is %d bytes in the store, linked with %d", errBlobSize, d, rt.Name, info.Size, link.Size))
			return
		case ok:
			// A link not measured yet (size 0) has no size to compare,
			// so its range is served from a read of the whole blob,
			// which checks the digest. It costs that read for every
			// range until the usage reconcile job measures the link.
			br.Checked = link.Size == 0
			rng = &br
		}
	}
	// A link of another size, or of one not measured yet, is served here,
	// where the digest is checked.
	if link.Size == info.Size && h.redirect.wants(r) {
		if u := h.redirect.sign(r, d, info.Size); u != nil {
			h.redirect.answer(w, r, u, audit.Serve{Coordinates: c, Digest: d.String(), Cache: "hosted"})
			return
		}
	}
	h.serve(w, r, c, d, nil, rng)
}

// serve answers a manifest or blob request whose headers are set: HEAD
// with no body, GET streaming the blob of d, or with rng only that range
// of it (206). res is the policy verdict of a manifest, nil for a blob.
func (h *Handler) serve(w http.ResponseWriter, r *http.Request, c coord.Coordinates, d blob.Digest, res *policy.Result, rng *format.ByteRange) {
	ctx := r.Context()
	if r.Method == http.MethodHead {
		// HEAD sends no bytes; the blob must still be there.
		if _, err := h.deps.Blobs.Stat(ctx, d); err != nil {
			h.hosted.Fail(w, r, c, fmt.Errorf("oci: content %s: %w", d, err))
			return
		}
		if res != nil && !inquiry.Active(ctx) {
			// A client checking a manifest by tag or digest (docker pull
			// of an image it holds) uses it: retention counts it.
			h.deps.Touch(h.repo, c)
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	body, err := openBlob(ctx, h.deps.Blobs, d, rng)
	if err != nil {
		h.hosted.Fail(w, r, c, fmt.Errorf("oci: content %s: %w", d, err))
		return
	}
	defer body.Close()
	status := http.StatusOK
	if rng != nil {
		hdr := w.Header()
		hdr.Set("Content-Range", rng.ContentRange())
		hdr.Set("Content-Length", strconv.FormatInt(rng.Len(), 10))
		status = http.StatusPartialContent
	}
	w.WriteHeader(status)
	n, err := format.CopyHoldingLast(w, body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "oci: content stream failed", "repo", h.repo, "coords", c.String(), "digest", d.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	if res != nil {
		// A manifest: the image's layers follow it and count nothing.
		h.deps.Downloaded(h.repo, c, "")
	}
	err = h.deps.Audit.Serve(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), audit.Serve{
		Coordinates: c, Policy: res, Size: n, Digest: d.String(), Cache: "hosted",
	})
	if err != nil {
		h.log.ErrorContext(ctx, "oci: audit serve", "repo", h.repo, "coords", c.String(), "err", err)
	}
}

// tagList is the body of a tag listing.
type tagList struct {
	Name string   `json:"name"`
	Tags []string `json:"tags"`
}

// tags lists the tags of the image rt names: all of them (at most
// maxTags), or with n the first n after last.
func (h *Handler) tags(w http.ResponseWriter, r *http.Request, rt Route) {
	ctx := r.Context()
	c := coords(rt.Name, blob.Digest{})
	if err := h.hosted.Authorize(r, auth.ActionRead, rt.Name); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	q := r.URL.Query()
	limit, last := maxTags, q.Get("last")
	if v := q.Get("n"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			WriteError(w, http.StatusBadRequest, CodeUnsupported, "n must be a non-negative integer")
			return
		}
		limit = min(n, maxTags)
	}
	tags, err := h.store.ListOCITags(ctx, meta.OCITagFilter{Repo: h.repo, Name: rt.Name, After: last, Limit: limit + 1})
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	// A group passes its client's last on: an empty page after it must not
	// claim a name this repository does not hold (ADR 0041).
	if len(tags) == 0 && (last == "" || format.GroupRead(r, h.repo)) {
		ok, err := h.store.HasOCIName(ctx, h.repo, rt.Name)
		switch {
		case err != nil:
			h.hosted.Fail(w, r, c, err)
			return
		case !ok:
			WriteError(w, http.StatusNotFound, CodeNameUnknown, "repository name not known to registry: "+h.repo+"/"+rt.Name)
			return
		}
	}
	if len(tags) > limit {
		tags = tags[:limit]
		if limit > 0 {
			next := url.Values{"n": {strconv.Itoa(limit)}, "last": {tags[limit-1]}}
			w.Header().Set("Link", "<"+h.mount+rt.Name+"/tags/list?"+next.Encode()+`>; rel="next"`)
		}
	}
	w.Header().Set("Cache-Control", "no-cache")
	writeJSON(w, tagList{Name: h.repo + "/" + rt.Name, Tags: tags})
}

// contentHeaders sets the headers of a manifest or blob response.
func contentHeaders(hdr http.Header, d blob.Digest, contentType string, size int64) {
	hdr.Set("Content-Type", contentType)
	hdr.Set("Content-Length", strconv.FormatInt(size, 10))
	hdr.Set("Docker-Content-Digest", d.String())
	hdr.Set("ETag", `"`+d.String()+`"`)
	hdr.Set("X-Content-Type-Options", "nosniff")
}

// manifestSuffix renders a reference after an image name: "@<digest>" or
// ":<tag>".
func manifestSuffix(ref string) string {
	if strings.Contains(ref, ":") {
		return "@" + ref
	}
	return ":" + ref
}

// refusalText is a refusal as shown to a client: "<rule>: <reason>".
func refusalText(res policy.Result) string {
	if res.Rule == "" {
		return string(res.Verdict) + ": " + res.Reason
	}
	return res.Rule + ": " + res.Reason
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

func writeJSON(w http.ResponseWriter, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(append(b, '\n'))
}
