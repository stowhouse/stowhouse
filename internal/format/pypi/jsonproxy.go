package pypi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// serveJSON answers a JSON API request of a proxy from the project's cached
// simple page and the upstream's document of the version described.
func (h *Handler) serveJSON(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	doc, err := h.index(ctx, rt.project)
	if err != nil {
		h.upstreamFailed(ctx, w, rt.project, err)
		return
	}
	sum, err := scan(doc.Body, rt.project, "")
	_ = doc.Body.Close()
	if err != nil {
		h.documentFailed(ctx, w, rt.project, doc, err)
		return
	}
	if !h.nameMatches(ctx, w, rt.project, sum.name) {
		return
	}
	var describing error
	h.writeJSONAPI(w, r, rt, sum, func() (io.ReadCloser, error) {
		body, _, err := h.deps.Blobs.Get(ctx, doc.Digest)
		return body, err
	}, func(ctx context.Context, key string, files []fileEntry) (described, error) {
		d, err := h.describeUpstream(ctx, rt.project, key, sum, files)
		describing = err
		return d, err
	}, func(err error) {
		if errors.Is(err, errVulnerabilities) {
			h.log.WarnContext(ctx, "pypi: malformed upstream JSON API document", "repo", h.repo, "project", rt.project, "err", err)
			format.WriteTextError(w, http.StatusBadGateway, "the vulnerabilities in the upstream's JSON API document of "+rt.project+" cannot be read")
			return
		}
		if describing != nil {
			h.upstreamFailed(ctx, w, rt.project+": its JSON API document", err)
			return
		}
		h.documentFailed(ctx, w, rt.project, doc, err)
	})
}

// describeUpstream tells of version key of project what the page sum does
// not: from the upstream's JSON API or, where it has none, from the core
// metadata (PEP 658) of one of files, those of the version that are served.
// With neither, only the name is known. A failure of the upstream is an
// error and never a reason for the next source: the answer would then lack
// the vulnerabilities, or the dependencies, for as long as it is cached by
// the client.
func (h *Handler) describeUpstream(ctx context.Context, project, key string, sum *summary, files []fileEntry) (described, error) {
	doc, err := h.releaseDocument(ctx, project, key)
	switch {
	case err == nil:
		b, err := io.ReadAll(io.LimitReader(doc.Body, maxReleaseDocument+1))
		_ = doc.Body.Close()
		if err == nil && len(b) > maxReleaseDocument {
			// Cached by a release that had no limit.
			err = upstream.ErrTooLarge
		}
		if err != nil {
			return described{}, fmt.Errorf("pypi: read JSON API document for %s %s: %w", project, key, err)
		}
		d, err := decodeDescribed(b, project, key)
		if !errors.Is(err, errNotJSONAPI) {
			return d, err
		}
		// An index that answers every path with a page of its own.
		h.log.InfoContext(ctx, "pypi: the upstream's answer is not a JSON API document; using the simple API",
			"repo", h.repo, "project", project, "version", key, "content_type", doc.ContentType, "err", err)
	case !noJSONAPI(err):
		return described{}, err
	}
	fields, err := h.upstreamCoreMetadata(ctx, project, key, sum, files)
	if err != nil {
		return described{}, err
	}
	return described{info: infoFrom(project, fields)}, nil
}

// noJSONAPI reports whether err, of a request for a JSON API document, says
// that the upstream has none, rather than that it failed.
func noJSONAPI(err error) bool {
	if errors.Is(err, upstream.ErrNotFound) {
		return true
	}
	var se *upstream.StatusError
	if !errors.As(err, &se) {
		return false
	}
	switch se.Code {
	case http.StatusBadRequest, http.StatusMethodNotAllowed, http.StatusNotAcceptable, http.StatusNotImplemented:
		return true
	}
	return false
}

// upstreamCoreMetadata returns the core metadata fields of one of files, a
// wheel's when there is one, or nil when the page offers none (PEP 658) or
// the file's download is refused: rules that need the artifact's own facts
// only hint at a listing, and the metadata is not served past them. It is
// fetched and cached as a client's request for it is.
func (h *Handler) upstreamCoreMetadata(ctx context.Context, project, key string, sum *summary, files []fileEntry) (infoFields, error) {
	has := func(f fileEntry) bool { return f.metadata }
	i := slices.IndexFunc(files, func(f fileEntry) bool { return has(f) && strings.HasSuffix(strings.ToLower(f.filename), ".whl") })
	if i < 0 {
		i = slices.IndexFunc(files, has)
	}
	if i < 0 {
		return nil, nil
	}
	f := &files[i]
	c := coord.Coordinates{Ecosystem: config.FormatPyPI, Name: project, Version: key}
	res, err := h.deps.Policy.Evaluate(ctx, c, policy.WithLicences(fileFacts(sum.releases, f), h.upstreamLicences))
	if err != nil {
		return nil, fmt.Errorf("pypi: policy evaluation of %s: %w", c, err)
	}
	if res.Refused() {
		return nil, nil
	}
	src, err := h.fileUpstreamURL(f.url, project, true)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", upstream.ErrURLRefused, err)
	}
	expect, integrity := digests(f.metadataHashes)
	art, err := h.deps.Upstream.Artifact(ctx, upstream.ArtifactRequest{
		Key:       meta.ArtifactKey{Coordinates: c, Filename: f.filename + metadataSuffix},
		URL:       src,
		Expect:    expect,
		Integrity: integrity,
	})
	if errors.Is(err, upstream.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer art.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(art.Body, maxCoreMetadata+1))
	if err != nil {
		return nil, fmt.Errorf("pypi: read core metadata of %s: %w", c, err)
	}
	if len(raw) > maxCoreMetadata {
		return nil, fmt.Errorf("%w: core metadata of %s", upstream.ErrTooLarge, c)
	}
	form := newUploadForm()
	parseCoreMetadata(raw, form.fields)
	return form.fields, nil
}
