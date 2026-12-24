// Package npm serves an npm proxy repository: packuments (full and
// abbreviated) and tarballs, with policy applied to every version.
//
// A packument is rewritten, never passed through (ADR 0003): versions the
// policy refuses are removed from "versions" and "time", dist-tags that
// pointed at them are repointed or dropped, and every tarball URL points
// back at stowhouse so the download comes through the same policy. A direct
// tarball request for a refused version is answered 403 with the reason,
// which npm prints, because metadata rewriting is a convenience for the
// resolver and the tarball path is the enforcement boundary.
//
// Packuments can be tens of megabytes (thousands of versions, a readme per
// version in older documents), so the rewrite streams with
// encoding/json/jsontext and holds one version manifest at a time, never the
// document. Policy needs every version's publish time before the first
// version is written, and dist-tags (which precede "versions" in registry
// output) need every verdict, while "time" usually comes after "versions".
// The handler therefore makes two passes over the cached document, which
// the upstream client keeps in the blob store: the first collects version
// names and publish times, the policy evaluates every version, and the
// second writes the rewritten document. Memory is proportional to the
// number of versions (a name and a time each), not to the document's size.
//
// Abbreviated packuments (Accept: application/vnd.npm.install-v1+json) are
// derived from the cached full packument rather than fetched separately: the
// registry's abbreviated form has no "time" map, so it cannot drive the
// min-age rule, and fetching both forms would double upstream traffic for
// every package. The derivation keeps exactly the fields the registry keeps
// (see corgiFields), which the tests check against recorded registry
// output.
package npm

import (
	"context"
	"log/slog"
	"net/http"
	"strings"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
)

// Content types npm uses.
const (
	contentTypeJSON        = "application/json"
	contentTypeAbbreviated = "application/vnd.npm.install-v1+json"
)

// Format is the npm format. Its zero value is ready to use.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return config.FormatNPM }

// NewHandler implements format.Format.
func (Format) NewHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return New(repo, deps)
}

// Handler serves one npm proxy repository. It is safe for concurrent use.
type Handler struct {
	repo  string
	mount string
	deps  format.Deps
	log   *slog.Logger
	// patterns are upstream.include and upstream.exclude.
	patterns format.UpstreamFilter
	// hints sets the provenance rules' metadata hint from each version's
	// dist.attestations: true for a proxy, false for a hosted
	// repository (see versionInfos).
	hints bool
}

// New returns the handler for repo, which must be an npm repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatNPM {
		return nil, &formatMismatchError{repo: repo.Name, got: repo.Format}
	}
	h := &Handler{
		repo:  repo.Name,
		mount: format.MountPath(repo.Name),
		deps:  deps,
		log:   deps.Logger,
		hints: true,

		patterns: format.NewUpstreamFilter(repo),
	}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

type formatMismatchError struct{ repo, got string }

func (e *formatMismatchError) Error() string {
	return "npm: repository " + e.repo + " has format " + e.got + ", not " + config.FormatNPM
}

// ServeHTTP routes GET and HEAD requests, and npm audit, below the mount
// path.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), strings.TrimSuffix(h.mount, "/"))
	if !ok {
		format.WriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if IsAudit(r, rest) {
		h.serveAudit(w, r, rest)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		format.WriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed: this is a read-only proxy repository")
		return
	}
	switch rest {
	case whoamiPath:
		if h.authenticated(w, r) {
			writeWhoami(w, r)
		}
		return
	case searchPath:
		if h.authenticated(w, r) {
			h.searcher().serve(w, r, h.log.ErrorContext)
		}
		return
	}
	rt, err := parsePath(rest)
	if err != nil {
		format.WriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if rt.name != "" {
		if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, coord.Coordinates{Ecosystem: config.FormatNPM, Name: rt.name, Version: rt.version}); refused {
			format.WriteJSONError(w, http.StatusForbidden, msg)
			return
		}
	}
	switch rt.kind {
	case routePing:
		w.Header().Set("Content-Type", contentTypeJSON)
		_, _ = w.Write([]byte("{}\n"))
	case routePackument:
		h.servePackument(w, r, rt.name)
	case routeTarball:
		h.serveTarball(w, r, rt.name, rt.file)
	case routeAttestations:
		h.serveAttestations(w, r, rt.name, rt.version)
	case routeKeys:
		h.serveKeys(w, r)
	}
}

// authenticated reports whether the request presented credentials,
// answering 401 itself when it did not (and authentication is on).
func (h *Handler) authenticated(w http.ResponseWriter, r *http.Request) bool {
	if h.deps.Auth == nil || !auth.IdentityFrom(r.Context()).IsAnonymous() {
		return true
	}
	h.deps.Auth.Deny(w, r, h.repo, h.deps.Auth.Authorize(auth.Identity{}, h.repo, auth.ActionWrite, ""))
	return false
}

// searcher is the npm search of the proxy: the packages it has served
// whose names it would serve now. A name the upstream patterns refuse, or
// that is internal, has no packument here and is not shown either; for
// versions that policy refuses see search.go.
func (h *Handler) searcher() *searcher {
	return &searcher{
		index:   h.deps.Search,
		members: []searchMember{{name: h.repo, patterns: h.patterns}},
		canRead: func(string) bool { return true },
		internalNames: func(ctx context.Context, names []string) (map[string]bool, error) {
			return h.deps.Policy.InternalNames(ctx, config.FormatNPM, names)
		},
	}
}

// packumentKey is the upstream cache key of a package's full packument.
func packumentKey(name string) string { return "packument/" + name }

// upstreamFailed answers an upstream error and logs what the client is not
// told.
func (h *Handler) upstreamFailed(ctx context.Context, w http.ResponseWriter, what string, err error) {
	status, msg := format.UpstreamStatus(err)
	if status != http.StatusNotFound {
		h.log.WarnContext(ctx, "npm: upstream request failed", "repo", h.repo, "what", what, "err", err)
	}
	format.SetRetryAfter(w, err)
	format.WriteJSONError(w, status, msg+": "+what)
}
