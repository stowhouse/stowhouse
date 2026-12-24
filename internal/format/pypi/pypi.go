// Package pypi serves a PyPI proxy repository through the simple repository
// API (PEP 503, PEP 691): project pages in JSON or HTML, chosen by the
// Accept header, and the distribution files and PEP 658 metadata files they
// list, with policy applied to every version.
//
// A project page is rewritten, never passed through (ADR 0003): files of
// versions the policy refuses are removed, refused versions leave the PEP
// 700 "versions" list, and every file URL points back at stowhouse so the
// download comes through the same policy. A direct file request for a
// refused version is answered 403 with the reason as plain text, because
// metadata rewriting is a convenience for the resolver and the file path is
// the enforcement boundary. (pip and uv print the status, not the body, so
// the reason reaches the operator through the audit log; the body is for a
// human with curl.)
//
// Upstream is asked for the PEP 691 JSON form only
// (application/vnd.pypi.simple.v1+json), the single cached source; the HTML
// forms are rendered from it, as the npm handler derives its abbreviated
// packument from the full one, so each project costs one upstream document
// and one cache entry whatever its clients ask for. The upstream index must
// therefore implement PEP 691 (PyPI, devpi, Artifactory and Nexus do). Its
// api-version must be 1.x; PEP 700's per-file "upload-time" (api-version
// 1.1) is the publish time the min-age rule uses.
//
// A version's publish time is the earliest upload-time among its files,
// which is when the version first became installable, and policy decides
// per version from it. Files added to an old release later (PyPI allows new
// wheels for an existing version) are then judged on their own as well:
// each file of an allowed version goes through the repository's min-age
// rules with its own upload-time (policy.Engine.EvaluateUpload), and a file
// younger than the minimum age is dropped from the page and refused on
// download, with on_error deciding for a file without an upload-time and
// dry_run reporting without refusing, exactly as for versions. A version
// whose every file is refused this way leaves "versions" too. A version
// none of whose files has an upload-time has no publish time, and the
// min-age rule applies its on_error; stowhouse does not fall back to
// PyPI's JSON API (/pypi/<name>/json), which would cost a second upstream
// document per project for indexes that predate PEP 700.
//
// The JSON API is served too (ADR 0104, jsonapi.go), at
// /pypi/<name>/json and /pypi/<name>/<version>/json. Which versions and
// files it shows comes from the same page and the same evaluation as the
// simple API's; the upstream's JSON API is asked only what the page does
// not say, about the one version described.
//
// Versions are attributed per file, from the file name (see fileVersion):
// a file whose name has no readable version (Windows installers, RPMs, a
// file of another project) is never listed or served, and a version with no
// attributable file is left out of "versions", as there is nothing to
// install. Policy coordinates are pypi:<normalised name>@<version>, the
// version PEP 440-normalised when it parses (see versionKey).
//
// The project list at /simple/ is answered 404 unless the repository sets
// pypi.project_list (ADR 0104, projectlist.go): PyPI's has close to a
// million entries and installers never request it.
//
// Pages can be several megabytes (thousands of files for numpy or boto3),
// so like the npm packument rewrite this one streams with
// encoding/json/jsontext in two passes over the cached document: the first
// collects each file's upload time (and the file a download asks for),
// the policy evaluates every version in one batch and then each file of the
// allowed versions, and the second writes the page. Memory follows the number of files and versions, not the
// document's size.
package pypi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// Format is the PyPI format. Its zero value is ready to use.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return config.FormatPyPI }

// NewHandler implements format.Format.
func (Format) NewHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return New(repo, deps)
}

// Handler serves one PyPI proxy repository. It is safe for concurrent use.
type Handler struct {
	repo  string
	mount string
	deps  format.Deps
	log   *slog.Logger
	// patterns are upstream.include and upstream.exclude.
	patterns format.UpstreamFilter
	// projectList is pypi.project_list: whether /simple/ is served.
	projectList bool
}

// New returns the handler for repo, which must be a pypi repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatPyPI {
		return nil, errors.New("pypi: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatPyPI)
	}
	h := &Handler{
		repo:  repo.Name,
		mount: format.MountPath(repo.Name),
		deps:  deps,
		log:   deps.Logger,

		patterns:    format.NewUpstreamFilter(repo),
		projectList: repo.PyPI != nil && repo.PyPI.ProjectList,
	}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

// ServeHTTP routes GET and HEAD requests below the mount path.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), strings.TrimSuffix(h.mount, "/"))
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed: this is a read-only proxy repository")
		return
	}
	rt, err := parsePath(rest)
	if err != nil {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if rt.kind != routeRoot {
		if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, coord.Coordinates{Ecosystem: config.FormatPyPI, Name: rt.project, Version: rt.version}); refused {
			format.WriteTextError(w, http.StatusForbidden, msg)
			return
		}
	}
	switch rt.kind {
	case routeRoot:
		h.serveProjects(w, r)
	case routeRedirect:
		loc := format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo) + projectPath(rt.project)
		w.Header().Set("Location", loc)
		w.WriteHeader(http.StatusMovedPermanently)
	case routeProject:
		h.serveProject(w, r, rt.project)
	case routeFile:
		h.serveFile(w, r, rt)
	case routeIntegrity:
		h.serveIntegrity(w, r, rt)
	case routeJSON:
		h.serveJSON(w, r, rt)
	}
}

// indexKey is the upstream cache key of a project's JSON page.
func indexKey(project string) string { return "simple/" + project }

// index returns the cached JSON page for project.
func (h *Handler) index(ctx context.Context, project string) (*upstream.Document, error) {
	return fetchIndex(ctx, h.deps.Upstream, project)
}

// fetchIndex returns up's cached JSON page for project.
func fetchIndex(ctx context.Context, up *upstream.Client, project string) (*upstream.Document, error) {
	return up.Document(ctx, upstream.DocumentRequest{
		Key:    indexKey(project),
		URL:    projectPath(project),
		Header: http.Header{"Accept": {mediaJSON}},
	})
}

// upstreamFailed answers an upstream error and logs what the client is not
// told.
func (h *Handler) upstreamFailed(ctx context.Context, w http.ResponseWriter, what string, err error) {
	status, msg := format.UpstreamStatus(err)
	if status != http.StatusNotFound {
		h.log.WarnContext(ctx, "pypi: upstream request failed", "repo", h.repo, "what", what, "err", err)
	}
	format.SetRetryAfter(w, err)
	format.WriteTextError(w, status, msg+": "+what)
}

// documentFailed answers a failure to read or parse a cached project page.
// nameMatches checks the upstream page's "name", PEP 503-normalised,
// against the requested (normalised) project. A page for another project
// (or with no name) means upstream answered for something other than what
// policy is about to evaluate, so it is answered 502 and logged; nameMatches
// reports whether the caller may continue.
func (h *Handler) nameMatches(ctx context.Context, w http.ResponseWriter, project, got string) bool {
	if got != "" && normalize(got) == project {
		return true
	}
	h.log.WarnContext(ctx, "pypi: upstream project page name does not match the request",
		"repo", h.repo, "project", project, "page_name", got)
	format.WriteTextError(w, http.StatusBadGateway,
		fmt.Sprintf("upstream project page for %s names a different project (%q)", project, got))
	return false
}

func (h *Handler) documentFailed(ctx context.Context, w http.ResponseWriter, project string, doc *upstream.Document, err error) {
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, errMalformed) {
		h.log.WarnContext(ctx, "pypi: malformed upstream project page", "repo", h.repo, "project", project,
			"content_type", doc.ContentType, "err", err)
		format.WriteTextError(w, http.StatusBadGateway,
			"upstream project page for "+project+" is not a valid PEP 691 JSON document")
		return
	}
	h.log.ErrorContext(ctx, "pypi: read cached project page", "repo", h.repo, "project", project, "err", err)
	format.WriteTextError(w, http.StatusInternalServerError, "internal error")
}
