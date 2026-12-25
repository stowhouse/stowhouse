package ui

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/builds"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/promote"
	"github.com/stowhouse/stowhouse/internal/session"
)

// BuildsPath lists the recorded CI builds (ADR 0112); one is at
// /ui/builds/<name>/<number>, with a "/" in the name as %2F. The pages only
// read: CI records, promotes and deletes through the API.
const BuildsPath = "/ui/builds"

func (h *Handler) buildRoutes() []route {
	return []route{
		{"GET " + BuildsPath, h.buildList},
		{"GET " + BuildsPath + "/{name}/{number}", h.build},
	}
}

func buildPath(name, number string) string {
	return BuildsPath + "/" + url.PathEscape(name) + "/" + url.PathEscape(number)
}

// buildsOfPath lists the builds that a version of a hosted repository, or a
// generic file (version ""), came from.
func buildsOfPath(repo, name, version string) string {
	v := url.Values{"repository": {repo}, "package": {name}, "version": {version}}
	if version == "" {
		v = url.Values{"repository": {repo}, "path": {name}}
	}
	return BuildsPath + "?" + v.Encode()
}

type buildArtifactRow struct {
	meta.BuildArtifact
	// Path is the page of what is stored, "" for what is gone.
	Path string
}

// Digest is an image's digest, shortened.
func (a buildArtifactRow) Digest() string {
	if d, err := blob.ParseDigest(a.Version); err == nil {
		return shortDigest(d)
	}
	return a.Version
}

func buildArtifactRows(as []meta.BuildArtifact) []buildArtifactRow {
	out := make([]buildArtifactRow, len(as))
	for i, a := range as {
		out[i] = buildArtifactRow{BuildArtifact: a}
		if a.State != meta.BuildArtifactGone {
			out[i].Path = versionPath(a.Repo, a.Name, a.Version)
			if a.Ecosystem == config.FormatOCI {
				out[i].Path = packagePath(a.Repo, a.Name)
			}
		}
	}
	return out
}

type buildRow struct {
	builds.View
	Path string
}

type buildsPage struct {
	Name string
	// Of is the artifact whose builds are listed, or nil.
	Of     *builds.DocumentArtifact
	Builds []buildRow
	// NextURL and FirstURL are as promotionsPage has them.
	NextURL, FirstURL string
}

// buildCaller is who reads builds and releases here: every admin and viewer all of them,
// anyone else what lies in repositories they may read.
func (h *Handler) buildCaller(w http.ResponseWriter, r *http.Request, id session.Identity) (builds.Caller, bool) {
	if h.builds == nil || h.releases == nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "This server does not record builds and releases."})
		return builds.Caller{}, false
	}
	c, ok := promote.SessionCaller(id, "")
	if !ok {
		h.fail(w, r, id, fmt.Errorf("ui: builds: %w", api.ErrForbidden))
	}
	return c, ok
}

// failBuild answers an error of the builds service. What the caller may not
// read is not told from what is not there.
func (h *Handler) failBuild(w http.ResponseWriter, r *http.Request, id session.Identity, err error, notFound string) {
	status, msg, ok := builds.Status(err)
	switch {
	case !ok:
		h.fail(w, r, id, err)
	case errors.Is(err, builds.ErrNotFound), errors.Is(err, builds.ErrForbidden):
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: notFound})
	default:
		h.problem(w, r, id, api.Problem{Status: status, Message: "This cannot be shown: " + msg + "."})
	}
}

func (h *Handler) buildList(w http.ResponseWriter, r *http.Request, id session.Identity) {
	c, ok := h.buildCaller(w, r, id)
	if !ok {
		return
	}
	f, err := builds.ParseList(r)
	if err != nil {
		h.failBuild(w, r, id, err, "")
		return
	}
	f.Name = strings.TrimSpace(f.Name)
	vs, next, err := h.builds.List(r.Context(), c, f)
	if err != nil {
		h.failBuild(w, r, id, err, "There is no such version or file that you may read.")
		return
	}
	p := buildsPage{Name: f.Name, Of: f.Artifact}
	for _, v := range vs {
		p.Builds = append(p.Builds, buildRow{v, buildPath(v.Name, v.Number)})
	}
	q := r.URL.Query()
	q.Del("before")
	if f.Name == "" {
		q.Del("name")
	}
	if f.Before > 0 {
		p.FirstURL = strings.TrimSuffix(BuildsPath+"?"+q.Encode(), "?")
	}
	if next > 0 {
		q.Set("before", strconv.FormatInt(next, 10))
		p.NextURL = BuildsPath + "?" + q.Encode()
	}
	h.render(w, r, http.StatusOK, "builds.html", view{Title: "Builds", Nav: "builds", ID: id, Page: p})
}

type buildDiff struct {
	From      builds.View
	FromPath  string
	Added     []buildArtifactRow
	Removed   []buildArtifactRow
	Changed   []buildChangeRow
	Unchanged int
	// Used is what differs in what the builds used.
	Used builds.Diff
}

type buildChangeRow struct{ From, To buildArtifactRow }

type buildPage struct {
	builds.View
	Path, NamePath string
	Rows           []buildArtifactRow
	// Compare is the number asked to compare with; Diff is nil without one.
	Compare string
	Diff    *buildDiff
}

func (h *Handler) build(w http.ResponseWriter, r *http.Request, id session.Identity) {
	c, ok := h.buildCaller(w, r, id)
	if !ok {
		return
	}
	name, number := r.PathValue("name"), r.PathValue("number")
	const missing = "There is no such build, or none of what it published is yours to read."
	from := strings.TrimSpace(r.URL.Query().Get("compare"))
	p := buildPage{Path: buildPath(name, number), NamePath: BuildsPath + "?" + url.Values{"name": {name}}.Encode(), Compare: from}
	if from == "" {
		v, err := h.builds.Get(r.Context(), c, name, number)
		if err != nil {
			h.failBuild(w, r, id, err, missing)
			return
		}
		p.View = v
	} else {
		d, err := h.builds.Diff(r.Context(), c, name, from, number)
		if err != nil {
			h.failBuild(w, r, id, err, missing)
			return
		}
		p.View = d.To
		p.Diff = &buildDiff{From: d.From, FromPath: buildPath(name, from), Added: buildArtifactRows(d.Added), Removed: buildArtifactRows(d.Removed), Unchanged: d.Unchanged, Used: d}
		for _, ch := range d.Changed {
			rows := buildArtifactRows([]meta.BuildArtifact{ch.From, ch.To})
			p.Diff.Changed = append(p.Diff.Changed, buildChangeRow{rows[0], rows[1]})
		}
	}
	p.Rows = buildArtifactRows(p.Artifacts)
	h.render(w, r, http.StatusOK, "build.html", view{Title: "Build " + name + " " + number, Nav: "builds", ID: id, Page: p})
}
