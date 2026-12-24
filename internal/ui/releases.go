package ui

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/builds"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// ReleasesPath lists the releases (ADR 0127); one is at
// /ui/releases/<name>/<version>, with a "/" in the name as %2F. The pages only
// read: releases are made and promoted through the API.
const ReleasesPath = "/ui/releases"

const noRelease = "There is no such release, or none of its versions is yours to read."

func (h *Handler) releaseRoutes() []route {
	const one = "GET " + ReleasesPath + "/{name}/{version}"
	return []route{
		{"GET " + ReleasesPath, h.releaseList},
		{one, h.release},
		{one + "/manifest", h.releaseManifest},
		{one + "/signature", h.releaseManifest},
	}
}

func releasePath(name, version string) string {
	return ReleasesPath + "/" + url.PathEscape(name) + "/" + url.PathEscape(version)
}

type releaseRow struct {
	builds.ReleaseView
	Path string
}

type releasesPage struct {
	Name     string
	Releases []releaseRow
	// NextURL and FirstURL are as promotionsPage has them.
	NextURL, FirstURL string
}

func (h *Handler) releaseList(w http.ResponseWriter, r *http.Request, id session.Identity) {
	c, ok := h.buildCaller(w, r, id)
	if !ok {
		return
	}
	name, before, limit, err := builds.ParseReleaseList(r)
	if err != nil {
		h.failBuild(w, r, id, err, "")
		return
	}
	name = strings.TrimSpace(name)
	vs, next, err := h.releases.List(r.Context(), c, name, before, limit)
	if err != nil {
		h.failBuild(w, r, id, err, noRelease)
		return
	}
	p := releasesPage{Name: name}
	for _, v := range vs {
		p.Releases = append(p.Releases, releaseRow{v, releasePath(v.Name, v.Version)})
	}
	q := r.URL.Query()
	q.Del("before")
	if name == "" {
		q.Del("name")
	}
	if before > 0 {
		p.FirstURL = strings.TrimSuffix(ReleasesPath+"?"+q.Encode(), "?")
	}
	if next > 0 {
		q.Set("before", strconv.FormatInt(next, 10))
		p.NextURL = ReleasesPath + "?" + q.Encode()
	}
	h.render(w, r, http.StatusOK, "releases.html", view{Title: "Releases", Nav: "releases", ID: id, Page: p})
}

type releasePromotionRow struct {
	builds.ReleasePromotionView
	To []releaseTo
}

// releaseTo is a repository that a promotion went to.
type releaseTo struct {
	Repo string
	// Versions of the release are there, and Copied of them came with it.
	Versions, Copied int
}

type releasePage struct {
	builds.ReleaseView
	Path, NamePath string
	Rows           []buildArtifactRow
	// Lost is how many of Rows are not what the release pins any more.
	Lost    int
	History []releasePromotionRow
}

func (h *Handler) release(w http.ResponseWriter, r *http.Request, id session.Identity) {
	c, ok := h.buildCaller(w, r, id)
	if !ok {
		return
	}
	name, version := r.PathValue("name"), r.PathValue("version")
	v, err := h.releases.Get(r.Context(), c, name, version)
	if err != nil {
		h.failBuild(w, r, id, err, noRelease)
		return
	}
	p := releasePage{ReleaseView: v, Path: releasePath(name, version), NamePath: ReleasesPath + "?" + url.Values{"name": {name}}.Encode(), Rows: buildArtifactRows(v.Entries)}
	for _, e := range v.Entries {
		if e.State != meta.BuildArtifactPresent {
			p.Lost++
		}
	}
	for _, pr := range v.Promotions {
		row := releasePromotionRow{ReleasePromotionView: pr}
		at := map[string]int{}
		for _, t := range pr.Targets {
			i, ok := at[t.To]
			if !ok {
				i = len(row.To)
				at[t.To], row.To = i, append(row.To, releaseTo{Repo: t.To})
			}
			row.To[i].Versions++
			if t.PromotionID != 0 {
				row.To[i].Copied++
			}
		}
		p.History = append(p.History, row)
	}
	h.render(w, r, http.StatusOK, "release.html", view{Title: "Release " + name + " " + version, Nav: "releases", ID: id, Page: p})
}

// releaseManifest answers the files a release is verified with.
func (h *Handler) releaseManifest(w http.ResponseWriter, r *http.Request, id session.Identity) {
	c, ok := h.buildCaller(w, r, id)
	if !ok {
		return
	}
	manifest, signatures, err := h.releases.Manifest(r.Context(), c, r.PathValue("name"), r.PathValue("version"))
	if err != nil {
		h.failBuild(w, r, id, err, noRelease)
		return
	}
	file, b := "release.json", manifest
	if strings.HasSuffix(r.URL.Path, "/signature") {
		if file, b = "release.sig", signatures; len(b) == 0 {
			h.failBuild(w, r, id, builds.ErrNotFound, "This release is not signed.")
			return
		}
	}
	builds.WriteReleaseFile(w, file, b)
}
