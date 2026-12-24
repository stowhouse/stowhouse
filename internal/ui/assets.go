package ui

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// AssetsPath is the file search (ADR 0075): stored files by the GET
// parameters checksum (a SHA-256 or a SHA-1), name, group and version, by
// property ("key=value", more than once), of the format and in the repo
// given. With none of the first five it shows the form alone.
const AssetsPath = SearchPath + "/assets"

type assetsPage struct {
	Query api.AssetQuery
	// Checksum is the SHA-256 or SHA-1 as typed.
	Checksum string
	Searched bool
	Assets   []assetRow
	// NextURL is the link to the next page and FirstURL to the first (set
	// past it), or "".
	NextURL, FirstURL string
	Repos, Formats    []string
	Sorts             []assetSort
}

// PropertyFields are the form's property fields: those searched for, or an
// empty one.
func (p assetsPage) PropertyFields() []string {
	if len(p.Query.Properties) == 0 {
		return []string{""}
	}
	return p.Query.Properties
}

// assetRow is one file of the list.
type assetRow struct {
	meta.Asset
	// PackageURL is the page of the package's versions in Repo, or "" for
	// a file found through a group, which has none.
	PackageURL string
	// Image says that Version is the digest of an image.
	Image bool
}

// assetSort is one order of the form.
type assetSort struct{ Value, Label string }

var assetSorts = []assetSort{{"", "Name"}, {"-name", "Name, last first"}, {"-created", "Newest first"}, {"created", "Oldest first"},
	{"-size", "Largest first"}, {"size", "Smallest first"}, {"version", "Version"}, {"-version", "Version, last first"},
	{"repository", "Repository"}, {"-repository", "Repository, last first"}}

// assetsURL returns the link to the page of the search checksum and q that
// starts after the cursor.
func assetsURL(checksum string, q api.AssetQuery, after string) string {
	v := url.Values{}
	for k, s := range map[string]string{"checksum": checksum, "name": q.Name, "group": q.Group, "version": q.Version,
		"format": q.Format, "repo": q.Repo, "sort": q.Sort, "after": after} {
		if s != "" {
			v.Set(k, s)
		}
	}
	for _, s := range q.Properties {
		v.Add("property", s)
	}
	return AssetsPath + "?" + v.Encode()
}

// assets finds stored files in the repositories the caller may read.
func (h *Handler) assets(w http.ResponseWriter, r *http.Request, id session.Identity) {
	ctx := r.Context()
	q := r.URL.Query()
	get := func(name string) string { return strings.TrimSpace(q.Get(name)) }
	aq := api.AssetQuery{Name: get("name"), Group: get("group"), Version: get("version"), Format: get("format"), Repo: get("repo"),
		Sort: get("sort"), After: get("after")}
	for _, s := range q["property"] {
		if s = strings.TrimSpace(s); s != "" {
			aq.Properties = append(aq.Properties, s)
		}
	}
	p := assetsPage{Checksum: get("checksum"), Formats: api.AssetFormats, Sorts: assetSorts}
	switch len(p.Checksum) {
	case 0:
	case 40:
		aq.SHA1 = p.Checksum
	case 64, len("sha256:") + 64:
		aq.SHA256 = p.Checksum
	default:
		h.fail(w, r, id, &api.InvalidError{Field: "checksum", Msg: "must be a SHA-256 of 64 hexadecimal digits or a SHA-1 of 40"})
		return
	}
	p.Query = aq
	repos, err := h.svc.ListRepositories(ctx, id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	// The first of a name is the one served (the file's shadows a runtime
	// repository of the same name).
	byName := map[string]config.Repository{}
	for _, x := range repos {
		if _, ok := byName[x.Name]; !ok {
			byName[x.Name] = x.Config
			p.Repos = append(p.Repos, x.Name)
		}
	}
	// A version alone is a search the service refuses, with the reason.
	if p.Searched = p.Checksum != "" || aq.Name != "" || aq.Group != "" || aq.Version != "" || len(aq.Properties) > 0; p.Searched {
		page, err := h.svc.Assets(ctx, id, aq)
		if err != nil {
			h.fail(w, r, id, err)
			return
		}
		for _, a := range page.Assets {
			row := assetRow{Asset: a, Image: a.Ecosystem == config.FormatOCI}
			if cfg, ok := byName[a.Repo]; ok && cfg.Type != config.TypeGroup {
				row.PackageURL = sbomPackageURL(cfg, a.Name)
			}
			p.Assets = append(p.Assets, row)
		}
		if page.Next != "" {
			p.NextURL = assetsURL(p.Checksum, aq, page.Next)
		}
		if aq.After != "" {
			p.FirstURL = assetsURL(p.Checksum, aq, "")
		}
	}
	h.render(w, r, http.StatusOK, "assets.html", view{Title: "File search", Nav: "search", ID: id, Page: p})
}
