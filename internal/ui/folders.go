package ui

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/latest"
	"github.com/stowhouse/stowhouse/internal/session"
)

// The Files tab shows the files of a hosted repository as folders (ADR
// 0103), and as the list of all with the query parameters prefix or after.
// The folder is the query parameter dir: in a URL's path, browsers and
// proxies would rewrite "..", "//" and "%2F", which are names like others
// here.

// maxCrumbs is how many levels the path of a folder shows; it leaves out
// those after the root when there are more.
const maxCrumbs = 12

// folderView is one page of a folder.
type folderView struct {
	// Path is the folder: "" for the root, else it ends in "/".
	Path string
	// Crumbs lead from the root to the folder.
	Crumbs []folderCrumb
	Rows   []folderRow
	// ListURL lists every file below the folder.
	ListURL string
	// NeedsToken is whether to say that a download needs credentials.
	NeedsToken bool
}

// folderCrumb is a folder above the one shown, or the one shown, which has
// no URL. Skipped, when not 0, is how many levels it stands for instead.
type folderCrumb struct {
	Name, URL string
	Skipped   int
}

// folderRow is a folder, which has a URL, or a file.
type folderRow struct {
	// Name is the last segment of the path; it can be empty.
	Name string
	URL  string
	// Files is how many files are below the folder, for display.
	Files string
	File  hostedFileRow
	// VersionURL is the file's version on its package's page.
	VersionURL string
	// DownloadURL is where clients download the file, or "" for a path no
	// browser asks for as it is.
	DownloadURL string
}

// folderData is what the template "folder" gets.
type folderData struct {
	Now  time.Time
	Page hostedTabPage
}

func newFolderData(now time.Time, p hostedTabPage) folderData { return folderData{now, p} }

// browses reports whether a request of the Files tab is for a folder.
func browses(q url.Values) bool { return q.Has("dir") || !q.Has("prefix") && !q.Has("after") }

// folderPath returns the page of the folder dir of the repository repo.
func folderPath(repo, dir string) string {
	p := hostedPath(repo, tabFiles)
	if dir == "" {
		return p
	}
	return p + "?" + url.Values{"dir": {dir}}.Encode()
}

// versionAnchor is the id of a version's section on its package's page.
func versionAnchor(version string) string { return "v-" + version }

// versionPath returns the section of a version on its package's page, or
// that page for a file without a version.
func versionPath(repo, name, version string) string {
	if version == "" {
		return packagePath(repo, name)
	}
	return packagePath(repo, name) + "#" + url.PathEscape(versionAnchor(version))
}

// downloadURL returns the path on this server at which clients download the
// file at rel below repo, or "" when a segment of it is one that browsers
// and proxies resolve instead of sending.
func downloadURL(repo, rel string) string {
	for s := range strings.SplitSeq(rel, "/") {
		if s == "" || s == "." || s == ".." {
			return ""
		}
	}
	return "/repository/" + url.PathEscape(repo) + "/" + latest.EscapePath(rel)
}

// folderCrumbs returns the way from the root of repo to dir.
func folderCrumbs(repo, dir string) []folderCrumb {
	crumbs := []folderCrumb{{Name: repo, URL: folderPath(repo, "")}}
	if n := strings.Count(dir, "/"); n > maxCrumbs {
		crumbs = append(crumbs, folderCrumb{Skipped: n - maxCrumbs})
	}
	skip := strings.Count(dir, "/") - maxCrumbs
	start := 0
	for i := range len(dir) {
		if dir[i] != '/' {
			continue
		}
		if skip--; skip < 0 {
			crumbs = append(crumbs, folderCrumb{Name: dir[start:i], URL: folderPath(repo, dir[:i+1])})
		}
		start = i + 1
	}
	crumbs[len(crumbs)-1].URL = ""
	return crumbs
}

// hostedFolder answers the Files tab with a folder. p is the page without
// it.
func (h *Handler) hostedFolder(w http.ResponseWriter, r *http.Request, id session.Identity, p hostedTabPage, limit int) {
	name, format := p.Repo.Name, p.Repo.Config.Format
	q := r.URL.Query()
	title := name
	if format != config.FormatOCI {
		dir := q.Get("dir")
		page, err := h.svc.HostedFolder(r.Context(), id, name, dir, p.After, limit)
		if err != nil {
			h.contentFail(w, r, id, err, "There is no folder "+dir+" in "+name+". It is gone once its last file is deleted.")
			return
		}
		if page.Path != "" {
			title = page.Path + " in " + name
			if format == config.FormatGeneric && p.PromotePath != "" {
				p.PromotePath = promoteFilesPath(name, page.Path)
			}
		}
		v := &folderView{Path: page.Path, Crumbs: folderCrumbs(name, page.Path), NeedsToken: !p.Repo.AnonymousRead,
			ListURL: p.Path + "?" + url.Values{"prefix": {page.Path}}.Encode()}
		for _, e := range page.Entries {
			row := folderRow{Name: strings.TrimSuffix(e.Path[len(page.Path):], "/")}
			if e.Folder {
				row.URL, row.Files = folderPath(name, e.Path), strconv.Itoa(e.Files)
				if e.More {
					row.Files = "over " + row.Files
				}
			} else {
				f := e.File
				row.File = hostedFileRow{f, page.FileDownloads[f.Path], packagePath(name, f.Name), hostedPath(name, "files", "delete", filePath(f.Path)), nil, "", ""}
				row.VersionURL = versionPath(name, f.Name, f.Version)
				row.DownloadURL = downloadURL(name, latest.ClientPath(format, f))
			}
			v.Rows = append(v.Rows, row)
		}
		// The filter starts from the folder: it lists what is below it.
		p.Folder, p.Prefix = v, page.Path
		link := func(after string) string {
			u := url.Values{"dir": {page.Path}}
			if limit > 0 {
				u.Set("limit", strconv.Itoa(limit))
			}
			if after != "" {
				u.Set("after", after)
			}
			return p.Path + "?" + u.Encode()
		}
		if page.Next != "" {
			p.NextURL = link(page.Next)
		}
		if p.After != "" {
			p.FirstURL = link("")
		}
	}
	h.render(w, r, http.StatusOK, "hosted.html", view{Title: title, Nav: "repositories", ID: id, Notice: hostedNotices[q.Get("done")], Page: p})
}
