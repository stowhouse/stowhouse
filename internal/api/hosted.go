package api

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// hostedFileJSON is a stored file of a hosted repository.
type hostedFileJSON struct {
	Path        string    `json:"path"`
	Package     string    `json:"package"`
	Version     string    `json:"version,omitempty"`
	Size        int64     `json:"size"`
	SHA256      string    `json:"sha256"`
	SHA1        string    `json:"sha1"`
	SHA512      string    `json:"sha512,omitempty"`
	ContentType string    `json:"content_type,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	CreatedBy   string    `json:"created_by"`
	// Properties are those of a file of no version.
	Properties meta.Properties `json:"properties,omitempty"`
	countsJSON
}

func toHostedFileJSON(f meta.HostedFile) hostedFileJSON {
	return hostedFileJSON{Path: f.Path, Package: f.Name, Version: f.Version, Size: f.Size, SHA256: f.Digest.Hex(),
		SHA1: hex.EncodeToString(f.SHA1), SHA512: hex.EncodeToString(f.SHA512), ContentType: f.ContentType,
		CreatedAt: f.CreatedAt, CreatedBy: f.CreatedBy, Properties: f.Properties}
}

func toHostedFilesJSON(fs []meta.HostedFile) []hostedFileJSON {
	out := make([]hostedFileJSON, len(fs))
	for i, f := range fs {
		out[i] = toHostedFileJSON(f)
	}
	return out
}

// countHostedFiles adds the counts to files, toHostedFilesJSON's result.
func countHostedFiles(files []hostedFileJSON, counts map[string]*DownloadCount) []hostedFileJSON {
	for i := range files {
		files[i].countsJSON = toCountsJSON(counts[files[i].Path])
	}
	return files
}

// hostedVersionJSON is a stored version with its files. Metadata is the
// format's JSON object as stored (an npm version manifest, a PyPI
// upload's core metadata).
type hostedVersionJSON struct {
	Version    string           `json:"version"`
	Deprecated string           `json:"deprecated,omitempty"`
	CreatedAt  time.Time        `json:"created_at"`
	CreatedBy  string           `json:"created_by"`
	Metadata   json.RawMessage  `json:"metadata"`
	Files      []hostedFileJSON `json:"files"`
	Properties meta.Properties  `json:"properties,omitempty"`
	countsJSON
}

// pageQuery reads the limit query parameter of a paged listing: absent is
// 0 (the default page size), present must be between 1 and MaxPageLimit.
func pageQuery(r *http.Request) (int, error) {
	q := r.URL.Query()
	limit, err := queryInt(q, "limit")
	if err == nil && limit == 0 && q.Has("limit") {
		err = &InvalidError{Field: "limit", Msg: "must be between 1 and " + strconv.Itoa(MaxPageLimit)}
	}
	return int(min(limit, MaxPageLimit+1)), err
}

// hostedPackages answers GET /api/v1/hosted/{repo}/packages: a page of
// package names (prefix, after, limit), as the cached packages listing.
func (h *Handler) hostedPackages(w http.ResponseWriter, r *http.Request, id session.Identity) {
	limit, err := pageQuery(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	repo, q := r.PathValue("repo"), r.URL.Query()
	page, err := h.svc.HostedPackages(r.Context(), id, repo, q.Get("prefix"), q.Get("after"), limit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Repository string   `json:"repository"`
		Packages   []string `json:"packages"`
		NextAfter  string   `json:"next_after,omitempty"`
	}{repo, page.Packages, page.Next})
}

// hostedVersions answers GET /api/v1/hosted/{repo}/packages/{name}/versions:
// every stored version of the package, oldest first, refused or not, with
// its files; the package's files without a version; and its dist-tags.
func (h *Handler) hostedVersions(w http.ResponseWriter, r *http.Request, id session.Identity) {
	p, err := h.svc.HostedPackage(r.Context(), id, r.PathValue("repo"), r.PathValue("name"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Repository string              `json:"repository"`
		Package    string              `json:"package"`
		DistTags   map[string]string   `json:"dist_tags"`
		Versions   []hostedVersionJSON `json:"versions"`
		Files      []hostedFileJSON    `json:"files"`
		Since      *time.Time          `json:"downloads_since,omitempty"`
	}{Repository: p.Repo, Package: p.Name, DistTags: p.DistTags, Versions: make([]hostedVersionJSON, len(p.Versions)),
		Files: countHostedFiles(toHostedFilesJSON(p.Files), p.FileDownloads), Since: timePtr(p.DownloadsSince)}
	for i, v := range p.Versions {
		out.Versions[i] = hostedVersionJSON{Version: v.Version, Deprecated: v.Deprecated, CreatedAt: v.CreatedAt, CreatedBy: v.CreatedBy,
			Metadata: rawJSON(string(v.Metadata)), Files: toHostedFilesJSON(v.Files), Properties: v.Properties, countsJSON: toCountsJSON(p.Downloads[v.Version])}
	}
	writeJSON(w, http.StatusOK, out)
}

// deleteHostedVersion answers DELETE
// /api/v1/hosted/{repo}/packages/{name}/versions/{version} with 200 and
// the files removed.
func (h *Handler) deleteHostedVersion(w http.ResponseWriter, r *http.Request, id session.Identity) {
	files, err := h.svc.DeleteHostedVersion(r.Context(), id, r.PathValue("repo"), r.PathValue("name"), r.PathValue("version"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Deleted []hostedFileJSON `json:"deleted"`
	}{toHostedFilesJSON(files)})
}

// hostedFiles answers GET /api/v1/hosted/{repo}/files: a page of files by
// path (prefix, after, limit).
func (h *Handler) hostedFiles(w http.ResponseWriter, r *http.Request, id session.Identity) {
	limit, err := pageQuery(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	repo, q := r.PathValue("repo"), r.URL.Query()
	page, err := h.svc.HostedFiles(r.Context(), id, repo, q.Get("prefix"), q.Get("after"), limit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Repository string           `json:"repository"`
		Files      []hostedFileJSON `json:"files"`
		NextAfter  string           `json:"next_after,omitempty"`
		Since      *time.Time       `json:"downloads_since,omitempty"`
	}{repo, countHostedFiles(toHostedFilesJSON(page.Files), page.FileDownloads), page.Next, timePtr(page.DownloadsSince)})
}

// hostedFolderJSON is a folder of a hosted repository's files.
type hostedFolderJSON struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	FileCount int    `json:"file_count"`
	More      bool   `json:"file_count_more,omitempty"`
}

// hostedFolder answers GET /api/v1/hosted/{repo}/tree: a page of the
// folders and files directly in a folder (path, after, limit).
func (h *Handler) hostedFolder(w http.ResponseWriter, r *http.Request, id session.Identity) {
	limit, err := pageQuery(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	repo, q := r.PathValue("repo"), r.URL.Query()
	page, err := h.svc.HostedFolder(r.Context(), id, repo, q.Get("path"), q.Get("after"), limit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	folders, files := []hostedFolderJSON{}, []meta.HostedFile{}
	for _, e := range page.Entries {
		if e.Folder {
			folders = append(folders, hostedFolderJSON{strings.TrimSuffix(e.Path[len(page.Path):], "/"), e.Path, e.Files, e.More})
		} else {
			files = append(files, e.File)
		}
	}
	writeJSON(w, http.StatusOK, struct {
		Repository string             `json:"repository"`
		Path       string             `json:"path"`
		Folders    []hostedFolderJSON `json:"folders"`
		Files      []hostedFileJSON   `json:"files"`
		NextAfter  string             `json:"next_after,omitempty"`
		Since      *time.Time         `json:"downloads_since,omitempty"`
	}{repo, page.Path, folders, countHostedFiles(toHostedFilesJSON(files), page.FileDownloads), page.Next, timePtr(page.DownloadsSince)})
}

// deleteHostedFile answers DELETE /api/v1/hosted/{repo}/files/{path...}
// with 200 and the file removed.
func (h *Handler) deleteHostedFile(w http.ResponseWriter, r *http.Request, id session.Identity) {
	f, err := h.svc.DeleteHostedFile(r.Context(), id, r.PathValue("repo"), r.PathValue("path"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Deleted []hostedFileJSON `json:"deleted"`
	}{[]hostedFileJSON{toHostedFileJSON(f)}})
}

// hostedClaimJSON is a claimed package name of a hosted repository.
type hostedClaimJSON struct {
	Package   string    `json:"package"`
	ClaimedAt time.Time `json:"claimed_at"`
	ClaimedBy string    `json:"claimed_by"`
}

func toHostedClaimJSON(c meta.HostedClaim) hostedClaimJSON {
	return hostedClaimJSON{Package: c.Name, ClaimedAt: c.ClaimedAt, ClaimedBy: c.ClaimedBy}
}

// hostedClaims answers GET /api/v1/hosted/{repo}/claims: a page of the
// package names the repository has claimed (prefix, after, limit).
func (h *Handler) hostedClaims(w http.ResponseWriter, r *http.Request, id session.Identity) {
	limit, err := pageQuery(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	repo, q := r.PathValue("repo"), r.URL.Query()
	page, err := h.svc.HostedClaims(r.Context(), id, repo, q.Get("prefix"), q.Get("after"), limit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Repository string            `json:"repository"`
		Claims     []hostedClaimJSON `json:"claims"`
		NextAfter  string            `json:"next_after,omitempty"`
	}{Repository: repo, Claims: make([]hostedClaimJSON, len(page.Claims)), NextAfter: page.Next}
	for i, c := range page.Claims {
		out.Claims[i] = toHostedClaimJSON(c)
	}
	writeJSON(w, http.StatusOK, out)
}

// releaseHostedClaim answers DELETE /api/v1/hosted/{repo}/claims/{name}
// with 200 and the claim released.
func (h *Handler) releaseHostedClaim(w http.ResponseWriter, r *http.Request, id session.Identity) {
	c, err := h.svc.ReleaseHostedClaim(r.Context(), id, r.PathValue("repo"), r.PathValue("name"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Released hostedClaimJSON `json:"released"`
	}{toHostedClaimJSON(c)})
}
