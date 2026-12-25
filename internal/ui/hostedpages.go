package ui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/pypi"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/promote"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Paths of the hosted content pages and the promotions log.
const (
	// HostedPath is the prefix of a hosted repository's content pages,
	// /ui/hosted/<repo>. They are not under /ui/repositories/<repo>/, so
	// a package or file path never meets a repository subpage's name.
	HostedPath = "/ui/hosted"
	// PromotionsPath is the promotions log (ADR 0035).
	PromotionsPath = "/ui/promotions"
)

// The tabs of a hosted repository's content page.
const (
	tabPackages = "packages"
	tabFiles    = "files"
	tabClaims   = "claims"
)

// promotionsPageSize is the default page of the promotions log, as the
// API's.
const promotionsPageSize = 50

// hostedRoutes returns the pages for hosted repository content: packages, versions, files, claims, attestations and SBOMs, and the promotions log.
//
// A package name is one path segment with its "/" escaped as %2F (a
// scoped npm name, a generic file's path), as the API takes it, wherever
// a fixed segment follows it; the package page itself takes the rest of
// the path, so a hand-typed /packages/@acme/widget works too. A file path
// is always the rest of the path, as the API's DELETE takes it.
func (h *Handler) hostedRoutes() []route {
	return []route{
		{"GET " + HostedPath + "/{repo}", h.hostedTab(tabPackages)},
		{"GET " + HostedPath + "/{repo}/files", h.hostedTab(tabFiles)},
		{"GET " + HostedPath + "/{repo}/claims", h.hostedTab(tabClaims)},
		{"GET " + HostedPath + "/{repo}/packages/{name...}", h.hostedPackage},
		{"GET " + HostedPath + "/{repo}/packages/{name}/versions/{version}/delete", h.deleteVersionForm},
		{"POST " + HostedPath + "/{repo}/packages/{name}/versions/{version}/delete", h.deleteVersion},
		{"POST " + HostedPath + "/{repo}/packages/{name}/properties", h.changeProperties},
		{"POST " + HostedPath + "/{repo}/packages/{name}/versions/{version}/yank", h.yankVersion},
		{"GET " + HostedPath + "/{repo}/files/delete/{path...}", h.deleteFileForm},
		{"POST " + HostedPath + "/{repo}/files/delete/{path...}", h.deleteFile},
		{"GET " + HostedPath + "/{repo}/claims/{name}/release", h.releaseClaimForm},
		{"POST " + HostedPath + "/{repo}/claims/{name}/release", h.releaseClaim},
		{"GET " + PromotionsPath, h.promotions},
	}
}

// hostedPath returns the path of a hosted repository's content page, or
// of one of its subpages.
func hostedPath(repo string, sub ...string) string {
	p := HostedPath + "/" + url.PathEscape(repo)
	for _, s := range sub {
		p += "/" + s
	}
	return p
}

// promoteFilesPath returns the promote form of the generic repository repo,
// filled in with a file or folder.
func promoteFilesPath(repo, path string) string {
	return repoPath(repo) + "?" + url.Values{"path": {path}}.Encode() + "#promote"
}

// packagePath returns the page of package name in the hosted repository
// repo.
func packagePath(repo, name string) string {
	return hostedPath(repo, "packages", url.PathEscape(name))
}

// filePath escapes a file path segment by segment, keeping its "/".
func filePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

// hostedRepo reads the hosted repository the path names. A repository of
// another type is a 404 that says so: it holds no published content.
func (h *Handler) hostedRepo(w http.ResponseWriter, r *http.Request, id session.Identity) (admin.Repository, bool) {
	name := r.PathValue("repo")
	repo, err := h.svc.GetRepository(r.Context(), id, name)
	if err != nil {
		h.fail(w, r, id, err)
		return admin.Repository{}, false
	}
	if repo.Config.Type != config.TypeHosted {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound,
			Message: name + " is a " + cmp.Or(repo.Config.Type, "broken") + " repository, which holds no published content of its own. Only hosted repositories have content pages."})
		return admin.Repository{}, false
	}
	return repo, true
}

// canPromote reports whether to link the promote form of repo's page: the
// server promotes, the format takes promotions and the caller is an admin
// or has a repository to promote into.
func (h *Handler) canPromote(ctx context.Context, id session.Identity, repo admin.Repository) (bool, error) {
	if h.promote == nil || !promotable(repo.Config.Format) {
		return false, nil
	}
	if h.svc.CanWrite(id) {
		return true, nil
	}
	targets, err := h.promoteTargets(ctx, id, repo)
	return len(targets) > 0, err
}

// mayDelete answers the request, and returns false, unless id may delete
// content of the repository the path names.
func (h *Handler) mayDelete(w http.ResponseWriter, r *http.Request, id session.Identity) bool {
	if err := api.AuthorizeRepository(id, api.ActionDeleteContent, r.PathValue("repo")); err != nil {
		h.fail(w, r, id, err)
		return false
	}
	return true
}

// queryLimit reads the optional limit query parameter of a paged page.
// Absent is 0, the service's default page; the service checks the range.
func queryLimit(q url.Values) (int, bool) {
	if !q.Has("limit") {
		return 0, true
	}
	n, err := strconv.Atoi(q.Get("limit"))
	return n, err == nil && n > 0
}

// hostedNotices are the confirmations a redirect after a write asks for.
var hostedNotices = map[string]string{
	"version-deleted":    "Version deleted.",
	"file-deleted":       "File deleted.",
	"claim-released":     "Claim released.",
	"properties-changed": "Properties changed.",
	"yanked":             "Release yanked. Installers skip it unless a requirement pins it.",
	"unyanked":           "Yank taken back.",
	"uploaded":           "Uploaded.",
	"replaced":           "Uploaded. At least one file replaced an earlier one.",
}

// hostedTabLink is one tab of the content page.
type hostedTabLink struct {
	Key, Label, Path string
}

type hostedTabPage struct {
	Repo admin.Repository
	// Tab is the tab shown: tabPackages, tabFiles or tabClaims.
	Tab  string
	Tabs []hostedTabLink
	// Path is the tab's own path, the filter form's target.
	Path          string
	Prefix, After string
	Packages      []hostedPackageLink
	Files         []hostedFileRow
	Claims        []hostedClaimRow
	// Folder is the Files tab as folders, or nil when it is the list that
	// Prefix and After select from (ADR 0103).
	Folder *folderView
	// FoldersURL leads from that list to the folder Prefix is in.
	FoldersURL string
	// NextURL is the next page, or "", and FirstURL a folder's first page
	// when this is a later one.
	NextURL, FirstURL string
	// PromotePath is the repository page's promote form, or "".
	PromotePath string
	// UploadPath is the upload form, or "".
	UploadPath string
	// CanDelete is whether the caller may delete the repository's content.
	CanDelete bool
	// TrashPath is the repository's trash, for who may delete its content
	// in a repository the trash can cover; otherwise "".
	TrashPath string
}

type hostedPackageLink struct {
	Name, Path string
}

type hostedFileRow struct {
	meta.HostedFile
	// Downloads is the count of a generic file, or nil (api.FilePage).
	Downloads *api.DownloadCount
	// PackagePath is the page of the file's package.
	PackagePath string
	// DeletePath confirms and deletes the file.
	DeletePath string
	// Properties are shown on the page of a generic file only; else nil.
	Properties *propertyPanel
	// BuildsPath lists the builds that published a generic file, on its
	// page only; else "".
	BuildsPath string
	// PromotePath is the promote form for it, on the same page; else "".
	PromotePath string
}

type hostedClaimRow struct {
	meta.HostedClaim
	// PackagePath is the page of the claimed package, or "" for an image
	// name, which has none.
	PackagePath, ReleasePath string
}

// hostedTab answers a tab of a hosted repository's content page: a page
// of its packages, files or claimed names, filtered by prefix.
func (h *Handler) hostedTab(tab string) func(http.ResponseWriter, *http.Request, session.Identity) {
	return func(w http.ResponseWriter, r *http.Request, id session.Identity) {
		repo, ok := h.hostedRepo(w, r, id)
		if !ok {
			return
		}
		q := r.URL.Query()
		limit, ok := queryLimit(q)
		if !ok {
			h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The page size (limit) must be a whole number from 1 to " + strconv.Itoa(api.MaxPageLimit) + "."})
			return
		}
		name := repo.Name
		p := hostedTabPage{Repo: repo, Tab: tab, Prefix: q.Get("prefix"), After: q.Get("after"), Path: hostedPath(name),
			CanDelete: h.svc.Can(id, api.ActionDeleteContent, name), UploadPath: h.uploadPath(id, name),
			Tabs: []hostedTabLink{{tabPackages, "Packages", hostedPath(name)}, {tabFiles, "Files", hostedPath(name, tabFiles)}, {tabClaims, "Claims", hostedPath(name, tabClaims)}}}
		if tab != tabPackages {
			p.Path = hostedPath(name, tab)
		}
		if p.CanDelete && config.TrashCovers(repo.Config) {
			p.TrashPath = trashList(name)
		}
		if can, err := h.canPromote(r.Context(), id, repo); err != nil {
			h.fail(w, r, id, err)
			return
		} else if can {
			p.PromotePath = repoPath(name) + "#promote"
		}
		if tab == tabFiles && (repo.Config.Format == config.FormatOCI || browses(q)) {
			h.hostedFolder(w, r, id, p, limit)
			return
		}
		var next string
		switch tab {
		case tabPackages:
			page, err := h.svc.HostedPackages(r.Context(), id, name, p.Prefix, p.After, limit)
			if err != nil {
				h.fail(w, r, id, err)
				return
			}
			for _, n := range page.Packages {
				p.Packages = append(p.Packages, hostedPackageLink{n, packagePath(name, n)})
			}
			next = page.Next
		case tabFiles:
			page, err := h.svc.HostedFiles(r.Context(), id, name, p.Prefix, p.After, limit)
			if err != nil {
				h.fail(w, r, id, err)
				return
			}
			for _, f := range page.Files {
				p.Files = append(p.Files, hostedFileRow{f, page.FileDownloads[f.Path], packagePath(name, f.Name), hostedPath(name, "files", "delete", filePath(f.Path)), nil, "", ""})
			}
			next = page.Next
			p.FoldersURL = folderPath(name, p.Prefix[:strings.LastIndexByte(p.Prefix, '/')+1])
		default:
			page, err := h.svc.HostedClaims(r.Context(), id, name, p.Prefix, p.After, limit)
			if err != nil {
				h.fail(w, r, id, err)
				return
			}
			for _, c := range page.Claims {
				row := hostedClaimRow{c, packagePath(name, c.Name), hostedPath(name, "claims", url.PathEscape(c.Name), "release")}
				if repo.Config.Format == config.FormatOCI {
					// An image has no package page.
					row.PackagePath = ""
				}
				p.Claims = append(p.Claims, row)
			}
			next = page.Next
		}
		if next != "" {
			v := url.Values{"after": {next}}
			if p.Prefix != "" {
				v.Set("prefix", p.Prefix)
			}
			if limit > 0 {
				v.Set("limit", strconv.Itoa(limit))
			}
			p.NextURL = p.Path + "?" + v.Encode()
		}
		h.render(w, r, http.StatusOK, "hosted.html", view{Title: name, Nav: "repositories", ID: id, Notice: hostedNotices[q.Get("done")], Page: p})
	}
}

type hostedPackagePage struct {
	Repo     admin.Repository
	Name     string
	Versions []hostedVersionRow
	// Files are the package's files without a version (a generic file).
	Files    []hostedFileRow
	DistTags []distTag
	// CanDelete is whether the caller may delete the repository's content.
	CanDelete bool
}

type distTag struct{ Tag, Version string }

type hostedVersionRow struct {
	admin.HostedVersion
	// Downloads is the version's count, or nil when none is kept.
	Downloads *api.DownloadCount
	// Tags are the npm dist-tags pointing at the version.
	Tags  []string
	SBOMs []hostedSBOM
	// SBOMPath is the version's SBOMs and components as JSON.
	SBOMPath string
	// AttestationsPath is where npm clients read the version's
	// attestations, or "" for another format.
	AttestationsPath string
	// DeletePath confirms and deletes the version.
	DeletePath string
	// PromotePath is the repository page's promote form, or "".
	PromotePath string
	// BuildsPath lists the builds that published the version, or "".
	BuildsPath string
	// Anchor is the id of the version's section (versionPath).
	Anchor string
	// Popover is the id of the version's delete confirmation.
	Popover    string
	Properties *propertyPanel
	// YankPath takes a yank of a PyPI release or its undoing (PEP 592),
	// or is "" where the viewer may not or the format has none. Yanked and
	// YankReason read the release's mark.
	YankPath   string
	Yanked     bool
	YankReason string
}

type hostedSBOM struct {
	sbom.HeldSBOM
	Scans []scanLine
}

// hostedPackage answers a package's page: its versions oldest first with
// their files, dist-tags, SBOMs and, for who may use them, delete and
// promote controls.
func (h *Handler) hostedPackage(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repo, ok := h.hostedRepo(w, r, id)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if name == "" {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "There is no such package."})
		return
	}
	pkg, err := h.svc.HostedPackage(r.Context(), id, repo.Name, name)
	if err != nil {
		h.contentFail(w, r, id, err, "There is no package "+name+" in "+repo.Name+".")
		return
	}
	held, err := h.svc.PackageSBOMs(r.Context(), id, repo.Name, name)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	ids := make([]int64, len(held))
	for i, s := range held {
		ids[i] = s.ID
	}
	scans, err := h.svc.SBOMScans(r.Context(), id, repo.Name, ids)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	byVersion := map[string][]hostedSBOM{}
	for _, s := range held {
		byVersion[s.Coordinates.Version] = append(byVersion[s.Coordinates.Version], hostedSBOM{s, scanLines(scans[s.ID])})
	}
	tags := map[string][]string{}
	p := hostedPackagePage{Repo: repo, Name: name, CanDelete: h.svc.Can(id, api.ActionDeleteContent, repo.Name)}
	for t, v := range pkg.DistTags {
		p.DistTags = append(p.DistTags, distTag{t, v})
		tags[v] = append(tags[v], t)
	}
	slices.SortFunc(p.DistTags, func(a, b distTag) int { return strings.Compare(a.Tag, b.Tag) })
	canPromote, err := h.canPromote(r.Context(), id, repo)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	writable := h.canSetProperties(id, repo.Config)
	for i, v := range pkg.Versions {
		slices.Sort(tags[v.Version])
		row := hostedVersionRow{HostedVersion: v, Downloads: pkg.Downloads[v.Version], Tags: tags[v.Version], SBOMs: byVersion[v.Version],
			SBOMPath:   "/api/v1/packages/" + url.PathEscape(repo.Name) + "/" + url.PathEscape(name) + "/" + url.PathEscape(v.Version) + "/sbom",
			DeletePath: hostedPath(repo.Name, "packages", url.PathEscape(name), "versions", url.PathEscape(v.Version), "delete"),
			Anchor:     versionAnchor(v.Version), Popover: "delete-" + strconv.Itoa(i), Properties: newPropertyPanel(repo.Name, name, v.Version, v.Properties, writable)}
		if repo.Config.Format == config.FormatPyPI {
			row.Yanked, row.YankReason = pypi.Yanked(v.Deprecated)
			if p.CanDelete && !readOnlyContent(repo.Config) {
				row.YankPath = hostedPath(repo.Name, "packages", url.PathEscape(name), "versions", url.PathEscape(v.Version), "yank")
			}
		}
		if repo.Config.Format == config.FormatNPM {
			row.AttestationsPath = "/repository/" + url.PathEscape(repo.Name) + "/-/npm/v1/attestations/" + npmEscapedName(name) + "@" + url.PathEscape(v.Version)
		}
		if h.builds != nil {
			row.BuildsPath = buildsOfPath(repo.Name, name, v.Version)
		}
		if canPromote {
			row.PromotePath = repoPath(repo.Name) + "?" + url.Values{"package": {name}, "version": {v.Version}}.Encode() + "#promote"
		}
		p.Versions = append(p.Versions, row)
	}
	for _, f := range pkg.Files {
		row := hostedFileRow{f, pkg.FileDownloads[f.Path], "", hostedPath(repo.Name, "files", "delete", filePath(f.Path)), nil, "", ""}
		if repo.Config.Format == config.FormatGeneric {
			if h.builds != nil {
				row.BuildsPath = buildsOfPath(repo.Name, f.Path, "")
			}
			row.Properties = newPropertyPanel(repo.Name, name, "", f.Properties, writable)
			if canPromote {
				row.PromotePath = promoteFilesPath(repo.Name, f.Path)
			}
		}
		p.Files = append(p.Files, row)
	}
	h.render(w, r, http.StatusOK, "hostedpackage.html", view{Title: name, Nav: "repositories", ID: id, Notice: hostedNotices[r.URL.Query().Get("done")], Page: p})
}

// npmEscapedName spells a package name as npm clients do in a URL path:
// a scoped name's "/" as %2f.
func npmEscapedName(name string) string {
	if rest, ok := strings.CutPrefix(name, "@"); ok {
		scope, pkg, _ := strings.Cut(rest, "/")
		return "@" + url.PathEscape(scope) + "%2f" + url.PathEscape(pkg)
	}
	return url.PathEscape(name)
}

// contentFail answers an error reading hosted content, saying notFound for
// content the repository does not hold.
func (h *Handler) contentFail(w http.ResponseWriter, r *http.Request, id session.Identity, err error, notFound string) {
	p := api.Status(err)
	if p.Status == http.StatusNotFound && p.Message == admin.ErrContentNotFound.Error() {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: notFound})
		return
	}
	h.fail(w, r, id, err)
}

// hostedConfirm is the data of hostedconfirm.html, the confirmation page
// of a delete or a release that works without popover support.
type hostedConfirm struct {
	Repo admin.Repository
	// Crumb links the page the action belongs to.
	Crumb, CrumbPath string
	Heading          string
	// Text explains what the action does.
	Text string
	// Files are what the action removes.
	Files []meta.HostedFile
	// Blocked, when set, explains why the action cannot be done here and
	// replaces the form.
	Blocked, BlockedPath, BlockedLink string
	Action, Button, Cancel            string
}

func (h *Handler) deleteVersionForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if !h.mayDelete(w, r, id) {
		return
	}
	repo, ok := h.hostedRepo(w, r, id)
	if !ok {
		return
	}
	name, version := r.PathValue("name"), r.PathValue("version")
	missing := "There is no version " + version + " of " + name + " in " + repo.Name + "."
	pkg, err := h.svc.HostedPackage(r.Context(), id, repo.Name, name)
	if err != nil {
		h.contentFail(w, r, id, err, missing)
		return
	}
	i := slices.IndexFunc(pkg.Versions, func(v admin.HostedVersion) bool { return v.Version == version })
	if i < 0 {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: missing})
		return
	}
	back := packagePath(repo.Name, name)
	h.render(w, r, http.StatusOK, "hostedconfirm.html", view{Title: "Delete " + name + " " + version, Nav: "repositories", ID: id, Page: hostedConfirm{
		Repo: repo, Crumb: name, CrumbPath: back, Heading: "Delete " + name + " " + version + "?",
		Text:  "Clients can no longer install this version, and its files and dist-tags are removed. The package name stays claimed by " + repo.Name + ", and the version may be published again unless the repository refuses redeploys." + h.trashNote(id, repo.Name),
		Files: pkg.Versions[i].Files, Action: hostedPath(repo.Name, "packages", url.PathEscape(name), "versions", url.PathEscape(version), "delete"),
		Button: "Delete version", Cancel: back}})
}

func (h *Handler) deleteVersion(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repo, name, version := r.PathValue("repo"), r.PathValue("name"), r.PathValue("version")
	if _, err := h.svc.DeleteHostedVersion(r.Context(), id, repo, name, version); err != nil {
		h.contentFail(w, r, id, err, "There is no version "+version+" of "+name+" in "+repo+". It may have been deleted already.")
		return
	}
	// Back to the package while it holds something; its last version
	// gone, the package page would be a 404.
	target := hostedPath(repo) + "?done=version-deleted"
	if _, err := h.svc.HostedPackage(r.Context(), id, repo, name); err == nil {
		target = packagePath(repo, name) + "?done=version-deleted"
	}
	http.Redirect(w, r, target, http.StatusSeeOther) //nolint:gosec // A path under /ui/hosted/ with escaped segments: never another host.
}

// readOnlyContent reports whether the hosted repository takes no writes.
func readOnlyContent(c config.Repository) bool {
	return c.Hosted != nil && c.Hosted.Deployment == config.DeployReadOnly
}

// yankVersion yanks a PyPI release with the form's reason, or with its
// "undo" field takes the yank back (ADR 0154).
func (h *Handler) yankVersion(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	repo, name, version := r.PathValue("repo"), r.PathValue("name"), r.PathValue("version")
	yank := r.PostForm.Get("undo") == ""
	err := h.svc.YankHostedRelease(r.Context(), id, audit.ClientIP(r, h.cfg.Server.TrustedProxyPrefixes()), repo, name, version,
		strings.TrimSpace(r.PostForm.Get("reason")), yank)
	refused := func(status int, why string) {
		h.render(w, r, status, "message.html", view{Title: "Not changed", ID: id, Page: message{Title: "Not changed",
			Message: why, Back: packagePath(repo, name), BackText: "Back to " + name}})
	}
	switch {
	case errors.Is(err, meta.ErrInvalid):
		refused(http.StatusBadRequest, "The release was not yanked: "+strings.TrimPrefix(err.Error(), meta.ErrInvalid.Error()+": ")+".")
		return
	case errors.Is(err, admin.ErrContentReadOnly):
		refused(http.StatusConflict, repo+" is read-only (hosted.deployment: "+config.DeployReadOnly+"): its releases cannot be yanked.")
		return
	case errors.Is(err, admin.ErrNotYankable):
		refused(http.StatusBadRequest, "Only a release of a PyPI repository is yanked here. Use the format's own client (cargo yank, npm deprecate, nuget delete).")
		return
	case err != nil:
		h.contentFail(w, r, id, err, "There is no version "+version+" of "+name+" in "+repo+". It may have been deleted.")
		return
	}
	done := "yanked"
	if !yank {
		done = "unyanked"
	}
	http.Redirect(w, r, packagePath(repo, name)+"?done="+done+"#"+url.PathEscape(versionAnchor(version)), http.StatusSeeOther) //nolint:gosec // A path under /ui/hosted/ with escaped segments: never another host.
}

func (h *Handler) deleteFileForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if !h.mayDelete(w, r, id) {
		return
	}
	repo, ok := h.hostedRepo(w, r, id)
	if !ok {
		return
	}
	path := r.PathValue("path")
	// The listing sorts by path, so the file itself is the first one its
	// path prefixes.
	page, err := h.svc.HostedFiles(r.Context(), id, repo.Name, path, "", 1)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	if path == "" || len(page.Files) == 0 || page.Files[0].Path != path {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "There is no file " + path + " in " + repo.Name + "."})
		return
	}
	f := page.Files[0]
	back := hostedPath(repo.Name, tabFiles)
	c := hostedConfirm{Repo: repo, Crumb: "Files", CrumbPath: back, Heading: "Delete " + path + "?",
		Text:  "Clients get 404 for this file once it is deleted. The bytes stay in the blob store until garbage collection finds nothing else uses them." + h.trashNote(id, repo.Name),
		Files: []meta.HostedFile{f}, Action: hostedPath(repo.Name, "files", "delete", filePath(path)), Button: "Delete file", Cancel: back}
	if f.Version != "" {
		switch repo.Config.Format {
		case config.FormatNPM:
			c.Blocked = "An npm tarball is deleted with its version, so npm metadata never names a file that is gone. Delete version " + f.Version + " of " + f.Name + " instead."
		case config.FormatGo:
			c.Blocked = "The zip and go.mod of a module are deleted with their version, so the version list never names a file that is gone. Delete version " + f.Version + " of " + f.Name + " instead."
		case config.FormatCargo:
			c.Blocked = "A crate file is deleted with its version, so the index never names a file that is gone. Delete version " + f.Version + " of " + f.Name + " instead."
		case config.FormatCRAN:
			c.Blocked = "A package file is deleted with its version, so the index never names a file that is gone. Delete version " + f.Version + " of " + f.Name + " instead."
		case config.FormatHex:
			c.Blocked = "A package tarball is deleted with its release, so the registry never names a file that is gone. Delete version " + f.Version + " of " + f.Name + " instead."
		case config.FormatAnsible:
			c.Blocked = "A collection's tarball is deleted with its version, so the version list never names a file that is gone. Delete version " + f.Version + " of " + f.Name + " instead."
		case config.FormatComposer:
			c.Blocked = "A package's zip is deleted with its version, so the metadata never names a file that is gone. Delete version " + f.Version + " of " + f.Name + " instead."
		case config.FormatSwift:
			c.Blocked = "A release's source archive is deleted with the release, so the list of releases never names one that is gone. Delete version " + f.Version + " of " + f.Name + " instead."
		case config.FormatPub:
			c.Blocked = "A package's archive is deleted with its version, so the list of versions never names a file that is gone. Delete version " + f.Version + " of " + f.Name + " instead."
		case config.FormatConan:
			c.Blocked = "The files of a recipe revision and of its binaries are deleted together, so no client finds one with a part missing. Delete version " + f.Version + " of " + f.Name + " instead, or a binary with conan remove."
		case config.FormatHelm:
			if !strings.HasSuffix(f.Path, ".prov") {
				c.Blocked = "A chart archive is deleted with its version, so its provenance file does not outlive it. Delete version " + f.Version + " of " + f.Name + " instead."
			}
		case config.FormatNuGet:
			if strings.HasSuffix(f.Path, ".snupkg") {
				break // a symbol package is optional
			}
			c.Blocked = "A NuGet package is deleted with its version, so the version list never names a file that is gone. Delete version " + f.Version + " of " + f.Name + " instead."
		}
		if c.Blocked != "" {
			c.BlockedPath, c.BlockedLink = packagePath(repo.Name, f.Name), "Open "+f.Name
		}
	}
	h.render(w, r, http.StatusOK, "hostedconfirm.html", view{Title: "Delete " + path, Nav: "repositories", ID: id, Page: c})
}

func (h *Handler) deleteFile(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repo, path := r.PathValue("repo"), r.PathValue("path")
	if _, err := h.svc.DeleteHostedFile(r.Context(), id, repo, path); err != nil {
		if api.Status(err).Status == http.StatusConflict {
			// A file of a version is refused so: an npm tarball,
			// "<name>/-/<file>.tgz", or a go module file or a crate, whose
			// confirmation page offers no form.
			pkg, _, npm := strings.Cut(path, "/-/")
			if !npm {
				h.render(w, r, http.StatusConflict, "message.html", view{Title: "Not deleted", ID: id, Page: message{Title: "Not deleted",
					Message: "This file is deleted with its version, so the repository's metadata never names a file that is gone. Delete the version on the package's page instead.",
					Back:    hostedPath(repo, tabFiles), BackText: "Files"}})
				return
			}
			h.render(w, r, http.StatusConflict, "message.html", view{Title: "Not deleted", ID: id, Page: message{Title: "Not deleted",
				Message: "An npm tarball is deleted with its version, so npm metadata never names a file that is gone. Delete the version on the package's page instead.",
				Back:    packagePath(repo, pkg), BackText: "Open " + pkg}})
			return
		}
		h.contentFail(w, r, id, err, "There is no file "+path+" in "+repo+". It may have been deleted already.")
		return
	}
	http.Redirect(w, r, hostedPath(repo, tabFiles)+"?done=file-deleted", http.StatusSeeOther) //nolint:gosec // A path under /ui/hosted/ with escaped segments: never another host.
}

func (h *Handler) releaseClaimForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.forbidden(w, r, id) {
		return
	}
	repo, ok := h.hostedRepo(w, r, id)
	if !ok {
		return
	}
	name := r.PathValue("name")
	page, err := h.svc.HostedClaims(r.Context(), id, repo.Name, name, "", 1)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	if len(page.Claims) == 0 || page.Claims[0].Name != name {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: repo.Name + " has no claim of the name " + name + "."})
		return
	}
	back := hostedPath(repo.Name, tabClaims)
	text := repo.Name + " claimed this name when it was first published here, so groups never serve a public package of the same name in its place. Once released, a group may serve the public package again. Only a name with nothing published under it can be released."
	if repo.Config.Format == config.FormatOCI {
		text = repo.Name + " claimed this image name when the first push under it started, so groups and proxies never serve a public image of the same name in its place. Once released, they may serve the public image again. Only a name with no manifest, no blob and no upload in progress can be released."
	}
	h.render(w, r, http.StatusOK, "hostedconfirm.html", view{Title: "Release " + name, Nav: "repositories", ID: id, Page: hostedConfirm{
		Repo: repo, Crumb: "Claims", CrumbPath: back, Heading: "Release the claim of " + name + "?",
		Text:   text,
		Action: hostedPath(repo.Name, "claims", url.PathEscape(name), "release"), Button: "Release claim", Cancel: back}})
}

// claimInUse is the page for a release refused because the name still
// holds content: what holds it and where to remove it, by format.
func (h *Handler) claimInUse(ctx context.Context, id session.Identity, repo, name string) message {
	if r, err := h.svc.GetRepository(ctx, id, repo); err == nil && r.Config.Format == config.FormatOCI {
		return message{Title: "Not released",
			Message: "The image name " + name + " still has manifests, blobs or uploads in progress in " + repo +
				". Delete its tags, manifests and blobs first; an abandoned upload goes when it expires. Then release the name.",
			Back: hostedPath(repo, tabClaims), BackText: "Back to the claims of " + repo}
	}
	return message{Title: "Not released",
		Message: "The package " + name + " still has versions or files in " + repo + ". Delete them first, then release its name.",
		Back:    packagePath(repo, name), BackText: "Open " + name}
}

func (h *Handler) releaseClaim(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repo, name := r.PathValue("repo"), r.PathValue("name")
	if _, err := h.svc.ReleaseHostedClaim(r.Context(), id, repo, name); err != nil {
		if api.Status(err).Status == http.StatusConflict {
			h.render(w, r, http.StatusConflict, "message.html", view{Title: "Not released", ID: id, Page: h.claimInUse(r.Context(), id, repo, name)})
			return
		}
		h.contentFail(w, r, id, err, repo+" has no claim of the name "+name+". It may have been released already.")
		return
	}
	http.Redirect(w, r, hostedPath(repo, tabClaims)+"?done=claim-released", http.StatusSeeOther) //nolint:gosec // A path under /ui/hosted/ with escaped segments: never another host.
}

type promotionsPage struct {
	Repo, Package string
	Promotions    []promotionRow
	// NextURL is the next (older) page, or "".
	NextURL string
	// FirstURL is the newest page with the same filters, when this is a
	// later page; "" otherwise.
	FirstURL string
}

type promotionRow struct {
	meta.Promotion
	FromPath, ToPath, PackagePath string
}

// promotions answers the promotions log, newest first, filtered by
// repository (either side) and package and paged by ID. Every admin and
// viewer reads it whole, and anyone else the promotions between
// repositories they may read, as through the API (promote.SessionCaller).
func (h *Handler) promotions(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.promote == nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "This server does not promote between repositories."})
		return
	}
	caller, ok := promote.SessionCaller(id, "")
	if !ok {
		h.fail(w, r, id, fmt.Errorf("ui: promotions: %w", api.ErrForbidden))
		return
	}
	q := r.URL.Query()
	f := meta.PromotionFilter{Repo: strings.TrimSpace(q.Get("repo")), Name: strings.TrimSpace(q.Get("package")), Limit: promotionsPageSize}
	if q.Has("before") {
		n, err := strconv.ParseInt(q.Get("before"), 10, 64)
		if err != nil || n < 1 {
			h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The page cursor (before) must be a positive whole number. Open the promotions log from its first page."})
			return
		}
		f.BeforeID = n
	}
	if limit, ok := queryLimit(q); !ok || limit > promote.MaxListLimit {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The page size (limit) must be a whole number from 1 to " + strconv.Itoa(promote.MaxListLimit) + "."})
		return
	} else if limit > 0 {
		f.Limit = limit
	}
	ps, next, err := h.promote.List(r.Context(), caller, f)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	p := promotionsPage{Repo: f.Repo, Package: f.Name}
	for _, pr := range ps {
		p.Promotions = append(p.Promotions, promotionRow{pr, hostedPath(pr.From), hostedPath(pr.To), packagePath(pr.To, pr.Name)})
	}
	filters := url.Values{}
	if f.Repo != "" {
		filters.Set("repo", f.Repo)
	}
	if f.Name != "" {
		filters.Set("package", f.Name)
	}
	if q.Has("limit") {
		filters.Set("limit", strconv.Itoa(f.Limit))
	}
	if f.BeforeID > 0 {
		p.FirstURL = PromotionsPath
		if len(filters) > 0 {
			p.FirstURL += "?" + filters.Encode()
		}
	}
	if next > 0 {
		filters.Set("before", strconv.FormatInt(next, 10))
		p.NextURL = PromotionsPath + "?" + filters.Encode()
	}
	const csp = "Content-Security-Policy"
	w.Header().Set(csp, w.Header().Get(csp)+"; connect-src 'self'")
	h.render(w, r, http.StatusOK, "promotions.html", view{Title: "Promotions", Nav: "promotions", ID: id, Page: p})
}
