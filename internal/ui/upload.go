package ui

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/format/ansible"
	"github.com/stowhouse/stowhouse/internal/format/apk"
	"github.com/stowhouse/stowhouse/internal/format/composer"
	"github.com/stowhouse/stowhouse/internal/format/conda"
	"github.com/stowhouse/stowhouse/internal/format/cran"
	"github.com/stowhouse/stowhouse/internal/format/generic"
	"github.com/stowhouse/stowhouse/internal/format/hex"
	"github.com/stowhouse/stowhouse/internal/format/maven"
	"github.com/stowhouse/stowhouse/internal/format/pub"
	"github.com/stowhouse/stowhouse/internal/format/swift"
	"github.com/stowhouse/stowhouse/internal/format/terraform"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/session"
)

// The upload form (ADR 0084) publishes files a person picks in the browser
// into a hosted repository. It has no publish path of its own: each file
// becomes the PUT a client would have sent, made to the repository's own
// handler with the rights the person has as the owner of a token, and what
// that handler answers is what the form shows.

const (
	// maxUploadFiles is the most files one form publishes.
	maxUploadFiles = 16
	// uploadDrain is how long the rest of a refused form is still read: a
	// browser shows the answer only once it has sent the form.
	uploadDrain = 30 * time.Second
	// uploadAnswer is how long writing the answer may take, as for every
	// other page.
	uploadAnswer = 30 * time.Second
	// maxPublishAnswer bounds what is kept of a repository's answer.
	maxPublishAnswer = 64 << 10

	uploadFilesField = "files"
	uploadPattern    = HostedPath + "/{repo}/upload"
)

// Repositories finds a repository as it is served now: its configuration
// and its handler, with its authentication and metrics. It reports false
// for one that is not served.
type Repositories func(name string) (config.Repository, http.Handler, bool)

// uploadFormat is what the form says and takes for one format.
type uploadFormat struct {
	// Fields are the form's text fields; those of apt depend on the
	// repository.
	Fields []string
	// Suffixes are the file name endings taken, none for any.
	Suffixes []string
	// Accept is what the browser's file dialog shows first.
	Accept string
	// Hint says which files to pick.
	Hint string
}

// uploadFormats are the formats of which one file, or files one after the
// other, are the whole publish. The clients of the others send what they
// work out from the package (npm, Cargo) or more than files (Go, OCI).
var uploadFormats = map[string]uploadFormat{
	config.FormatGeneric: {Fields: []string{"folder", "filename"}, Hint: "Any files. Each is stored under its own name in the folder."},
	config.FormatMaven: {Fields: []string{"group", "artifact", "version"},
		Hint: "The version's files, named <artifactId>-<version>.jar, -sources.jar, .pom and so on. A file named pom.xml becomes the version's POM. Pick the POM as well: without it Maven does not know the dependencies."},
	config.FormatPyPI: {Suffixes: []string{".whl", ".tar.gz", ".zip"}, Accept: ".whl,.gz,.zip",
		Hint: "Wheels (.whl) and source distributions (.tar.gz), as python -m build or uv build wrote them. Project and version are read from the files."},
	config.FormatHelm: {Suffixes: []string{".tgz", ".tgz.prov"}, Accept: ".tgz,.prov",
		Hint: "Charts as helm package wrote them, <chart>-<version>.tgz. A provenance file (.tgz.prov) comes after its chart."},
	config.FormatConda: {Fields: []string{"subdir"}, Suffixes: []string{".conda", ".tar.bz2"}, Accept: ".conda,.bz2",
		Hint: "Packages as conda-build or rattler-build wrote them, <name>-<version>-<build>.conda or .tar.bz2. One upload is for one platform."},
	config.FormatRubyGems: {Suffixes: []string{".gem"}, Accept: ".gem", Hint: "Gems as gem build wrote them, <name>-<version>.gem or <name>-<version>-<platform>.gem."},
	config.FormatTerraform: {Fields: []string{"tfname", "version"}, Suffixes: []string{".zip", ".tar.gz"}, Accept: ".zip,.gz",
		Hint: "A provider's zips, one for each platform, named terraform-provider-<type>_<version>_<os>_<arch>.zip as GoReleaser wrote them; or a module's files packed as one .zip or .tar.gz, with main.tf at its root, not in a directory."},
	config.FormatComposer: {Fields: []string{"composername", "version"}, Suffixes: []string{".zip"}, Accept: ".zip",
		Hint: "The version's files packed as one .zip, as composer archive --format=zip or a git host packs them, with composer.json at its root or in its single top directory."},
	config.FormatCRAN: {Fields: []string{"rversion", "macplatform"}, Suffixes: []string{".tar.gz", ".zip", ".tgz"}, Accept: ".gz,.zip,.tgz",
		Hint: "Source packages as R CMD build wrote them, <package>_<version>.tar.gz, and binary packages for Windows (.zip) or macOS (.tgz). Package and version are read from the file's name and checked against its DESCRIPTION."},
	config.FormatHex: {Suffixes: []string{".tar"}, Accept: ".tar",
		Hint: "Packages as mix hex.build or rebar3 hex build wrote them, <name>-<version>.tar. Package and version are read from the file's name and checked against its metadata.config."},
	config.FormatAnsible: {Suffixes: []string{".tar.gz"}, Accept: ".gz",
		Hint: "Collections as ansible-galaxy collection build wrote them, <namespace>-<name>-<version>.tar.gz. Collection and version are read from the file's name and checked against its MANIFEST.json."},
	config.FormatSwift: {Fields: []string{"swiftname", "version"}, Suffixes: []string{".zip"}, Accept: ".zip",
		Hint: "The release's source archive as swift package archive-source wrote it, with Package.swift at its root or in its single top directory. It is stored without metadata and without a signature: swift package-registry publish sends those."},
	config.FormatPub: {Suffixes: []string{".tar.gz"}, Accept: ".gz",
		Hint: "Archives named <package>-<version>.tar.gz, as pub.dev names its downloads, with pubspec.yaml at the root. The name and the version have to be those of the pubspec."},
	config.FormatApt: {Suffixes: []string{".deb"}, Accept: ".deb", Hint: "Binary packages, <package>_<version>_<architecture>.deb."},
	config.FormatAPK: {Fields: []string{"arch"}, Suffixes: []string{".apk"}, Accept: ".apk",
		Hint: "Packages as abuild wrote them, <name>-<version>-r<release>.apk. One upload is for one architecture."},
	config.FormatRPM: {Suffixes: []string{".rpm"}, Accept: ".rpm", Hint: "Packages, <name>-<version>-<release>.<arch>.rpm."},
}

func (h *Handler) uploadRoutes() []route {
	if h.served == nil {
		return nil
	}
	return []route{{"GET " + uploadPattern, h.uploadForm}}
}

// uploadPath returns the upload form for repository name, or for the
// writable member of a group, when id may publish there with it; "" when
// not.
func (h *Handler) uploadPath(id session.Identity, name string) string {
	if h.served == nil || id.Via != session.ViaSession {
		return ""
	}
	repo, _, ok := h.served(name)
	if ok && repo.Type == config.TypeGroup && repo.Group != nil && repo.Group.WritableMember != "" {
		name = repo.Group.WritableMember
		repo, _, ok = h.served(name)
	}
	if !ok || uploadProblem(repo) != nil || !h.svc.Can(id, api.ActionPublish, name) {
		return ""
	}
	return hostedPath(name, "upload")
}

// uploadProblem says why repo takes no upload from the form, or nil.
func uploadProblem(repo config.Repository) *api.Problem {
	switch {
	case repo.Type == config.TypeGroup:
		return &api.Problem{Status: http.StatusNotFound, Message: repo.Name + " is a group. Upload to one of its hosted members instead."}
	case repo.Type != config.TypeHosted || repo.Hosted == nil:
		return &api.Problem{Status: http.StatusNotFound, Message: repo.Name + " is a " + repo.Type + " repository. Only hosted repositories take uploads."}
	case repo.Hosted.Deployment == config.DeployReadOnly:
		return &api.Problem{Status: http.StatusConflict, Message: repo.Name + " is read-only (hosted.deployment: " + config.DeployReadOnly + "): nothing can be published to it."}
	}
	if _, ok := uploadFormats[repo.Format]; !ok {
		return &api.Problem{Status: http.StatusNotFound, Message: "Publishing to a repository of format " + repo.Format + " takes its own client, which sends more than the file. The CLI setup page shows how."}
	}
	return nil
}

// uploadTarget returns the repository the path names and its handler when
// id may publish to it with the form, and answers the request otherwise.
func (h *Handler) uploadTarget(w http.ResponseWriter, r *http.Request, id session.Identity) (config.Repository, http.Handler, bool) {
	name := r.PathValue("repo")
	if err := api.AuthorizeRepository(id, api.ActionPublish, name); err != nil {
		h.fail(w, r, id, err)
		return config.Repository{}, nil, false
	}
	if id.Via != session.ViaSession {
		h.render(w, r, http.StatusForbidden, "message.html", view{Title: "Forbidden", ID: id, Page: message{Title: "Forbidden",
			Message: "The upload form is for people who signed in. With a token, publish to the repository's URL."}})
		return config.Repository{}, nil, false
	}
	repo, publish, ok := h.served(name)
	if !ok {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound})
		return config.Repository{}, nil, false
	}
	if p := uploadProblem(repo); p != nil {
		h.problem(w, r, id, *p)
		return config.Repository{}, nil, false
	}
	return repo, publish, true
}

// uploadPage is the data of upload.html.
type uploadPage struct {
	Name, Format string
	Values       map[string]string
	Errors       map[string]string
	// Selects are the choices of a field that has several.
	Dists, Components []string
	Hint, Accept      string
	MaxBytes          int64
	MaxFiles          int
	Redeploy          bool
	// Refused is whether an upload was; Stored are its files published
	// before that and Left those after it that were not tried.
	Refused bool
	Stored  []uploadedFile
	Left    []string
	// Closed is set when the caller lost the right to publish meanwhile:
	// the page then has no form.
	Closed string
}

// uploadedFile is one published file.
type uploadedFile struct {
	Name, Path string
	Replaced   bool
}

func newUploadPage(repo config.Repository) *uploadPage {
	f := uploadFormats[repo.Format]
	p := &uploadPage{Name: repo.Name, Format: repo.Format, Values: map[string]string{}, Errors: map[string]string{},
		Hint: f.Hint, Accept: f.Accept, MaxBytes: repo.Hosted.MaxUploadBytes, MaxFiles: maxUploadFiles,
		Redeploy: repo.Hosted.Deployment == config.DeployAllowRedeploy}
	if repo.Format == config.FormatApt && repo.Apt != nil && len(repo.Apt.Distributions)*len(repo.Apt.Components) > 1 {
		p.Dists, p.Components = repo.Apt.Distributions, repo.Apt.Components
		p.Values["distribution"], p.Values["component"] = p.Dists[0], p.Components[0]
	}
	return p
}

// fields are the names of the text fields the page's form has.
func (p *uploadPage) fields() []string {
	if len(p.Dists) > 0 {
		return []string{"distribution", "component"}
	}
	return uploadFormats[p.Format].Fields
}

func (h *Handler) uploadForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repo, _, ok := h.uploadTarget(w, r, id)
	if !ok {
		return
	}
	h.renderUpload(w, r, id, http.StatusOK, newUploadPage(repo))
}

func (h *Handler) renderUpload(w http.ResponseWriter, r *http.Request, id session.Identity, status int, p *uploadPage) {
	h.render(w, r, status, "upload.html", view{Title: "Upload to " + p.Name, Nav: "repositories", ID: id, Page: p})
}

// upload answers the form's POST. The session middleware has checked the
// origin and the CSRF token and read nothing after it.
func (h *Handler) upload(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repo, publish, ok := h.uploadTarget(w, r, id)
	if !ok {
		return
	}
	form, ok := session.UploadFrom(r.Context())
	if !ok {
		h.deny(w, r, http.StatusForbidden, session.ErrCSRF)
		return
	}
	// The server gives a page 30 seconds; an upload takes what it takes,
	// and only the answer is bounded again.
	c := http.NewResponseController(w)
	_ = c.SetWriteDeadline(time.Time{})
	u := &uploading{h: h, r: r, id: id, repo: repo, publish: publish, form: form, page: newUploadPage(repo)}
	status := u.run()
	form.Files()
	form.Until(time.Now().Add(uploadDrain))
	if status != 0 {
		u.drain()
	}
	_ = c.SetWriteDeadline(time.Now().Add(uploadAnswer))
	if status != 0 {
		u.page.Refused = true
		h.renderUpload(w, r, id, status, u.page)
		return
	}
	done := "uploaded"
	paths := make([]string, len(u.page.Stored))
	for i, f := range u.page.Stored {
		paths[i] = f.Path
		if f.Replaced {
			done = "replaced"
		}
	}
	q := url.Values{"done": {done}, "prefix": {commonPath(paths)}}
	http.Redirect(w, r, hostedPath(repo.Name, tabFiles)+"?"+q.Encode(), http.StatusSeeOther) //nolint:gosec // A path on this server, for a repository it serves.
}

// uploading is one POST of the form.
type uploading struct {
	h       *Handler
	r       *http.Request
	id      session.Identity
	repo    config.Repository
	publish http.Handler
	form    *session.Upload
	page    *uploadPage
	// broken is set when the body cannot be read on.
	broken bool
}

// run publishes the form's files in order and stops at the first that is
// refused. It returns 0 when all are published, else the status to answer
// with, having said what is wrong in the page.
func (u *uploading) run() int {
	seen := map[string]bool{}
	files := 0
	for {
		part, err := u.form.NextPart()
		switch {
		case err == io.EOF && files == 0: //nolint:errorlint // The form's end; a form cut short wraps it.
			if u.checkFields() {
				u.page.Errors[uploadFilesField] = "Choose at least one file."
			}
			return http.StatusBadRequest
		case err == io.EOF: //nolint:errorlint // As above.
			return 0
		case err != nil:
			return u.unreadable(err)
		}
		name := part.FormName()
		if name != uploadFilesField {
			if files > 0 || seen[name] || !slices.Contains(u.page.fields(), name) {
				return u.refuse(http.StatusBadRequest, "The form could not be read: it has a field that is not expected there.")
			}
			seen[name] = true
			b, err := io.ReadAll(part)
			if err != nil {
				return u.unreadable(err)
			}
			if !utf8.Valid(b) {
				return u.refuse(http.StatusBadRequest, "The form could not be read: a field is not UTF-8 text.")
			}
			u.page.Values[name] = strings.TrimSpace(string(b))
			continue
		}
		file := part.FileName()
		if file == "" {
			continue // What a browser sends when no file was chosen.
		}
		if files == 0 && !u.checkFields() {
			u.page.Left = append(u.page.Left, file)
			return http.StatusBadRequest
		}
		if files++; files > maxUploadFiles {
			u.page.Left = append(u.page.Left, file)
			return u.refuse(http.StatusBadRequest, fmt.Sprintf("One upload takes at most %d files.", maxUploadFiles))
		}
		u.form.Files()
		if status := u.file(part, file, files); status != 0 {
			return status
		}
	}
}

// refuse records msg as what is wrong with the files.
func (u *uploading) refuse(status int, msg string) int {
	u.page.Errors[uploadFilesField] = msg
	return status
}

// unreadable records that the form cannot be read on.
func (u *uploading) unreadable(err error) int {
	u.broken = true
	if errors.Is(err, session.ErrUploadFields) {
		return u.refuse(http.StatusRequestEntityTooLarge, "The form's fields are too long.")
	}
	return u.refuse(http.StatusBadRequest, uploadCut)
}

const uploadCut = "The upload was cut short: the connection stopped sending before the end."

// checkFields checks the text fields and reports whether all are usable.
func (u *uploading) checkFields() bool {
	v, errs := u.page.Values, u.page.Errors
	switch u.repo.Format {
	case config.FormatGeneric:
		if f := strings.Trim(v["folder"], "/"); f != "" {
			if _, err := generic.ParsePath(filePath(f) + "/x"); err != nil {
				errs["folder"] = "Not a folder path: use names separated by '/', without spaces, '\\', '.' or '..'."
			}
		}
		if f := v["filename"]; f != "" && !plainName(f) {
			errs["filename"] = "Not a file name: it cannot have spaces, '/' or '\\'."
		}
	case config.FormatMaven:
		messages := map[string]string{
			maven.DeployGroup:    "Not a groupId: letters, digits, '-' and '_', in parts separated by '.'.",
			maven.DeployArtifact: "Not an artifactId: letters, digits, '-', '_' and '.', not starting with '.'.",
			maven.DeployVersion:  "Not a version: letters, digits, '-', '_', '.' and '+', not starting with '.'.",
		}
		for _, part := range maven.CheckCoordinates(v["group"], v["artifact"], v["version"]) {
			errs[part] = messages[part]
			if v[part] == "" {
				errs[part] = "Required."
			}
		}
	case config.FormatConda:
		switch {
		case v["subdir"] == "":
			errs["subdir"] = "Required."
		case !conda.ValidSubdir(v["subdir"]):
			errs["subdir"] = "Not a platform: use noarch or <system>-<machine>, for example linux-64."
		}
	case config.FormatAPK:
		switch {
		case v["arch"] == "":
			errs["arch"] = "Required."
		case !apk.ValidArch(v["arch"]):
			errs["arch"] = "Not an architecture: use noarch or one of Alpine's, for example x86_64."
		}
	case config.FormatTerraform:
		for f, problem := range terraform.CheckNames(v["tfname"], v["version"]) {
			errs[map[string]string{terraform.PartName: "tfname", terraform.PartVersion: "version"}[f]] = problem
		}
	case config.FormatSwift:
		for f, problem := range swift.CheckNames(v["swiftname"], v["version"]) {
			errs[map[string]string{swift.PartName: "swiftname", swift.PartVersion: "version"}[f]] = problem
		}
	case config.FormatComposer:
		for f, problem := range composer.CheckNames(v["composername"], v["version"]) {
			errs[map[string]string{composer.PartName: "composername", composer.PartVersion: "version"}[f]] = problem
		}
	case config.FormatApt:
		if len(u.page.Dists) > 0 && !slices.Contains(u.page.Dists, v["distribution"]) {
			errs["distribution"] = "Not a distribution of this repository."
		}
		if len(u.page.Dists) > 0 && !slices.Contains(u.page.Components, v["component"]) {
			errs["component"] = "Not a component of this repository."
		}
	}
	return len(errs) == 0
}

// plainName reports whether a file name can be a path's last segment.
func plainName(name string) bool {
	p, err := generic.ParsePath(url.PathEscape(name))
	return err == nil && !p.Dir && !strings.ContainsAny(name, `/\`)
}

// target returns the path below the repository's root that a client would
// PUT the n-th file, file, to, or what is wrong with its name.
func (u *uploading) target(file string, n int) (path, problem string) {
	v := u.page.Values
	if u.repo.Format == config.FormatGeneric && v["filename"] != "" {
		if n > 1 {
			return "", "A file name can be given for one file only: upload the others without it."
		}
		file = v["filename"]
	}
	if !plainName(file) {
		return "", "The repository cannot store a file of this name: it cannot have spaces, '\\' or control characters. Rename it first."
	}
	if s := uploadFormats[u.repo.Format].Suffixes; len(s) > 0 && !slices.ContainsFunc(s, func(x string) bool { return strings.HasSuffix(strings.ToLower(file), x) }) {
		return "", "This repository takes files that end in " + strings.Join(s, ", ") + "."
	}
	switch u.repo.Format {
	case config.FormatGeneric:
		if f := strings.Trim(v["folder"], "/"); f != "" {
			file = f + "/" + file
		}
	case config.FormatMaven:
		p, ok := maven.DeployPath(v["group"], v["artifact"], v["version"], file)
		if !ok {
			return "", "The name must be pom.xml or start with " + v["artifact"] + "-" + v["version"] + ", followed by '.' or '-'. Checksum files are not uploaded: the server computes them."
		}
		return p, ""
	case config.FormatConda:
		file = v["subdir"] + "/" + file
	case config.FormatAPK:
		file = v["arch"] + "/" + file
	case config.FormatRubyGems:
		file = "gems/" + file
	case config.FormatCRAN:
		return cran.UploadPath(file, v["rversion"], v["macplatform"])
	case config.FormatHex:
		name, vers, ok := hex.ParseTarballName(file)
		if !ok {
			return "", "A package tarball must be named <name>-<version>.tar, as mix hex.build names it."
		}
		file, _ = hex.TarballPath(name, vers)
	case config.FormatAnsible:
		name, vers, ok := ansible.TarballName(file)
		if !ok {
			return "", "A collection's tarball must be named <namespace>-<name>-<version>.tar.gz, as ansible-galaxy collection build names it."
		}
		file, _ = ansible.UploadPath(name, vers)
	case config.FormatTerraform:
		p, ok := terraform.UploadPath(v["tfname"], v["version"], file)
		if !ok {
			return "", "A provider's zip must be named as the hint says, for the type and version given above."
		}
		return p, ""
	case config.FormatSwift:
		// CheckNames has passed both. The archive may have any name.
		file, _ = swift.UploadPath(strings.ToLower(v["swiftname"]), v["version"])
	case config.FormatPub:
		name, vers, ok := pub.ArchiveFile(file)
		if !ok {
			return "", "The name must be <package>-<version>.tar.gz, for example corp_web-1.4.0.tar.gz."
		}
		file, _ = pub.UploadPath(name, vers)
	case config.FormatComposer:
		// CheckNames has passed both. The zip may have any name.
		file, _ = composer.UploadPath(v["composername"], v["version"])
	case config.FormatApt:
		if len(u.page.Dists) > 0 {
			file = "dists/" + v["distribution"] + "/" + v["component"] + "/" + file
		}
	}
	return file, ""
}

// file publishes one file and returns 0, or the status to answer with.
func (u *uploading) file(part *multipart.Part, name string, n int) int {
	path, problem := u.target(name, n)
	if problem != "" {
		return u.refuse(http.StatusBadRequest, name+": "+problem)
	}
	now, err := u.again()
	if err != nil {
		return u.lost(err)
	}
	body := &uploadReader{u: u, part: part}
	res := u.put(now, path, part.Header.Get("Content-Type"), body)
	switch {
	case body.lost != nil:
		return u.lost(body.lost)
	case body.broken:
		u.broken = true
		return u.refuse(http.StatusBadRequest, name+": "+uploadCut)
	case res.status == http.StatusOK || res.status == http.StatusCreated:
		u.page.Stored = append(u.page.Stored, uploadedFile{Name: name, Path: cmp.Or(res.path(), path), Replaced: res.status == http.StatusOK})
		return 0
	}
	status, msg := res.refusal()
	return u.refuse(status, name+": "+api.RedactReason(now, msg))
}

// again identifies the caller anew and checks that they may still publish:
// a large file takes longer than a change of rights should.
func (u *uploading) again() (session.Identity, error) {
	id, err := u.h.sessions.Identify(u.r)
	if err != nil {
		return session.Identity{}, err
	}
	if id.Principal != u.id.Principal || id.Via != session.ViaSession {
		return session.Identity{}, session.ErrUnauthenticated
	}
	return id, api.AuthorizeRepository(id, api.ActionPublish, u.repo.Name)
}

// lost records that the caller may no longer publish.
func (u *uploading) lost(err error) int {
	status, _ := session.Status(err)
	switch {
	case status == http.StatusUnauthorized:
		u.page.Closed = "Your session ended during the upload. Sign in again and upload the rest."
	case errors.Is(err, session.ErrMustChangePassword), errors.Is(err, session.ErrMustEnrolMFA), errors.Is(err, api.ErrForbidden), api.Status(err).Status == http.StatusNotFound:
		status = http.StatusForbidden
		u.page.Closed = "You may no longer publish to this repository."
	default:
		u.h.log.LogAttrs(u.r.Context(), slog.LevelError, "ui: upload: identify", slog.String("error", err.Error()))
		status = http.StatusInternalServerError
		u.page.Closed = "The upload failed. Try again later; the server log has the details."
	}
	return status
}

// put makes the client's PUT of body to path below the repository's root
// for id, and returns the repository's answer.
func (u *uploading) put(id session.Identity, path, contentType string, body io.Reader) *publishAnswer {
	ctx := format.WithFormUpload(auth.WithUser(u.r.Context(), id.Principal, id.OwnerRights()))
	r := (&http.Request{Method: http.MethodPut, Proto: u.r.Proto, ProtoMajor: u.r.ProtoMajor, ProtoMinor: u.r.ProtoMinor,
		Host: u.r.Host, RemoteAddr: u.r.RemoteAddr, TLS: u.r.TLS, Header: http.Header{}, Body: io.NopCloser(body), ContentLength: -1}).WithContext(ctx)
	mount := format.MountPath(u.repo.Name)
	r.URL = &url.URL{Path: mount + path}
	if esc := "/repository/" + url.PathEscape(u.repo.Name) + "/" + filePath(path); esc != r.URL.EscapedPath() {
		r.URL.RawPath = esc
	}
	r.RequestURI = r.URL.EscapedPath()
	// What says who asks; never the cookie.
	for _, k := range []string{"X-Forwarded-For", "User-Agent"} {
		if v := u.r.Header.Values(k); len(v) > 0 {
			r.Header[k] = slices.Clone(v)
		}
	}
	// The browser's guess from the file name, as good as a client's: it is
	// never sniffed, and a file is served sandboxed whatever it says.
	if _, _, err := mime.ParseMediaType(contentType); err == nil {
		r.Header.Set("Content-Type", contentType)
	}
	res := &publishAnswer{header: http.Header{}}
	func() {
		defer func() {
			if p := recover(); p != nil {
				if p != http.ErrAbortHandler { //nolint:errorlint // A panic value, compared as net/http does.
					panic(p)
				}
				res.status = http.StatusInternalServerError
			}
		}()
		u.publish.ServeHTTP(res, r)
	}()
	res.WriteHeader(http.StatusOK)
	return res
}

// drain reads on after a refusal, so that the browser gets to the answer,
// and notes the names of the files that were not tried.
func (u *uploading) drain() {
	if u.broken {
		return
	}
	for {
		part, err := u.form.NextPart()
		if err != nil {
			return
		}
		if name := part.FileName(); name != "" && len(u.page.Left) < maxUploadFiles {
			u.page.Left = append(u.page.Left, name)
		}
	}
}

// uploadReader is one file of the form as a request's body. At its end,
// before the repository publishes what it stored, it checks the caller
// again.
type uploadReader struct {
	u      *uploading
	part   io.Reader
	broken bool
	lost   error
}

func (b *uploadReader) Read(p []byte) (int, error) {
	n, err := b.part.Read(p)
	switch {
	case err == nil:
	case err != io.EOF: //nolint:errorlint // io.Reader's contract is the bare value.
		b.broken = true
		return n, hosted.Invalid("%s", uploadCut)
	default:
		if _, b.lost = b.u.again(); b.lost != nil {
			return n, &hosted.Error{Status: http.StatusForbidden, Result: hosted.ResultDenied, Msg: "the session may no longer publish to this repository"}
		}
	}
	return n, err
}

// publishAnswer is the http.ResponseWriter a repository answers in.
type publishAnswer struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (a *publishAnswer) Header() http.Header { return a.header }

func (a *publishAnswer) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
}

func (a *publishAnswer) Write(b []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	a.body.Write(b[:min(len(b), maxPublishAnswer-a.body.Len())])
	return len(b), nil
}

// path is the path of the stored file as the repository gave it, or "".
func (a *publishAnswer) path() string {
	var v struct {
		Path string `json:"path"`
	}
	_ = json.Unmarshal(a.body.Bytes(), &v)
	return v.Path
}

// refusal is the status and the text to show for a failed publish. The
// repository's own text is what a client would print; that of a failure of
// the server is not shown.
func (a *publishAnswer) refusal() (status int, msg string) {
	msg = strings.TrimSpace(strings.ToValidUTF8(a.body.String(), "\uFFFD"))
	switch {
	case a.status == http.StatusNotFound:
		return http.StatusBadRequest, "The repository cannot store a file of this name."
	case a.status == http.StatusMethodNotAllowed:
		return http.StatusConflict, msg
	case a.status == http.StatusServiceUnavailable && msg != "":
		return a.status, msg
	case a.status < 400 || a.status >= 500 || msg == "":
		return http.StatusInternalServerError, "The server failed to store the file. Try again later; the server log has the details."
	}
	return a.status, msg
}

// commonPath is the longest start of every path that ends at a '/', or the
// whole path of a single one.
func commonPath(paths []string) string {
	common := paths[0]
	for _, p := range paths[1:] {
		for p != common && common != "" && (!strings.HasSuffix(common, "/") || !strings.HasPrefix(p, common)) {
			common = common[:strings.LastIndexByte(strings.TrimSuffix(common, "/"), '/')+1]
		}
	}
	return common
}
