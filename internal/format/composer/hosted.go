package composer

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/version"
)

const (
	// filesPage is how many files or names one query lists.
	filesPage = 1000
	// maxAvailable is how many packages packages.json names. A client asks
	// a repository with more for every name it looks for.
	maxAvailable = 10_000
)

// HostedHandler serves the packages of one hosted repository. It is safe
// for concurrent use. Beside what every composer repository answers:
//
//   - PUT dists/<vendor>/<package>/<version>.zip stores a version.
//   - PUT dists/<vendor>/<package>.zip stores the version its composer.json
//     names.
//   - DELETE dists/<vendor>/<package>/<version>.zip removes it.
//
// An upload is answered 201, or 200 when it replaced a version under
// allow_redeploy. The zip has its composer.json at the root or in its single
// top directory.
type HostedHandler struct {
	repo   string
	mount  string
	deps   format.Deps
	hosted *hosted.Repo
	log    *slog.Logger
}

// NewHosted returns the handler for repo, a hosted composer repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatComposer {
		return nil, formatError(repo)
	}
	hr, err := hosted.New(repo, deps, writeError)
	if err != nil {
		return nil, err
	}
	h := &HostedHandler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, hosted: hr, log: deps.Logger}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

const uploadMessage = "a package is stored at dists/<vendor>/<package>/<version>.zip, or at dists/<vendor>/<package>.zip when its composer.json has the version; " +
	"the version is one that Composer reads, without a slash"

func (h *HostedHandler) url(r *http.Request) string {
	return strings.TrimSuffix(format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo), "/")
}

func (h *HostedHandler) setCaching(hdr http.Header) {
	format.SetMetadataCaching(hdr, h.deps.BaseURL, h.deps.TrustedProxies)
}

// storable reports whether f is where a zip is kept.
func (f ref) storable() bool {
	return f.kind == kindDist && f.version != "" && f.id == "" && !strings.Contains(f.version, "/")
}

// ServeHTTP routes requests below the mount path.
func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	if !ok {
		writeError(w, http.StatusNotFound, notFoundMessage)
		return
	}
	f := parsePath(p)
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPut:
		if !f.storable() && (f.kind != kindDist || f.version != "") {
			writeError(w, http.StatusBadRequest, uploadMessage)
			return
		}
		h.put(w, r, f)
		return
	case http.MethodDelete:
		if !f.storable() {
			writeError(w, http.StatusBadRequest, "a package is deleted at dists/<vendor>/<package>/<version>.zip")
			return
		}
		h.delete(w, r, f)
		return
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var err error
	switch f.kind {
	case kindRoot:
		err = h.serveRoot(w, r)
	case kindMetadata:
		err = h.serveMetadata(w, r, f)
	case kindDist:
		if f.version == "" {
			writeError(w, http.StatusNotFound, notFoundMessage)
			return
		}
		err = h.serveFile(w, r, f)
	case kindAdvisories:
		writeError(w, http.StatusNotFound, "not found: a hosted repository has no security advisories")
		return
	default:
		writeError(w, http.StatusNotFound, notFoundMessage)
		return
	}
	if err != nil {
		h.hosted.Fail(w, r, f.coords(), err)
	}
}

// serveRoot answers packages.json, with the names the client may read when
// they are not too many.
func (h *HostedHandler) serveRoot(w http.ResponseWriter, r *http.Request) error {
	if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
		return err
	}
	d := newRoot(h.url(r))
	filter := meta.HostedNameFilter{Repo: h.repo, Limit: filesPage}
	for {
		page, err := h.deps.Hosted.ListHostedNames(r.Context(), filter)
		if err != nil {
			return err
		}
		for _, n := range page {
			if h.hosted.CanRead(r, n) {
				d.Available = append(d.Available, n)
			}
		}
		if len(d.Available) > maxAvailable {
			d.Available = nil
			break
		}
		if len(page) < filesPage {
			break
		}
		filter.After = page[len(page)-1]
	}
	d.write(w, r, h.setCaching)
	return nil
}

// beginUpload is what an upload checks before its body is read.
func (h *HostedHandler) beginUpload(r *http.Request, f ref) error {
	if err := h.hosted.Authorize(r, auth.ActionWrite, f.name); err != nil {
		return err
	}
	if err := h.hosted.CheckWrite(); err != nil {
		return err
	}
	if !h.hosted.Redeploy() {
		if err := h.hosted.CheckQuota(r.Context(), cmp.Or(max(r.ContentLength, 0), meta.UnknownSize)); err != nil {
			return err
		}
		if f.version != "" {
			if err := h.hosted.CheckAbsent(r.Context(), f.path()); err != nil {
				return err
			}
		}
	}
	return h.hosted.CheckSize(r)
}

// put answers a PUT of a package.
func (h *HostedHandler) put(w http.ResponseWriter, r *http.Request, f ref) {
	fail := func(err error) { h.hosted.FailUpload(w, r, f.coords(), err) }
	if err := h.beginUpload(r, f); err != nil {
		fail(err)
		return
	}
	stored, err := h.hosted.Upload(r.Context(), r.Body, hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	m, err := readStored(r.Context(), h.deps.Blobs, stored.Digest)
	if err == nil && f.version == "" {
		if f.version = m.str("version"); f.version == "" {
			err = badArchive("its %s has no version: put the zip at %s", manifestName, distPath(f.name, "<version>", ""))
		} else if !validVersion(f.version) || !f.storable() {
			v := f.version
			f.version = "" // Not a coordinate.
			err = badArchive("the version %.100q in its %s is not one this repository can keep", v, manifestName)
		}
	}
	if err == nil {
		err = checkManifest(m, f.name, f.version)
	}
	if errors.Is(err, errArchive) {
		err = hosted.Invalid("%v", err)
	}
	if err != nil {
		fail(err)
		return
	}
	replaced, err := h.publish(r, f, stored, m)
	if err != nil {
		fail(err)
		return
	}
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		w.Header().Set("Location", h.mount+f.path())
	}
	b, _ := json.Marshal(map[string]string{"path": f.path(), "name": f.name, "version": f.version, "sha256": stored.Digest.Hex()})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// publish publishes the stored zip, whose composer.json is m, as f.
func (h *HostedHandler) publish(r *http.Request, f ref, stored hosted.Stored, m members) (replaced bool, err error) {
	ctx, co := r.Context(), f.coords()
	// Composer takes 1.0 and v1.0.0 for one version, and would install
	// either.
	sums, err := h.deps.Hosted.ListHostedVersionSummaries(ctx, h.repo, f.name)
	if err != nil {
		return false, err
	}
	for _, s := range sums {
		if s.Version != f.version && sameVersion(s.Version, f.version) {
			return false, &hosted.Error{Status: http.StatusConflict, Result: hosted.ResultConflict,
				Msg: fmt.Sprintf("%s is stored as version %s, which is the same to Composer as %s", f.name, s.Version, f.version)}
		}
	}
	md, err := m.metadata()
	if err != nil {
		return false, err
	}
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{
		Coordinates: co, ArtifactDigest: stored.Digest.String(), ArtifactName: f.version + zipSuffix, Licences: licences(m["license"]),
	})
	if err != nil {
		return false, err
	}
	replaced, err = h.hosted.Publish(ctx, r, co, meta.HostedPublish{
		Name:    f.name,
		Version: &meta.HostedVersion{Version: f.version, Metadata: md},
		Files:   []meta.HostedFile{stored.File(f.path(), ZipContentType)},
		Claim:   true,
	}, check)
	if err != nil {
		return false, err
	}
	h.hosted.Index(ctx, m.describe(f.name, f.version))
	return replaced, nil
}

// describe is what search indexes of the package.
func (m members) describe(name, vers string) format.Description {
	d := format.Description{Name: name, Version: vers, Description: m.str("description")}
	_ = json.Unmarshal(m["keywords"], &d.Keywords)
	return d
}

// delete removes a version.
func (h *HostedHandler) delete(w http.ResponseWriter, r *http.Request, f ref) {
	ctx, co := r.Context(), f.coords()
	fail := func(err error) { h.hosted.Fail(w, r, co, err) }
	if err := h.hosted.Authorize(r, auth.ActionDelete, f.name); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	files, err := h.deps.Hosted.DeleteHostedVersion(ctx, h.repo, f.name, f.version)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found: "+f.path())
		return
	case err != nil:
		fail(err)
		return
	}
	h.hosted.Deleted(ctx, r, co, files)
	w.WriteHeader(http.StatusNoContent)
}

// zips returns the files of the package name by version.
func (h *HostedHandler) zips(ctx context.Context, name string) (map[string]meta.HostedFile, error) {
	out := map[string]meta.HostedFile{}
	filter := meta.HostedFileFilter{Repo: h.repo, Name: name, Limit: filesPage}
	for {
		page, err := h.deps.Hosted.ListHostedFiles(ctx, filter)
		if err != nil {
			return nil, err
		}
		for _, f := range page {
			if HostedFilePath(name, f.Version, f.Path) {
				out[f.Version] = f
			}
		}
		if len(page) < filesPage {
			return out, nil
		}
		filter.After = page[len(page)-1].Path
	}
}

func hostedInfo(name string, v meta.HostedVersion) policy.VersionInfo {
	return policy.VersionInfo{Coordinates: coords(name, v.Version), Published: v.CreatedAt, Licences: StoredLicences(v.Metadata)}
}

// serveMetadata answers the releases or the branches of a package. One that
// has only the other kind is answered with none, so that a client does not
// look for them elsewhere.
func (h *HostedHandler) serveMetadata(w http.ResponseWriter, r *http.Request, f ref) error {
	ctx := r.Context()
	if err := h.hosted.Authorize(r, auth.ActionRead, f.name); err != nil {
		return err
	}
	all, err := h.deps.Hosted.ListHostedVersions(ctx, h.repo, f.name)
	if err != nil {
		return err
	}
	zips, err := h.zips(ctx, f.name)
	if err != nil {
		return err
	}
	all = slices.DeleteFunc(all, func(v meta.HostedVersion) bool { _, ok := zips[v.Version]; return !ok })
	if len(all) == 0 {
		h.hosted.PackageNotFound(w, r, f.coords(), f.name)
		return nil
	}
	vs := slices.DeleteFunc(all, func(v meta.HostedVersion) bool { return version.ComposerBranch(v.Version) != f.dev })
	infos := make([]policy.VersionInfo, len(vs))
	for i, v := range vs {
		infos[i] = hostedInfo(f.name, v)
	}
	refused, would, err := h.hosted.JudgeMany(r, infos)
	if err != nil {
		return err
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), would)
	}
	slices.SortFunc(vs, func(a, b meta.HostedVersion) int { return -compareVersions(a.Version, b.Version) })
	base := h.url(r)
	served := make([]members, 0, len(vs))
	warning := ""
	for _, v := range vs {
		if res, no := refused[v.Version]; no {
			if warning == "" {
				warning = nothingLeft(f, &packageMetadata{}, 0, &res)
			}
			continue
		}
		m, err := hostedMembers(f.name, v, zips[v.Version], base)
		if err != nil {
			h.log.ErrorContext(ctx, "composer: stored metadata cannot be read", "repo", h.repo, "coords", coords(f.name, v.Version).String(), "err", err)
			continue
		}
		served = append(served, m)
	}
	if len(served) > 0 {
		warning = ""
	}
	b, err := encode(f.name, minify(served), nil, warning)
	if err != nil {
		return err
	}
	writeJSON(w, r, b, h.setCaching)
	return nil
}

// compareVersions orders versions, those without a place in Composer's order
// first.
func compareVersions(a, b string) int {
	c, err := version.CompareComposer(a, b)
	if err != nil {
		_, ea := version.CompareComposer(a, a)
		_, eb := version.CompareComposer(b, b)
		switch {
		case ea != nil && eb == nil:
			return -1
		case ea == nil:
			return 1
		}
	}
	return cmp.Or(c, strings.Compare(a, b))
}

// hostedMembers is the metadata of a stored version.
func hostedMembers(name string, v meta.HostedVersion, file meta.HostedFile, base string) (members, error) {
	m := members{}
	if len(v.Metadata) > 0 {
		if err := json.Unmarshal(v.Metadata, &m); err != nil {
			return nil, err
		}
	}
	norm, err := version.NormalizeComposer(v.Version)
	if err != nil {
		return nil, err
	}
	if m["type"] == nil {
		m["type"] = quoted("library")
	}
	m["name"], m["version"], m["version_normalized"] = quoted(name), quoted(v.Version), quoted(norm)
	m["time"] = quoted(v.CreatedAt.UTC().Format(time.RFC3339))
	// The reference tells a client that the version it has was replaced.
	m["dist"], err = json.Marshal(dist{Type: "zip", URL: base + "/" + escapePath(file.Path), Reference: file.Digest.Hex(), SHASum: hex.EncodeToString(file.SHA1)})
	return m, err
}

// serveFile answers a stored zip.
func (h *HostedHandler) serveFile(w http.ResponseWriter, r *http.Request, f ref) error {
	ctx, co := r.Context(), f.coords()
	if err := h.hosted.Authorize(r, auth.ActionRead, f.name); err != nil {
		return err
	}
	var v meta.HostedVersion
	var file meta.HostedFile
	err := meta.ErrNotFound
	if f.storable() {
		if v, err = h.deps.Hosted.GetHostedVersion(ctx, h.repo, f.name, f.version); err == nil {
			file, err = h.deps.Hosted.GetHostedFile(ctx, h.repo, f.path())
		}
	}
	if errors.Is(err, meta.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not found: "+f.name+" "+f.version)
		return nil
	}
	if err != nil {
		return err
	}
	info := hostedInfo(f.name, v)
	info.ArtifactDigest, info.ArtifactName = file.Digest.String(), f.version+zipSuffix
	res, ok := h.hosted.Judge(w, r, info, func(res policy.Result) string { return refusedMessage(co, res) })
	if !ok {
		return nil
	}
	format.Sandbox(w.Header())
	w.Header().Set("Cache-Control", "no-cache")
	h.hosted.ServeJudged(w, r, file, co, res)
	return nil
}
