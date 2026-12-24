package terraform

import (
	"cmp"
	"context"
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
	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// filesPage is how many files of a package one query lists.
const filesPage = 1000

// HostedHandler serves the providers and modules of one hosted repository.
// It is safe for concurrent use. Beside what every terraform repository
// answers:
//
//   - PUT v1/providers/<namespace>/<type>/<version>/terraform-provider-<type>_<version>_<os>_<arch>.zip
//     stores a provider built for one platform. A version gets its
//     platforms one after another.
//   - PUT v1/modules/<namespace>/<name>/<system>/<version>/module.tar.gz, or
//     module.zip, stores a version of a module.
//   - DELETE of the same paths removes the file, and the version with the
//     last of its files.
//
// An upload is answered 201, or 200 when it replaced a file under
// allow_redeploy. A provider's list of checksums is made and signed when it
// is asked for. The mirror protocol is answered for every host name, so that
// a repository can hold copies of another registry's providers.
type HostedHandler struct {
	repo     string
	mount    string
	deps     format.Deps
	hosted   *hosted.Repo
	services services
	log      *slog.Logger
	now      func() time.Time
	// signer signs the lists of checksums; nil when the repository has no
	// key.
	signer *pgp.Signer
}

// NewHosted returns the handler for repo, a hosted terraform repository
// that passed config validation, to be mounted at
// format.MountPath(repo.Name).
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatTerraform {
		return nil, formatError(repo)
	}
	hr, err := hosted.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	h := &HostedHandler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, hosted: hr, services: servicesOf(repo, ownBase), log: deps.Logger, now: time.Now}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	if t := repo.Terraform; t != nil && t.SigningKeyEnv != "" {
		if h.signer, err = pgp.SignerFromEnv(t.SigningKeyEnv, time.Now()); err != nil {
			return nil, fmt.Errorf("terraform: repository %s: %w", repo.Name, err)
		}
	}
	return h, nil
}

const noKeyMessage = "this repository has no key to sign providers with (terraform.signing_key_env), " +
	"which the registry protocol requires; install its providers through provider_installation { network_mirror }"

// ServeHTTP routes requests below the mount path.
func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	f := parsePath(p)
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPut, http.MethodDelete:
		if f.kind != kindModuleFile && (f.kind != kindProviderFile || f.host != "" || f.part != partZip) {
			format.WriteTextError(w, http.StatusBadRequest, uploadMessage)
			return
		}
		if r.Method == http.MethodPut {
			h.put(w, r, f)
		} else {
			h.delete(w, r, f)
		}
		return
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	switch f.kind {
	case kindNone:
		format.WriteTextError(w, http.StatusNotFound, notFoundMessage)
		return
	case kindDiscovery:
		writeDocument(w, r, h.services, "")
		return
	}
	if err := h.hosted.Authorize(r, auth.ActionRead, f.name); err != nil {
		h.hosted.Fail(w, r, f.coords(), err)
		return
	}
	var err error
	switch f.kind {
	case kindProviderVersions, kindMirrorIndex, kindModuleVersions:
		err = h.serveVersions(w, r, f)
	case kindMirrorVersion:
		err = h.serveMirrorVersion(w, r, f)
	case kindProviderDownload:
		err = h.serveDownload(w, r, p, f)
	case kindModuleDownload:
		err = h.serveModuleDownload(w, r, p, f)
	default:
		err = h.serveFile(w, r, f)
	}
	if err != nil {
		h.hosted.Fail(w, r, f.coords(), err)
	}
}

const uploadMessage = "a provider is stored at " + providersDir + "<namespace>/<type>/<version>/terraform-provider-<type>_<version>_<os>_<arch>.zip, " +
	"and a module at " + modulesDir + "<namespace>/<name>/<system>/<version>/" + moduleTar + " or " + moduleZip +
	", with a SemVer version without a leading v"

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
		if err := h.hosted.CheckAbsent(r.Context(), f.path()); err != nil {
			return err
		}
	}
	return h.hosted.CheckSize(r)
}

// put answers a PUT of a provider or a module.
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
	replaced, err := h.publish(r, f, stored)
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

// publish checks the stored file and publishes it as f.
func (h *HostedHandler) publish(r *http.Request, f ref, stored hosted.Stored) (replaced bool, err error) {
	ctx, co := r.Context(), f.coords()
	switch err := checkStored(ctx, h.deps.Blobs, stored.Digest, f); {
	case errors.Is(err, errArchive):
		return false, hosted.Invalid("%v", err)
	case err != nil:
		return false, err
	}
	pub := meta.HostedPublish{
		Name:         f.name,
		Version:      &meta.HostedVersion{Version: f.version},
		AddToVersion: true,
		Files:        []meta.HostedFile{stored.File(f.path(), contentTypeOf(f))},
		Claim:        true,
	}
	if f.kind == kindModuleFile {
		// A version of a module is one archive, whichever kind it is.
		pub.SameFile = func(_, _ meta.HostedFile) bool { return true }
	}
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{
		Coordinates: co, ArtifactDigest: stored.Digest.String(), ArtifactName: lastSegment(f.path()),
	})
	if err != nil {
		return false, err
	}
	if replaced, err = h.hosted.Publish(ctx, r, co, pub, check); err != nil {
		return false, err
	}
	h.hosted.Index(ctx, format.Description{Name: f.name, Version: f.version})
	return replaced, nil
}

func contentTypeOf(f ref) string {
	if f.archive == moduleTar {
		return TarContentType
	}
	return ZipContentType
}

func lastSegment(p string) string { return p[strings.LastIndexByte(p, '/')+1:] }

// delete removes a file, and its version with the last of its files.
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
	files, err := h.deps.Hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: h.repo, Name: f.name, Version: f.version})
	if err != nil {
		fail(err)
		return
	}
	switch {
	case !slices.ContainsFunc(files, func(s meta.HostedFile) bool { return s.Path == f.path() }):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+f.path())
		return
	case len(files) > 1:
		h.hosted.DeleteFile(w, r, f.path(), co)
		return
	}
	files, err = h.deps.Hosted.DeleteHostedVersion(ctx, h.repo, f.name, f.version)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+f.path())
		return
	case err != nil:
		fail(err)
		return
	}
	h.hosted.Deleted(ctx, r, co, files)
	w.WriteHeader(http.StatusNoContent)
}

// storedVersion is a version with what clients can install of it.
type storedVersion struct {
	version string
	created time.Time
	// zips are a provider's, and archive a module's file.
	zips    map[platform]meta.HostedFile
	archive meta.HostedFile
}

// info is what policy judges the version by.
func (v *storedVersion) info(name string) policy.VersionInfo {
	return policy.VersionInfo{Coordinates: coords(name, v.version), Published: v.created}
}

// stored returns the versions of name that have a file, or only version vers
// of it when that is not "", in the order they were published in.
func (h *HostedHandler) stored(ctx context.Context, name, vers string) ([]*storedVersion, error) {
	sums, err := h.deps.Hosted.ListHostedVersionSummaries(ctx, h.repo, name)
	if err != nil {
		return nil, err
	}
	all := make(map[string]*storedVersion, len(sums))
	for _, s := range sums {
		all[s.Version] = &storedVersion{version: s.Version, created: s.CreatedAt, zips: map[platform]meta.HostedFile{}}
	}
	filter := meta.HostedFileFilter{Repo: h.repo, Name: name, Version: vers, Limit: filesPage}
	for {
		page, err := h.deps.Hosted.ListHostedFiles(ctx, filter)
		if err != nil {
			return nil, err
		}
		for _, file := range page {
			f := parsePath(file.Path)
			v := all[file.Version]
			switch {
			case v == nil || f.name != name || f.version != file.Version:
			case f.kind == kindProviderFile:
				v.zips[f.platform] = file
			case f.kind == kindModuleFile:
				v.archive = file
			}
		}
		if len(page) < filesPage {
			break
		}
		filter.After = page[len(page)-1].Path
	}
	out := make([]*storedVersion, 0, len(all))
	for _, v := range all {
		if len(v.zips) > 0 || v.archive.Path != "" {
			out = append(out, v)
		}
	}
	slices.SortFunc(out, func(a, b *storedVersion) int {
		return cmp.Or(a.created.Compare(b.created), strings.Compare(a.version, b.version))
	})
	return out, nil
}

// one returns the version f names. When there is none it answers the request
// and returns nil.
func (h *HostedHandler) one(w http.ResponseWriter, r *http.Request, f ref) (*storedVersion, error) {
	vs, err := h.stored(r.Context(), f.name, f.version)
	if err != nil {
		return nil, err
	}
	if len(vs) == 0 {
		h.hosted.PackageNotFound(w, r, f.coords(), f.name)
		return nil, nil
	}
	return vs[0], nil
}

// serveVersions answers the versions of a provider or a module.
func (h *HostedHandler) serveVersions(w http.ResponseWriter, r *http.Request, f ref) error {
	vs, err := h.stored(r.Context(), f.name, "")
	if err != nil {
		return err
	}
	if len(vs) == 0 {
		h.hosted.PackageNotFound(w, r, f.coords(), f.name)
		return nil
	}
	infos := make([]policy.VersionInfo, len(vs))
	for i, v := range vs {
		infos[i] = v.info(f.name)
	}
	refused, would, err := h.hosted.JudgeMany(r, infos)
	if err != nil {
		return err
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), would)
	}
	vs = slices.DeleteFunc(vs, func(v *storedVersion) bool {
		_, no := refused[v.version]
		return no
	})
	if f.kind == kindModuleVersions {
		list := moduleList{Source: f.name, Versions: []moduleVersion{}}
		for _, v := range vs {
			list.Versions = append(list.Versions, moduleVersion{Version: v.version})
		}
		writeDocument(w, r, moduleVersions{Modules: []moduleList{list}}, "")
		return nil
	}
	out := make([]providerVersion, len(vs))
	for i, v := range vs {
		out[i] = providerVersion{Version: v.version, Platforms: v.platforms()}
	}
	writeVersions(w, r, f, out)
	return nil
}

// platforms are those v has a zip for, sorted.
func (v *storedVersion) platforms() []platform {
	out := make([]platform, 0, len(v.zips))
	for p := range v.zips {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b platform) int { return strings.Compare(a.String(), b.String()) })
	return out
}

func (h *HostedHandler) judge(w http.ResponseWriter, r *http.Request, info policy.VersionInfo) (policy.Result, bool) {
	return h.hosted.Judge(w, r, info, func(res policy.Result) string { return refusedMessage(info.Coordinates, res) })
}

// serveMirrorVersion answers the zips of a version, as a network mirror
// lists them.
func (h *HostedHandler) serveMirrorVersion(w http.ResponseWriter, r *http.Request, f ref) error {
	v, err := h.one(w, r, f)
	if v == nil {
		return err
	}
	refused, would, err := h.hosted.JudgeDocument(r, v.info(f.name))
	if err != nil {
		return err
	}
	if res, no := refused[v.version]; no {
		format.WriteTextError(w, http.StatusForbidden, refusedMessage(f.coords(), res))
		return nil
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), would)
	}
	sums := make(map[platform]string, len(v.zips))
	for p, file := range v.zips {
		sums[p] = file.Digest.Hex()
	}
	writeArchives(w, r, h.deps, h.repo, f, sums)
	return nil
}

// notFound answers a request for something no stored version has.
func notFound(w http.ResponseWriter, f ref) {
	msg := "not found: " + f.name + " " + f.version
	if f.platform.OS != "" {
		msg += " for " + f.platform.String()
	}
	format.WriteTextError(w, http.StatusNotFound, msg)
}

// serveDownload answers where a provider's zip for a platform is.
func (h *HostedHandler) serveDownload(w http.ResponseWriter, r *http.Request, from string, f ref) error {
	v, err := h.one(w, r, f)
	if v == nil {
		return err
	}
	file, ok := v.zips[f.platform]
	if !ok {
		notFound(w, f)
		return nil
	}
	name := fileName(f.name, f.version, f.platform, partZip)
	if _, ok := h.judge(w, r, zipInfo(v.info(f.name), name, file.Digest)); !ok {
		return nil
	}
	if h.signer == nil {
		// 501, which clients do not try again.
		format.WriteTextError(w, http.StatusNotImplemented, noKeyMessage)
		return nil
	}
	fp := h.signer.Fingerprint()
	writeDownload(w, r, h.deps, h.repo, from, f, providerDownload{
		OS: f.platform.OS, Arch: f.platform.Arch, Filename: name, SHASum: file.Digest.Hex(),
		SigningKeys: keys{GPG: []gpgKey{{KeyID: fp[max(0, len(fp)-16):], ASCIIArmor: string(h.signer.ArmoredPublicKey())}}},
	})
	return nil
}

// serveSums answers the list of the checksums of a version's zips, or its
// signature. A zip uploaded between a client's requests for the two makes
// them differ, and the client fail once.
func (h *HostedHandler) serveSums(w http.ResponseWriter, r *http.Request, f ref) error {
	if h.signer == nil {
		format.WriteTextError(w, http.StatusNotImplemented, noKeyMessage)
		return nil
	}
	v, err := h.one(w, r, f)
	if v == nil {
		return err
	}
	if _, ok := v.zips[f.platform]; !ok {
		notFound(w, f)
		return nil
	}
	var list strings.Builder
	for _, p := range v.platforms() {
		fmt.Fprintf(&list, "%s  %s\n", v.zips[p].Digest.Hex(), fileName(f.name, f.version, p, partZip))
	}
	if f.part == partSums {
		writeSmall(w, r, "text/plain; charset=utf-8", []byte(list.String()))
		return nil
	}
	sig, err := h.signer.DetachSignBinary([]byte(list.String()), h.now())
	if err != nil {
		return err
	}
	writeSmall(w, r, "application/octet-stream", sig)
	return nil
}

// serveModuleDownload answers where a module's archive is, in the header
// the protocol has for it.
func (h *HostedHandler) serveModuleDownload(w http.ResponseWriter, r *http.Request, from string, f ref) error {
	v, err := h.one(w, r, f)
	if v == nil {
		return err
	}
	name := lastSegment(v.archive.Path)
	if _, ok := h.judge(w, r, zipInfo(v.info(f.name), name, v.archive.Digest)); !ok {
		return nil
	}
	hdr := w.Header()
	hdr.Set("X-Terraform-Get", linkTo(r, h.deps, h.repo, from, v.archive.Path))
	hdr.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// serveFile answers a stored archive, or a provider's list of checksums.
func (h *HostedHandler) serveFile(w http.ResponseWriter, r *http.Request, f ref) error {
	if f.kind == kindProviderFile && f.part != partZip {
		return h.serveSums(w, r, f)
	}
	ctx, co := r.Context(), f.coords()
	v, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, f.name, f.version)
	var file meta.HostedFile
	if err == nil {
		file, err = h.deps.Hosted.GetHostedFile(ctx, h.repo, f.path())
	}
	if errors.Is(err, meta.ErrNotFound) {
		notFound(w, f)
		return nil
	}
	if err != nil {
		return err
	}
	res, ok := h.judge(w, r, zipInfo(policy.VersionInfo{Coordinates: co, Published: v.CreatedAt}, lastSegment(file.Path), file.Digest))
	if !ok {
		return nil
	}
	format.Sandbox(w.Header())
	w.Header().Set("Cache-Control", "no-cache")
	h.hosted.ServeJudged(w, r, file, co, res)
	return nil
}
