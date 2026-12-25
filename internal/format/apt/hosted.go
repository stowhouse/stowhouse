package apt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/policy"
)

var _ format.HostedFormat = Format{}

// NewHostedHandler implements format.HostedFormat.
func (Format) NewHostedHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewHosted(repo, deps)
}

// debContentType is the media type a stored .deb is served with.
const debContentType = "application/vnd.debian.binary-package"

// PublicKeyFile is the path below a hosted repository's mount serving the
// armored public key its releases are signed with, for clients' signed-by.
const PublicKeyFile = "archive-key.asc"

// HostedHandler serves one hosted apt repository (ADR 0048, ADR 0054):
// one or more distributions, each with the same components, whose Packages
// indexes and Release stowhouse generates from the stored packages and
// signs.
//
// Under /repository/<name>/:
//
//   - PUT dists/<dist>/<component>/<any path>/<source>_<version>.dsc, and the
//     files it lists (<source>_<version>.orig.tar.gz and so on), uploads a
//     source package, listed in the component's Sources index (ADR 0060).
//   - PUT dists/<dist>/<component>/<any path>/<package>_<version>_<arch>.deb
//     uploads a package to that distribution and component. A repository
//     with one distribution and one component also takes the package at
//     any other path. Its control file must name the same package, version
//     (the file name drops the epoch) and architecture, which must be one
//     of apt.architectures or "all". It is stored at its pool path and
//     answered 201 (200 when it replaced a file under allow_redeploy).
//   - GET or HEAD pool/<component>/<prefix>/<package>/<file>.deb serves a
//     package of the first distribution, and
//     pool/<dist>/<component>/<prefix>/<package>/<file>.deb one of
//     another; DELETE removes it (204).
//   - GET or HEAD dists/<dist>/InRelease, Release, Release.gpg and
//     dists/<dist>/<component>/binary-<arch>/Packages[.gz] serve the
//     indexes, rebuilt when the distribution's packages change. Each index
//     is also served at binary-<arch>/by-hash/SHA256/<hex>, and stays there
//     for an hour after a later build replaced it, on every replica.
//   - GET or HEAD archive-key.asc serves the signing key's public half.
type HostedHandler struct {
	repo       string
	mount      string
	deps       format.Deps
	hosted     *hosted.Repo
	log        *slog.Logger
	signers    *pgp.Signers
	dists      []string
	components []string
	archs      []string
	contents   bool          // apt.contents
	validUntil time.Duration // apt.valid_until, 0 for none
	now        func() time.Time

	mu    sync.Mutex // serializes index builds and guards snaps
	snaps map[string]*snapshot
	// outage remembers a key management service that could not sign
	// (ADR 0155); mu guards it.
	outage format.SignOutage
}

// NewHosted returns the handler for repo, a hosted apt repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
// It reads the signing keys from the environment variables its settings
// name (format.Deps.Signers), so a missing or unusable key fails here, at
// startup. A key is never logged; its fingerprint is.
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatApt || repo.Apt == nil || len(repo.Apt.Distributions) == 0 {
		return nil, errors.New("apt: repository " + repo.Name + " is not a hosted apt repository with an apt block")
	}
	a := repo.Apt
	signers, err := deps.Signers(repo)
	if err != nil {
		return nil, err
	}
	hr, err := hosted.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	h := &HostedHandler{
		repo:       repo.Name,
		mount:      format.MountPath(repo.Name),
		deps:       deps,
		hosted:     hr,
		log:        deps.Logger,
		signers:    signers,
		dists:      a.Distributions,
		components: a.HostedComponents(),
		archs:      a.Architectures,
		contents:   a.Contents,
		validUntil: a.ValidUntil.Std(),
		now:        time.Now,
		snaps:      map[string]*snapshot{},
	}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

// ServeHTTP implements http.Handler.
func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, h.mount)
	// A by-hash path is longer than the index it names, so its bound is
	// too; it is looked up whole, never parsed further.
	limit := maxPathBytes
	if strings.Contains(rest, "/by-hash/SHA256/") {
		limit += byHashPathExtra
	}
	if !ok || strings.Contains(strings.ToLower(r.URL.EscapedPath()), "%2f") || len(rest) > limit {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	segs := strings.Split(rest, "/")
	for _, s := range segs {
		if !config.ValidAptSegment(s) {
			format.WriteTextError(w, http.StatusNotFound, "not found")
			return
		}
	}
	switch r.Method {
	case http.MethodPut:
		h.upload(w, r, segs)
		return
	case http.MethodGet, http.MethodHead, http.MethodDelete:
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	_, _, isPool := h.place(segs)
	if r.Method == http.MethodDelete {
		if !isPool {
			format.WriteTextError(w, http.StatusNotFound, "not found: only pool/ packages can be deleted")
			return
		}
		h.delete(w, r, rest)
		return
	}
	switch {
	case isPool:
		h.serveDeb(w, r, rest)
	case rest == PublicKeyFile:
		if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
			h.hosted.Fail(w, r, coord.Coordinates{}, err)
			return
		}
		hosted.WriteGenerated(w, r, "application/pgp-keys", h.signers.PublicKeyBlock(h.now()))
	case len(segs) > 2 && segs[0] == "dists" && slices.Contains(h.dists, segs[1]):
		h.serveDists(w, r, segs[1], strings.Join(segs[2:], "/"))
	default:
		format.WriteTextError(w, http.StatusNotFound, fmt.Sprintf("not found: this repository serves pool/ and dists/ for %s (components: %s)",
			strings.Join(h.dists, ", "), strings.Join(h.components, ", ")))
	}
}

// place returns the distribution and component of the pool path segs: the
// first distribution's packages are at pool/<component>/<prefix>/<package>/<file>,
// where a repository kept them while it had one distribution, and every
// other distribution's at pool/<dist>/<component>/<prefix>/<package>/<file>.
// The longer form names the first distribution too, so that the packages
// of a distribution that was moved to the front of apt.distributions stay
// in it. ok is false for any other path, and for a distribution or
// component the repository is not configured with.
func (h *HostedHandler) place(segs []string) (dist, component string, ok bool) {
	return place(h.dists, h.components, segs)
}

func place(dists, components, segs []string) (dist, component string, ok bool) {
	switch {
	case segs[0] != "pool":
		return "", "", false
	case len(segs) == 5:
		dist, component = dists[0], segs[1]
	case len(segs) == 6:
		dist, component = segs[1], segs[2]
	default:
		return "", "", false
	}
	return dist, component, slices.Contains(dists, dist) && slices.Contains(components, component)
}

// SourceArchitecture is the Architecture of HostedFile for a file of a
// source package, as a .dsc's own Architecture field may say.
const SourceArchitecture = "source"

// HostedFile is what a hosted repository's stored path says of a file.
type HostedFile struct {
	Distribution, Component string
	// Architecture is a .deb's ("amd64", "all"), or SourceArchitecture.
	Architecture string
}

// ParseHostedPath reads the path of a file stored in a hosted repository
// with the settings a. ok is false for one the repository lists in no
// index: another path, or one of a distribution or component it is no
// longer configured with.
func ParseHostedPath(a config.AptSettings, path string) (f HostedFile, ok bool) {
	segs := strings.Split(path, "/")
	if len(a.Distributions) == 0 {
		return HostedFile{}, false
	}
	f.Distribution, f.Component, ok = place(a.Distributions, a.HostedComponents(), segs)
	if !ok {
		return HostedFile{}, false
	}
	file := segs[len(segs)-1]
	if _, _, arch, ok := parseDebFileName(file); ok {
		f.Architecture = arch
		return f, true
	}
	if _, _, ok := sourceFileName(file); ok {
		f.Architecture = SourceArchitecture
		return f, true
	}
	return HostedFile{}, false
}

// placePath is place for a stored file's path.
func (h *HostedHandler) placePath(path string) (dist, component string, ok bool) {
	return h.place(strings.Split(path, "/"))
}

// poolPath is where the package is stored in dist and component (see
// place).
func (h *HostedHandler) poolPath(dist, component, pkg, version, arch string) string {
	p := poolPath(component, pkg, version, arch)
	if dist == h.dists[0] {
		return p
	}
	return "pool/" + dist + strings.TrimPrefix(p, "pool")
}

// uploadPlace returns the distribution and component an upload to the
// path segs names: dists/<dist>/<component>/.../<file> or the package's own
// pool path. Any other path names the repository's one distribution and
// component; with several it is an Invalid error saying where to upload.
func (h *HostedHandler) uploadPlace(segs []string) (dist, component string, err error) {
	if segs[0] == "dists" && len(segs) >= 4 {
		dist, component = segs[1], segs[2]
		if !slices.Contains(h.dists, dist) {
			return "", "", hosted.Invalid("%s is not one of this repository's distributions (apt.distributions: %s)", dist, strings.Join(h.dists, ", "))
		}
		if !slices.Contains(h.components, component) {
			return "", "", hosted.Invalid("%s is not one of this repository's components (%s)", component, strings.Join(h.components, ", "))
		}
		return dist, component, nil
	}
	if dist, component, ok := h.place(segs); ok {
		return dist, component, nil
	}
	if len(h.dists) == 1 && len(h.components) == 1 {
		return h.dists[0], h.components[0], nil
	}
	return "", "", hosted.Invalid("this repository has several distributions or components: upload to dists/<distribution>/<component>/<file>.deb (distributions: %s; components: %s)",
		strings.Join(h.dists, ", "), strings.Join(h.components, ", "))
}

// coords are a package's coordinates, without a version when version is
// "".
func coords(pkg, version string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: ecosystem, Name: pkg, Version: version}
}

// upload answers a PUT of a .deb to the path segs.
func (h *HostedHandler) upload(w http.ResponseWriter, r *http.Request, segs []string) {
	ctx := r.Context()
	name := segs[len(segs)-1]
	pkg, ver, arch, ok := parseDebFileName(name)
	if !ok {
		if src, isDsc, ok := sourceFileName(name); ok {
			h.uploadSource(w, r, segs, name, src, isDsc)
			return
		}
		format.WriteTextError(w, http.StatusBadRequest, "upload a .deb as <package>_<version without epoch>_<architecture>.deb, or a source package's .dsc and the files it lists as <source>_<version>.dsc, <source>_<version>.orig.tar.<ext> and so on, got "+strconv.Quote(name))
		return
	}
	c := coords(pkg, "")
	fail := func(err error) { h.hosted.FailUpload(w, r, c, err) }
	if err := h.hosted.Authorize(r, auth.ActionWrite, pkg); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	dist, component, err := h.uploadPlace(segs)
	if err != nil {
		fail(err)
		return
	}
	if arch != "all" && !slices.Contains(h.archs, arch) {
		fail(hosted.Invalid("architecture %s is not one of this repository's (apt.architectures: %s) or all", arch, strings.Join(h.archs, ", ")))
		return
	}
	if err := h.hosted.CheckSize(r); err != nil {
		fail(err)
		return
	}
	if !h.hosted.Redeploy() {
		if err := h.hosted.CheckQuota(ctx, r.ContentLength); err != nil {
			fail(err)
			return
		}
	}
	path := h.poolPath(dist, component, pkg, ver, arch)
	if err := h.hosted.CheckAbsent(ctx, path); err != nil {
		fail(err)
		return
	}
	stored, err := h.hosted.Upload(ctx, r.Body, hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	ctl, err := h.readControl(ctx, stored.Digest)
	if err != nil {
		fail(err)
		return
	}
	if ctl.Package != pkg || noEpoch(ctl.Version) != ver || ctl.Architecture != arch {
		fail(hosted.Invalid("the file name %s does not match the package's control file (%s)", name, debFileName(ctl.Package, ctl.Version, ctl.Architecture)))
		return
	}
	c = coords(pkg, ctl.Version)
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{Coordinates: c, ArtifactDigest: stored.Digest.String(), ArtifactName: name})
	if err != nil {
		fail(err)
		return
	}
	// A redeploy may move the file to a version spelled with another
	// epoch ("1.0" and "1:1.0" share a file name); the version it leaves
	// is removed once it holds no file.
	var prev meta.HostedFile
	if h.hosted.Redeploy() {
		if prev, err = h.deps.Hosted.GetHostedFile(ctx, h.repo, path); err != nil && !errors.Is(err, meta.ErrNotFound) {
			fail(err)
			return
		}
	}
	md, _ := json.Marshal(map[string]string{"control": ctl.text})
	replaced, err := h.hosted.Publish(ctx, r, c, meta.HostedPublish{
		Name:         pkg,
		Version:      &meta.HostedVersion{Version: ctl.Version, Metadata: md},
		AddToVersion: true,
		Claim:        true,
		Files:        []meta.HostedFile{stored.File(path, debContentType)},
	}, check)
	if err != nil {
		fail(err)
		return
	}
	if replaced && prev.Version != "" && prev.Version != ctl.Version {
		h.hosted.DropEmptyVersion(r, coords(pkg, prev.Version))
	}
	h.hosted.Index(ctx, format.Description{Name: pkg, Version: ctl.Version, Description: ctl.Description})
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		w.Header().Set("Location", h.mount+path)
	}
	b, _ := json.Marshal(map[string]string{"path": path, "package": pkg, "version": ctl.Version, "architecture": arch, "sha256": stored.Digest.Hex(),
		"distribution": dist, "component": component})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// readControl reads and parses the control file of the stored upload. A
// file that is not a usable .deb is a 400 Error; it stays in the blob
// store, unreferenced, until garbage collection.
func (h *HostedHandler) readControl(ctx context.Context, d blob.Digest) (control, error) {
	ctl, err := h.control(ctx, d)
	if errors.Is(err, errDeb) {
		return control{}, hosted.Invalid("%v", err)
	}
	return ctl, err
}

// control reads and parses the control file of the stored blob d.
func (h *HostedHandler) control(ctx context.Context, d blob.Digest) (control, error) {
	b, err := storedControl(ctx, h.deps.Blobs, d)
	if err != nil {
		return control{}, err
	}
	return parseControl(b)
}

// pkgOfPath returns the package a pool path's file name names.
func pkgOfPath(path string) string {
	name := path[strings.LastIndexByte(path, '/')+1:]
	if pkg, _, _, ok := parseDebFileName(name); ok {
		return pkg
	}
	src, _, _ := sourceFileName(name)
	return src
}

// fileContentType is the media type a stored pool file is served with.
func fileContentType(name string) string {
	switch {
	case strings.HasSuffix(name, ".deb"):
		return debContentType
	case strings.HasSuffix(name, ".dsc"):
		return "text/plain; charset=utf-8"
	}
	return "application/octet-stream"
}

// serveDeb serves the stored package or source package file at path.
func (h *HostedHandler) serveDeb(w http.ResponseWriter, r *http.Request, path string) {
	h.hosted.ServeFile(w, r, path, fileContentType(path), coords(pkgOfPath(path), ""))
}

// delete removes the stored package at path.
func (h *HostedHandler) delete(w http.ResponseWriter, r *http.Request, path string) {
	h.hosted.DeleteFile(w, r, path, coords(pkgOfPath(path), ""))
}
