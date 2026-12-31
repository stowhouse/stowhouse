package apk

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/apksign"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/live"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

const (
	// filesPage is how many files one query of an index build lists.
	filesPage = 1000
	// listingTTL is how long an unchanged revision marker alone vouches
	// for the stored files being unchanged. The marker moves with every
	// write, but two writes may leave it equal when a clock steps back.
	listingTTL = 30 * time.Second
	// maxArchs is how many architectures' indexes are kept: a client asks
	// for its own, but any name of the right form is answered.
	maxArchs = 32
)

// HostedHandler serves one hosted apk repository. It is safe for concurrent
// use. Beside what every apk repository answers:
//
//   - PUT <arch>/<name>-<version>.apk stores a package: 201 (200 when it
//     replaced one under allow_redeploy). Its .PKGINFO must name the same
//     package and version, and the same architecture or noarch.
//   - DELETE of the same path removes it.
//
// A package at noarch/ is in the index of every architecture, unless there
// is one of the same version for it. An architecture nothing is stored for
// has an empty index.
type HostedHandler struct {
	repo    string
	mount   string
	deps    format.Deps
	hosted  *hosted.Repo
	log     *slog.Logger
	signers *apksign.Signers
	now     func() time.Time
	judge   *judge

	// lock serializes index builds and guards what follows. It is held by
	// who has sent to it, so that a request can stop waiting for it.
	lock  chan struct{}
	snap  *snapshot
	views map[string]*hostedView // by architecture

	restricted live.Recent[live.Value[served]]
}

// snapshot is what the repository stores, for one state of its files.
type snapshot struct {
	revision time.Time
	listed   time.Time
	// packages have what each package's entries were built from: the next
	// build reads only the ones that changed.
	packages map[string]builtPackage
	// archs are the entries of each directory, by file name.
	archs map[string][]hostedEntry
	// ids are what identifies the index of an architecture, of the ones
	// asked for: most requests need no more than that it is the same.
	ids map[string]string
}

type builtPackage struct {
	key     string
	entries []hostedEntry
}

// hostedEntry is one stored package.
type hostedEntry struct {
	ref     packageRef
	info    *packageInfo
	size    int64
	digest  blob.Digest
	created time.Time // of the version
}

// hostedView is an architecture's index as policy lets it be served.
type hostedView struct {
	id     string
	rules  string
	period int64
	served *served
}

// NewHosted returns the handler for repo, a hosted apk repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
// It reads the keys the repository signs with, so a missing or unusable one
// fails here, at startup.
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatAPK {
		return nil, wrongFormat(repo)
	}
	signers, err := deps.RSASigners(repo)
	if err != nil {
		return nil, err
	}
	hr, err := hosted.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	j := newJudge(repo.Name, deps)
	return &HostedHandler{
		repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, hosted: hr, log: j.log, signers: signers, now: time.Now, judge: j,
		lock: make(chan struct{}, 1), views: map[string]*hostedView{}, restricted: live.Recent[live.Value[served]]{Max: maxRestricted},
	}, nil
}

// ServeHTTP routes requests below the mount path.
func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	pkg, isPackage := parseHostedPath(p)
	dir, arch, isIndex := parseIndexPath(p)
	isIndex = isIndex && dir == ""
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case r.Method == http.MethodPut && isPackage:
		h.put(w, r, pkg)
	case r.Method == http.MethodPut:
		format.WriteTextError(w, http.StatusBadRequest, "upload a package as <arch>/<name>-<version>.apk, such as x86_64/hello-1.0-r0.apk; a hosted repository has no directories above the architecture: use one for each branch")
	case read && strings.HasPrefix(p, keysDir+"/"):
		if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
			h.hosted.Fail(w, r, coord.Coordinates{}, err)
			return
		}
		serveKeys(w, r, p, h.signers)
	case read && isIndex:
		h.serveIndex(w, r, arch)
	case read && isPackage:
		h.servePackage(w, r, pkg)
	case r.Method == http.MethodDelete && isPackage:
		h.delete(w, r, pkg)
	case read || r.Method == http.MethodDelete:
		notServed(w, p)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// beginUpload is what an upload checks before its body is read.
func (h *HostedHandler) beginUpload(r *http.Request, p packageRef) error {
	return h.hosted.BeginUpload(r, p.name, p.path())
}

// put answers a PUT of a package.
func (h *HostedHandler) put(w http.ResponseWriter, r *http.Request, p packageRef) {
	fail := func(err error) { h.hosted.FailUpload(w, r, p.coordinates(), err) }
	if err := h.beginUpload(r, p); err != nil {
		fail(err)
		return
	}
	stored, err := h.hosted.Upload(r.Context(), r.Body, hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	replaced, err := h.publish(r, p, stored)
	if err != nil {
		fail(err)
		return
	}
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		w.Header().Set("Location", h.mount+p.path())
	}
	b, _ := json.Marshal(map[string]string{"path": p.path(), "name": p.name, "version": p.version, "arch": p.arch, "sha256": stored.Digest.Hex()})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// publish checks the stored file and publishes it as p.
func (h *HostedHandler) publish(r *http.Request, p packageRef, stored hosted.Stored) (replaced bool, err error) {
	ctx := r.Context()
	co := p.coordinates()
	info, err := readStored(ctx, h.deps.Blobs, stored.Digest, p)
	switch {
	case errors.Is(err, errPackage):
		return false, hosted.Invalid("%v", err)
	case err != nil:
		return false, err
	}
	md, err := json.Marshal(info)
	if err != nil {
		return false, fmt.Errorf("apk: the metadata of %s: %w", co, err)
	}
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{
		Coordinates: co, ArtifactDigest: stored.Digest.String(), ArtifactName: p.file(), Licences: licences(info.License),
	})
	if err != nil {
		return false, err
	}
	replaced, err = h.hosted.Publish(ctx, r, co, meta.HostedPublish{
		Name:    p.name,
		Version: &meta.HostedVersion{Version: co.Version, Metadata: md},
		Files:   []meta.HostedFile{stored.File(p.path(), ContentType)},
		Claim:   true,
	}, check)
	if err != nil {
		return false, err
	}
	h.hosted.Index(ctx, format.Description{Name: p.name, Version: co.Version, Description: info.Description})
	return replaced, nil
}

// delete removes a package.
func (h *HostedHandler) delete(w http.ResponseWriter, r *http.Request, p packageRef) {
	ctx := r.Context()
	co := p.coordinates()
	err := h.hosted.Authorize(r, auth.ActionDelete, p.name)
	if err == nil {
		err = h.hosted.CheckWrite()
	}
	var files []meta.HostedFile
	if err == nil {
		files, err = h.deps.Hosted.DeleteHostedVersion(ctx, h.repo, p.name, co.Version)
	}
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+p.path())
		return
	case err != nil:
		h.hosted.Fail(w, r, co, err)
		return
	}
	h.hosted.Deleted(ctx, r, co, files)
	w.WriteHeader(http.StatusNoContent)
}

// serveIndex answers the index of arch.
func (h *HostedHandler) serveIndex(w http.ResponseWriter, r *http.Request, arch string) {
	ctx := r.Context()
	fail := func(err error) { h.hosted.Fail(w, r, coord.Coordinates{}, err) }
	if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
		fail(err)
		return
	}
	if name, ok := lookup(ctx); ok {
		if err := h.lookup(w, r, name, arch); err != nil {
			fail(err)
		}
		return
	}
	s, err := h.view(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), arch)
	if err != nil {
		fail(err)
		return
	}
	extra := strconv.Itoa(s.would)
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), s.would)
	}
	if format.GroupRead(r, h.repo) {
		// The group lists what its own reader may see.
		extra += setGroupHeaders(w.Header(), s.withheld, nil)
	} else if s, err = s.restrict(ctx, &h.restricted, h.signers, func(name string) bool { return h.hosted.CanRead(r, name) }); err != nil {
		fail(err)
		return
	}
	s.serve(w, r, extra)
}

// view returns the index of arch for the files stored now. Builds are
// serialized: concurrent requests after a publish wait for one.
func (h *HostedHandler) view(ctx context.Context, req audit.Request, arch string) (*served, error) {
	if inquiry.Active(ctx) {
		return nil, errInquiry
	}
	select {
	case h.lock <- struct{}{}:
		defer func() { <-h.lock }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	// The next request needs what this one has begun.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), live.LoadTimeout)
	defer cancel()
	snap, err := h.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	next := &hostedView{id: snap.id(arch), rules: h.judge.rules(), period: h.judge.period()}
	if v := h.views[arch]; v != nil && v.id == next.id && v.rules == next.rules && v.period == next.period {
		return v.served, nil
	}
	if next.served, err = h.build(ctx, req, arch, snap.of(arch)); err != nil {
		return nil, err
	}
	if len(h.views) >= maxArchs {
		clear(h.views)
	}
	h.views[arch] = next
	return next.served, nil
}

// id identifies the packages in the index of arch.
func (s *snapshot) id(arch string) string {
	if id, ok := s.ids[arch]; ok {
		return id
	}
	h := sha256.New()
	for _, e := range s.of(arch) {
		fmt.Fprintf(h, "%s\x00%s\x00%s\x00%d\x00%d\n", e.ref.path(), e.digest, e.info.Checksum, e.size, e.created.UnixNano())
	}
	if len(s.ids) >= maxArchs {
		clear(s.ids)
	}
	id := hex.EncodeToString(h.Sum(nil))
	s.ids[arch] = id
	return id
}

// of returns the packages in the index of arch.
func (s *snapshot) of(arch string) []hostedEntry {
	own := s.archs[arch]
	if arch == noarch || len(s.archs[noarch]) == 0 {
		return own
	}
	has := make(map[string]bool, len(own))
	for _, e := range own {
		has[e.ref.file()] = true
	}
	all := slices.Clone(own)
	for _, e := range s.archs[noarch] {
		if !has[e.ref.file()] {
			all = append(all, e)
		}
	}
	slices.SortFunc(all, func(a, b hostedEntry) int { return strings.Compare(a.ref.file(), b.ref.file()) })
	return all
}

// build writes the index of the entries that policy allows.
func (h *HostedHandler) build(ctx context.Context, req audit.Request, arch string, entries []hostedEntry) (*served, error) {
	x := &index{byName: map[string][]int32{}}
	of := make(map[*record]*hostedEntry, len(entries))
	for i := range entries {
		e := &entries[i]
		rec, why, err := parseRecord(e.info.record(arch, e.size), arch)
		if err != nil || why != "" {
			h.log.ErrorContext(ctx, "apk: stored metadata is not a package's", "repo", h.repo, "coords", e.ref.coordinates().String(), "why", why, "err", err)
			continue
		}
		x.add(rec)
	}
	// The positions of records are final only now.
	for i, j := 0, 0; i < len(entries) && j < len(x.records); i++ {
		if e := &entries[i]; e.ref.name == x.records[j].name && e.ref.version == x.records[j].version {
			of[&x.records[j]] = e
			j++
		}
	}
	v, err := h.judge.evaluate(ctx, req, x, nil, func(r *record) policy.VersionInfo {
		e := of[r]
		return e.versionInfo()
	})
	if err != nil {
		return nil, err
	}
	s, err := newServed(h.repo, v.keep, h.signers)
	if err != nil {
		return nil, err
	}
	s.withheld, s.would = v.withheld, v.would
	return s, nil
}

// versionInfo is what policy judges a stored package by. This repository
// knows when it was published.
func (e *hostedEntry) versionInfo() policy.VersionInfo {
	return policy.VersionInfo{Coordinates: e.ref.coordinates(), Published: e.created, Licences: licences(e.info.License), ArtifactDigest: e.digest.String(), ArtifactName: e.ref.file()}
}

// snapshot returns what is stored now.
func (h *HostedHandler) snapshot(ctx context.Context) (*snapshot, error) {
	// Read before the files: a change after it moves it again.
	revision, err := h.hosted.Revision(ctx)
	if err != nil {
		return nil, err
	}
	now := h.now()
	if s := h.snap; s != nil && s.revision.Equal(revision) && now.Sub(s.listed) < listingTTL {
		return s, nil
	}
	stored := map[string][]meta.HostedFile{}
	if err := h.eachStored(ctx, "", func(f meta.HostedFile, _ packageRef) { stored[f.Name] = append(stored[f.Name], f) }); err != nil {
		return nil, err
	}
	next := &snapshot{revision: revision, listed: now, packages: make(map[string]builtPackage, len(stored)), archs: map[string][]hostedEntry{}, ids: map[string]string{}}
	for name, files := range stored {
		var key strings.Builder
		for _, f := range files {
			fmt.Fprintf(&key, "%s\x00%s\x00%d\x00", f.Path, f.Digest, f.CreatedAt.UnixNano())
		}
		built := builtPackage{key: key.String()}
		if h.snap != nil && h.snap.packages[name].key == built.key {
			built = h.snap.packages[name]
		} else if built.entries, err = h.entries(ctx, name, files); err != nil {
			return nil, err
		}
		next.packages[name] = built
		for _, e := range built.entries {
			next.archs[e.ref.arch] = append(next.archs[e.ref.arch], e)
		}
	}
	for _, l := range next.archs {
		slices.SortFunc(l, func(a, b hostedEntry) int { return strings.Compare(a.ref.file(), b.ref.file()) })
	}
	h.snap = next
	return next, nil
}

// eachStored calls fn with the stored files of package name, or of every
// one for "", in the order of their paths.
func (h *HostedHandler) eachStored(ctx context.Context, name string, fn func(f meta.HostedFile, p packageRef)) error {
	filter := meta.HostedFileFilter{Repo: h.repo, Name: name, Limit: filesPage}
	for {
		page, err := h.deps.Hosted.ListHostedFiles(ctx, filter)
		if err != nil {
			return fmt.Errorf("apk: listing packages: %w", err)
		}
		for _, f := range page {
			if HostedFilePath(f.Name, f.Version, f.Path) {
				p, _ := parseHostedPath(f.Path)
				fn(f, p)
			}
		}
		if len(page) < filesPage {
			return nil
		}
		filter.After = page[len(page)-1].Path
	}
}

// entries reads what is stored of package name, whose files are files.
func (h *HostedHandler) entries(ctx context.Context, name string, files []meta.HostedFile) ([]hostedEntry, error) {
	versions, err := h.deps.Hosted.ListHostedVersions(ctx, h.repo, name)
	if err != nil {
		return nil, fmt.Errorf("apk: versions of %s: %w", name, err)
	}
	byVersion := make(map[string]meta.HostedVersion, len(versions))
	for _, v := range versions {
		byVersion[v.Version] = v
	}
	var out []hostedEntry
	for _, f := range files {
		v, ok := byVersion[f.Version]
		if !ok {
			continue // deleted since; the next request sees it
		}
		ref, _ := parseHostedPath(f.Path)
		info := &packageInfo{}
		if err := json.NewDecoder(bytes.NewReader(v.Metadata)).Decode(info); err != nil || info.Name != ref.name || info.Version != ref.version {
			h.log.ErrorContext(ctx, "apk: stored metadata is not a package's", "repo", h.repo, "coords", ref.coordinates().String(), "err", err)
			continue
		}
		out = append(out, hostedEntry{ref: ref, info: info, size: f.Size, digest: f.Digest, created: v.CreatedAt})
	}
	return out, nil
}

// servePackage answers a stored package: the one of the architecture, or
// the one for every architecture, as the index lists it.
func (h *HostedHandler) servePackage(w http.ResponseWriter, r *http.Request, p packageRef) {
	ctx := r.Context()
	if err := h.hosted.Authorize(r, auth.ActionRead, p.name); err != nil {
		h.hosted.Fail(w, r, p.coordinates(), err)
		return
	}
	asked := p
	v, f, err := h.stored(ctx, p)
	if errors.Is(err, meta.ErrNotFound) && p.arch != noarch {
		p.arch = noarch
		v, f, err = h.stored(ctx, p)
	}
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+asked.path())
		return
	case err != nil:
		h.hosted.Fail(w, r, p.coordinates(), err)
		return
	}
	e := hostedEntry{ref: p, info: &packageInfo{License: storedLicence(v.Metadata)}, digest: f.Digest, created: v.CreatedAt}
	res, ok := h.hosted.Judge(w, r, e.versionInfo(), func(res policy.Result) string { return refusedMessage(p, res) })
	if !ok {
		return
	}
	format.Sandbox(w.Header())
	h.hosted.ServeJudged(w, r, f, p.coordinates(), res)
}

func (h *HostedHandler) stored(ctx context.Context, p packageRef) (v meta.HostedVersion, f meta.HostedFile, err error) {
	if v, err = h.deps.Hosted.GetHostedVersion(ctx, h.repo, p.name, p.coordinates().Version); err == nil {
		f, err = h.deps.Hosted.GetHostedFile(ctx, h.repo, p.path())
	}
	return v, f, err
}
