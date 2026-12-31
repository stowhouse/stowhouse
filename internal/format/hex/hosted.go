package hex

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/version"
)

const (
	namesPage = 1000
	filesPage = 1000
	// listingTTL is how long an unchanged revision alone vouches for what
	// the repository lists: a replica that missed a change reads it then.
	listingTTL = 30 * time.Second
	// maxParamBytes bounds the body of an API request other than a
	// publish.
	maxParamBytes = 64 << 10
	// hexpmRepository is the name of hex.pm's repository, which mix writes
	// into the requirements of every package built against it.
	hexpmRepository = "hexpm"
)

// HostedHandler serves a hex hosted repository: tarballs published through
// the Hex HTTP API below api/, and a registry written from them.
type HostedHandler struct {
	repo   string
	mount  string
	base   string
	deps   format.Deps
	hosted *hosted.Repo
	log    *slog.Logger
	judge  *judge
	signer *signer

	mu       sync.Mutex
	listing  *listing
	packages map[string]*hostedView
	indexes  map[string]*hostedView
}

// listing is what the repository stored at one revision: the versions of
// each package that policy allows, sorted.
type listing struct {
	revision time.Time
	listed   time.Time
	rules    string
	period   int64
	names    []string
	versions map[string][]listedVersion
}

type listedVersion struct {
	version string
	retired bool
}

type hostedView struct {
	of    *listing
	rules string
	would int
	res   *resource
}

// NewHosted returns the handler of a hex hosted repository.
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatHex {
		return nil, wrongFormat(repo)
	}
	hr, err := hosted.New(repo, deps, func(w http.ResponseWriter, status int, msg string) {
		if _, api := w.(*apiWriter); api {
			writeAPIError(w, status, msg)
			return
		}
		format.WriteTextError(w, status, msg)
	})
	if err != nil {
		return nil, err
	}
	s, err := newSigner(repo, deps)
	if err != nil {
		return nil, err
	}
	j := newJudge(repo.Name, deps)
	return &HostedHandler{
		repo: repo.Name, mount: format.MountPath(repo.Name), base: strings.TrimSuffix(strings.TrimSuffix(deps.BaseURL, "/")+format.MountPath(repo.Name), "/"),
		deps: deps, hosted: hr, log: j.log, judge: j, signer: s, packages: map[string]*hostedView{}, indexes: map[string]*hostedView{},
	}, nil
}

func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	f := parsePath(p)
	if f.kind == kindAPI {
		h.serveAPI(&apiWriter{ResponseWriter: w, erlang: wantsErlang(r)}, r, f.api)
		return
	}
	if r.Method == http.MethodPut && f.kind == kindTarball {
		// What the API's publish does, for a client without mix: the
		// tarball at the path it is served from.
		h.publish(w, r, f.name, f.version)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "publish through the API: POST "+apiDir+"packages/<name>/releases, as mix hex.publish does with HEX_API_URL set to "+h.base+"/api, or PUT the tarball to "+tarballsDir+"<name>-<version>.tar")
		return
	}
	switch f.kind {
	case kindNames, kindVersions:
		h.serveIndex(w, r, f.kind)
	case kindPackage:
		h.servePackage(w, r, f.name)
	case kindTarball:
		h.serveTarball(w, r, f)
	case kindPublicKey:
		h.signer.servePublicKey(w, r)
	default:
		notServed(w, p)
	}
}

// stored is a release as the repository keeps it.
type stored struct {
	meta      Metadata
	version   string
	published time.Time
	retired   *retirement
}

func readMetadata(b []byte) Metadata {
	var m Metadata
	_ = json.Unmarshal(b, &m)
	return m
}

// retiredMark writes a retirement as the store keeps it, in the field of
// a deprecation message: "<reason>: <message>".
func retiredMark(reason, message string) string {
	return strings.TrimSuffix(reason+": "+message, " ")
}

// readRetired reads what retiredMark wrote.
func readRetired(mark string) *retirement {
	if mark == "" {
		return nil
	}
	reason, message, _ := strings.Cut(mark, ":")
	i := slices.Index(retirementReasons, reason)
	if i < 0 {
		return &retirement{message: mark}
	}
	return &retirement{reason: uint64(i), message: strings.TrimSpace(message)} //nolint:gosec // An index of five.
}

func storedOf(v meta.HostedVersion) stored {
	return stored{meta: readMetadata(v.Metadata), version: v.Version, published: v.CreatedAt, retired: readRetired(v.Deprecated)}
}

func (s *stored) info(name string) policy.VersionInfo {
	lic := s.meta.Licences
	if lic == nil {
		lic = []string{}
	}
	return policy.VersionInfo{Coordinates: coords(name, s.version), Published: s.published, Licences: lic, ArtifactName: tarballName(name, s.version)}
}

// compareVersions orders versions as Semantic Versioning does.
func compareVersions(a, b string) int {
	va, errA := version.ParseSemVer(a)
	vb, errB := version.ParseSemVer(b)
	if errA != nil || errB != nil {
		return strings.Compare(a, b)
	}
	return va.Compare(vb)
}

// allowed returns the releases of name that policy allows, in the order
// of their versions.
func (h *HostedHandler) allowed(r *http.Request, name string) (kept []stored, would int, err error) {
	versions, err := h.deps.Hosted.ListHostedVersions(r.Context(), h.repo, name)
	if err != nil {
		return nil, 0, fmt.Errorf("hex: versions of %s: %w", name, err)
	}
	all := make([]stored, 0, len(versions))
	infos := make([]policy.VersionInfo, 0, len(versions))
	for _, v := range versions {
		if !validVersion(v.Version) {
			continue
		}
		s := storedOf(v)
		all, infos = append(all, s), append(infos, s.info(name))
	}
	if len(all) == 0 {
		return nil, 0, nil
	}
	refused, would, err := h.hosted.JudgeMany(r, infos)
	if err != nil {
		return nil, 0, err
	}
	for _, s := range all {
		if _, out := refused[s.version]; !out {
			kept = append(kept, s)
		}
	}
	slices.SortFunc(kept, func(a, b stored) int { return compareVersions(a.version, b.version) })
	return kept, would, nil
}

// registryDeps are the dependencies of a release as the registry states
// them. A requirement on the repository "hexpm", which mix writes for
// every package of hex.pm, and one on this repository are written without
// a repository: the dependency is then looked for where the package came
// from, which for a client of a group is the group.
func (h *HostedHandler) registryDeps(reqs []dependency) []dependency {
	out := slices.Clone(reqs)
	for i := range out {
		if out[i].Repository == hexpmRepository || out[i].Repository == h.repo {
			out[i].Repository = ""
		}
	}
	return out
}

func (h *HostedHandler) servePackage(w http.ResponseWriter, r *http.Request, name string) {
	ctx := r.Context()
	fail := func(err error) { h.hosted.Fail(w, r, coord.Coordinates{Ecosystem: ecosystem, Name: name}, err) }
	if err := h.hosted.Authorize(r, auth.ActionRead, name); err != nil {
		fail(err)
		return
	}
	// The releases are read on every request: a retirement changes them
	// and no revision of the repository. What is signed is kept while the
	// payload is the same.
	kept, would, err := h.allowed(r, name)
	if err != nil {
		fail(err)
		return
	}
	if kept == nil {
		// Nothing stored, or nothing a release can be: not a package of
		// this repository, unless it has claimed the name, and a group
		// asks its next member.
		if _, err := h.deps.Hosted.GetHostedClaim(ctx, h.repo, name); errors.Is(err, meta.ErrNotFound) {
			format.WriteTextError(w, http.StatusNotFound, "not found: "+name)
			return
		} else if err != nil {
			fail(err)
			return
		}
	}
	releases := make([][]byte, 0, len(kept))
	files := h.files(ctx, name)
	for _, s := range kept {
		inner, errInner := hex.DecodeString(s.meta.Inner)
		path := tarballsDir + tarballName(name, s.version)
		file, listed := files[path]
		var errFile error
		if !listed {
			file, errFile = h.deps.Hosted.GetHostedFile(ctx, h.repo, path)
		}
		if errInner != nil || len(inner) != 32 || errFile != nil {
			if errFile != nil && !errors.Is(errFile, meta.ErrNotFound) {
				// Without it the listing would be signed as if the release
				// did not exist.
				fail(fmt.Errorf("hex: file of %s %s: %w", name, s.version, errFile))
				return
			}
			continue // Deleted since, or stored by something else.
		}
		releases = append(releases, encodeRelease(s.version, inner, file.Digest[:], h.registryDeps(s.meta.Requirements), s.retired, s.published))
	}
	payload := encodePackage(name, h.signer.repository, releases, nil)
	sum := sha256.Sum256(payload)
	key := string(sum[:]) + strconv.Itoa(would)
	h.mu.Lock()
	v := h.packages[name]
	h.mu.Unlock()
	if v == nil || v.rules != key {
		res, err := h.signer.sign(payload)
		if err != nil {
			fail(err)
			return
		}
		res.dryRun(would)
		v = &hostedView{rules: key, would: would, res: res}
		h.mu.Lock()
		if len(h.packages) >= maxViews {
			clear(h.packages)
		}
		h.packages[name] = v
		h.mu.Unlock()
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), v.would)
	}
	v.res.serve(w, r)
}

// files returns the stored files of name by path, read in one query and not
// one for each release. It is only a shortcut: a file that is not in it,
// also because the query failed, is to be asked for on its own.
func (h *HostedHandler) files(ctx context.Context, name string) map[string]meta.HostedFile {
	out := map[string]meta.HostedFile{}
	filter := meta.HostedFileFilter{Repo: h.repo, Name: name, Limit: filesPage}
	for {
		page, err := h.deps.Hosted.ListHostedFiles(ctx, filter)
		if err != nil {
			return out
		}
		for _, f := range page {
			out[f.Path] = f
		}
		if len(page) < filesPage {
			return out
		}
		filter.After = page[len(page)-1].Path
	}
}

// list returns what the repository lists. The caller holds h.mu.
func (h *HostedHandler) list(r *http.Request) (*listing, error) {
	ctx := r.Context()
	revision, err := h.hosted.Revision(ctx)
	if err != nil {
		return nil, err
	}
	now, rules, period := h.judge.now(), h.judge.rules(), h.judge.period()
	if l := h.listing; l != nil && l.revision.Equal(revision) && now.Sub(l.listed) < listingTTL && l.rules == rules && l.period == period {
		return l, nil
	}
	next := &listing{revision: revision, listed: now, rules: rules, period: period, versions: map[string][]listedVersion{}}
	filter := meta.HostedNameFilter{Repo: h.repo, Limit: namesPage}
	for {
		page, err := h.deps.Hosted.ListHostedNames(ctx, filter)
		if err != nil {
			return nil, fmt.Errorf("hex: listing packages: %w", err)
		}
		for _, name := range page {
			if !validName(name) {
				continue
			}
			kept, _, err := h.allowed(r, name)
			if err != nil {
				return nil, err
			}
			if len(kept) == 0 {
				continue
			}
			next.names = append(next.names, name)
			for _, s := range kept {
				next.versions[name] = append(next.versions[name], listedVersion{version: s.version, retired: s.retired != nil})
			}
		}
		if len(page) < namesPage {
			break
		}
		filter.After = page[len(page)-1]
	}
	slices.Sort(next.names)
	h.listing = next
	clear(h.indexes)
	return next, nil
}

func (h *HostedHandler) serveIndex(w http.ResponseWriter, r *http.Request, k kind) {
	fail := func(err error) { h.hosted.Fail(w, r, coord.Coordinates{}, err) }
	if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
		fail(err)
		return
	}
	h.mu.Lock()
	l, err := h.list(r)
	var v *hostedView
	if err == nil {
		v = h.indexes[fmt.Sprint(k)]
	}
	h.mu.Unlock()
	if err != nil {
		fail(err)
		return
	}
	names := l.names
	// A token that may read some packages is listed those only.
	restricted := !format.GroupRead(r, h.repo) && slices.ContainsFunc(names, func(n string) bool { return !h.hosted.CanRead(r, n) })
	if restricted {
		names = slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !h.hosted.CanRead(r, n) })
		v = nil
	}
	if v == nil || v.of != l {
		entries := make([]entry, 0, len(names))
		for _, name := range names {
			if k == kindNames {
				entries = append(entries, namesEntry(name))
				continue
			}
			var versions []string
			var retired []int
			for i, lv := range l.versions[name] {
				versions = append(versions, lv.version)
				if lv.retired {
					retired = append(retired, i)
				}
			}
			entries = append(entries, versionsEntry(name, versions, retired))
		}
		res, err := h.signer.sign(encodeIndex(h.signer.repository, entries))
		if err != nil {
			fail(err)
			return
		}
		v = &hostedView{of: l, res: res}
		if !restricted {
			h.mu.Lock()
			h.indexes[fmt.Sprint(k)] = v
			h.mu.Unlock()
		}
	}
	if format.GroupRead(r, h.repo) {
		setGroupHeaders(w.Header(), nil)
	}
	v.res.serve(w, r)
}

func (h *HostedHandler) serveTarball(w http.ResponseWriter, r *http.Request, f ref) {
	ctx, co := r.Context(), coords(f.name, f.version)
	if err := h.hosted.Authorize(r, auth.ActionRead, f.name); err != nil {
		h.hosted.Fail(w, r, co, err)
		return
	}
	path := tarballsDir + tarballName(f.name, f.version)
	v, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, f.name, f.version)
	var file meta.HostedFile
	if err == nil {
		file, err = h.deps.Hosted.GetHostedFile(ctx, h.repo, path)
	}
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+path)
		return
	case err != nil:
		h.hosted.Fail(w, r, co, err)
		return
	}
	s := storedOf(v)
	info := s.info(f.name)
	info.ArtifactDigest = file.Digest.String()
	res, ok := h.hosted.Judge(w, r, info, func(res policy.Result) string { return refusedMessage(f.name, f.version, res) })
	if !ok {
		return
	}
	format.Sandbox(w.Header())
	h.hosted.ServeJudged(w, r, file, co, res)
}

// serveAPI serves the subset of the Hex HTTP API that publishing uses.
func (h *HostedHandler) serveAPI(w http.ResponseWriter, r *http.Request, p string) {
	seg := strings.Split(strings.Trim(p, "/"), "/")
	// An organization's API is below repos/<name>/: there is one
	// repository here, whatever a client calls it.
	if len(seg) >= 2 && seg[0] == "repos" {
		seg = seg[2:]
	}
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case len(seg) == 2 && seg[0] == "users" && seg[1] == "me" && get:
		h.serveMe(w, r)
	case len(seg) >= 2 && seg[0] == "packages" && !validName(seg[1]):
		writeAPIError(w, http.StatusNotFound, "not found: "+fmt.Sprintf("%.100q", seg[1])+" is no package name (lowercase letters, digits and '_', starting with a letter)")
	case len(seg) == 2 && seg[0] == "packages" && get:
		h.servePackageInfo(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "packages" && seg[2] == "releases" && r.Method == http.MethodPost:
		h.publish(w, r, seg[1], "")
	case len(seg) >= 4 && seg[0] == "packages" && seg[2] == "releases" && !validVersion(seg[3]):
		writeAPIError(w, http.StatusNotFound, "not found: "+fmt.Sprintf("%.100q", seg[3])+" is no version")
	case len(seg) == 4 && seg[0] == "packages" && seg[2] == "releases" && get:
		h.serveReleaseInfo(w, r, seg[1], seg[3])
	case len(seg) == 4 && seg[0] == "packages" && seg[2] == "releases" && r.Method == http.MethodDelete:
		h.deleteRelease(w, r, seg[1], seg[3])
	case len(seg) == 5 && seg[0] == "packages" && seg[2] == "releases" && seg[4] == "retire" && (r.Method == http.MethodPost || r.Method == http.MethodDelete):
		h.retire(w, r, seg[1], seg[3], r.Method == http.MethodPost)
	case len(seg) == 5 && seg[0] == "packages" && seg[2] == "releases" && seg[4] == "docs":
		writeAPIError(w, http.StatusNotFound, "this repository stores no documentation: publish the package alone (mix hex.publish package)")
	case len(seg) == 1 && seg[0] == "publish":
		writeAPIError(w, http.StatusNotFound, "publish with POST "+apiDir+"packages/<name>/releases, as mix hex.publish and rebar3 hex publish do")
	default:
		writeAPIError(w, http.StatusNotFound, "not found: this repository serves packages/<name>, packages/<name>/releases, packages/<name>/releases/<version> and .../retire of the Hex API")
	}
}

func (h *HostedHandler) serveMe(w http.ResponseWriter, r *http.Request) {
	if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
		h.hosted.Fail(w, r, coord.Coordinates{}, err)
		return
	}
	name := format.AuditRequest(r, h.repo, h.deps.TrustedProxies).Principal
	writeAPI(w, http.StatusOK, map[string]any{"username": name, "email": nil, "organizations": []any{}})
}

func (h *HostedHandler) releaseURL(name, vers string) string {
	return h.base + "/" + apiDir + "packages/" + name + "/releases/" + vers
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000Z") }

// releaseDoc is a release as the API describes it.
func (h *HostedHandler) releaseDoc(name string, s stored, checksum string) map[string]any {
	reqs := map[string]any{}
	for _, d := range s.meta.Requirements {
		reqs[d.Package] = map[string]any{"requirement": d.Requirement, "optional": d.Optional, "app": cmp.Or(d.App, d.Package)}
	}
	var ret any
	if s.retired != nil {
		ret = map[string]any{"reason": s.retired.reasonName(), "message": s.retired.message}
	}
	return map[string]any{
		"version": s.version, "checksum": checksum, "has_docs": false, "url": h.releaseURL(name, s.version), "html_url": h.releaseURL(name, s.version),
		"package_url": h.base + "/" + apiDir + "packages/" + name, "inserted_at": stamp(s.published), "updated_at": stamp(s.published),
		"retirement": ret, "requirements": reqs, "publisher": nil, "docs_html_url": nil,
		"meta": map[string]any{"app": s.meta.App, "build_tools": s.meta.BuildTools, "elixir": nilIfEmpty(s.meta.Elixir)},
	}
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (h *HostedHandler) servePackageInfo(w http.ResponseWriter, r *http.Request, name string) {
	co := coord.Coordinates{Ecosystem: ecosystem, Name: name}
	if err := h.hosted.Authorize(r, auth.ActionRead, name); err != nil {
		h.hosted.Fail(w, r, co, err)
		return
	}
	kept, _, err := h.allowed(r, name)
	if err != nil {
		h.hosted.Fail(w, r, co, err)
		return
	}
	if len(kept) == 0 {
		writeAPIError(w, http.StatusNotFound, "not found: "+name)
		return
	}
	releases := make([]any, 0, len(kept))
	for _, s := range slices.Backward(kept) {
		releases = append(releases, map[string]any{"version": s.version, "url": h.releaseURL(name, s.version), "has_docs": false, "inserted_at": stamp(s.published)})
	}
	latest := kept[len(kept)-1]
	writeAPI(w, http.StatusOK, map[string]any{
		"name": name, "repository": h.repo, "url": h.base + "/" + apiDir + "packages/" + name, "html_url": h.base + "/" + apiDir + "packages/" + name,
		"latest_version": latest.version, "inserted_at": stamp(kept[0].published), "updated_at": stamp(latest.published), "releases": releases,
		"meta": map[string]any{"description": latest.meta.Description, "licenses": latest.meta.Licences, "links": latest.meta.Links},
	})
}

func (h *HostedHandler) serveReleaseInfo(w http.ResponseWriter, r *http.Request, name, vers string) {
	ctx, co := r.Context(), coords(name, vers)
	if err := h.hosted.Authorize(r, auth.ActionRead, name); err != nil {
		h.hosted.Fail(w, r, co, err)
		return
	}
	v, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, name, vers)
	var file meta.HostedFile
	if err == nil {
		file, err = h.deps.Hosted.GetHostedFile(ctx, h.repo, tarballsDir+tarballName(name, vers))
	}
	switch {
	case errors.Is(err, meta.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not found: "+name+" "+vers)
		return
	case err != nil:
		h.hosted.Fail(w, r, co, err)
		return
	}
	s := storedOf(v)
	if refused, _, err := h.hosted.JudgeDocument(r, s.info(name)); err != nil {
		h.hosted.Fail(w, r, co, err)
		return
	} else if res, out := refused[vers]; out {
		writeAPIError(w, http.StatusForbidden, refusedMessage(name, vers, res))
		return
	}
	writeAPI(w, http.StatusOK, h.releaseDoc(name, s, file.Digest.Hex()))
}

// publish stores the tarball of the request's body as a release of name,
// and of version when that is not "".
func (h *HostedHandler) publish(w http.ResponseWriter, r *http.Request, name, version string) {
	ctx := r.Context()
	co := coord.Coordinates{Ecosystem: ecosystem, Name: name}
	fail := func(err error) { h.hosted.FailUpload(w, r, co, err) }
	err := h.hosted.Authorize(r, auth.ActionWrite, name)
	if err == nil {
		err = h.hosted.CheckWrite()
	}
	if err == nil && !h.hosted.Redeploy() {
		err = h.hosted.CheckQuota(ctx, cmp.Or(max(r.ContentLength, 0), meta.UnknownSize))
	}
	if err == nil {
		err = h.hosted.CheckSize(r)
	}
	if err != nil {
		fail(err)
		return
	}
	st, err := h.hosted.Upload(ctx, r.Body, hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	t, err := readStored(ctx, h.deps.Blobs, st.Digest, true)
	if err == nil {
		err = t.checkRelease(name, cmp.Or(version, t.metadata.Version))
	}
	if err == nil && !validVersion(t.metadata.Version) {
		err = badTarball("its version %.100q is not a semantic version with three numbers", t.metadata.Version)
	}
	switch {
	case errors.Is(err, errTarball):
		fail(&hosted.Error{Status: http.StatusUnprocessableEntity, Result: hosted.ResultInvalid, Msg: "the upload is not a package this repository can take: " + strings.TrimPrefix(err.Error(), errTarball.Error()+": ")})
		return
	case err != nil:
		fail(err)
		return
	}
	vers := t.metadata.Version
	co.Version = vers
	path := tarballsDir + tarballName(name, vers)
	// The client's replace=true asks to overwrite; whether a release may
	// be is the repository's deployment policy alone.
	if err := h.hosted.CheckAbsent(ctx, path); err != nil {
		fail(err)
		return
	}
	md, err := json.Marshal(t.metadata)
	if err != nil {
		fail(fmt.Errorf("hex: the metadata of %s: %w", co, err))
		return
	}
	lic := t.metadata.Licences
	if lic == nil {
		lic = []string{}
	}
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{Coordinates: co, ArtifactDigest: st.Digest.String(), ArtifactName: tarballName(name, vers), Licences: lic})
	if err != nil {
		fail(err)
		return
	}
	replaced, err := h.hosted.Publish(ctx, r, co, meta.HostedPublish{
		Name:    name,
		Version: &meta.HostedVersion{Version: vers, Metadata: md},
		Files:   []meta.HostedFile{st.File(path, TarContentType)},
		Claim:   true,
	}, check)
	if err != nil {
		fail(err)
		return
	}
	h.hosted.Index(ctx, t.metadata.describe())
	status := http.StatusCreated
	if replaced {
		status = http.StatusOK
	}
	w.Header().Set("Location", h.releaseURL(name, vers))
	writeAPI(w, status, h.releaseDoc(name, stored{meta: t.metadata, version: vers, published: h.judge.now()}, st.Digest.Hex()))
}

func (m Metadata) describe() format.Description {
	return format.Description{Name: m.Name, Version: m.Version, Description: m.Description}
}

func (h *HostedHandler) deleteRelease(w http.ResponseWriter, r *http.Request, name, vers string) {
	ctx, co := r.Context(), coords(name, vers)
	err := h.hosted.Authorize(r, auth.ActionDelete, name)
	if err == nil {
		err = h.hosted.CheckWrite()
	}
	var files []meta.HostedFile
	if err == nil {
		files, err = h.deps.Hosted.DeleteHostedVersion(ctx, h.repo, name, vers)
	}
	switch {
	case errors.Is(err, meta.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not found: "+name+" "+vers)
		return
	case err != nil:
		h.hosted.Fail(w, r, co, err)
		return
	}
	h.hosted.Deleted(ctx, r, co, files)
	w.WriteHeader(http.StatusNoContent)
}

// retire marks a release as retired, or as not: advice a client prints,
// which keeps no release from being served.
func (h *HostedHandler) retire(w http.ResponseWriter, r *http.Request, name, vers string, on bool) {
	ctx, co := r.Context(), coords(name, vers)
	fail := func(err error) { h.hosted.Fail(w, r, co, err) }
	err := h.hosted.Authorize(r, auth.ActionWrite, name)
	if err == nil {
		err = h.hosted.CheckWrite()
	}
	if err != nil {
		fail(err)
		return
	}
	mark, what := "", "unretired "
	if on {
		body, err := io.ReadAll(io.LimitReader(r.Body, maxParamBytes+1))
		params, ok := readParams(r, body)
		if err != nil || len(body) > maxParamBytes || !ok {
			writeAPIError(w, http.StatusBadRequest, "the body is not the parameters of a retirement: {reason, message}")
			return
		}
		reason, _ := params["reason"].(string)
		message, _ := params["message"].(string)
		message = strings.Join(strings.Fields(message), " ")
		switch {
		case !slices.Contains(retirementReasons, reason):
			writeAPIError(w, http.StatusUnprocessableEntity, "reason must be one of "+strings.Join(retirementReasons, ", "))
			return
		case len(message) > 140:
			writeAPIError(w, http.StatusUnprocessableEntity, "message is longer than 140 characters")
			return
		}
		mark, what = retiredMark(reason, message), "retired ("+reason+") "
	}
	switch err := h.deps.Hosted.SetHostedDeprecated(ctx, h.repo, name, vers, mark); {
	case errors.Is(err, meta.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not found: "+name+" "+vers)
		return
	case err != nil:
		fail(err)
		return
	}
	// The indexes say which versions are retired.
	h.mu.Lock()
	h.listing = nil
	h.mu.Unlock()
	err = h.deps.Audit.Activity(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies),
		audit.Activity{Action: meta.ActionHostedDeprecate, Coordinates: co, Reason: what + name + " " + vers})
	if err != nil {
		h.log.ErrorContext(ctx, "hex: audit", "repo", h.repo, "coords", co.String(), "err", err)
	}
	w.WriteHeader(http.StatusNoContent)
}
