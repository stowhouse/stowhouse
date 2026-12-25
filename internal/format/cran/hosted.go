package cran

import (
	"cmp"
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

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/version"
)

const (
	filesPage = 1000
	// listingTTL is how long an unchanged revision alone vouches for the
	// list of files: a replica that missed a change reads it then.
	listingTTL = 30 * time.Second
)

// HostedHandler serves a cran hosted repository: package files stored by
// PUT at the path they are served from, and indexes written from them.
type HostedHandler struct {
	repo   string
	mount  string
	deps   format.Deps
	hosted *hosted.Repo
	log    *slog.Logger
	judge  *judge
	now    func() time.Time

	// mu guards what follows, and is held while it is built.
	mu    sync.Mutex
	snap  *snapshot
	views map[string]*hostedView
}

// snapshot is what the repository stored at one revision, by directory.
type snapshot struct {
	revision time.Time
	listed   time.Time
	dirs     map[string][]hostedEntry
}

type hostedEntry struct {
	ref     ref
	rec     *record
	digest  blob.Digest
	created time.Time
}

func (e *hostedEntry) info() policy.VersionInfo {
	return policy.VersionInfo{
		Coordinates: e.ref.coords(), Published: e.created, Licences: Licences(e.rec.licence),
		ArtifactDigest: e.digest.String(), ArtifactName: e.ref.file(),
	}
}

type hostedView struct {
	from   *snapshot
	rules  string
	period int64
	kept   []*record
	served *served
}

// NewHosted returns the handler of a cran hosted repository.
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatCRAN {
		return nil, wrongFormat(repo)
	}
	hr, err := hosted.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	j := newJudge(repo.Name, deps)
	return &HostedHandler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, hosted: hr, log: j.log, judge: j, now: time.Now, views: map[string]*hostedView{}}, nil
}

const uploadMessage = "upload a source package as src/contrib/<package>_<version>.tar.gz, and a binary package as bin/windows/contrib/<R x.y>/<package>_<version>.zip or bin/macosx/[<platform>/]contrib/<R x.y>/<package>_<version>.tgz"

func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	f := parsePath(p)
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case r.Method == http.MethodPut && f.kind == kindFile:
		h.put(w, r, f)
	case r.Method == http.MethodPut:
		format.WriteTextError(w, http.StatusBadRequest, uploadMessage)
	case r.Method == http.MethodDelete && f.kind == kindFile:
		h.delete(w, r, f)
	case r.Method == http.MethodDelete:
		format.WriteTextError(w, http.StatusBadRequest, "delete a package file at the path it was uploaded to")
	case !read:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed")
	case f.kind == kindIndex:
		h.serveIndex(w, r, f)
	case f.kind == kindRDS:
		format.WriteTextError(w, http.StatusNotFound, rdsMessage)
	case f.kind == kindFile || f.kind == kindArchive:
		h.serveFile(w, r, f)
	default:
		notServed(w, p)
	}
}

func (h *HostedHandler) put(w http.ResponseWriter, r *http.Request, f ref) {
	ctx, co := r.Context(), f.coords()
	fail := func(err error) { h.hosted.FailUpload(w, r, co, err) }
	err := h.hosted.Authorize(r, auth.ActionWrite, f.name)
	if err == nil {
		err = h.hosted.CheckWrite()
	}
	if err == nil && !h.hosted.Redeploy() {
		if err = h.hosted.CheckQuota(ctx, cmp.Or(max(r.ContentLength, 0), meta.UnknownSize)); err == nil {
			err = h.hosted.CheckAbsent(ctx, f.path())
		}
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
	s, err := readStored(ctx, h.deps.Blobs, st.Digest, f)
	switch {
	case errors.Is(err, errPackage):
		fail(hosted.Invalid("%s is not a package this repository can take: %s", f.file(), strings.TrimPrefix(err.Error(), errPackage.Error()+": ")))
		return
	case err != nil:
		fail(err)
		return
	}
	md, err := json.Marshal(s)
	if err != nil {
		fail(fmt.Errorf("cran: the metadata of %s: %w", co, err))
		return
	}
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{
		Coordinates: co, ArtifactDigest: st.Digest.String(), ArtifactName: f.file(), Licences: Licences(s.Fields["License"]),
	})
	if err != nil {
		fail(err)
		return
	}
	replaced, err := h.hosted.Publish(ctx, r, co, meta.HostedPublish{
		Name:    f.name,
		Version: &meta.HostedVersion{Version: f.storedVersion(), Metadata: md},
		Files:   []meta.HostedFile{st.File(f.path(), f.dir.contentType())},
		Claim:   true,
	}, check)
	if err != nil {
		fail(err)
		return
	}
	h.hosted.Index(ctx, s.describe(f.name, f.version))
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		w.Header().Set("Location", h.mount+f.path())
	}
	b, _ := json.Marshal(map[string]string{"path": f.path(), "name": f.name, "version": f.version, "sha256": st.Digest.Hex(), "md5": s.MD5})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

func (s Stored) describe(name, vers string) format.Description {
	d := format.Description{Name: name, Version: vers, Description: strings.ReplaceAll(s.Fields["Title"], "\n", " ")}
	if text := strings.ReplaceAll(s.Fields["Description"], "\n", " "); text != "" {
		d.Description = strings.TrimSpace(d.Description + ". " + text)
	}
	return d
}

func (h *HostedHandler) delete(w http.ResponseWriter, r *http.Request, f ref) {
	ctx, co := r.Context(), f.coords()
	err := h.hosted.Authorize(r, auth.ActionDelete, f.name)
	if err == nil {
		err = h.hosted.CheckWrite()
	}
	var files []meta.HostedFile
	if err == nil {
		files, err = h.deps.Hosted.DeleteHostedVersion(ctx, h.repo, f.name, f.storedVersion())
	}
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+f.path())
		return
	case err != nil:
		h.hosted.Fail(w, r, co, err)
		return
	}
	h.hosted.Deleted(ctx, r, co, files)
	w.WriteHeader(http.StatusNoContent)
}

func (h *HostedHandler) serveFile(w http.ResponseWriter, r *http.Request, f ref) {
	ctx, co := r.Context(), f.coords()
	if err := h.hosted.Authorize(r, auth.ActionRead, f.name); err != nil {
		h.hosted.Fail(w, r, co, err)
		return
	}
	v, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, f.name, f.storedVersion())
	var file meta.HostedFile
	if err == nil {
		file, err = h.deps.Hosted.GetHostedFile(ctx, h.repo, f.path())
	}
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+f.asked())
		return
	case err != nil:
		h.hosted.Fail(w, r, co, err)
		return
	}
	e := hostedEntry{ref: f, rec: readStoredMetadata(v.Metadata).record(f.name, f.version), digest: file.Digest, created: v.CreatedAt}
	res, ok := h.hosted.Judge(w, r, e.info(), func(res policy.Result) string { return refusedMessage(f, res) })
	if !ok {
		return
	}
	format.Sandbox(w.Header())
	h.hosted.ServeJudged(w, r, file, co, res)
}

func (h *HostedHandler) serveIndex(w http.ResponseWriter, r *http.Request, f ref) {
	ctx := r.Context()
	fail := func(err error) { h.hosted.Fail(w, r, coord.Coordinates{}, err) }
	if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
		fail(err)
		return
	}
	v, err := h.view(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), f.dir)
	if err != nil {
		fail(err)
		return
	}
	s := v.served
	extra := strconv.Itoa(s.would)
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), s.would)
	}
	if format.GroupRead(r, h.repo) {
		extra += setGroupHeaders(w.Header(), s.withheld, nil)
	} else if s, err = s.restrict(v.kept, func(name string) bool { return h.hosted.CanRead(r, name) }); err != nil {
		fail(err)
		return
	}
	s.serve(w, r, f.gz, extra)
}

// view returns the index of d: of each package the highest version that
// policy allows.
func (h *HostedHandler) view(ctx context.Context, req audit.Request, d dir) (*hostedView, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	snap, err := h.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	rules, period := h.judge.rules(), h.judge.period()
	if v := h.views[d.path]; v != nil && v.from == snap && v.rules == rules && v.period == period {
		return v, nil
	}
	entries := snap.dirs[d.path]
	records := make([]*record, len(entries))
	of := make(map[*record]*hostedEntry, len(entries))
	for i := range entries {
		records[i] = entries[i].rec
		of[entries[i].rec] = &entries[i]
	}
	res, err := h.judge.evaluate(ctx, req, records, nil, func(r *record) policy.VersionInfo { return of[r].info() })
	if err != nil {
		return nil, err
	}
	v := &hostedView{from: snap, rules: rules, period: period, kept: highestOf(res.keep)}
	if v.served, err = newServed(v.kept); err != nil {
		return nil, err
	}
	v.served.withheld, v.served.would = res.withheld, res.would
	if len(h.views) >= maxDirs {
		clear(h.views)
	}
	h.views[d.path] = v
	return v, nil
}

// highestOf keeps the highest version of each package, as CRAN's index
// has one entry for a package.
func highestOf(records []*record) []*record {
	best := map[string]*record{}
	var order []string
	for _, r := range records {
		cur, ok := best[r.name]
		if !ok {
			order = append(order, r.name)
			best[r.name] = r
			continue
		}
		if c, err := version.CompareCRAN(r.version, cur.version); err == nil && c > 0 {
			best[r.name] = r
		}
	}
	out := make([]*record, len(order))
	for i, n := range order {
		out[i] = best[n]
	}
	return out
}

// snapshot lists what the repository stores. The caller holds h.mu.
func (h *HostedHandler) snapshot(ctx context.Context) (*snapshot, error) {
	revision, err := h.hosted.Revision(ctx)
	if err != nil {
		return nil, err
	}
	now := h.now()
	if s := h.snap; s != nil && s.revision.Equal(revision) && now.Sub(s.listed) < listingTTL {
		return s, nil
	}
	byName := map[string][]meta.HostedFile{}
	filter := meta.HostedFileFilter{Repo: h.repo, Limit: filesPage}
	for {
		page, err := h.deps.Hosted.ListHostedFiles(ctx, filter)
		if err != nil {
			return nil, fmt.Errorf("cran: listing packages: %w", err)
		}
		for _, f := range page {
			if HostedFilePath(f.Name, f.Version, f.Path) {
				byName[f.Name] = append(byName[f.Name], f)
			}
		}
		if len(page) < filesPage {
			break
		}
		filter.After = page[len(page)-1].Path
	}
	next := &snapshot{revision: revision, listed: now, dirs: map[string][]hostedEntry{}}
	for name, files := range byName {
		versions, err := h.deps.Hosted.ListHostedVersions(ctx, h.repo, name)
		if err != nil {
			return nil, fmt.Errorf("cran: versions of %s: %w", name, err)
		}
		for _, f := range files {
			i := slices.IndexFunc(versions, func(v meta.HostedVersion) bool { return v.Version == f.Version })
			if i < 0 {
				continue // Deleted since; the next request sees it.
			}
			fr := parsePath(f.Path)
			e := hostedEntry{ref: fr, rec: readStoredMetadata(versions[i].Metadata).record(fr.name, fr.version), digest: f.Digest, created: versions[i].CreatedAt}
			next.dirs[fr.dir.path] = append(next.dirs[fr.dir.path], e)
		}
	}
	for _, l := range next.dirs {
		slices.SortFunc(l, func(a, b hostedEntry) int { return strings.Compare(a.ref.file(), b.ref.file()) })
	}
	h.snap = next
	return next, nil
}
