package cran

import (
	"context"
	"crypto/md5" //nolint:gosec // The checksum a CRAN index states; the artifact is stored by its SHA-256.
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// maxDirs bounds the directories whose indexes a handler keeps parsed:
// src/contrib and those of the binaries a site's R versions ask for.
const maxDirs = 12

// Handler serves a cran proxy repository.
type Handler struct {
	repo     string
	mount    string
	deps     format.Deps
	log      *slog.Logger
	upstream config.Upstream
	patterns format.UpstreamFilter
	judge    *judge

	mu   sync.Mutex
	dirs map[string]*proxyDir
}

// proxyDir is what is kept of one directory.
type proxyDir struct {
	// mu is held while the index is read or judged, so that one request
	// does either.
	mu   sync.Mutex
	up   *upstreamIndex
	view *view
}

// upstreamIndex is an index as the upstream sent it.
type upstreamIndex struct {
	digest blob.Digest
	idx    *index
}

// view is an index as policy lets it be served.
type view struct {
	from   *upstreamIndex
	rules  string
	period int64
	kept   []*record
	served *served
}

// New returns the handler of a cran proxy repository.
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatCRAN {
		return nil, wrongFormat(repo)
	}
	h := &Handler{
		repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, upstream: repo.Upstream,
		patterns: format.NewUpstreamFilter(repo), judge: newJudge(repo.Name, deps), dirs: map[string]*proxyDir{},
	}
	h.log = h.judge.log
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "a proxy repository is read-only")
		return
	}
	switch f := parsePath(p); f.kind {
	case kindIndex:
		h.serveIndex(w, r, f)
	case kindRDS:
		format.WriteTextError(w, http.StatusNotFound, rdsMessage)
	case kindFile, kindArchive:
		h.servePackage(w, r, f)
	default:
		notServed(w, p)
	}
}

func (h *Handler) dir(path string) *proxyDir {
	h.mu.Lock()
	defer h.mu.Unlock()
	d := h.dirs[path]
	if d == nil {
		if len(h.dirs) >= maxDirs {
			clear(h.dirs) // Read again when asked for.
		}
		d = &proxyDir{}
		h.dirs[path] = d
	}
	return d
}

// index returns the upstream's index of d, parsed. The caller holds pd.mu.
func (h *Handler) index(ctx context.Context, pd *proxyDir, d dir) (*upstreamIndex, error) {
	// The compressed index is a quarter of the plain one; a repository
	// that tools::write_PACKAGES wrote has both.
	doc, gz := h.document(ctx, d.path+"/"+indexFile+".gz"), true
	if errors.Is(doc.err, upstream.ErrNotFound) {
		doc, gz = h.document(ctx, d.path+"/"+indexFile), false
	}
	if doc.err != nil {
		return nil, doc.err
	}
	if pd.up != nil && pd.up.digest == doc.digest {
		return pd.up, nil
	}
	b := doc.body
	if gz {
		var err error
		if b, err = gunzip(b); err != nil {
			return nil, err
		}
	}
	x, err := readIndex(b)
	if err != nil {
		return nil, err
	}
	if x.dropped > 0 {
		h.log.WarnContext(ctx, "cran: entries of the upstream's index left out", "repo", h.repo, "dir", d.path, "count", x.dropped, "of", x.dropped+len(x.records), "examples", x.examples)
	}
	pd.up, pd.view = &upstreamIndex{digest: doc.digest, idx: x}, nil
	return pd.up, nil
}

type document struct {
	body   []byte
	digest blob.Digest
	err    error
}

func (h *Handler) document(ctx context.Context, p string) document {
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{Key: p, URL: p, MaxBytes: maxIndexBytes})
	if err != nil {
		return document{err: err}
	}
	defer doc.Body.Close()
	b, err := io.ReadAll(io.LimitReader(doc.Body, maxIndexBytes+1))
	switch {
	case err != nil:
		return document{err: fmt.Errorf("cran: reading the index: %w", err)}
	case len(b) > maxIndexBytes:
		return document{err: malformed("the index is larger than %d bytes", maxIndexBytes)}
	}
	return document{body: b, digest: doc.Digest}
}

// judged returns the index of d as policy lets it be served.
func (h *Handler) judged(ctx context.Context, req audit.Request, d dir) (*view, error) {
	pd := h.dir(d.path)
	pd.mu.Lock()
	defer pd.mu.Unlock()
	up, err := h.index(ctx, pd, d)
	if err != nil {
		return nil, err
	}
	rules, period := h.judge.rules(), h.judge.period()
	if v := pd.view; v != nil && v.from == up && v.rules == rules && v.period == period {
		return v, nil
	}
	records := make([]*record, len(up.idx.records))
	for i := range up.idx.records {
		records[i] = &up.idx.records[i]
	}
	res, err := h.judge.evaluate(ctx, req, records, func(r *record) bool {
		_, out := h.patterns.Refusal(r.name)
		return out
	}, func(r *record) policy.VersionInfo { return r.info(r.name + "_" + r.version + d.ext) })
	if err != nil {
		return nil, err
	}
	v := &view{from: up, rules: rules, period: period, kept: res.keep}
	if v.served, err = newServed(res.keep); err != nil {
		return nil, err
	}
	v.served.withheld, v.served.would = res.withheld, res.would
	pd.view = v
	return v, nil
}

func (h *Handler) serveIndex(w http.ResponseWriter, r *http.Request, f ref) {
	ctx := r.Context()
	v, err := h.judged(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), f.dir)
	if err != nil {
		h.failed(ctx, w, f.dir.path+"/"+indexFile, err)
		return
	}
	s := v.served
	extra := strconv.Itoa(s.would)
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), s.would)
	}
	if format.GroupRead(r, h.repo) {
		extra += setGroupHeaders(w.Header(), s.withheld, &h.upstream)
	}
	s.serve(w, r, f.gz, extra)
}

// listed returns the index entry of the package file f, nil when the
// index lists another version of it or none.
func (h *Handler) listed(ctx context.Context, f ref) (*record, error) {
	pd := h.dir(f.dir.path)
	pd.mu.Lock()
	defer pd.mu.Unlock()
	up, err := h.index(ctx, pd, f.dir)
	if err != nil {
		return nil, err
	}
	if rec := up.idx.find(f.name); rec != nil && rec.version == f.version {
		return rec, nil
	}
	return nil, nil
}

func (h *Handler) servePackage(w http.ResponseWriter, r *http.Request, f ref) {
	ctx, co := r.Context(), f.coords()
	if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, co); refused {
		format.WriteTextError(w, http.StatusForbidden, msg)
		return
	}
	info := policy.VersionInfo{Coordinates: co, CountFromFirstSeen: true, ArtifactName: f.file()}
	req := upstream.ArtifactRequest{Key: meta.ArtifactKey{Coordinates: co, Filename: f.asked()}, URL: f.asked()}
	if f.kind == kindFile {
		// A file in an indexed directory is served as the index states
		// it, and only while it does: CRAN moves the others to Archive.
		rec, err := h.listed(ctx, f)
		if err != nil {
			h.failed(ctx, w, f.dir.path+"/"+indexFile, err)
			return
		}
		if rec == nil {
			format.WriteTextError(w, http.StatusNotFound, "not found: the upstream's index does not list "+f.file()+"; a version it no longer lists is at "+srcDir+"/"+archiveDir+"/"+f.name+"/")
			return
		}
		info = rec.info(f.file())
		req.Licences = upstream.Declares(info.Licences)
		if rec.md5 != "" {
			sum, _ := hex.DecodeString(rec.md5)                                           // md5Rule passed it.
			req.Integrity = &upstream.Integrity{Algorithm: "md5", New: md5.New, Sum: sum} //nolint:gosec // See the import.
			if !f.dir.source() {
				// CRAN builds a binary again under its version: the
				// file the index gives another checksum is another
				// file, not the cached one gone bad.
				req.Key.Filename += "#" + rec.md5
			}
		}
	}
	res, err := h.deps.Policy.Evaluate(ctx, co, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		return info, nil
	}))
	if err != nil {
		h.failed(ctx, w, f.asked(), err)
		return
	}
	areq := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	if res.Refused() {
		h.judge.decision(ctx, areq, res)
		format.WriteTextError(w, http.StatusForbidden, refusedMessage(f, res))
		return
	}
	art, err := h.deps.Upstream.Artifact(ctx, req)
	if err != nil {
		h.packageFailed(ctx, w, areq, f, err)
		return
	}
	defer art.Body.Close()
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	format.Sandbox(hdr)
	hdr.Set("ETag", `"`+art.Digest.Hex()+`"`)
	hdr.Set("Cache-Control", immutableCaching)
	hdr.Set("Content-Type", f.dir.contentType())
	hdr.Set("Content-Length", strconv.FormatInt(art.Size, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	n, err := format.CopyHoldingLast(w, art.Body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "cran: package stream failed", "repo", h.repo, "coords", co.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, co, f.asked())
	err = h.deps.Audit.Serve(ctx, areq, audit.Serve{Coordinates: co, Policy: &res, Size: n, Digest: art.Digest.String(), Cache: string(art.Result)})
	if err != nil {
		h.log.ErrorContext(ctx, "cran: audit serve", "repo", h.repo, "coords", co.String(), "err", err)
	}
}

// failed answers a request that failed for a reason other than policy.
func (h *Handler) failed(ctx context.Context, w http.ResponseWriter, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, errMalformed) {
		h.log.WarnContext(ctx, "cran: unusable upstream index", "repo", h.repo, "what", what, "err", err)
		format.WriteTextError(w, http.StatusBadGateway, "the upstream "+what+" cannot be used: "+err.Error())
		return
	}
	status, msg := format.UpstreamStatus(err)
	switch status {
	case http.StatusInternalServerError:
		h.log.ErrorContext(ctx, "cran: request failed", "repo", h.repo, "what", what, "err", err)
		format.WriteTextError(w, status, msg)
		return
	case http.StatusNotFound:
	default:
		h.log.WarnContext(ctx, "cran: upstream request failed", "repo", h.repo, "what", what, "err", err)
	}
	format.SetRetryAfter(w, err)
	format.WriteTextError(w, status, msg+": "+what)
}

// packageFailed answers a failed download: one whose bytes are not what
// the index states is audited as a denial and never cached.
func (h *Handler) packageFailed(ctx context.Context, w http.ResponseWriter, req audit.Request, f ref, err error) {
	if ctx.Err() != nil {
		return
	}
	if !errors.Is(err, upstream.ErrIntegrity) {
		h.failed(ctx, w, f.asked(), err)
		return
	}
	co := f.coords()
	h.log.ErrorContext(ctx, "cran: package is not the one its index lists", "repo", h.repo, "coords", co.String(), "err", err)
	if h.deps.Metrics != nil {
		h.deps.Metrics.IntegrityFailure(h.repo)
	}
	h.judge.decision(ctx, req, policy.Result{
		Coordinates: co, Verdict: policy.Deny, Rule: config.RuleCRANIntegrity,
		Reason: fmt.Sprintf("%s does not have the MD5sum the upstream's index states: %v", f.file(), err),
	})
	format.WriteTextError(w, http.StatusBadGateway, f.file()+" does not have the MD5sum the upstream's index states; refusing to serve it")
}
