package conda

import (
	"context"
	"crypto/md5" //nolint:gosec // Only for packages whose record states no SHA-256.
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/decompress"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/live"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// maxDirs is how many subdirs of a channel, and maxLabelDirs how many of
// its labels, a proxy keeps the index of. Each takes disk space for its
// catalog and its served repodata, about three times what the channel's own
// repodata.json.zst has. Labels have places of their own: there is no end
// of them in a channel, and a reader who asks for one after the other must
// not push out the index everybody else uses.
const (
	maxDirs      = 16
	maxLabelDirs = 8
)

// Handler serves one proxy of a conda channel. It is safe for concurrent
// use.
//
// The upstream's repodata.json says which packages exist and which digest
// each has. A package is served only while it is listed.
type Handler struct {
	repo  string
	mount string
	deps  format.Deps
	log   *slog.Logger
	// base is the upstream's URL with a trailing slash.
	base     *url.URL
	upstream config.Upstream
	patterns format.UpstreamFilter
	judge    *judge
	// dirs are the channel's own subdirs, and labelDirs those of its
	// labels, by path.
	dirs, labelDirs live.Recent[dir]
}

// recent returns where the subdirs below label are kept.
func (h *Handler) recent(label string) *live.Recent[dir] {
	if label == "" {
		return &h.dirs
	}
	return &h.labelDirs
}

// dir is one subdir of the channel, or of one of its labels.
type dir struct {
	index live.Value[index]
	view  live.Value[view]
}

// index is the catalog of one stored repodata.json.
type index struct {
	doc blob.Digest
	zst bool
	cat *catalog
}

// view is an index as policy lets it be served.
type view struct {
	idx    *index
	rules  string
	period int64
	keep   bits
	served *served
}

// New returns the handler for repo, a conda proxy repository that passed
// config validation, to be mounted at format.MountPath(repo.Name).
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatConda {
		return nil, errors.New("conda: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatConda)
	}
	base, err := url.Parse(strings.TrimSuffix(repo.Upstream.URL, "/") + "/")
	if err != nil {
		return nil, fmt.Errorf("conda: repository %s: upstream.url: %w", repo.Name, err)
	}
	h := &Handler{
		repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, log: deps.Logger, base: base,
		upstream: repo.Upstream, patterns: format.NewUpstreamFilter(repo),
		dirs: live.Recent[dir]{Max: maxDirs}, labelDirs: live.Recent[dir]{Max: maxLabelDirs},
	}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	h.judge = &judge{repo: repo.Name, deps: deps, log: h.log, now: time.Now}
	return h, nil
}

// ServeHTTP routes GET and HEAD requests below the mount path.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed: this is a read-only proxy repository")
		return
	}
	label, p, ok := cutLabel(p)
	if !ok {
		notServed(w)
		return
	}
	if subdir, zst, ok := parseIndexPath(p); ok {
		h.serveRepodata(w, r, label, subdir, zst)
		return
	}
	pkg, ok := parsePackagePath(p)
	if !ok {
		notServed(w)
		return
	}
	h.servePackage(w, r, label, pkg)
}

// index returns the catalog of the upstream's repodata for subdir below
// label, read once for each content. The .zst form is asked for first: it
// is an eighth of the size. With stale, it returns the catalog before that
// one if reading it takes long.
func (h *Handler) index(ctx context.Context, d *dir, label, subdir string, stale bool) (*index, error) {
	load := func(ctx context.Context, last *index) (*index, error) {
		p := label + subdir + "/" + repodataFile
		// An inquiry, which may not ask whether there is one now, takes the
		// form that is cached.
		zst := last == nil || last.zst || !inquiry.Active(ctx)
		var doc *upstream.Document
		var err error
		if zst {
			doc, err = h.document(ctx, p+zstSuffix)
			zst = !errors.Is(err, upstream.ErrNotFound)
		}
		if !zst {
			doc, err = h.document(ctx, p)
		}
		if err != nil {
			return nil, err
		}
		defer doc.Body.Close()
		if last != nil && last.doc == doc.Digest {
			return last, nil
		}
		next := &index{doc: doc.Digest, zst: zst}
		err = building(ctx, builds, func() error {
			r, err := openDoc(doc.Body, zst)
			if err != nil {
				return err
			}
			defer r.Close()
			next.cat, err = buildCatalog(r)
			return err
		})
		if err != nil {
			return nil, err
		}
		if c := next.cat; c.dropped > 0 {
			h.log.WarnContext(ctx, "conda: repodata records left out", "repo", h.repo, "path", p, "count", c.dropped, "of", c.ordinals, "examples", c.examples)
		}
		return next, nil
	}
	var idx *index
	var err error
	if inquiry.Active(ctx) {
		idx, err = d.index.Inquire(ctx, load)
	} else {
		idx, err = d.index.Get(ctx, downloadPatience, func(*index) bool { return stale }, load)
	}
	if err != nil {
		h.recent(label).Drop(label + subdir)
		return nil, err
	}
	h.recent(label).Keep(label+subdir, d)
	return idx, nil
}

func (h *Handler) document(ctx context.Context, p string) (*upstream.Document, error) {
	return h.deps.Upstream.Document(ctx, upstream.DocumentRequest{Key: p, URL: p, MaxBytes: maxCompressed})
}

// openDoc returns the repodata.json in r, zstd compressed with zst.
func openDoc(r io.Reader, zst bool) (io.ReadCloser, error) {
	if !zst {
		return io.NopCloser(r), nil
	}
	zr, err := decompress.NewZstdReader(r)
	if err != nil {
		return nil, unzstd(err)
	}
	return &zstdBody{zr}, nil
}

// zstdBody marks what a decoder says of its input as an error of the
// document.
type zstdBody struct{ io.ReadCloser }

func (b *zstdBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	return n, unzstd(err)
}

func unzstd(err error) error {
	if errors.Is(err, decompress.ErrMalformed) || errors.Is(err, decompress.ErrWindow) {
		return fmt.Errorf("%w: %w", errMalformed, err)
	}
	return err
}

// view returns the repodata of subdir below label as policy lets it be
// served now. While a newer one is made, which takes a large channel half
// a minute, the last one made under the same rules and approvals is served
// (live.Value.Get).
func (h *Handler) view(ctx context.Context, req audit.Request, label, subdir string) (*view, error) {
	if inquiry.Active(ctx) {
		return nil, errInquiry
	}
	d := h.recent(label).Get(label + subdir)
	usable := func(v *view) bool { return v.rules == h.judge.rules() }
	for {
		v, err := d.view.Get(ctx, patience, usable, func(ctx context.Context, last *view) (*view, error) {
			idx, err := h.index(ctx, d, label, subdir, false)
			if err != nil {
				return nil, err
			}
			next := &view{idx: idx, rules: h.judge.rules(), period: h.judge.period()}
			if last != nil && last.idx == idx && last.rules == next.rules && last.period == next.period {
				return last, nil
			}
			err = building(ctx, builds, func() error { return h.build(ctx, req, subdir, last, next) })
			return next, err
		})
		// A load that began before a rule or an approval changed answers
		// for the old ones.
		if err != nil || usable(v) {
			return v, err
		}
	}
}

// build judges next.idx and writes what is served of it, unless that is
// what last serves.
func (h *Handler) build(ctx context.Context, req audit.Request, subdir string, last, next *view) error {
	v, err := h.judge.evaluate(ctx, req, next.idx.cat, h.excluded, func(files []entry) policy.VersionInfo { return versionInfo(files, subdir) })
	if err != nil {
		return err
	}
	next.keep = v.keep
	if last != nil && last.idx == next.idx && slices.Equal(last.keep, next.keep) {
		s := *last.served
		s.withheld, s.would = v.withheld, v.would
		next.served = &s
		return nil
	}
	body, _, err := h.deps.Blobs.Get(ctx, next.idx.doc)
	if err != nil {
		return fmt.Errorf("conda: reading the repodata again: %w", err)
	}
	defer body.Close()
	r, err := openDoc(body, next.idx.zst)
	if err != nil {
		return err
	}
	defer r.Close()
	next.served, err = newServed(subdir, func(w *repodataWriter) error { return filterRepodata(r, w, v.keep) })
	if err != nil {
		return err
	}
	next.served.names, next.served.withheld, next.served.would = v.names, v.withheld, v.would
	return nil
}

// excluded reports whether the upstream's patterns keep a package out.
func (h *Handler) excluded(name string) bool {
	_, refused := h.patterns.Refusal(name)
	return refused
}

// filterRepodata writes the records of the repodata.json in r whose
// ordinals are in keep to w, each as the channel has it.
func filterRepodata(r io.Reader, w *repodataWriter, keep bits) error {
	ordinal := -1
	var line []byte
	return walkRepodata(r, visitor{
		record: func(ext, file string, raw jsontext.Value) error {
			if ordinal++; !keep.has(ordinal) {
				return nil
			}
			// A record is one line of what is served. Most channels write
			// theirs so.
			if slices.Contains(raw, '\n') {
				var err error
				if line, err = jsontext.AppendFormat(line[:0], raw); err != nil {
					return fmt.Errorf("%w: %w", errMalformed, err)
				}
				raw = line
			}
			return w.record(ext, file, raw)
		},
		removed: func(file string) error {
			if _, _, ok := parseFile(file); !ok {
				return nil
			}
			return w.remove(file)
		},
	})
}

// versionInfo is what policy judges a build by: what the records of both
// its files say, so that the verdict does not depend on which is asked
// for.
//
// The timestamp is when the builder says it built the package, and a
// malicious one says what it likes. min-age therefore counts from the
// first time this repository saw the build, or from the timestamp if that
// is later (ADR 0011 as amended).
func versionInfo(files []entry, subdir string) policy.VersionInfo {
	// The last is the .conda, which clients prefer when there are two.
	info := policy.VersionInfo{Coordinates: files[0].coords(subdir), CountFromFirstSeen: true, Licences: licences(files[0].licence),
		ArtifactDigest: files[len(files)-1].digestString()}
	for i := range files {
		if files[i].timestamp.After(info.Published) {
			info.Published = files[i].timestamp
		}
		if i > 0 && files[i].licence != files[0].licence {
			info.Licences = append(info.Licences, licences(files[i].licence)...)
		}
	}
	return info
}

func (h *Handler) serveRepodata(w http.ResponseWriter, r *http.Request, label, subdir string, zst bool) {
	ctx := r.Context()
	if name, ok := lookup(ctx); ok {
		h.lookup(w, r, name, label, subdir)
		return
	}
	v, err := h.view(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), label, subdir)
	if err != nil {
		h.failed(ctx, w, label+subdir+"/"+repodataFile, err)
		return
	}
	hdr := w.Header()
	extra := strconv.Itoa(v.served.would)
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(hdr, v.served.would)
	}
	if format.GroupRead(r, h.repo) {
		extra += setGroupHeaders(hdr, v.served.withheld, &h.upstream)
	}
	serveRepodata(w, r, h.log, v.served, zst, extra)
}

// setGroupHeaders tells a group which packages the member keeps out, and
// returns what it wrote for the ETag.
func setGroupHeaders(hdr http.Header, withheld []string, up *config.Upstream) string {
	var patterns []string
	if up != nil {
		for _, p := range up.Include {
			patterns = append(patterns, "+"+p)
		}
		for _, p := range up.Exclude {
			patterns = append(patterns, "-"+p)
		}
	}
	format.SetList(hdr, format.HeaderRefusedPackages, withheld)
	format.SetList(hdr, format.HeaderUpstreamPatterns, patterns)
	return "\x00" + strings.Join(append(slices.Clone(withheld), patterns...), "\x00")
}

// servePackage answers a package. The channel's repodata must list it and
// supplies its digest; nothing in the request but the file's name is
// believed. Policy judges the build, then the file comes from the cache or
// the upstream.
func (h *Handler) servePackage(w http.ResponseWriter, r *http.Request, label string, p packageRef) {
	ctx := r.Context()
	co := p.coordinates()
	if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, co); refused {
		format.WriteTextError(w, http.StatusForbidden, msg)
		return
	}
	var (
		idx   *index
		files []entry
		i     = -1
	)
	// A package the last catalog does not list may be in the one that is
	// being read.
	for _, stale := range []bool{true, false} {
		var err error
		if idx, err = h.index(ctx, h.recent(label).Get(label+p.subdir), label, p.subdir, stale); err != nil {
			h.failed(ctx, w, label+p.subdir+"/"+repodataFile, err)
			return
		}
		if files, err = idx.cat.find(p.build); err != nil {
			h.failed(ctx, w, label+p.path(), err)
			return
		}
		if i = slices.IndexFunc(files, func(e entry) bool { return e.ext == p.ext }); i >= 0 {
			break
		}
	}
	if i < 0 {
		format.WriteTextError(w, http.StatusNotFound, "not found: the upstream repodata lists no usable package "+label+p.path())
		return
	}
	e := &files[i]
	info := versionInfo(files, p.subdir)
	info.ArtifactDigest, info.ArtifactName = e.digestString(), p.file()
	res, err := h.deps.Policy.Evaluate(ctx, co, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		return info, nil
	}))
	if err != nil {
		h.failed(ctx, w, label+p.path(), err)
		return
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	if res.Refused() {
		h.auditDecision(ctx, req, res)
		format.WriteTextError(w, http.StatusForbidden, refusedMessage(p, res))
		return
	}
	from, err := h.packageURL(idx.cat.baseURL, label, p)
	if err != nil {
		h.log.WarnContext(ctx, "conda: package on a host that is not allowed", "repo", h.repo, "coords", co.String(), "err", err)
		format.WriteTextError(w, http.StatusBadGateway, err.Error())
		return
	}
	areq := upstream.ArtifactRequest{
		Key: meta.ArtifactKey{Coordinates: co, Filename: p.file()}, URL: from, Expect: e.digest, Licences: upstream.Declares(licences(e.licence)),
	}
	if e.md5 != nil {
		areq.Integrity = &upstream.Integrity{Algorithm: "md5", New: md5.New, Sum: e.md5}
	}
	art, err := h.deps.Upstream.Artifact(ctx, areq)
	if err != nil {
		h.packageFailed(ctx, w, req, p, err)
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
	hdr.Set("Content-Type", p.contentType())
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
		h.log.ErrorContext(ctx, "conda: package stream failed", "repo", h.repo, "coords", co.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, co, p.path())
	err = h.deps.Audit.Serve(ctx, req, audit.Serve{Coordinates: co, Policy: &res, Size: n, Digest: art.Digest.String(), Cache: string(art.Result)})
	if err != nil {
		h.log.ErrorContext(ctx, "conda: audit serve", "repo", h.repo, "coords", co.String(), "err", err)
	}
}

// packageURL returns where the upstream keeps p: beside its repodata, or
// below the base_url that states, when the repository may fetch from
// there.
func (h *Handler) packageURL(baseURL, label string, p packageRef) (string, error) {
	dir := h.base.JoinPath(label, p.subdir).String() + "/"
	if baseURL != "" {
		// CEP 15: absolute, or relative to the repodata's own URL.
		at, err := url.Parse(dir + repodataFile)
		if err != nil {
			return "", err
		}
		u, err := at.Parse(strings.TrimSuffix(baseURL, "/") + "/")
		if err != nil || u.User != nil || u.Scheme != "http" && u.Scheme != "https" {
			return "", fmt.Errorf("the upstream repodata's base_url %.200q cannot be used", baseURL)
		}
		u.RawQuery, u.Fragment = "", ""
		dir = u.String()
	}
	abs, err := h.deps.Upstream.ResolveURL(dir + url.PathEscape(p.file()))
	if err != nil {
		return "", fmt.Errorf("the upstream keeps %s where it cannot be fetched from", p.file())
	}
	if !h.deps.Upstream.ArtifactURLAllowed(abs) {
		host := abs
		if u, err := url.Parse(abs); err == nil {
			host = u.Host
		}
		return "", fmt.Errorf("the upstream repodata keeps %s on %s, which is neither the upstream's own host nor an https host in upstream.artifact_hosts", p.file(), host)
	}
	return abs, nil
}

// failed answers err by its kind: a repodata stowhouse cannot read (502),
// an upstream failure (format.UpstreamStatus) or anything else (500).
func (h *Handler) failed(ctx context.Context, w http.ResponseWriter, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, errMalformed) {
		h.log.WarnContext(ctx, "conda: unusable upstream repodata", "repo", h.repo, "what", what, "err", err)
		format.WriteTextError(w, http.StatusBadGateway, "the upstream "+what+" cannot be used: "+err.Error())
		return
	}
	status, msg := format.UpstreamStatus(err)
	switch status {
	case http.StatusInternalServerError:
		h.log.ErrorContext(ctx, "conda: request failed", "repo", h.repo, "what", what, "err", err)
		format.WriteTextError(w, status, msg)
		return
	case http.StatusNotFound:
	default:
		h.log.WarnContext(ctx, "conda: upstream request failed", "repo", h.repo, "what", what, "err", err)
	}
	format.SetRetryAfter(w, err)
	format.WriteTextError(w, status, msg+": "+what)
}

// packageFailed answers a failed fetch of a package. Bytes that do not
// have the digest of the package's record are audited as a refusal by
// IntegrityRule, counted and logged as an error: upstream is serving
// something it should not.
func (h *Handler) packageFailed(ctx context.Context, w http.ResponseWriter, req audit.Request, p packageRef, err error) {
	if ctx.Err() != nil {
		return
	}
	if !errors.Is(err, upstream.ErrIntegrity) {
		h.failed(ctx, w, p.path(), err)
		return
	}
	co := p.coordinates()
	h.log.ErrorContext(ctx, "conda: package does not match the digest of its record", "repo", h.repo, "coords", co.String(), "err", err)
	if h.deps.Metrics != nil {
		h.deps.Metrics.IntegrityFailure(h.repo)
	}
	h.auditDecision(ctx, req, policy.Result{
		Coordinates: co,
		Verdict:     policy.Deny,
		Rule:        IntegrityRule,
		Reason:      fmt.Sprintf("%s does not match the digest of its repodata record: %v", p.file(), err),
	})
	format.WriteTextError(w, http.StatusBadGateway, p.file()+" does not match the digest in the upstream repodata; refusing to serve it")
}

func (h *Handler) auditDecision(ctx context.Context, req audit.Request, res policy.Result) {
	if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
		h.log.ErrorContext(ctx, "conda: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
	}
}
