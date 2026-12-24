package helm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// Handler serves one proxy of a Helm chart repository. It is safe for
// concurrent use.
//
// The upstream's index.yaml says which versions exist, where their
// archives are and which SHA-256 they have. A version is served only while
// the index lists it. An archive may be on another host than the index
// (chart-releaser keeps them in GitHub releases) when
// upstream.artifact_hosts names that host.
type Handler struct {
	repo  string
	mount string
	deps  format.Deps
	log   *slog.Logger
	// base is the upstream's URL with a trailing slash, which an index's
	// relative URLs are resolved against.
	base *url.URL
	// include and exclude are the upstream's patterns, and patterns the
	// filter of them.
	include, exclude []string
	patterns         format.UpstreamFilter

	indexes slot[*index]
	judge   *judge
}

// New returns the handler for repo, a helm proxy repository that passed
// config validation, to be mounted at format.MountPath(repo.Name).
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatHelm {
		return nil, errors.New("helm: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatHelm)
	}
	base, err := url.Parse(strings.TrimSuffix(repo.Upstream.URL, "/") + "/")
	if err != nil {
		return nil, fmt.Errorf("helm: repository %s: upstream.url: %w", repo.Name, err)
	}
	h := &Handler{
		repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, log: deps.Logger, base: base,
		include: repo.Upstream.Include, exclude: repo.Upstream.Exclude, patterns: format.NewUpstreamFilter(repo),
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
	if p == indexFile {
		h.serveIndex(w, r)
		return
	}
	c, ok := parseChartPath(p)
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found: this repository serves "+indexFile+" and the charts it lists")
		return
	}
	h.serveChart(w, r, c)
}

// resolve returns the absolute URL of ref, a URL of an index entry, and
// whether the repository may fetch it. It is "" for a URL that is not
// http or https (oci:// charts are the oci format's, under a policy of
// their own) or that carries credentials.
func (h *Handler) resolve(ref string) (string, bool) {
	u, err := url.Parse(ref)
	if err != nil || ref == "" {
		return "", false
	}
	u = h.base.ResolveReference(u)
	u.Fragment, u.RawFragment = "", ""
	if u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", false
	}
	abs, err := h.deps.Upstream.ResolveURL(u.String())
	if err != nil {
		return "", false
	}
	return abs, h.deps.Upstream.ArtifactURLAllowed(abs)
}

// index returns the upstream's index, parsed once for each content.
func (h *Handler) index(ctx context.Context) (*index, error) {
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{Key: indexFile, URL: indexFile, MaxBytes: maxIndexBytes})
	if err != nil {
		return nil, err
	}
	defer doc.Body.Close()
	return h.indexes.get(doc.Digest.String(), func() (*index, error) {
		b := newIndexBuilder(h.resolve)
		if err := parseIndex(doc.Body, doc.Size, b); err != nil {
			return nil, err
		}
		if b.dropped > 0 {
			h.log.WarnContext(ctx, "helm: index entries left out", "repo", h.repo, "count", b.dropped, "of", b.entries, "examples", b.examples)
		}
		return b.finish(doc.Digest.String()), nil
	})
}

// versionInfo is what policy judges a version by. The index's "created" is
// not its publish time: the publisher writes it, and `helm repo index`
// without --merge writes the current time on every version each time it
// runs. min-age counts from the first time this repository saw the
// version, as for apt (ADR 0011 as amended).
func versionInfo(c *chart, rel *release) policy.VersionInfo {
	info := policy.VersionInfo{Coordinates: coords(c.name, rel.version), CountFromFirstSeen: true, Licences: rel.licences}
	if !rel.digest.IsZero() {
		info.ArtifactDigest = rel.digest.String()
	}
	return info
}

func (h *Handler) serveIndex(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	idx, err := h.index(ctx)
	if err != nil {
		h.failed(ctx, w, indexFile, err)
		return
	}
	v, err := h.judge.view(r, idx, indexTail{Generated: idx.generated}, func(name string) bool {
		_, refused := h.patterns.Refusal(name)
		return refused
	}, versionInfo)
	if err != nil {
		h.failed(ctx, w, indexFile, err)
		return
	}
	hdr := w.Header()
	extra := strconv.Itoa(v.would)
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(hdr, v.would)
	}
	if format.GroupRead(r, h.repo) {
		format.SetList(hdr, format.HeaderRefusedVersions, v.refused)
		var patterns []string
		for _, p := range h.include {
			patterns = append(patterns, "+"+p)
		}
		for _, p := range h.exclude {
			patterns = append(patterns, "-"+p)
		}
		format.SetList(hdr, format.HeaderUpstreamPatterns, patterns)
		extra = strings.Join(append(append([]string{extra}, v.refused...), patterns...), "\x00")
	}
	serveIndex(w, r, v.body, extra)
}

// serveChart answers a chart archive or its provenance file. The index
// must list the version and supplies its URL and digest; nothing in the
// request but the name and version is believed. Policy judges the version,
// then the file comes from the cache or the upstream.
func (h *Handler) serveChart(w http.ResponseWriter, r *http.Request, c chartRef) {
	ctx := r.Context()
	co := coords(c.name, c.version)
	if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, co); refused {
		format.WriteTextError(w, http.StatusForbidden, msg)
		return
	}
	idx, err := h.index(ctx)
	if err != nil {
		h.failed(ctx, w, indexFile, err)
		return
	}
	var rel *release
	ch := idx.find(c.name)
	if ch != nil {
		rel = ch.find(c.version)
	}
	if rel == nil {
		format.WriteTextError(w, http.StatusNotFound, "not found: the upstream index lists no usable version "+c.version+" of "+c.name)
		return
	}
	info := versionInfo(ch, rel)
	info.ArtifactName = chartFile(c.name, c.version)
	res, err := h.deps.Policy.Evaluate(ctx, co, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		return info, nil
	}))
	if err != nil {
		h.failed(ctx, w, c.path(), err)
		return
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	if res.Refused() {
		h.auditDecision(ctx, req, res)
		format.WriteTextError(w, http.StatusForbidden, refusedMessage(c, res))
		return
	}
	if !h.deps.Upstream.ArtifactURLAllowed(rel.url) {
		h.log.WarnContext(ctx, "helm: chart on a host that is not allowed", "repo", h.repo, "coords", co.String(), "url", rel.url)
		host := rel.url
		if u, err := url.Parse(rel.url); err == nil {
			host = u.Host
		}
		format.WriteTextError(w, http.StatusBadGateway, "the upstream index keeps "+chartFile(c.name, c.version)+" on "+host+
			", which is neither the upstream's own host nor an https host in upstream.artifact_hosts")
		return
	}
	art, err := h.deps.Upstream.Artifact(ctx, artifactRequest(c, rel))
	if err != nil {
		h.chartFailed(ctx, w, req, co, c, err)
		return
	}
	defer art.Body.Close()
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	format.Sandbox(hdr)
	hdr.Set("ETag", `"`+art.Digest.Hex()+`"`)
	if c.prov || rel.digest.IsZero() {
		hdr.Set("Cache-Control", "no-cache")
	} else {
		hdr.Set("Cache-Control", immutableCaching)
	}
	hdr.Set("Content-Type", c.contentType())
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
		h.log.ErrorContext(ctx, "helm: chart stream failed", "repo", h.repo, "coords", co.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, co, c.path())
	err = h.deps.Audit.Serve(ctx, req, audit.Serve{Coordinates: co, Policy: &res, Size: n, Digest: art.Digest.String(), Cache: string(art.Result)})
	if err != nil {
		h.log.ErrorContext(ctx, "helm: audit serve", "repo", h.repo, "coords", co.String(), "err", err)
	}
}

// artifactRequest asks for a chart, or its provenance file, which is the
// chart's URL with ".prov" added to its path. The provenance file is cached
// for the digest its chart is listed with: one replaced upstream together
// with its chart is fetched again. An archive the index gives no digest for
// is kept as first downloaded.
func artifactRequest(c chartRef, rel *release) upstream.ArtifactRequest {
	req := upstream.ArtifactRequest{
		Key:    meta.ArtifactKey{Coordinates: coords(c.name, c.version), Filename: chartFile(c.name, c.version)},
		URL:    rel.url,
		Expect: rel.digest,
	}
	if !c.prov {
		req.Licences = upstream.Declares(rel.licences)
		return req
	}
	req.Key.Filename += ProvSuffix
	if !rel.digest.IsZero() {
		req.Key.Filename += "#sha256=" + rel.digest.Hex()
	}
	if u, err := url.Parse(rel.url); err == nil {
		u.Path += ProvSuffix
		if u.RawPath != "" {
			u.RawPath += ProvSuffix
		}
		req.URL = u.String()
	}
	req.Expect, req.MaxBytes = [32]byte{}, maxProvBytes
	return req
}

// failed answers err by its kind: an index stowhouse cannot read (502), an
// upstream failure (format.UpstreamStatus) or anything else (500).
func (h *Handler) failed(ctx context.Context, w http.ResponseWriter, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, errMalformed) {
		h.log.WarnContext(ctx, "helm: unusable upstream index", "repo", h.repo, "err", err)
		format.WriteTextError(w, http.StatusBadGateway, "the upstream index.yaml cannot be used: "+err.Error())
		return
	}
	status, msg := format.UpstreamStatus(err)
	switch status {
	case http.StatusInternalServerError:
		h.log.ErrorContext(ctx, "helm: request failed", "repo", h.repo, "what", what, "err", err)
		format.WriteTextError(w, status, msg)
		return
	case http.StatusNotFound:
	default:
		h.log.WarnContext(ctx, "helm: upstream request failed", "repo", h.repo, "what", what, "err", err)
	}
	format.SetRetryAfter(w, err)
	format.WriteTextError(w, status, msg+": "+what)
}

// chartFailed answers a failed fetch of a chart. Bytes that do not have
// the digest of the index entry are audited as a refusal by IntegrityRule,
// counted and logged as an error: upstream is serving something it should
// not.
func (h *Handler) chartFailed(ctx context.Context, w http.ResponseWriter, req audit.Request, co coord.Coordinates, c chartRef, err error) {
	if ctx.Err() != nil {
		return
	}
	if !errors.Is(err, upstream.ErrIntegrity) {
		h.failed(ctx, w, c.path(), err)
		return
	}
	h.log.ErrorContext(ctx, "helm: chart does not match the digest of its index entry", "repo", h.repo, "coords", co.String(), "err", err)
	if h.deps.Metrics != nil {
		h.deps.Metrics.IntegrityFailure(h.repo)
	}
	h.auditDecision(ctx, req, policy.Result{
		Coordinates: co,
		Verdict:     policy.Deny,
		Rule:        IntegrityRule,
		Reason:      fmt.Sprintf("%s does not match the digest of its index entry: %v", chartFile(c.name, c.version), err),
	})
	format.WriteTextError(w, http.StatusBadGateway, chartFile(c.name, c.version)+" does not match the digest in the upstream index; refusing to serve it")
}

func (h *Handler) auditDecision(ctx context.Context, req audit.Request, res policy.Result) {
	if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
		h.log.ErrorContext(ctx, "helm: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
	}
}
