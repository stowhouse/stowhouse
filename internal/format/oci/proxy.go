package oci

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// An oci proxy (ADR 0030) serves the pull side of the distribution spec
// from an upstream registry, Docker Hub or ghcr.io for example, under
// /v2/<repo>/<image>, and caches what it fetched:
//
//   - A manifest by tag is a metadata document (upstream.Document): cached
//     for metadata_ttl, revalidated after it, served stale within
//     max_stale when the upstream is down, a 404 remembered for
//     negative_ttl. Its digest is the SHA-256 of the bytes stowhouse got.
//   - A manifest by digest, and a blob, is an immutable artifact
//     (upstream.Artifact) fetched once with the requested digest as Expect,
//     so bytes that do not match it are never indexed or served.
//   - Tag listings and the referrers API are documents too. A referrers
//     404 is passed on, and the client falls back to the tag schema
//     (manifests tagged sha256-<hex>), which goes through the tag path.
//     The referrers of a subject the upstream does not hold are an empty
//     index when the upstream has the API (see unknownSubject).
//
// Every manifest the upstream is asked for is requested with the four
// manifest media types stowhouse stores in Accept, so an upstream serves
// an index or manifest list when it has one; a manifest is served to the
// client as stored, as in a hosted repository.
//
// Policy judges manifests by digest, oci:<image>@<digest>. The publish
// time min-age reads is the first time stowhouse fetched the digest's
// bytes from the upstream: the CreatedAt of their artifact index entry,
// kept by every replica (the image config's "created" is the image
// author's claim and can say anything). An artifact index entry always
// means bytes fetched from this upstream for this image and verified;
// nothing is recorded for a digest that was not fetched, so a digest held
// elsewhere in the shared blob store is never served without an upstream
// fetch. A platform manifest pulled by digest may count from when the
// first index listing it was fetched (see published).
//
// On Docker Hub (an upstream on registry-1.docker.io or index.docker.io),
// a one-component image name gets the "library/" prefix Docker clients
// add for official images, so <host>/<repo>/alpine and
// <host>/<repo>/library/alpine are one image, judged and cached once.

const (
	// manifestFile and blobFile are the artifact filenames under which a
	// manifest's bytes and first sighting, and a blob, are indexed.
	manifestFile = meta.OCICachedManifestFilename
	blobFile     = meta.OCICachedBlobFilename
	// maxTagListBytes bounds an upstream tag listing page.
	maxTagListBytes = 8 << 20
	// tagPageSize is the n of every upstream tag listing request, and
	// maxTagPages how many pages one listing reads at most.
	tagPageSize = 1000
	maxTagPages = 20
	// refusalTTL is how long an upstream 401 or 403 for one path is
	// answered from memory, so clients retrying a private or missing image
	// do not spend the upstream's rate limit.
	refusalTTL = 30 * time.Second
	// maxRefusals bounds the remembered refusals.
	maxRefusals = 1024
	// referrersAPITTL is how long an upstream's 200 to the referrers probe
	// of one image is answered from memory (see referrersAPI).
	referrersAPITTL = time.Hour
	// maxReferrersAPI bounds the remembered probe answers.
	maxReferrersAPI = 1024
)

// errBadTagList is wrapped by the error for an upstream tag listing that
// does not parse.
var errBadTagList = errors.New("oci: invalid upstream tag list")

// errRemembered is wrapped by the error refused returns: a remembered
// upstream refusal, not an answer from the upstream, so it is not
// remembered again (which would extend its window on every retry).
var errRemembered = errors.New("oci: remembered upstream refusal")

// manifestAccept is the Accept header of upstream manifest requests: the
// media types ParseManifest accepts, indexes first.
var manifestAccept = strings.Join([]string{
	MediaTypeImageIndex, MediaTypeDockerManifestList, MediaTypeImageManifest, MediaTypeDockerManifest,
}, ", ")

// dockerHubHosts are the hosts of Docker Hub's registry API.
var dockerHubHosts = config.DockerHubRegistryHosts

// ProxyHandler serves one oci proxy repository. It is safe for concurrent
// use.
type ProxyHandler struct {
	repo  string
	mount string
	deps  format.Deps
	up    *upstream.Client
	// library prefixes one-component image names with "library/".
	library  bool
	redirect redirector
	log      *slog.Logger
	// patterns are upstream.include and upstream.exclude.
	patterns format.UpstreamFilter
	// now is the clock of the refusal and probe memories.
	now func() time.Time

	mu       sync.Mutex
	refusals map[string]refusal // by upstream path
	probes   map[string]probe   // by upstream image name

	// repairs coalesces the repair of a corrupt cached tag, by document
	// key (see repairTag). repairTimeout bounds one repair.
	repairs       singleflight.Group
	repairTimeout time.Duration

	// lookups are the images looked at for an SBOM (upstreamsboms.go); nil
	// unless the repository looks for any.
	lookups *sbomLookups
}

// probe is a remembered answer of the upstream to the referrers probe of
// one image: whether it was an image index.
type probe struct {
	has   bool
	until time.Time
}

// repairSlack is what a repair of a corrupt cached tag may take beyond its
// upstream requests: for reading the cached copy and deleting its
// document.
const repairSlack = time.Minute

// repairTimeoutFor is how long one repair of a corrupt cached tag of repo
// may take (see repairTag). A repair asks the upstream up to twice, each
// time within the upstream timeout: its first read of the tag revalidates
// a copy that is past metadata_ttl, and the fetch after the copy is
// forgotten is the second. A repair that forgets a second copy does so
// because its read joined a fetch another request had started, or found
// a document another writer stored, neither of which it waited a whole
// timeout for; if the time is spent all the same, the repair ends with
// its deadline and the tag's next reader starts another.
func repairTimeoutFor(repo config.Repository) time.Duration {
	return 2*max(repo.Upstream.Timeout.Std(), 0) + repairSlack
}

// defaultRepairTimeout bounds a repair by a ProxyHandler built without
// repairTimeout, so that the zero value is not a deadline that has
// already passed: two upstream requests of ten minutes, the timeout the
// documentation's examples give an oci proxy.
const defaultRepairTimeout = 2*10*time.Minute + repairSlack

// refusal is a remembered upstream 401 or 403.
type refusal struct {
	err   upstream.StatusError
	until time.Time
}

// NewProxy returns the handler for repo, an oci proxy repository that
// passed config validation, to be mounted at MountPath(repo.Name). deps
// must pass Validate.
func NewProxy(repo config.Repository, deps format.Deps) (*ProxyHandler, error) {
	if repo.Format != config.FormatOCI {
		return nil, fmt.Errorf("oci: repository %s has format %s, not %s", repo.Name, repo.Format, config.FormatOCI)
	}
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	h := &ProxyHandler{repo: repo.Name, mount: MountPath(repo.Name), deps: deps, up: deps.Upstream, log: deps.Logger,
		patterns: format.NewUpstreamFilter(repo)}
	h.library = isDockerHub(repo)
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	h.redirect = newRedirector(repo, deps, h.log)
	h.now, h.refusals, h.probes = time.Now, map[string]refusal{}, map[string]probe{}
	h.repairTimeout = repairTimeoutFor(repo)
	if repo.OCI != nil && repo.OCI.IndexUpstreamSBOMs && !repo.Upstream.Offline && deps.UpstreamSBOMs != nil && deps.Background != nil {
		h.lookups = &sbomLookups{seen: map[string]sbomLookup{}}
	}
	return h, nil
}

// ServeHTTP implements http.Handler.
func (h *ProxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(APIVersionHeader, APIVersion)
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), h.mount)
	if !ok {
		WriteError(w, http.StatusNotFound, CodeNameUnknown, "no such route")
		return
	}
	rt, err := ParseRoute(rest)
	if err != nil {
		writeErr(w, err)
		return
	}
	switch {
	case rt.Kind == KindUploads:
		WriteError(w, http.StatusMethodNotAllowed, CodeUnsupported, "repository "+h.repo+" is a proxy: push to a hosted repository")
		return
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		w.Header().Set("Allow", "GET, HEAD")
		WriteError(w, http.StatusMethodNotAllowed, CodeUnsupported, "method not allowed: repository "+h.repo+" is a read-only proxy")
		return
	}
	c := coord.Coordinates{Ecosystem: config.FormatOCI, Name: h.upstreamName(rt.Name)}
	if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, c, imageNames(h.library, rt.Name)...); refused {
		WriteError(w, http.StatusForbidden, CodeDenied, msg)
		return
	}
	switch rt.Kind {
	case KindManifest:
		h.manifest(w, r, rt)
	case KindBlob:
		h.blob(w, r, rt)
	case KindReferrers:
		h.referrers(w, r, rt)
	default:
		h.tags(w, r, rt)
	}
}

// upstreamName is the name of image name on the upstream: name itself, or
// on Docker Hub "library/<name>" for a one-component name.
func (h *ProxyHandler) upstreamName(name string) string {
	if h.library && !strings.Contains(name, "/") {
		return "library/" + name
	}
	return name
}

// UpstreamNames are the names image name of proxy repository repo has for
// its upstream.include and upstream.exclude: two for an official image of
// Docker Hub.
func UpstreamNames(repo config.Repository, name string) []string {
	return imageNames(isDockerHub(repo), name)
}

// imageNames are the names one image has for upstream.include and
// upstream.exclude and for cache invalidation: name and, on Docker Hub, the
// other spelling of an official image ("alpine" and "library/alpine"), so
// that a pattern decides the same whichever the client sends.
func imageNames(dockerHub bool, name string) []string {
	if !dockerHub {
		return []string{name}
	}
	if short, ok := strings.CutPrefix(name, "library/"); ok && !strings.Contains(short, "/") {
		return []string{name, short}
	}
	if !strings.Contains(name, "/") {
		return []string{name, "library/" + name}
	}
	return []string{name}
}

// scope is the bearer scope a pull of image name (upstream) needs.
func scope(name string) string { return "repository:" + name + ":pull" }

// apiPath is the upstream path of one route of image name (upstream):
// "v2/<name>/<kind>/<ref>", relative to the upstream URL.
func apiPath(name, kind, ref string) string { return "v2/" + name + "/" + kind + "/" + ref }

func manifestKey(name string, d blob.Digest) meta.ArtifactKey {
	return meta.ArtifactKey{Coordinates: coords(name, d), Filename: manifestFile}
}

// fetched is a manifest read from the upstream or the cache.
type fetched struct {
	body  []byte
	d     blob.Digest
	cache upstream.CacheResult
	// seen is the first time these bytes were fetched from the upstream:
	// the CreatedAt of their artifact index entry.
	seen time.Time
}

// viaKey is the document cache key of the link from manifest child of
// image name (upstream) to the first index seen listing it. "via/" is
// apart from the keys documents are fetched under.
func viaKey(name string, child blob.Digest) string { return "via/" + name + "@" + child.String() }

// manifest serves the manifest rt names, by tag or digest.
func (h *ProxyHandler) manifest(w http.ResponseWriter, r *http.Request, rt Route) {
	ctx := r.Context()
	ref, err := ParseReference(rt.Reference)
	if err != nil {
		writeErr(w, err)
		return
	}
	name := h.upstreamName(rt.Name)
	what := rt.Name + manifestSuffix(rt.Reference)
	unknown := func() { WriteError(w, http.StatusNotFound, CodeManifestUnknown, "manifest unknown: "+what) }
	key := apiPath(name, "manifests", rt.Reference)
	var f fetched
	switch {
	case h.refused(key) != nil:
		err = h.refused(key)
	case ref.Tag != "":
		f, err = h.manifestByTag(ctx, name, ref.Tag)
	default:
		f, err = h.manifestByDigest(ctx, name, ref.Digest)
	}
	if err != nil {
		h.failed(w, r, coords(name, ref.Digest), what, key, unknown, err)
		return
	}
	c := coords(name, f.d)
	m, err := parseUpstreamManifest(f.body)
	if err != nil {
		h.log.WarnContext(ctx, "oci: upstream sent an invalid manifest", "repo", h.repo, "coords", c.String(), "err", err)
		WriteError(w, http.StatusBadGateway, CodeManifestInvalid, "the upstream registry sent a manifest stowhouse cannot serve for "+what+": "+errText(err))
		return
	}
	published, err := h.published(ctx, name, f, ref.Tag != "")
	if err != nil {
		h.internal(w, r, c, err)
		return
	}
	// A signature or attestation is judged by its subject's verdict.
	judged := f
	judged.seen = published
	if s, ok := h.proxySubject(ctx, name, ref.Tag, m, f.body); ok {
		if s.seen, err = h.published(ctx, name, s, false); err != nil {
			h.internal(w, r, c, err)
			return
		}
		judged = s
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	res, ok := h.judge(w, r, rt.Name, name, judged)
	if !ok {
		return
	}
	if err := h.link(ctx, name, f.d, m); err != nil {
		h.internal(w, r, c, err)
		return
	}
	if !m.IsIndex() && m.Subject.IsZero() && !inquiry.Active(ctx) {
		h.lookUpSBOM(name, f.d)
	}
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	contentHeaders(hdr, f.d, m.MediaType, int64(len(f.body)))
	if format.ETagMatches(r.Header.Get("If-None-Match"), hdr.Get("ETag")) {
		// A client revalidating a manifest it holds still uses the image.
		h.deps.Touch(h.repo, c)
		hdr.Del("Content-Length")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		// docker pull checks an image it holds with a HEAD: a use.
		if !inquiry.Active(ctx) {
			h.deps.Touch(h.repo, c)
		}
		return
	}
	n, err := w.Write(f.body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, int64(n))
	}
	if err != nil {
		return
	}
	h.audit(ctx, req, audit.Serve{Coordinates: c, Policy: &res, Size: int64(n), Digest: f.d.String(), Cache: string(f.cache)})
}

// judge evaluates the repository's policy for f, a manifest of image name
// (upstream; clientName as the client wrote it) whose seen is its publish
// time, answering a refusal (403, audited) or a failure itself: ok is
// false then.
func (h *ProxyHandler) judge(w http.ResponseWriter, r *http.Request, clientName, name string, f fetched) (policy.Result, bool) {
	ctx := r.Context()
	c := coords(name, f.d)
	res, err := h.deps.Policy.Evaluate(ctx, c, publishTime(f.seen))
	switch {
	case err != nil:
		h.internal(w, r, c, err)
		return policy.Result{}, false
	case res.Refused():
		if err := h.deps.Audit.Decision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), res); err != nil {
			h.log.ErrorContext(ctx, "oci: audit decision", "repo", h.repo, "coords", c.String(), "err", err)
		}
		WriteError(w, http.StatusForbidden, CodeDenied,
			fmt.Sprintf("%s@%s is refused by stowhouse policy rule %s", clientName, f.d, format.RefusalText(res)))
		return policy.Result{}, false
	}
	return res, true
}

// readTag returns the tag's cached document and its bytes, read and
// verified against the document's digest. The document's Body is closed.
// When the bytes could not be read (they are not the digest's:
// blob.ErrDigestMismatch) the document is returned with the error, for
// repairTag to forget that copy.
func (h *ProxyHandler) readTag(ctx context.Context, req upstream.DocumentRequest, name, tag string) (*upstream.Document, []byte, error) {
	doc, err := h.up.Document(ctx, req)
	if err != nil {
		return nil, nil, err
	}
	defer doc.Body.Close()
	if doc.Stale {
		h.log.InfoContext(ctx, "oci: serving stale manifest", "repo", h.repo, "name", name, "tag", tag, "err", doc.UpstreamErr)
	}
	body, err := io.ReadAll(doc.Body)
	if err != nil {
		return doc, nil, fmt.Errorf("oci: read cached manifest %s:%s: %w", name, tag, err)
	}
	return doc, body, nil
}

// tagRequest is the document request for the manifest tag of image name
// (upstream).
func tagRequest(name, tag string) upstream.DocumentRequest {
	return upstream.DocumentRequest{
		Key:      "manifests/" + name + ":" + tag,
		URL:      apiPath(name, "manifests", tag),
		Header:   http.Header{"Accept": {manifestAccept}},
		MaxBytes: MaxManifestBytes,
		Scope:    scope(name),
		// A HEAD revalidates the tag: Docker Hub does not count it against
		// the pull limit, as it does a GET (ADR 0030).
		DigestHeader: "Docker-Content-Digest",
	}
}

// tagCopy is a tag's cached document, its Body closed, and its bytes.
type tagCopy struct {
	doc  *upstream.Document
	body []byte
}

// repairAttempts is how often one repair of a corrupt cached tag forgets
// the copy it read and reads the tag again (see repairTag).
const repairAttempts = 2

// repairTag answers for a tag whose cached copy a reader found corrupt:
// the stored bytes are not the cached digest's. A HEAD naming that digest
// would confirm the copy for ever, so the document is forgotten and the
// manifest fetched again, with the blob store told to write the bytes even
// though it holds a blob of that digest (the corrupt one).
//
// Readers of one tag share one repair, and the repair reads the tag again
// before it forgets anything: a reader that saw the corrupt copy before
// another reader's repair finished gets the repaired copy and does not
// delete it, so it stays there to be served stale if the upstream goes
// down.
//
// The repair group is this handler's. The handler behind the repository's
// attestation source repairs on the same upstream client, an ordinary
// request refreshes the tag through neither group, and another replica
// has its own, so a repair forgets only the copy it read
// (upstream.Client.ForgetCopy): a document one of them stored since stays,
// and the repair reads it instead of fetching the tag.
//
// The fetch after the copy is forgotten may be one another request
// started, which the repair's read joins. upstream.Client.Rewriting is
// held for the whole repair so that this fetch writes the bytes over the
// corrupt ones as well. What it cannot reach (a fetch that was past that
// point when the repair began, one the upstream answered by confirming
// the corrupt copy, one by another replica) leaves the tag corrupt, so the
// repair forgets and reads up to repairAttempts times: a fetch joined the
// second time began after the first ended, under Rewriting.
//
// The repair runs detached from the request that started it, since others
// may be waiting for it, so it bounds itself with repairTimeout: a blob
// store or a database that does not answer must not hold the tag's
// readers, and those that join later, for ever. It also recovers a panic,
// which net/http's handler recovery does not cover in this goroutine and
// which would otherwise take the whole server down; every waiter gets the
// error. A waiter whose own request ends stops waiting.
func (h *ProxyHandler) repairTag(ctx context.Context, req upstream.DocumentRequest, name, tag string) (*upstream.Document, []byte, error) {
	ch := h.repairs.DoChan(req.Key, func() (_ any, err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("oci: panic during repair of cached manifest %s:%s: %v", name, tag, r)
			}
		}()
		timeout := h.repairTimeout
		if timeout <= 0 {
			timeout = defaultRepairTimeout
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		defer h.up.Rewriting(req.Key)()
		doc, body, err := h.readTag(ctx, req, name, tag)
		for range repairAttempts {
			if !errors.Is(err, blob.ErrDigestMismatch) || doc == nil {
				break
			}
			h.log.WarnContext(ctx, "oci: cached manifest is corrupt, fetching it again", "repo", h.repo, "name", name, "tag", tag, "err", err)
			if _, err := h.up.ForgetCopy(ctx, req.Key, doc); err != nil {
				return tagCopy{}, err
			}
			doc, body, err = h.readTag(ctx, req, name, tag)
		}
		if err != nil {
			return tagCopy{}, err
		}
		return tagCopy{doc, body}, nil
	})
	select {
	case r := <-ch:
		if r.Err != nil {
			return nil, nil, r.Err
		}
		c := r.Val.(tagCopy)
		return c.doc, c.body, nil
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
}

// manifestByTag fetches the manifest tag of image name (upstream) as a
// cached document, and indexes the bytes received under their digest:
// they were fetched from the upstream for this image, so the next request,
// the same manifest by digest, is answered from the store.
func (h *ProxyHandler) manifestByTag(ctx context.Context, name, tag string) (fetched, error) {
	req := tagRequest(name, tag)
	doc, body, err := h.readTag(ctx, req, name, tag)
	if errors.Is(err, blob.ErrDigestMismatch) && !inquiry.Active(ctx) {
		doc, body, err = h.repairTag(ctx, req, name, tag)
	}
	if err != nil {
		return fetched{}, err
	}
	// A valid image name and digest always make a valid URL.
	u, _ := h.up.ResolveURL(apiPath(name, "manifests", doc.Digest.String()))
	a, err := h.up.IndexDocument(ctx, manifestKey(name, doc.Digest), doc, u)
	if err != nil {
		return fetched{}, err
	}
	return fetched{body: body, d: doc.Digest, cache: doc.Result, seen: a.CreatedAt}, nil
}

// manifestByDigest fetches the manifest d of image name (upstream) as an
// immutable artifact verified against d.
func (h *ProxyHandler) manifestByDigest(ctx context.Context, name string, d blob.Digest) (fetched, error) {
	asking := inquiry.Active(ctx)
	if asking {
		ctx = upstream.CachedOnly(ctx)
	}
	art, err := h.up.Artifact(ctx, upstream.ArtifactRequest{
		Key:      manifestKey(name, d),
		URL:      apiPath(name, "manifests", d.String()),
		Header:   http.Header{"Accept": {manifestAccept}},
		Expect:   d,
		MaxBytes: MaxManifestBytes,
		Scope:    scope(name),
	})
	if asking && errors.Is(err, upstream.ErrNotCached) {
		return h.inquiredManifest(ctx, name, d)
	}
	if err != nil {
		return fetched{}, err
	}
	defer art.Body.Close()
	body, err := io.ReadAll(art.Body)
	if err != nil {
		return fetched{}, fmt.Errorf("oci: read cached manifest %s@%s: %w", name, d, err)
	}
	f := fetched{body: body, d: d, cache: art.Result, seen: art.CreatedAt}
	if art.Result != upstream.CacheHit {
		// A fetch reports its own time; an entry indexed before (whose
		// bytes had left the blob store) keeps its first one.
		a, err := h.up.Indexed(ctx, manifestKey(name, d))
		if err != nil {
			return fetched{}, err
		}
		f.seen = a.CreatedAt
	}
	return f, nil
}

// inquiredManifest fetches the manifest d of image name (upstream) for a
// question about policy: as a document, since an artifact's index entry
// says since when the manifest is known, which a question must not start
// (ADR 0091).
func (h *ProxyHandler) inquiredManifest(ctx context.Context, name string, d blob.Digest) (fetched, error) {
	p := apiPath(name, "manifests", d.String())
	doc, err := h.up.Document(ctx, upstream.DocumentRequest{
		Key:       "manifests/" + name + "@" + d.String(),
		URL:       p,
		Header:    http.Header{"Accept": {manifestAccept}},
		Immutable: true,
		MaxBytes:  MaxManifestBytes,
		Scope:     scope(name),
	})
	if err != nil {
		return fetched{}, err
	}
	defer doc.Body.Close()
	body, err := io.ReadAll(doc.Body)
	if err != nil {
		return fetched{}, fmt.Errorf("oci: read cached manifest %s@%s: %w", name, d, err)
	}
	if doc.Digest != d {
		return fetched{}, fmt.Errorf("%w: manifest %s@%s: the upstream sent %s", upstream.ErrIntegrity, name, d, doc.Digest)
	}
	u, _ := h.up.ResolveURL(p)
	a, err := h.up.IndexDocument(ctx, manifestKey(name, d), doc, u)
	if err != nil {
		return fetched{}, err
	}
	return fetched{body: body, d: d, cache: doc.Result, seen: a.CreatedAt}, nil
}

// published is the publish time min-age judges f, a manifest of image
// name (upstream), by: the first time its bytes were fetched from the
// upstream.
//
// A manifest fetched by digest that an index lists (a platform manifest)
// may be as old as the first index seen listing it, when that index's
// bytes were fetched earlier: a client pulls the index, then its
// children by digest, and a child first fetched now must not wait again
// after its index came of age. The link is recorded (by link) when an
// index passes policy, and is never the age of a manifest pulled by tag:
// an upstream cannot list a manifest in a decoy index, let it age
// unfetched, and then move a tag to it.
func (h *ProxyHandler) published(ctx context.Context, name string, f fetched, byTag bool) (time.Time, error) {
	t := f.seen
	if byTag {
		return t, nil
	}
	parent, ok, err := h.up.Linked(ctx, viaKey(name, f.d))
	if err != nil || !ok {
		return t, err
	}
	p, err := h.up.Indexed(ctx, manifestKey(name, parent))
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return t, nil
	case err != nil:
		return time.Time{}, err
	case p.CreatedAt.Before(t):
		return p.CreatedAt, nil
	}
	return t, nil
}

// link records, for each child of m when m is an index, a link to d, the
// index's digest in image name (upstream). It is called only once the
// index has passed policy: an index policy refuses links nothing, so its
// children are not dated by an index no client was served. Link keeps the
// first index recorded for a child.
func (h *ProxyHandler) link(ctx context.Context, name string, d blob.Digest, m Manifest) error {
	if !m.IsIndex() {
		return nil
	}
	for _, c := range m.Manifests {
		if err := h.up.Link(ctx, viaKey(name, c.Digest), d); err != nil {
			return err
		}
	}
	return nil
}

// blob serves the blob rt names.
func (h *ProxyHandler) blob(w http.ResponseWriter, r *http.Request, rt Route) {
	ctx := r.Context()
	d, err := ParseDigest(rt.Reference)
	if err != nil {
		writeErr(w, err)
		return
	}
	name := h.upstreamName(rt.Name)
	c := coords(name, blob.Digest{})
	what := rt.Name + "@" + d.String()
	key := apiPath(name, "blobs", d.String())
	req := upstream.ArtifactRequest{
		Key:    meta.ArtifactKey{Coordinates: coords(name, d), Filename: blobFile},
		URL:    key,
		Expect: d,
		Scope:  scope(name),
	}
	// Signed before the blob is opened, which would start to read it from
	// the store. Not signed for a range outside the blob: that is refused
	// below.
	var signed *url.URL
	if h.redirect.wants(r) {
		req.Unread = func(a meta.Artifact) bool {
			if _, ok, satisfiable := format.ParseByteRange(r.Header.Get("Range"), a.Size); ok && !satisfiable {
				return false
			}
			signed = h.redirect.sign(r, d, a.Size)
			return signed != nil
		}
	}
	var art *upstream.Artifact
	err = h.refused(key)
	if err == nil {
		art, err = h.up.Artifact(ctx, req)
	}
	if err != nil {
		h.failed(w, r, coords(name, d), what, key, func() {
			WriteError(w, http.StatusNotFound, CodeBlobUnknown, "blob unknown: "+what)
		}, err)
		return
	}
	defer art.Body.Close()
	if signed != nil {
		h.redirect.answer(w, r, signed, audit.Serve{Coordinates: c, Digest: d.String(), Cache: string(art.Result)})
		return
	}
	hdr := w.Header()
	contentHeaders(hdr, d, "application/octet-stream", art.Size)
	hdr.Set("Accept-Ranges", "bytes")
	if format.ETagMatches(r.Header.Get("If-None-Match"), hdr.Get("ETag")) {
		hdr.Del("Content-Length")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	var src io.Reader = art.Body
	status := http.StatusOK
	if v := r.Header.Get("Range"); v != "" && r.Method == http.MethodGet && ifRange(r.Header.Get("If-Range"), hdr.Get("ETag")) {
		br, ok, satisfiable := format.ParseByteRange(v, art.Size)
		switch {
		case ok && !satisfiable:
			hdr.Set("Content-Range", format.UnsatisfiedContentRange(art.Size))
			WriteError(w, http.StatusRequestedRangeNotSatisfiable, CodeSizeInvalid, "range "+quote(v)+" is outside the blob")
			return
		case ok:
			hdr.Set("Content-Range", br.ContentRange())
			hdr.Set("Content-Length", strconv.FormatInt(br.Len(), 10))
			status = http.StatusPartialContent
			// The whole-blob reader is closed first, and a ranged read
			// that fails falls back to a checked read of the whole blob
			// (format.RangeOfOpen).
			body, err := format.RangeOfOpen(ctx, h.deps.Blobs, d, br, art.Body, func(err error) {
				h.log.WarnContext(ctx, "oci: ranged blob read failed, reading the whole blob", "repo", h.repo, "digest", d.String(), "err", err)
			})
			if err != nil {
				hdr.Del("Content-Range")
				h.internal(w, r, coords(name, d), fmt.Errorf("oci: range of %s: %w", what, err))
				return
			}
			defer body.Close()
			src = body
		}
	}
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	n, err := format.CopyHoldingLast(w, src)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "oci: blob stream failed", "repo", h.repo, "coords", c.String(), "digest", d.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	h.audit(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies),
		audit.Serve{Coordinates: c, Size: n, Digest: d.String(), Cache: string(art.Result)})
}

// tags lists the tags of the image rt names from the upstream's listing.
// The upstream is read to its end in pages of tagPageSize (upstreamTags),
// sorted in byte order, and the client's last and n are applied to that,
// so an upstream that caps its page size, ignores n or lists in another
// order still yields a complete answer. Each upstream page is a cached
// document, so a client's later pages cost no upstream request within
// metadata_ttl. The listing is not filtered by policy, as in a hosted
// repository (ADR 0021); tags outside the spec's grammar are dropped.
func (h *ProxyHandler) tags(w http.ResponseWriter, r *http.Request, rt Route) {
	name := h.upstreamName(rt.Name)
	q := r.URL.Query()
	limit, last := maxTags, q.Get("last")
	if q.Has("n") {
		n, err := strconv.Atoi(q.Get("n"))
		if err != nil || n < 0 {
			WriteError(w, http.StatusBadRequest, CodeUnsupported, "n must be a non-negative integer")
			return
		}
		limit = min(n, maxTags)
	}
	if last != "" && !ValidTag(last) {
		// last names a tag: anything else would only make cache rows.
		WriteError(w, http.StatusBadRequest, CodeUnsupported, "last must be a tag")
		return
	}
	all, err := h.upstreamTags(r.Context(), name)
	if err != nil {
		h.failed(w, r, coords(name, blob.Digest{}), rt.Name, "tags/"+name, func() {
			WriteError(w, http.StatusNotFound, CodeNameUnknown, "repository name not known to registry: "+h.repo+"/"+rt.Name)
		}, err)
		return
	}
	// The client's last and n apply to the sorted listing, so a client
	// paging it sees every tag once, whatever order the upstream used.
	start, _ := slices.BinarySearch(all, last)
	if start < len(all) && all[start] == last {
		start++
	}
	tags := all[start:]
	if limit == 0 {
		tags = tags[:0]
	}
	if len(tags) > limit {
		tags = tags[:limit]
		next := url.Values{"n": {strconv.Itoa(limit)}, "last": {tags[limit-1]}}
		w.Header().Set("Link", "<"+h.mount+rt.Name+"/tags/list?"+next.Encode()+`>; rel="next"`)
	}
	w.Header().Set("Cache-Control", "no-cache")
	writeJSON(w, tagList{Name: h.repo + "/" + rt.Name, Tags: tags})
}

// upstreamTags reads the upstream's tag listing of image name to its end,
// following the upstream's own order: each page's last tag, as the
// upstream sent it, is the next page's last. It stops at an empty page, a
// 404 past the first page, a page whose last tag was already seen (an
// upstream that does not move past last, or loops), a last tag outside
// the spec's grammar (never sent upstream, nor cached under), or after
// maxTagPages. The tags in the spec's grammar are returned once each, in
// byte order: the spec's main branch lets a registry list in byte order
// or case-insensitively, and paging an upstream that does the latter by
// byte comparison lost tags and ended early with no error.
func (h *ProxyHandler) upstreamTags(ctx context.Context, name string) ([]string, error) {
	seen := map[string]bool{}
	tags := []string{}
	cursor := ""
	for page := 0; page < maxTagPages; page++ {
		raw, err := h.tagPage(ctx, name, cursor)
		if errors.Is(err, upstream.ErrNotFound) && page > 0 {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(raw) == 0 {
			break
		}
		next := raw[len(raw)-1]
		loops := seen[next]
		for _, t := range raw {
			if !seen[t] {
				seen[t] = true
				if ValidTag(t) {
					tags = append(tags, t)
				}
			}
		}
		if loops || !ValidTag(next) {
			break
		}
		cursor = next
	}
	slices.Sort(tags)
	return tags, nil
}

// tagPage reads one page of the upstream's tag listing of image name
// after last. An error wrapping errBadTagList is a listing that does not
// parse.
func (h *ProxyHandler) tagPage(ctx context.Context, name, last string) ([]string, error) {
	if err := h.refused("tags/" + name); err != nil {
		return nil, err
	}
	q := url.Values{"n": {strconv.Itoa(tagPageSize)}}
	if last != "" {
		q.Set("last", last)
	}
	doc, err := h.up.Document(ctx, upstream.DocumentRequest{
		Key: "tags/" + name + "?" + q.Encode(), URL: apiPath(name, "tags", "list") + "?" + q.Encode(),
		MaxBytes: maxTagListBytes, Scope: scope(name),
	})
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(doc.Body)
	_ = doc.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("oci: read cached tag list of %s: %w", name, err)
	}
	var list struct {
		Tags []string `json:"tags"`
	}
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("%w of %s: %w", errBadTagList, name, err)
	}
	return list.Tags, nil
}

// referrers answers the referrers API for the manifest rt names from the
// upstream's, applying the artifactType filter itself. An upstream
// without the API answers 404, which is passed on: the client then reads
// the tag schema, through the tag path. A subject the upstream does not
// hold lists none when the upstream has the API (unknownSubject).
func (h *ProxyHandler) referrers(w http.ResponseWriter, r *http.Request, rt Route) {
	ctx := r.Context()
	d, err := ParseDigest(rt.Reference)
	if err != nil {
		writeErr(w, err)
		return
	}
	name := h.upstreamName(rt.Name)
	c := coords(name, d)
	// The subject is judged first, as a pull of it is: the signatures of
	// a manifest the rules refuse are not listed either.
	subjectKey := apiPath(name, "manifests", d.String())
	err = h.refused(subjectKey)
	var subject fetched
	if err == nil {
		subject, err = h.manifestByDigest(ctx, name, d)
	}
	if err == nil {
		subject.seen, err = h.published(ctx, name, subject, false)
	}
	if errors.Is(err, upstream.ErrNotFound) {
		h.unknownSubject(w, r, rt, name, d)
		return
	}
	if err != nil {
		h.failed(w, r, c, rt.Name+"@"+d.String(), subjectKey, func() {
			WriteError(w, http.StatusNotFound, CodeManifestUnknown, "manifest unknown: "+rt.Name+"@"+d.String())
		}, err)
		return
	}
	// A signature or attestation is judged by its own subject, as a pull
	// of it is: a client walking the graph lists the referrers of each
	// signature, and a signature is never signed itself.
	judged := subject
	if m, perr := parseUpstreamManifest(subject.body); perr == nil {
		if s, ok := h.proxySubject(ctx, name, "", m, subject.body); ok {
			if s.seen, err = h.published(ctx, name, s, false); err != nil {
				h.internal(w, r, c, err)
				return
			}
			judged = s
		}
	}
	if _, ok := h.judge(w, r, rt.Name, name, judged); !ok {
		return
	}
	key := apiPath(name, "referrers", d.String())
	var doc *upstream.Document
	err = h.refused(key)
	if err == nil {
		doc, err = h.up.Document(ctx, upstream.DocumentRequest{
			Key:      "referrers/" + name + "@" + d.String(),
			URL:      key,
			Header:   http.Header{"Accept": {MediaTypeImageIndex}},
			MaxBytes: MaxManifestBytes,
			Scope:    scope(name),
		})
	}
	if err != nil {
		h.failed(w, r, c, rt.Name+"@"+d.String(), key, func() {
			WriteError(w, http.StatusNotFound, CodeNameUnknown, "the upstream registry has no referrers API for "+rt.Name)
		}, err)
		return
	}
	b, err := io.ReadAll(doc.Body)
	_ = doc.Body.Close()
	if err != nil {
		h.internal(w, r, c, fmt.Errorf("oci: read cached referrers of %s@%s: %w", name, d, err))
		return
	}
	body, err := filterReferrers(b, r.URL.Query().Get("artifactType"))
	if err != nil {
		h.log.WarnContext(ctx, "oci: upstream sent an invalid referrers index", "repo", h.repo, "coords", c.String(), "err", err)
		WriteError(w, http.StatusBadGateway, CodeManifestInvalid, "the upstream registry sent an invalid referrers index for "+rt.Name+"@"+d.String())
		return
	}
	writeReferrers(w, r, body)
}

// writeReferrers answers a referrers request with body, an image index
// already filtered by the request's artifactType.
func writeReferrers(w http.ResponseWriter, r *http.Request, body []byte) {
	hdr := w.Header()
	if r.URL.Query().Get("artifactType") != "" {
		hdr.Set("OCI-Filters-Applied", "artifactType")
	}
	hdr.Set("Content-Type", MediaTypeImageIndex)
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// referrersProbe is the subject an upstream is asked the referrers of to
// learn whether it has the referrers API: the digest of no bytes, which
// is no manifest's. An upstream with the API answers an image index for
// any subject (spec v1.1), one without it 404.
var referrersProbe = blob.Sum(nil)

// unknownSubject answers the referrers of d, a digest the upstream holds
// no manifest of in image name (upstream). Spec v1.1 has a registry with
// the referrers API answer 200 with an empty index there, never 404, so
// the proxy answers what its upstream would: an empty index when the
// upstream has the API, and the 404 MANIFEST_UNKNOWN it always gave when
// it has not (the client then reads the tag schema).
//
// The upstream is asked for referrersProbe, not for d, and at most once
// per image while the answer is remembered (referrersAPI), so a client
// cannot make upstream referrers requests with digests of its choosing.
// Whatever the upstream lists for a subject it does not hold is not
// passed on: nothing judged the subject, and the referrers of a manifest
// no rule has seen are not listed. On a group's read the empty index says
// what it is (format.HeaderOCISubjectUnknown), so the group does not take
// it for the listing of a member that holds the subject.
func (h *ProxyHandler) unknownSubject(w http.ResponseWriter, r *http.Request, rt Route, name string, d blob.Digest) {
	c := coords(name, d)
	what := rt.Name + "@" + d.String()
	notFound := func() {
		WriteError(w, http.StatusNotFound, CodeManifestUnknown, "manifest unknown: "+what)
	}
	has, err := h.referrersAPI(r.Context(), name)
	switch {
	case err != nil:
		h.failed(w, r, c, what, apiPath(name, "referrers", referrersProbe.String()), notFound, err)
		return
	case !has:
		notFound()
		return
	}
	if format.GroupRead(r, h.repo) {
		w.Header().Set(format.HeaderOCISubjectUnknown, "1")
	}
	writeReferrers(w, r, []byte(`{"schemaVersion":2,"mediaType":"`+MediaTypeImageIndex+`","manifests":[]}`))
}

// referrersAPI reports whether the upstream answers the referrers API for
// image name (upstream): an image index for referrersProbe. A 404 is
// upstream.ErrNotFound, as from Document; a 200 that is not an image
// index is no API (some registries answer any path).
//
// A 200 is remembered in this process for referrersAPITTL, for at most
// maxReferrersAPI images, and is never written to the document cache
// (upstream.DocumentRequest.NoStore). A registry with the API answers 200
// for any image name, one that does not exist included, and a cached
// document that was found is kept until its repository goes (only
// remembered 404s are swept): cached, the probe would let a reader add a
// row for every name it makes up. Dropping the row after reading it is
// not enough, since the fetch outlives a caller that goes away and would
// write the row with nobody left to drop it. A 404 stays the remembered
// 404 of any document, for negative_ttl.
func (h *ProxyHandler) referrersAPI(ctx context.Context, name string) (bool, error) {
	h.mu.Lock()
	p, ok := h.probes[name]
	h.mu.Unlock()
	if ok && h.now().Before(p.until) {
		return p.has, nil
	}
	key := apiPath(name, "referrers", referrersProbe.String())
	if err := h.refused(key); err != nil {
		return false, err
	}
	doc, err := h.up.Document(ctx, upstream.DocumentRequest{
		Key:      "referrers-api/" + name,
		URL:      key,
		Header:   http.Header{"Accept": {MediaTypeImageIndex}},
		MaxBytes: MaxManifestBytes,
		Scope:    scope(name),
		NoStore:  true,
	})
	if err != nil {
		return false, err
	}
	b, err := io.ReadAll(doc.Body)
	_ = doc.Body.Close()
	if err != nil {
		return false, fmt.Errorf("oci: read referrers probe of %s: %w", name, err)
	}
	_, err = filterReferrers(b, "")
	h.rememberProbe(name, err == nil)
	return err == nil, nil
}

// rememberProbe remembers for referrersAPITTL whether the upstream
// answered the referrers API for image name. When the memory is full,
// expired entries go first, then an arbitrary one, which costs a probe
// the next time that image is asked for.
func (h *ProxyHandler) rememberProbe(name string, has bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	if _, ok := h.probes[name]; !ok && len(h.probes) >= maxReferrersAPI {
		for k, p := range h.probes {
			if !now.Before(p.until) {
				delete(h.probes, k)
			}
		}
		for k := range h.probes {
			if len(h.probes) < maxReferrersAPI {
				break
			}
			delete(h.probes, k)
		}
	}
	h.probes[name] = probe{has: has, until: now.Add(referrersAPITTL)}
}

// filterReferrers checks b, an upstream referrers response, is an OCI
// image index, and returns an index of its descriptors whose artifactType
// is artifactType (all of them when it is ""), each passed through as the
// upstream wrote it.
func filterReferrers(b []byte, artifactType string) ([]byte, error) {
	var raw struct {
		Manifests []jsontext.Value `json:"manifests"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, invalidManifest("not a JSON index")
	}
	m, err := parseUpstreamManifest(b)
	if err != nil {
		return nil, err
	}
	if m.MediaType != MediaTypeImageIndex {
		return nil, invalidManifest("a referrers response must be an OCI image index, not " + quote(m.MediaType))
	}
	out := struct {
		SchemaVersion int              `json:"schemaVersion"`
		MediaType     string           `json:"mediaType"`
		Manifests     []jsontext.Value `json:"manifests"`
	}{SchemaVersion: 2, MediaType: MediaTypeImageIndex, Manifests: []jsontext.Value{}}
	for i, desc := range m.Manifests {
		if artifactType == "" || desc.ArtifactType == artifactType {
			out.Manifests = append(out.Manifests, raw.Manifests[i])
		}
	}
	return json.Marshal(out)
}

// parseUpstreamManifest parses an upstream manifest by its body alone:
// the upstream's Content-Type is not needed (and some registries send a
// generic one). A body without a mediaType member is an OCI type, since
// Docker's media types require the member: an index when it has
// manifests, otherwise an image manifest.
func parseUpstreamManifest(body []byte) (Manifest, error) {
	var probe struct {
		MediaType string         `json:"mediaType"`
		Manifests jsontext.Value `json:"manifests"`
	}
	if len(body) > MaxManifestBytes {
		return ParseManifest("", body)
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		return ParseManifest("", body)
	}
	if probe.MediaType != "" {
		return ParseManifest("", body)
	}
	if probe.Manifests != nil {
		return ParseManifest(MediaTypeImageIndex, body)
	}
	return ParseManifest(MediaTypeImageManifest, body)
}

// errText is the client-safe text of a parse error.
func errText(err error) string {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Message
	}
	return "unreadable manifest"
}

// failed answers err, the failure of an upstream fetch of what (a manifest
// reference, a blob, an image's tag list) at coordinates c: notFound for
// an upstream 404, otherwise the status format.UpstreamStatus gives with
// the spec's error body. A rate limit (429) is passed on as 429, and
// content that does not match its digest is refused, audited and counted
// as an integrity failure.
func (h *ProxyHandler) failed(w http.ResponseWriter, r *http.Request, c coord.Coordinates, what, key string, notFound func(), err error) {
	ctx := r.Context()
	if ctx.Err() != nil {
		return
	}
	var se *upstream.StatusError
	if !errors.Is(err, errRemembered) && errors.As(err, &se) &&
		(se.Code == http.StatusUnauthorized || se.Code == http.StatusForbidden) {
		h.rememberRefusal(key, se)
	}
	switch {
	case errors.Is(err, errBadTagList):
		h.log.WarnContext(ctx, "oci: upstream sent an invalid tag list", "repo", h.repo, "what", what, "err", err)
		WriteError(w, http.StatusBadGateway, CodeUnknown, "the upstream registry sent an invalid tag list for "+what)
		return
	case errors.Is(err, upstream.ErrNotFound):
		notFound()
		return
	case errors.Is(err, upstream.ErrIntegrity):
		h.integrity(w, r, c, what, err)
		return
	case errors.As(err, &se) && se.Code == http.StatusTooManyRequests:
		h.log.WarnContext(ctx, "oci: upstream rate limit", "repo", h.repo, "what", what, "err", err)
		WriteError(w, http.StatusTooManyRequests, CodeTooManyRequests,
			"the upstream registry's rate limit is reached and nothing is cached for "+what)
		return
	case errors.As(err, &se) && (se.Code == http.StatusUnauthorized || se.Code == http.StatusForbidden):
		h.log.WarnContext(ctx, "oci: upstream refused access", "repo", h.repo, "what", what, "err", err)
		WriteError(w, http.StatusBadGateway, CodeDenied,
			"the upstream registry refused access to "+what+": it does not exist there, or needs credentials stowhouse does not have")
		return
	}
	status, msg := format.UpstreamStatus(err)
	if status == http.StatusInternalServerError {
		h.internal(w, r, c, err)
		return
	}
	h.log.WarnContext(ctx, "oci: upstream request failed", "repo", h.repo, "what", what, "err", err)
	WriteError(w, status, StatusCode(status), msg+": "+what)
}

// integrity answers content from the upstream that does not match the
// digest it was asked by: 502, audited as a refusal by the built-in rule
// config.RuleOCIDigest and counted in stowhouse_integrity_failures_total.
func (h *ProxyHandler) integrity(w http.ResponseWriter, r *http.Request, c coord.Coordinates, what string, err error) {
	ctx := r.Context()
	h.log.ErrorContext(ctx, "oci: upstream content does not match its digest", "repo", h.repo, "coords", c.String(), "err", err)
	if h.deps.Metrics != nil {
		h.deps.Metrics.IntegrityFailure(h.repo)
	}
	res := policy.Result{
		Coordinates: c,
		Verdict:     policy.Deny,
		Rule:        config.RuleOCIDigest,
		Reason:      what + " from the upstream registry does not match its digest",
	}
	if aerr := h.deps.Audit.Decision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), res); aerr != nil {
		h.log.ErrorContext(ctx, "oci: audit decision", "repo", h.repo, "coords", c.String(), "err", aerr)
	}
	WriteError(w, http.StatusBadGateway, CodeUnknown, what+" from the upstream registry does not match its digest; refusing to serve it")
}

// internal answers an unexpected failure (a store or policy error): 500,
// logged.
func (h *ProxyHandler) internal(w http.ResponseWriter, r *http.Request, c coord.Coordinates, err error) {
	ctx := r.Context()
	if ctx.Err() != nil {
		return
	}
	h.log.ErrorContext(ctx, "oci: internal error", "repo", h.repo, "coords", c.String(), "err", err)
	WriteError(w, http.StatusInternalServerError, CodeUnknown, "internal error")
}

// audit records a serve, which counts as a download when it is a
// manifest's: a blob's coordinates have no version, and are no unit.
func (h *ProxyHandler) audit(ctx context.Context, req audit.Request, s audit.Serve) {
	h.deps.Downloaded(h.repo, s.Coordinates, "")
	if err := h.deps.Audit.Serve(ctx, req, s); err != nil {
		h.log.ErrorContext(ctx, "oci: audit serve", "repo", h.repo, "coords", s.Coordinates.String(), "err", err)
	}
}

// refused returns the remembered upstream refusal of path key, wrapping
// errRemembered, or nil.
func (h *ProxyHandler) refused(key string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if rf, ok := h.refusals[key]; ok && h.now().Before(rf.until) {
		e := rf.err
		return fmt.Errorf("%w: %w", errRemembered, &e)
	}
	return nil
}

// rememberRefusal remembers se, an upstream 401 or 403 for path key, for
// refusalTTL. When the memory is full, expired entries go first, then an
// arbitrary one.
func (h *ProxyHandler) rememberRefusal(key string, se *upstream.StatusError) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	if _, ok := h.refusals[key]; !ok && len(h.refusals) >= maxRefusals {
		for k, rf := range h.refusals {
			if !now.Before(rf.until) {
				delete(h.refusals, k)
			}
		}
		for k := range h.refusals {
			if len(h.refusals) < maxRefusals {
				break
			}
			delete(h.refusals, k)
		}
	}
	h.refusals[key] = refusal{err: *se, until: now.Add(refusalTTL)}
}
